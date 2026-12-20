// tests for receipt-adapter (valid ingest, idempotency, cursor, tamper fail-closed, redaction, live Gateway integration).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileP = promisify(execFile);
const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.resolve(HERE, '../bin/receipt-adapter.mjs');

const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'new4-rcpt-adp-'));
process.env.NEW4_CAPTURE_DIR = path.join(tmp, 'captures');

const { Gateway } = await import('../../realmdoor/src/realmdoor.mjs');
const { openDb, queryTime } = await import('../../alexandria/src/index.mjs');
const { ingestReceiptLog, receiptEventId } = await import('../src/adapter.mjs');

const gwCfg = (root) => ({
  schema: 'new4.realmdoor.config/1',
  node_id: 'room1',
  device_id: 'room1',
  realm: 'alpha',
  runtime: 'linux',
  surfaces: [{ id: 'desktop', backend: 'x11', input_enabled: false, env: {} }],
  file_roots: { work: path.join(root, 'work') },
  peers: [],
});

async function makeGateway(name) {
  const root = path.join(tmp, name, 'gate');
  const alex = path.join(tmp, name, 'alexandria');
  await fs.mkdir(path.join(root, 'work'), { recursive: true });
  const g = new Gateway(gwCfg(root), root);
  await g.init();
  return { g, root, alex, log: path.join(root, 'state', 'realmdoor', 'receipts.jsonl') };
}

test('ingests live Gateway receipt chain into time.db with causal links and idempotency', async () => {
  const { g, alex, log } = await makeGateway('basic');
  await g.execute('new4_node', {});
  await g.execute('new4_shell_exec', { node_id: 'room1', command: 'echo adapter-ok', operation_id: 'adp-op-0001' });

  const r1 = await ingestReceiptLog({ logPath: log, alexandriaDir: alex, realm: 'alpha' });
  assert.equal(r1.ok, true);
  assert.equal(r1.verified_rows, 3); // 1 new4_node + 1 intent + 1 result
  assert.equal(r1.ingested, 3);
  assert.equal(r1.duplicates, 0);

  const r2 = await ingestReceiptLog({ logPath: log, alexandriaDir: alex, realm: 'alpha' });
  assert.equal(r2.ingested, 0);
  assert.equal(r2.duplicates, 3);

  const db = openDb(alex, 'time');
  try {
    const events = queryTime(db, '2000-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z');
    assert.equal(events.length, 3);
    assert.ok(events.every((e) => e.kind === 'IMPORT' && e.verification_state === 'VERIFIED'));
    assert.equal(events[0].causal_parent, null);
    assert.equal(events[1].causal_parent, events[0].event_id);
    assert.equal(events[2].causal_parent, events[1].event_id);
    const links = db.prepare('SELECT child, parent, relation FROM causal_links').all();
    assert.equal(links.length, 2);
    assert.ok(links.every((l) => l.relation === 'CAUSAL_PARENT'));
  } finally {
    db.close();
  }
});

test('incremental ingest with cursor skips prior rows and fails closed on history divergence', async () => {
  const { g, alex, log } = await makeGateway('cursor');
  const statePath = path.join(tmp, 'cursor', 'cursor.json');
  await g.execute('new4_node', {});
  const first = await ingestReceiptLog({ logPath: log, alexandriaDir: alex, realm: 'alpha', statePath });
  assert.equal(first.ingested, 1);
  assert.equal(first.last_seq, 1);

  await g.execute('new4_node', {});
  const second = await ingestReceiptLog({ logPath: log, alexandriaDir: alex, realm: 'alpha', statePath });
  assert.equal(second.skipped, 1);
  assert.equal(second.ingested, 1);
  assert.equal(second.last_seq, 2);

  // Rewrite log with a different valid chain starting from genesis -> cursor hash mismatch must fail closed.
  const other = await makeGateway('cursor-other');
  await other.g.execute('new4_node', {});
  await other.g.execute('new4_node', {});
  await fs.copyFile(other.log, log);
  await assert.rejects(
    ingestReceiptLog({ logPath: log, alexandriaDir: alex, realm: 'alpha', statePath }),
    { code: 'CURSOR_MISMATCH' },
  );
});

test('tampered receipt log fails closed before inserting any row into time.db', async () => {
  const { g, alex, log } = await makeGateway('tamper');
  await g.execute('new4_node', {});
  await g.execute('new4_node', {});
  const raw = await fs.readFile(log, 'utf8');
  await fs.writeFile(log, raw.replace('"ok":true', '"ok":false'));

  await assert.rejects(
    ingestReceiptLog({ logPath: log, alexandriaDir: alex, realm: 'alpha' }),
    { code: 'CHAIN_INVALID' },
  );
  assert.equal(await fs.stat(path.join(alex, 'time.db')).catch(() => null), null, 'time.db not created on broken chain');
});

test('ignores unfinished trailing line without newline and redacts secret keys in receipt metadata', async () => {
  const { g, alex, log } = await makeGateway('partial');
  await g.execute('new4_node', {});
  await g.receipt({ phase: 'read', operation: 'probe', ok: true, note: '-----BEGIN ' + 'PRIVATE KEY-----' });
  const raw = await fs.readFile(log, 'utf8');
  await fs.writeFile(log, raw + '{"seq":999,"broken":true');

  const res = await ingestReceiptLog({ logPath: log, alexandriaDir: alex, realm: 'alpha' });
  assert.equal(res.verified_rows, 2);
  const db = openDb(alex, 'time');
  try {
    const rows = queryTime(db, '2000-01-01T00:00:00.000Z', '2099-01-01T00:00:00.000Z');
    assert.equal(rows.length, 2);
    assert.ok(!rows.some((r) => r.row_json.includes('PRIVATE KEY')));
    const lastRow = JSON.parse(raw.trim().split('\n').at(-1));
    assert.equal(rows[1].event_id, receiptEventId(lastRow, 'alpha'));
  } finally {
    db.close();
  }
});

test('CLI ingest outputs JSON summary and exits non-zero on invalid chain', async () => {
  const { g, alex, log } = await makeGateway('cli');
  await g.execute('new4_node', {});
  const { stdout } = await execFileP(process.execPath, [CLI, 'ingest', '--log', log, '--alexandria', alex, '--realm', 'alpha']);
  const out = JSON.parse(stdout);
  assert.equal(out.ok, true);
  assert.equal(out.ingested, 1);

  await fs.appendFile(log, '{"seq":99}\n');
  await assert.rejects(execFileP(process.execPath, [CLI, 'ingest', '--log', log, '--alexandria', alex, '--realm', 'alpha']));
});
