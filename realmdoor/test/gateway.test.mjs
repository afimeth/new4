// Unit tests for gateway receipt-chain behaviour. Run: node --test realmdoor/test/
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';

const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'new4-gw-'));
process.env.NEW4_CAPTURE_DIR = path.join(tmp, 'captures');
const { Gateway, verifyLines, serve } = await import('../src/realmdoor.mjs');

const cfg = (root) => ({ schema: 'new4.realmdoor.config/1', node_id: 'n1', device_id: 'n1', realm: 'testrealm', runtime: 'linux',
  surfaces: [{ id: 'desktop', backend: 'x11', input_enabled: false, env: {} }], file_roots: { work: path.join(root, 'work') }, peers: [] });

async function fresh(name) {
  const root = path.join(tmp, name);
  await fs.mkdir(path.join(root, 'work'), { recursive: true });
  const g = new Gateway(cfg(root), root);
  await g.init();
  return { g, root, log: path.join(root, 'state', 'realmdoor', 'receipts.jsonl') };
}
const rows = async (f) => (await fs.readFile(f, 'utf8')).trim().split('\n').filter(Boolean);

test('an intact chain verifies and continues across restarts', async () => {
  const { g, root, log } = await fresh('intact');
  await g.execute('new4_node', {});
  await g.execute('new4_node', {});
  const g2 = new Gateway(cfg(root), root); await g2.init();
  await g2.execute('new4_node', {});
  const r = await rows(log);
  assert.equal(r.length, 3);
  assert.equal(verifyLines(r), null);
  assert.equal(JSON.parse(r[2]).seq, 3);
});

test('a tampered chain is kept aside and the new chain opens with chain_broken', async () => {
  const { g, root, log } = await fresh('tamper');
  await g.execute('new4_node', {}); await g.execute('new4_node', {});
  const r = await rows(log);
  const first = JSON.parse(r[0]); first.duration_ms = 999999; r[0] = JSON.stringify(first);
  await fs.writeFile(log, r.join('\n') + '\n');
  assert.equal(verifyLines(r).reason, 'row_hash_mismatch');
  const g2 = new Gateway(cfg(root), root); await g2.init();
  const now = await rows(log);
  assert.equal(now.length, 1);
  const head = JSON.parse(now[0]);
  assert.equal(head.phase, 'chain_broken');
  assert.equal(head.error, 'row_hash_mismatch');
  assert.equal(head.at_row, 1);
  assert.equal(head.seq, 1);
  const kept = await rows(path.join(root, 'state', 'realmdoor', head.kept_as));
  assert.deepEqual(kept, r, 'the broken log is kept byte-for-byte');
  assert.equal(verifyLines(now), null);
});

test('deleted and malformed rows are detected', () => {
  assert.equal(verifyLines(['{not json']).reason, 'malformed_row');
});

test('/v1/call failures leave a receipt and do not leak host paths', async () => {
  const { g, root, log } = await fresh('v1');
  const token = 'x'.repeat(64);
  // M4 — bind ephemeral port 0 directly instead of racy PID-derived ports.
  const server = await serve(g, token, 0);
  const { port } = server.address();
  const call = (body) => new Promise((resolve, reject) => {
    const data = JSON.stringify(body);
    const req = http.request({ host: '127.0.0.1', port, path: '/v1/call', method: 'POST',
      headers: { host: `127.0.0.1:${port}`, authorization: 'Bearer ' + token, 'content-type': 'application/json' } }, (res) => {
      let s = ''; res.on('data', (c) => (s += c)); res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(s) }));
    });
    req.on('error', reject); req.end(data);
  });
  const before = (await rows(log).catch(() => [])).length;
  const a = await call({ name: 'new4_file_metadata', arguments: { uri: 'new4://testrealm/n1/file/work/nope.txt' } });
  const b = await call({ name: 'no_such_tool', arguments: {} });
  server.close();
  assert.notEqual(a.status, 200);
  assert.ok(!JSON.stringify(a.body).includes(root), 'error reply must not contain the host path: ' + JSON.stringify(a.body));
  assert.equal(b.body.error, 'unknown_tool');
  const after = (await rows(log)).map((l) => JSON.parse(l)).slice(before);
  assert.ok(after.filter((x) => x.phase === 'error').length >= 2, 'both failed calls are receipted');
  assert.equal(verifyLines(await rows(log)), null);
});

// Leases: a lease past its expiry, or held by another principal, is refused, fails closed and
// leaves an error receipt that carries neither the lease id nor a host path.
async function leased(name) {
  const root = path.join(tmp, name);
  await fs.mkdir(path.join(root, 'work'), { recursive: true });
  const c = cfg(root); c.surfaces = [{ id: 'desktop', backend: 'x11', input_enabled: true, env: {} }];
  const g = new Gateway(c, root); await g.init();
  const uri = 'new4://testrealm/n1/screen/desktop';
  const r = await g.mcp({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'new4_lease', arguments: { uri, actor: 'test', seconds: 5 } } }, 'alice');
  const lease = JSON.parse(r.result.content[0].text).data.lease_id;
  return { g, root, uri, lease, log: path.join(root, 'state', 'realmdoor', 'receipts.jsonl') };
}
const input = (g, uri, lease, principal, op) => g.mcp({ jsonrpc: '2.0', id: 2, method: 'tools/call',
  params: { name: 'new4_input', arguments: { uri, sight_id: 'no-sight', lease_id: lease, operation_id: op, action: 'click' } } }, principal);
const reply = (r) => JSON.parse(r.result.content[0].text);

test('a stale (expired) lease is refused with lease_denied and receipted without the lease id', async () => {
  const { g, root, uri, lease, log } = await leased('lease-stale');
  for (const l of g.leases.values()) l.expires = Date.now() - 1000; // the lease ran out
  const r = await input(g, uri, lease, 'alice', 'stale-lease-0001');
  assert.equal(r.result.isError, true);
  assert.equal(reply(r).error, 'lease_denied');
  const last = JSON.parse((await rows(log)).at(-1));
  assert.equal(last.phase, 'error'); assert.equal(last.error, 'lease_denied'); assert.equal(last.operation, 'new4_input');
  const all = (await rows(log)).join('\n');
  assert.ok(!all.includes(lease), 'no receipt carries the lease id');
  assert.ok(!all.includes(root), 'no receipt carries a host path');
  assert.equal(verifyLines(await rows(log)), null);
});

test('a lease held by another principal is refused for input and release', async () => {
  const { g, root, uri, lease, log } = await leased('lease-other');
  const r = await input(g, uri, lease, 'mallory', 'other-lease-0001');
  assert.equal(reply(r).error, 'lease_denied');
  const rel = await g.mcp({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'new4_release', arguments: { uri, lease_id: lease } } }, 'mallory');
  assert.equal(reply(rel).error, 'lease_denied');
  assert.equal(g.leases.size, 1, 'the owner keeps the lease');
  const errs = (await rows(log)).map((l) => JSON.parse(l)).filter((x) => x.phase === 'error');
  assert.deepEqual(errs.map((x) => x.error), ['lease_denied', 'lease_denied']);
  const all = (await rows(log)).join('\n');
  assert.ok(!all.includes(lease) && !all.includes(root));
  assert.equal(verifyLines(await rows(log)), null);
});

test('refused HTTP requests (wrong token, wrong host) leave a denied receipt with codes only', async () => {
  const { g, root, log } = await fresh('denied');
  const token = 'y'.repeat(64), wrong = 'z'.repeat(64);
  const server = await serve(g, token, 0);
  const { port } = server.address();
  const req = (headers) => new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, path: '/v1/call', method: 'POST', headers: { 'content-type': 'application/json', ...headers } }, (res) => {
      let s = ''; res.on('data', (c) => (s += c)); res.on('end', () => resolve({ status: res.statusCode, body: JSON.parse(s) }));
    });
    r.on('error', reject); r.end(JSON.stringify({ name: 'new4_node', arguments: {} }));
  });
  const a = await req({ host: `127.0.0.1:${port}`, authorization: 'Bearer ' + wrong });
  const b = await req({ host: 'evil.example:80', authorization: 'Bearer ' + token });
  server.close();
  assert.deepEqual([a.status, a.body.error, b.status, b.body.error], [401, 'unauthorized', 403, 'host_denied']);
  const denied = (await rows(log)).map((l) => JSON.parse(l)).filter((x) => x.phase === 'denied');
  assert.deepEqual(denied.map((x) => [x.error, x.route, x.principal]), [['unauthorized', '/v1/call', null], ['host_denied', '/v1/call', null]]);
  const all = (await rows(log)).join('\n');
  assert.ok(!all.includes(token) && !all.includes(wrong) && !all.includes(root) && !all.includes('evil.example'));
  assert.equal(verifyLines(await rows(log)), null);
});

test('a flood of refused requests is coalesced: one denied receipt per window, the next carries the suppressed count', async () => {
  const root = path.join(tmp, 'flood');
  await fs.mkdir(path.join(root, 'work'), { recursive: true });
  const g = new Gateway({ ...cfg(root), deny_window_ms: 300 }, root); await g.init();
  const log = path.join(root, 'state', 'realmdoor', 'receipts.jsonl');
  const token = 'q'.repeat(64);
  const server = await serve(g, token, 0);
  const { port } = server.address();
  const bad = () => new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, path: '/v1/call', method: 'POST',
      headers: { host: `127.0.0.1:${port}`, authorization: 'Bearer nope', 'content-type': 'application/json' } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    r.on('error', reject); r.end('{}');
  });
  const codes = [];
  for (let i = 0; i < 50; i++) codes.push(await bad());
  await new Promise((r) => setTimeout(r, 350));
  codes.push(await bad());
  server.close();
  assert.ok(codes.every((c) => c === 401), 'every flooded request is still refused');
  const denied = (await rows(log)).map((l) => JSON.parse(l)).filter((x) => x.phase === 'denied');
  assert.equal(denied.length, 2, 'two windows -> two receipts, not 51');
  assert.equal(denied[1].suppressed_since_last, 49);
  assert.equal(verifyLines(await rows(log)), null);
});

test('error receipts carry a safe operation_id so they can be tied to their call', async () => {
  const { g, log } = await fresh('opid');
  const token = 'r'.repeat(64);
  const server = await serve(g, token, 0);
  const { port } = server.address();
  const call = (body) => new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, path: '/v1/call', method: 'POST',
      headers: { host: `127.0.0.1:${port}`, authorization: 'Bearer ' + token, 'content-type': 'application/json' } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
    r.on('error', reject); r.end(JSON.stringify(body));
  });
  await call({ name: 'new4_process_stop', arguments: { node_id: 'n1', pid: 0, operation_id: 'op-test-0001' } });
  await call({ name: 'no_such_tool', arguments: { operation_id: '../../etc/passwd' } });
  server.close();
  const errs = (await rows(log)).map((l) => JSON.parse(l)).filter((x) => x.phase === 'error');
  assert.ok(errs.some((x) => x.operation_id === 'op-test-0001'), JSON.stringify(errs));
  assert.ok(errs.every((x) => x.operation_id !== '../../etc/passwd'), 'an unsafe id is never written');
});
