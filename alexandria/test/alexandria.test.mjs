// Real SQLite files in temp dirs. No mocks of the database.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as A from '../src/index.mjs';

const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'alexandria.mjs');
const made = [];
const tmp = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'alexandria-')); made.push(d); return d; };
after(() => { for (const d of made) fs.rmSync(d, { recursive: true, force: true }); });
const open = (dir, k) => A.openDb(dir, k);
const cap = { present: true, used: true, authenticated: true, healthy: true, quota: { remaining: 10 } };
const beat = (o) => ({ node_id: 'workstation', boot_id: 'boot-1', source_clock: 'CLOCK_REALTIME', lease_epoch: 5, capability_state: cap, ...o });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const refuses = (fn, code) => assert.throws(fn, (e) => e.code === code, `expected ${code}`);

test('init creates three canonical dbs at schema_version 1, WAL, idempotent migrate', () => {
  const dir = tmp();
  const r = A.initDir(dir);
  assert.deepEqual(r.map((x) => x.db), ['time.db', 'heartbeat.db', 'consciousness.db']);
  assert.deepEqual(fs.readdirSync(dir).filter((f) => f.endsWith('.db')).sort(), ['consciousness.db', 'heartbeat.db', 'time.db']);
  const again = A.migrateDir(dir); const third = A.migrateDir(dir);
  for (const x of [...again, ...third]) { assert.equal(x.from, 1); assert.equal(x.to, 1); assert.deepEqual(x.applied, []); }
  for (const k of A.KINDS) {
    const db = open(dir, k);
    assert.equal(db.prepare('PRAGMA journal_mode').get().journal_mode, 'wal');
    assert.equal(db.prepare("SELECT value FROM metadata WHERE key='schema_version'").get().value, '1');
    assert.equal(db.prepare("SELECT value FROM metadata WHERE key='db_name'").get().value, A.DB_FILES[k]);
    db.close();
  }
});

test('file modes are 0600 (db, wal, shm) and dir 0700', () => {
  const dir = tmp(); A.initDir(dir);
  const db = open(dir, 'time');
  A.appendEvent(db, { source_id: 's' });
  const names = fs.readdirSync(dir).filter((f) => /\.db(-wal|-shm)?$/.test(f));
  assert.ok(names.some((n) => n.endsWith('-wal')), 'wal file present while open');
  for (const n of names) assert.equal(fs.statSync(path.join(dir, n)).mode & 0o777, 0o600, n);
  assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
  db.close();
});

test('time: append, range query, supersession chain readable', () => {
  const dir = tmp(); A.initDir(dir); const db = open(dir, 'time');
  const reg = A.appendEvent(db, { event_id: 'reg:1', kind: 'REGISTRATION', source_id: 'codex', observed_at: '2026-11-21T10:00:00Z' });
  assert.equal(reg.duplicate, false);
  assert.equal(db.prepare('SELECT surface_t0 FROM registrations').get().surface_t0, '2026-11-21T10:00:00.000Z');
  A.appendEvent(db, { event_id: 'e:a', source_id: 'codex', observed_at: '2026-11-21T10:05:00Z', causal_parents: ['reg:1'], value: { door: 'open' } });
  A.appendEvent(db, { event_id: 'e:b', source_id: 'codex', observed_at: '2026-11-21T11:00:00Z', supersedes: 'e:a', value: { door: 'closed' }, verification_state: 'VERIFIED' });
  A.appendEvent(db, { event_id: 'e:c', source_id: 'codex', observed_at: '2026-11-21T12:00:00Z', supersedes: 'e:b', value: { door: 'locked' } });
  A.appendEvent(db, { event_id: 'e:late', source_id: 'codex', observed_at: '2026-11-22T00:00:00Z' });
  const hits = A.queryTime(db, '2026-11-21T10:01:00Z', '2026-11-21T11:30:00Z').map((e) => e.event_id);
  assert.deepEqual(hits, ['e:a', 'e:b']);
  const chain = A.supersessionChain(db, 'e:b');
  assert.deepEqual(chain.map((c) => c.event_id), ['e:a', 'e:b', 'e:c']);
  assert.deepEqual(chain.map((c) => c.depth), [0, 1, 2]);
  assert.deepEqual(db.prepare('SELECT event_id FROM events_current ORDER BY event_id').all().map((r) => r.event_id), ['e:c', 'e:late', 'reg:1']);
  assert.equal(db.prepare("SELECT COUNT(*) n FROM causal_links WHERE child='e:b' AND relation='SUPERSEDES'").get().n, 1);
  // supersession is never a fork
  refuses(() => A.appendEvent(db, { event_id: 'e:fork', source_id: 'x', supersedes: 'e:a' }), 'CONSTRAINT');
  // exact retry is a no-op; same id with other content is refused
  assert.equal(A.appendEvent(db, { event_id: 'reg:1', kind: 'REGISTRATION', source_id: 'codex', observed_at: '2026-11-21T10:00:00Z' }, { now: '2027-01-01T00:00:00Z' }).duplicate, true);
  refuses(() => A.appendEvent(db, { event_id: 'reg:1', kind: 'REGISTRATION', source_id: 'other', observed_at: '2026-11-21T10:00:00Z' }), 'CONFLICTING_RETRY');
  db.close();
});

test('time: UPDATE, DELETE and INSERT OR REPLACE are refused on every table', () => {
  const dir = tmp(); A.initDir(dir); const db = open(dir, 'time');
  A.appendEvent(db, { event_id: 'r', kind: 'REGISTRATION', source_id: 's' });
  A.appendEvent(db, { event_id: 'e', source_id: 's', causal_parents: ['r'] });
  for (const sql of ["UPDATE events SET source_id='x'", 'DELETE FROM events', "UPDATE events SET verification_state='VERIFIED'",
    "UPDATE registrations SET surface_t0='x'", 'DELETE FROM registrations', "UPDATE causal_links SET relation='x'", 'DELETE FROM causal_links']) {
    assert.throws(() => db.exec(sql), /ALEXANDRIA_APPEND_ONLY/, sql);
  }
  const row = db.prepare("SELECT * FROM events WHERE event_id='e'").get();
  assert.throws(() => db.prepare(`INSERT OR REPLACE INTO events(${Object.keys(row).join(',')}) VALUES (${Object.keys(row).map(() => '?').join(',')})`).run(...Object.values(row)), /ALEXANDRIA_APPEND_ONLY/);
  assert.equal(db.prepare('SELECT COUNT(*) n FROM events').get().n, 2);
  db.close();
});

test('time: clock-skewed observed_at far in the future is flagged; honest delay is not', () => {
  const dir = tmp(); A.initDir(dir); const db = open(dir, 'time');
  const future = A.appendEvent(db, { event_id: 'skew', source_id: 's', observed_at: new Date(Date.now() + 3600e3).toISOString() });
  assert.equal(future.clock_flag, 'FUTURE_OBSERVATION');
  assert.ok(future.skew_ms > 3.5e6);
  const past = A.appendEvent(db, { event_id: 'late', source_id: 's', observed_at: new Date(Date.now() - 3600e3).toISOString() });
  assert.equal(past.clock_flag, null);
  const within = A.appendEvent(db, { event_id: 'within', source_id: 's', observed_at: new Date(Date.now() + 200).toISOString() });
  assert.equal(within.clock_flag, null);
  const declared = A.appendEvent(db, { event_id: 'declared', source_id: 's', observed_at: new Date(Date.now() + 5000).toISOString(), clock_uncertainty_ms: 10000 });
  assert.equal(declared.clock_flag, null, 'declared uncertainty widens the allowance');
  assert.deepEqual(db.prepare("SELECT event_id FROM events_flagged WHERE clock_flag IS NOT NULL").all().map((r) => r.event_id), ['skew']);
  db.close();
});

test('heartbeat: liveness PASS then STALE after the freshness deadline', async () => {
  const dir = tmp(); A.initDir(dir); const db = open(dir, 'heartbeat');
  A.recordBeat(db, beat({ ttl_ms: 400 }));
  const pass = A.liveness(db);
  assert.equal(pass[0].status, 'PASS');
  assert.equal(db.prepare('SELECT status FROM liveness').get().status, 'PASS');
  assert.equal(pass[0].capability_state.quota.remaining, 10);
  await sleep(700);
  assert.equal(A.liveness(db)[0].status, 'STALE');
  assert.equal(db.prepare('SELECT status FROM liveness').get().status, 'STALE');
  // explicit time travel agrees
  assert.equal(A.liveness(db, { at: new Date(Date.now() - 60e3) })[0].status, 'PASS');
  // a fresh beat revives it
  A.recordBeat(db, beat({ ttl_ms: 60000 }));
  assert.equal(A.liveness(db)[0].status, 'PASS');
  db.close();
});

test('heartbeat: stale lease_epoch and old boot_id are refused; new boot accepted; beats append-only', () => {
  const dir = tmp(); A.initDir(dir); const db = open(dir, 'heartbeat');
  A.recordBeat(db, beat({ lease_epoch: 5 }));
  A.recordBeat(db, beat({ lease_epoch: 5 })); // same epoch repeats fine
  refuses(() => A.recordBeat(db, beat({ lease_epoch: 4 })), 'STALE_LEASE_EPOCH');
  A.recordBeat(db, beat({ lease_epoch: 6, boot_id: 'boot-2' })); // reboot
  refuses(() => A.recordBeat(db, beat({ lease_epoch: 7, boot_id: 'boot-1' })), 'OLD_BOOT_ID');
  refuses(() => A.recordBeat(db, beat({ lease_epoch: 3, boot_id: 'boot-2' })), 'STALE_LEASE_EPOCH');
  A.recordBeat(db, beat({ node_id: 'node-b', lease_epoch: 1, boot_id: 'b' })); // nodes are independent
  assert.equal(db.prepare('SELECT COUNT(*) n FROM beats').get().n, 4);
  assert.equal(A.liveness(db, { node_id: 'workstation' })[0].boot_id, 'boot-2');
  assert.throws(() => db.exec("UPDATE beats SET lease_epoch=99"), /APPEND_ONLY/);
  assert.throws(() => db.exec('DELETE FROM beats'), /APPEND_ONLY/);
  refuses(() => A.recordBeat(db, beat({ node_id: 'z', capability_state: { present: true } })), 'BAD_BEAT');
  db.close();
});

test('consciousness: contradictory candidates are both kept and listed in conflicts', () => {
  const dir = tmp(); A.initDir(dir); const db = open(dir, 'consciousness');
  const a = A.addCandidate(db, { hypothesis_id: 'h1', entity: 'node-b', relation: 'is_primary', value: true, confidence_basis: 'owner said so', evidence_refs: ['ev:1'] });
  assert.equal(a.in_conflict, false);
  const b = A.addCandidate(db, { hypothesis_id: 'h2', entity: 'node-b', relation: 'is_primary', value: false, confidence_basis: 'old note', evidence_refs: ['ev:2'] });
  assert.equal(b.in_conflict, true);
  assert.equal(A.listCandidates(db).length, 2);
  const c = A.listConflicts(db);
  assert.equal(c.length, 1);
  assert.deepEqual(c[0].members.map((m) => m.hypothesis_id), ['h1', 'h2']);
  assert.equal(c[0].contradictions[0].basis, 'SAME_STATE_KEY_DIFFERENT_VALUE');
  // contradicting evidence is retained beside support, state untouched
  A.addEvidence(db, 'h1', 'ev:9', 'CONTRADICTS');
  assert.equal(db.prepare("SELECT COUNT(*) n FROM evidence WHERE hypothesis_id='h1'").get().n, 2);
  assert.equal(db.prepare("SELECT state FROM current_candidates WHERE hypothesis_id='h1'").get().state, 'CANDIDATE');
  // disjoint temporal scopes do not conflict; same value does not conflict
  A.addCandidate(db, { hypothesis_id: 'h3', entity: 'x', relation: 'r', value: 1, confidence_basis: 'b', valid_to: '2026-01-01T00:00:00Z' });
  assert.equal(A.addCandidate(db, { hypothesis_id: 'h4', entity: 'x', relation: 'r', value: 2, confidence_basis: 'b', valid_from: '2026-06-01T00:00:00Z' }).in_conflict, false);
  assert.equal(A.addCandidate(db, { hypothesis_id: 'h5', entity: 'x', relation: 'r', value: 2, confidence_basis: 'b', valid_from: '2026-07-01T00:00:00Z' }).in_conflict, false);
  // nothing is deletable or rewritable
  assert.throws(() => db.exec('DELETE FROM current_candidates'), /RETAINED/);
  assert.throws(() => db.exec('DELETE FROM conflicts'), /RETAINED/);
  assert.throws(() => db.exec('DELETE FROM contradictions'), /RETAINED/);
  assert.throws(() => db.exec("UPDATE current_candidates SET value_json='true' WHERE hypothesis_id='h2'"), /RETAINED/);
  db.close();
});

test('consciousness: VERIFIED needs verifier and evidence_ref; never automatic', () => {
  const dir = tmp(); A.initDir(dir); const db = open(dir, 'consciousness');
  refuses(() => A.addCandidate(db, { hypothesis_id: 'bad', entity: 'e', relation: 'r', confidence_basis: 'b', state: 'VERIFIED' }), 'NO_AUTO_VERIFY');
  assert.throws(() => db.exec(`INSERT INTO current_candidates(state_key,event_id,value_json,evidence_class,provenance_json,hypothesis_id,entity,relation,confidence_basis,evidence_refs,state,recorded_at)
    VALUES ('k','e','1','X','{}','raw','e','r','b','[]','VERIFIED','2026-01-01T00:00:00.000Z')`), /NO_AUTO_VERIFY/);
  A.addCandidate(db, { hypothesis_id: 'h', entity: 'e', relation: 'r', value: 1, confidence_basis: 'b', evidence_refs: ['ev:1', 'ev:2', 'ev:3'] });
  assert.equal(db.prepare("SELECT state FROM current_candidates WHERE hypothesis_id='h'").get().state, 'CANDIDATE', 'evidence alone never promotes');
  refuses(() => A.verify(db, 'h', 'verifier-1', ''), 'VERIFY_NEEDS_EVIDENCE');
  refuses(() => A.verify(db, 'h', '', 'ev:1'), 'VERIFY_NEEDS_EVIDENCE');
  refuses(() => A.verify(db, 'h', 'verifier-1', '   '), 'VERIFY_NEEDS_EVIDENCE');
  // bypassing the library does not help
  assert.throws(() => db.exec("UPDATE current_candidates SET state='VERIFIED' WHERE hypothesis_id='h'"), /VERIFY_NEEDS_EVIDENCE/);
  assert.throws(() => db.exec("UPDATE current_candidates SET state='VERIFIED', verified_by='x', verified_evidence_ref='nope', verified_at='2026-01-01T00:00:00.000Z' WHERE hypothesis_id='h'"), /VERIFY_NEEDS_EVIDENCE/);
  assert.equal(db.prepare("SELECT state FROM current_candidates WHERE hypothesis_id='h'").get().state, 'CANDIDATE');
  const ok = A.verify(db, 'h', 'owner:example', 'ev:2');
  assert.equal(ok.state, 'VERIFIED');
  const row = db.prepare("SELECT * FROM current_candidates WHERE hypothesis_id='h'").get();
  assert.equal(row.verified_by, 'owner:example'); assert.equal(row.verified_evidence_ref, 'ev:2');
  assert.throws(() => db.exec("UPDATE current_candidates SET state='CANDIDATE' WHERE hypothesis_id='h'"), /RETAINED/);
  db.close();
});

test('consciousness: candidate set is bounded', () => {
  const dir = tmp(); A.initDir(dir); const db = open(dir, 'consciousness');
  db.exec("UPDATE metadata SET value='2' WHERE key='max_candidates'");
  for (const i of [1, 2]) A.addCandidate(db, { hypothesis_id: `h${i}`, entity: `e${i}`, relation: 'r', confidence_basis: 'b' });
  refuses(() => A.addCandidate(db, { hypothesis_id: 'h3', entity: 'e3', relation: 'r', confidence_basis: 'b' }), 'BOUNDED');
  db.close();
});

test('two concurrent writers under WAL lose no rows', async () => {
  const dir = tmp(); A.initDir(dir);
  const N = 40;
  const run = (tag) => new Promise((resolve, reject) => {
    const script = `import * as A from ${JSON.stringify(new URL('../src/index.mjs', import.meta.url).href)};
      const t = A.openDb(${JSON.stringify(dir)}, 'time'); const h = A.openDb(${JSON.stringify(dir)}, 'heartbeat');
      for (let i = 0; i < ${N}; i++) { A.appendEvent(t, { event_id: '${tag}-' + i, source_id: '${tag}' });
        A.recordBeat(h, { node_id: '${tag}', boot_id: 'b', source_clock: 'c', lease_epoch: i, capability_state: { present: true, used: false, authenticated: false, healthy: true, quota: null } }); }
      t.close(); h.close();`;
    const p = spawn(process.execPath, ['--input-type=module', '-e', script], { stdio: ['ignore', 'inherit', 'pipe'] });
    let err = ''; p.stderr.on('data', (d) => { err += d; });
    p.on('exit', (c) => (c === 0 ? resolve() : reject(new Error(`writer ${tag} exited ${c}: ${err}`))));
  });
  await Promise.all([run('w1'), run('w2')]);
  const t = open(dir, 'time'); const h = open(dir, 'heartbeat');
  assert.equal(t.prepare('SELECT COUNT(*) n FROM events').get().n, 2 * N);
  assert.equal(t.prepare("SELECT COUNT(*) n FROM events WHERE source_id='w1'").get().n, N);
  assert.equal(h.prepare('SELECT COUNT(*) n FROM beats').get().n, 2 * N);
  assert.equal(t.prepare('PRAGMA integrity_check').get().integrity_check, 'ok');
  t.close(); h.close();
});

test('CLI: init, event, beat, candidate, verify, liveness, query-time, refusals exit 1', () => {
  const dir = path.join(tmp(), 'state');
  const cli = (...a) => spawnSync(process.execPath, [CLI, ...a], { encoding: 'utf8' });
  const ok = (...a) => { const r = cli(...a); assert.equal(r.status, 0, r.stderr); return JSON.parse(r.stdout); };
  assert.equal(ok('init', dir).length, 3);
  assert.equal(ok('migrate', dir)[0].applied.length, 0);
  assert.equal(ok('event', '--dir', dir, '--source', 'cli', '--id', 'e1', '--observed-at', '2026-11-21T10:00:00Z', '--value', '{"a":1}').event_id, 'e1');
  assert.equal(ok('query-time', '2026-11-21T09:00:00Z', '2026-11-21T11:00:00Z', '--dir', dir)[0].event_id, 'e1');
  ok('beat', '--dir', dir, '--node', 'n1', '--boot', 'b1', '--epoch', '2', '--source-clock', 'CLOCK_REALTIME', '--ttl-ms', '60000');
  assert.equal(ok('liveness', '--dir', dir)[0].status, 'PASS');
  const stale = cli('beat', '--dir', dir, '--node', 'n1', '--boot', 'b1', '--epoch', '1', '--source-clock', 'c');
  assert.equal(stale.status, 1); assert.match(stale.stderr, /STALE_LEASE_EPOCH/);
  ok('candidate', '--dir', dir, '--id', 'h1', '--entity', 'e', '--relation', 'r', '--basis', 'test', '--value', '1');
  const noEv = cli('verify', '--dir', dir, '--id', 'h1', '--verifier', 'me');
  assert.equal(noEv.status, 1);
  assert.equal(ok('verify', '--dir', dir, '--id', 'h1', '--verifier', 'me', '--evidence', 'ev:1').state, 'VERIFIED');
  assert.equal(fs.statSync(path.join(dir, 'time.db')).mode & 0o777, 0o600);
});
