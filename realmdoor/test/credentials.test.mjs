// B3 unit tests: per-node scoped credentials, signature v2, boot floor, revocation log, ASKO, act-as, redaction.
// Every key is generated at run time into a mkdtemp directory; no network beyond 127.0.0.1 ephemeral ports.
// Each test name carries the gate(s) it proves (see docs/specs/B3-SPEC.md section 7).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import fss from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import net from 'node:net';
import crypto from 'node:crypto';
import {Readable} from 'node:stream';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const SRC = path.resolve(HERE, '../src/realmdoor.mjs');
const tmp = await fs.mkdtemp(path.join(os.tmpdir(), 'new4-cred-'));
process.env.NEW4_CAPTURE_DIR = path.join(tmp, 'captures');
const { Gateway, serve, handler, TOOLS } = await import('../src/realmdoor.mjs');
const C = await import('../src/credentials.mjs');
const { verifyLines } = await import('../src/chain.mjs');
const { signedHeaders } = await import('../src/signed-client.mjs');
const TOOL_NAMES = TOOLS.map((t) => t.name);
const TOKEN = crypto.randomBytes(32).toString('base64url');
const MARK = () => 'echo new4-mark-' + crypto.randomBytes(12).toString('hex');
const op = (p = 'op') => `${p}-${crypto.randomBytes(6).toString('hex')}`;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const OPEN = new Set();
test.after(async () => { for (const n of OPEN) await n.stop(); });
/** One gateway root with its own config, token file and server. strict=true is the B3 default for new installs. */
async function node(name, { strict = true, node_id = 'room1', realm = 'alpha', extra = {}, token = TOKEN, bootAt } = {}) {
  const root = path.join(tmp, name);
  await fs.mkdir(path.join(root, 'work'), { recursive: true });
  await fs.mkdir(path.join(root, 'config'), { recursive: true, mode: 0o700 });
  const cfg = { schema: 'new4.realmdoor.config/1', node_id, device_id: node_id, realm, runtime: 'linux', port: 0, bind: '127.0.0.1',
    credentials_strict: strict, bearer_scope: strict ? 'loopback' : 'legacy', deny_window_ms: 0,
    surfaces: [{ id: 'desktop', backend: 'x11', input_enabled: true, env: {} }], file_roots: { work: path.join(root, 'work') }, peers: [], ...extra };
  await fs.writeFile(path.join(root, 'config', 'node.token'), token + '\n', { mode: 0o600 });
  const n = { root, cfg, port: 0, name, log: path.join(root, 'state', 'realmdoor', 'receipts.jsonl') };
  n.start = async (opts = {}) => {
    n.g = new Gateway(cfg, root); await n.g.init();
    const bOpts = 'bootAt' in opts ? (opts.bootAt === undefined ? {} : { bootAt: opts.bootAt }) : { bootAt: bootAt ?? Date.now() - 10000 };
    // M4 — bind ephemeral port 0 directly on first start and retry brief TIME_WAIT on restarts.
    for (let i = 0; ; i++) {
      try {
        n.server = await serve(n.g, token, n.port || 0, '127.0.0.1', bOpts);
        break;
      } catch (e) {
        if (e.code === 'EADDRINUSE' && i < 15) { await sleep(30); continue; }
        throw e;
      }
    }
    n.port = n.server.address().port;
    cfg.port = n.port;
    await fs.writeFile(path.join(root, 'config', 'node.json'), JSON.stringify(cfg), { mode: 0o600 });
    return n;
  };
  n.stop = () => new Promise((r) => { if (!n.server?.listening) return r(); n.server.closeAllConnections?.(); n.server.close(r); });
  OPEN.add(n);
  n.cli = (...argv) => C.cli(argv, { root, c: cfg }, TOOL_NAMES);
  n.issue = async (...argv) => { const r = await n.cli('--cred', 'issue', '--principal', 'agent:test', '--role', 'operator', '--provider', 'anthropic', ...argv); assert.equal(r.code, 0, JSON.stringify(r.out)); return { ...r.out, pem: r.out.key_file ? await fs.readFile(r.out.key_file, 'utf8') : null }; };
  n.doc = async () => JSON.parse(await fs.readFile(path.join(root, 'config', 'credentials.json'), 'utf8'));
  n.edit = async (id, f) => { const d = await n.doc(); f(d.credentials[id], d); await fs.writeFile(path.join(root, 'config', 'credentials.json'), JSON.stringify(d)); };
  n.rows = async () => (await fs.readFile(n.log, 'utf8').catch(() => '')).trim().split('\n').filter(Boolean).map(JSON.parse);
  n.lastDenied = async () => (await n.rows()).filter((r) => r.phase === 'denied').at(-1);
  return n.start();
}
function req(port, method, p, headers, body = '') {
  return new Promise((resolve, reject) => {
    const r = http.request({ host: '127.0.0.1', port, path: p, method, headers: { host: `127.0.0.1:${port}`, ...headers } }, (res) => {
      let s = ''; res.on('data', (c) => (s += c)); res.on('end', () => { let j = null; try { j = JSON.parse(s); } catch {} resolve({ status: res.statusCode, text: s, body: j }); });
    });
    r.on('error', reject); r.end(body);
  });
}
const bearer = (n, name, args = {}, extraHeaders = {}) => req(n.port, 'POST', '/v1/call', { authorization: 'Bearer ' + TOKEN, 'content-type': 'application/json', ...extraHeaders }, JSON.stringify({ name, arguments: args }));
/** Build a signed request: returns {headers, raw, send(port?)} so a test can replay it byte for byte. */
function signedReq(n, cred, name, args = {}, { v2 = true, audience = n.cfg.node_id, realm = n.cfg.realm, url = '/v1/call', body, key, time } = {}) {
  const raw = body ?? JSON.stringify(url === '/mcp' ? args : { name, arguments: args });
  let headers;
  if (time === undefined) headers = signedHeaders('POST', `http://127.0.0.1:${n.port}${url}`, raw, key ?? cred.pem, cred.cred_id, v2 ? { audience, realm } : {});
  else {
    const nonce = crypto.randomBytes(24).toString('base64url'), digest = crypto.createHash('sha256').update(raw).digest('hex');
    const parts = ['POST', url, digest, String(time), nonce, ...(v2 ? [audience, realm] : [])];
    headers = { 'Content-Type': 'application/json', 'X-New4-Key': cred.cred_id, 'X-New4-Time': String(time), 'X-New4-Nonce': nonce, 'X-New4-Signature': crypto.sign(null, Buffer.from(parts.join('\n')), key ?? cred.pem).toString('base64url'), ...(v2 ? { 'X-New4-Sig-Ver': '2' } : {}) };
  }
  return { headers, raw, send: (target = n, over = {}) => req(target.port, 'POST', over.url ?? url, headers, over.body ?? raw) };
}
const signed = (n, cred, name, args, o) => signedReq(n, cred, name, args, o).send();
function run(args, env, input) {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [SRC, ...args], { env: { ...process.env, ...env }, stdio: ['pipe', 'pipe', 'pipe'] });
    let out = '', err = ''; p.stdout.on('data', (c) => (out += c)); p.stderr.on('data', (c) => (err += c));
    p.on('close', (code) => resolve({ code, out, err })); p.stdin.end(input);
  });
}
const rpc = (id, name, args) => JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } }) + '\n';
const stdio = async (n, asId, lines) => { const r = await run(['--stdio', ...(asId ? ['--as', asId] : [])], { NEW4_GATE_ROOT: n.root }, lines); return r.out.trim().split('\n').filter(Boolean).map(JSON.parse); };
const toolText = (m) => JSON.parse(m.result.content[0].text);

// ---------------------------------------------------------------- positive

test('least_privilege_positive [G6 G1]: a node_status-only credential works over signed v2 and sees only its tool', async () => {
  const n = await node('lp');
  const cred = await n.issue('--tools', 'new4_node_status', '--ttl', '1h');
  assert.match(cred.cred_id, /^c_[a-z2-7]{20}$/);
  const r = await signed(n, cred, 'new4_node_status', { node_id: 'room1' });
  assert.equal(r.status, 200, r.text);
  const row = (await n.rows()).filter((x) => x.operation === 'new4_node_status').at(-1);
  assert.equal(row.cred_id, cred.cred_id); assert.equal(row.role, 'operator'); assert.equal(row.provider, 'anthropic'); assert.equal(row.auth, 'cred');
  const list = await signed(n, cred, null, { jsonrpc: '2.0', id: 7, method: 'tools/list' }, { url: '/mcp' });
  assert.deepEqual(list.body.result.tools.map((t) => t.name), ['new4_node_status']);
  const doc = await n.doc();
  assert.notEqual(doc.credentials[cred.cred_id].principal, cred.cred_id, 'credential id is distinct from the principal');
  await n.stop();
});

test('tool_outside_scope_refused [G6]: the same credential gets capability_denied for file_read and shell_exec, at ingress and in execute()', async () => {
  const n = await node('scope');
  const cred = await n.issue('--tools', 'new4_node_status');
  const a = await signed(n, cred, 'new4_file_read', { node_id: 'room1', uri: 'new4://alpha/room1/file/work/x' });
  const b = await signed(n, cred, 'new4_shell_exec', { node_id: 'room1', command: 'id', operation_id: op() });
  assert.equal(a.status, 403); assert.equal(a.body.error, 'capability_denied');
  assert.equal(b.status, 403); assert.equal(b.body.error, 'capability_denied');
  const ctx = { kind: 'cred', cred: n.g.store.creds.get(cred.cred_id), principal: 'cred:' + cred.cred_id, auth: 'cred', remote: '127.0.0.1' };
  await assert.rejects(n.g.execute('new4_process_list', { node_id: 'room1' }, ctx.principal, ctx), { code: 'capability_denied' });
  await n.stop();
});

test('shell_scoped_regex [G5 G6]: an anchored marker regex allows the marker only; metacharacters, other lengths and long timeouts are refused', async () => {
  const n = await node('regex');
  const cred = await n.issue('--tools', 'new4_shell_exec', '--shell-cmd', '^echo new4-mark-[0-9a-f]{24}$', '--max-timeout-ms', '5000');
  const m = MARK();
  const ok = await signed(n, cred, 'new4_shell_exec', { node_id: 'room1', command: m, timeout_ms: 3000, operation_id: op() });
  assert.equal(ok.status, 200, ok.text); assert.equal(ok.body.data.stdout.trim(), m.slice(5));
  for (const command of ['echo x; id', 'echo $(id)', 'echo new4-mark-' + 'a'.repeat(23), m + '\nid', m + ' | sh']) {
    const r = await signed(n, cred, 'new4_shell_exec', { node_id: 'room1', command, timeout_ms: 3000, operation_id: op() });
    assert.equal(r.status, 403, command); assert.equal(r.body.error, 'shell_denied', command);
  }
  const t = await signed(n, cred, 'new4_shell_exec', { node_id: 'room1', command: MARK(), timeout_ms: 6000, operation_id: op() });
  assert.equal(t.body.error, 'shell_denied');
  await n.stop();
});

test('process_start_argv_exact [G5]: an argv capability allows exactly ["/usr/bin/true"] and refuses any extra argument', async () => {
  const n = await node('argv');
  const exe = fss.existsSync('/usr/bin/true') ? '/usr/bin/true' : '/bin/true';
  const cred = await n.issue('--tools', 'new4_process_start', '--shell-argv', JSON.stringify([exe]));
  const ok = await signed(n, cred, 'new4_process_start', { node_id: 'room1', executable: exe, operation_id: op() });
  assert.equal(ok.status, 200, ok.text);
  const extra = await signed(n, cred, 'new4_process_start', { node_id: 'room1', executable: exe, args: ['x'], operation_id: op() });
  assert.equal(extra.body.error, 'shell_denied');
  const other = await signed(n, cred, 'new4_process_start', { node_id: 'room1', executable: '/bin/sh', args: ['-c', 'id'], operation_id: op() });
  assert.equal(other.body.error, 'shell_denied');
  await n.stop();
});

test('shell_with_asko_once [G5]: an owner ask runs once; other command, principal, op, realm or expired asks are refused; 10 parallel consumes give one winner', async () => {
  const n = await node('asko');
  const g = { root: n.root, c: n.cfg };
  const o1 = op('asko');
  await C.writeAsko(g, { op: o1, principal: 'owner-local', tool: 'new4_shell_exec', args: { node_id: 'room1', command: 'true' } });
  const r1 = await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'true', operation_id: o1 });
  assert.equal(r1.status, 200, r1.text);
  assert.equal((await n.rows()).filter((x) => x.operation === 'new4_shell_exec' && x.phase === 'result').at(-1).auth, 'asko');
  const r2 = await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'true', operation_id: o1 });
  assert.equal(r2.body.error, 'shell_denied', 'second consume refused');
  const o2 = op('asko');
  await C.writeAsko(g, { op: o2, principal: 'owner-local', tool: 'new4_shell_exec', args: { node_id: 'room1', command: 'true' } });
  assert.equal((await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'false', operation_id: o2 })).body.error, 'shell_denied', 'other command');
  assert.equal((await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'true', timeout_ms: 20000, operation_id: o2 })).body.error, 'shell_denied', 'other timeout');
  assert.equal((await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'true', operation_id: o2 })).status, 200, 'a refused mismatch does not burn the rightful ask');
  const o3 = op('asko');
  await C.writeAsko(g, { op: o3, principal: 'cred:c_someoneelse', tool: 'new4_shell_exec', args: { node_id: 'room1', command: 'true' } });
  assert.equal((await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'true', operation_id: o3 })).body.error, 'shell_denied', 'other principal');
  const o4 = op('asko');
  await C.writeAsko(g, { op: o4, principal: 'owner-local', tool: 'new4_shell_exec', args: { node_id: 'room1', command: 'true' } });
  assert.equal((await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'true', operation_id: op('asko') })).body.error, 'shell_denied', 'other op');
  const o5 = op('asko'), dir = path.join(n.root, 'state', 'realmdoor', 'asko');
  await fs.writeFile(path.join(dir, o5 + '.json'), JSON.stringify({ op: o5, principal: 'owner-local', tool: 'new4_shell_exec', effect_sha256: C.effectHash('new4_shell_exec', { node_id: 'room1', command: 'true' }), node_id: 'room1', realm: 'alpha', expires_at: Date.now() - 1 }));
  assert.equal((await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'true', operation_id: o5 })).body.error, 'shell_denied', 'expired');
  const o6 = op('asko');
  await fs.writeFile(path.join(dir, o6 + '.json'), JSON.stringify({ op: o6, principal: 'owner-local', tool: 'new4_shell_exec', effect_sha256: C.effectHash('new4_shell_exec', { node_id: 'room1', command: 'true' }), node_id: 'room1', realm: 'beta', expires_at: Date.now() + 60000 }));
  assert.equal((await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'true', operation_id: o6 })).body.error, 'shell_denied', 'other realm');
  const o7 = op('asko'), args = { node_id: 'room1', command: 'true', operation_id: o7 };
  await C.writeAsko(g, { op: o7, principal: 'owner-local', tool: 'new4_shell_exec', args });
  const ctx = { kind: 'owner-local', principal: 'owner-local', remote: '127.0.0.1' };
  const wins = await Promise.all(Array.from({ length: 10 }, () => C.consumeAsko(g, ctx, 'new4_shell_exec', args)));
  assert.equal(wins.filter(Boolean).length, 1, 'exactly one winner');
  await n.stop();
});

test('call_cli_auto_asko [G5 G4d]: strict --call new4_shell_exec works on loopback; a repeated op id replays with one result receipt', async () => {
  const n = await node('callcli');
  const o = op('cli'), a = JSON.stringify({ node_id: 'room1', command: 'date +%s%N', operation_id: o });
  const first = await run(['--call', 'new4_shell_exec', a], { NEW4_GATE_ROOT: n.root });
  assert.equal(first.code, 0, first.out + first.err);
  const second = await run(['--call', 'new4_shell_exec', a], { NEW4_GATE_ROOT: n.root });
  assert.equal(second.code, 0, second.out);
  assert.match(second.out, /"replayed": true/);
  assert.equal((await n.rows()).filter((x) => x.operation_id === o && x.phase === 'result').length, 1);
  const noAsk = await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'true', operation_id: op() });
  assert.equal(noAsk.body.error, 'shell_denied', 'the bearer itself has no shell in strict mode');
  await n.stop();
});

test('stdio_act_as_peer [G4d G5]: --stdio --as runs the allowed echo; refusals relay as JSON-RPC -32001 with the request id, in strict and legacy mode', async () => {
  for (const strict of [true, false]) {
    const n = await node('stdio-' + strict, { strict });
    const peer = await n.issue('--kind', 'peer', '--tools', 'new4_node,new4_shell_exec', '--shell-cmd', '^echo new4-mark-[0-9a-f]{24}$');
    assert.equal(peer.key_file, null, 'a peer record carries no key material');
    assert.equal((await n.doc()).credentials[peer.cred_id].public_key, null);
    const m = MARK();
    const [ok] = await stdio(n, peer.cred_id, rpc('a1', 'new4_shell_exec', { node_id: 'room1', command: m, operation_id: op() }));
    assert.equal(ok.id, 'a1'); assert.equal(ok.result.isError, false, JSON.stringify(ok)); assert.equal(toolText(ok).data.stdout.trim(), m.slice(5));
    const row = (await n.rows()).filter((x) => x.operation === 'new4_shell_exec' && x.phase === 'result').at(-1);
    assert.equal(row.auth, 'act_as'); assert.equal(row.cred_id, peer.cred_id); assert.ok(row.command_sha256);
    const [noAs] = await stdio(n, null, rpc('a2', 'new4_shell_exec', { node_id: 'room1', command: MARK(), operation_id: op() }));
    if (strict) { assert.equal(noAs.result.isError, true); assert.equal(toolText(noAs).error, 'shell_denied'); }
    else assert.equal(noAs.result.isError, false, 'legacy: owner-local keeps today\'s shell');
    const [wide] = await stdio(n, peer.cred_id, rpc('a3', 'new4_file_read', { node_id: 'room1', uri: 'new4://alpha/room1/file/work/x' }));
    assert.deepEqual(wide, { jsonrpc: '2.0', id: 'a3', error: { code: -32001, message: 'capability_denied' } }, 'act-as cannot raise scope');
    const [badCmd] = await stdio(n, peer.cred_id, rpc('a4', 'new4_shell_exec', { node_id: 'room1', command: 'id', operation_id: op() }));
    assert.equal(toolText(badCmd).error, 'shell_denied');
    const revoked = await n.issue('--kind', 'peer', '--tools', 'new4_node');
    assert.equal((await n.cli('--cred', 'revoke', revoked.cred_id)).code, 0);
    const expired = await n.issue('--kind', 'peer', '--tools', 'new4_node', '--ttl', '1s');
    const beta = await n.issue('--kind', 'peer', '--tools', 'new4_node');
    await n.edit(beta.cred_id, (r) => { r.realm = 'beta'; });
    const client = await n.issue('--tools', 'new4_node');
    await sleep(1100);
    for (const [label, id] of [['revoked', revoked.cred_id], ['expired', expired.cred_id], ['other-realm', beta.cred_id], ['kind:client', client.cred_id], ['unknown', 'c_aaaaaaaaaaaaaaaaaaaa']]) {
      const [m2] = await stdio(n, id, rpc('id-' + label, 'new4_node', {}));
      assert.deepEqual(m2, { jsonrpc: '2.0', id: 'id-' + label, error: { code: -32001, message: 'unauthorized' } }, label + ' strict=' + strict);
    }
    const reasons = (await n.rows()).filter((x) => x.phase === 'denied').map((x) => x.reason);
    for (const want of ['act_as_revoked', 'act_as_expired', 'act_as_wrong_realm', 'act_as_not_peer', 'act_as_unknown']) assert.ok(reasons.includes(want), want);
    await n.stop();
  }
});

test('rotate_overlap_and_cutoff [G3]: with grace both keys work, then only the new one; grace 0 cuts at once; rotation cannot widen', async () => {
  const n = await node('rotate');
  const a = await n.issue('--tools', 'new4_node_status');
  const r = await n.cli('--cred', 'rotate', a.cred_id, '--grace', '2');
  assert.equal(r.code, 0, JSON.stringify(r.out));
  const b = { cred_id: r.out.cred_id, pem: await fs.readFile(r.out.key_file, 'utf8') };
  assert.equal((await signed(n, a, 'new4_node_status', { node_id: 'room1' })).status, 200, 'old works inside grace');
  assert.equal((await signed(n, b, 'new4_node_status', { node_id: 'room1' })).status, 200, 'new works');
  await sleep(2100);
  assert.equal((await signed(n, a, 'new4_node_status', { node_id: 'room1' })).status, 401, 'old refused after grace');
  assert.equal((await n.lastDenied()).reason, 'expired');
  assert.equal((await signed(n, b, 'new4_node_status', { node_id: 'room1' })).status, 200);
  const r2 = await n.cli('--cred', 'rotate', b.cred_id, '--grace', '0');
  const c = { cred_id: r2.out.cred_id, pem: await fs.readFile(r2.out.key_file, 'utf8') };
  assert.equal((await signed(n, b, 'new4_node_status', { node_id: 'room1' })).status, 401, 'grace 0 refuses at once');
  assert.equal((await n.lastDenied()).reason, 'revoked');
  assert.equal((await signed(n, c, 'new4_node_status', { node_id: 'room1' })).status, 200);
  const doc = await n.doc();
  assert.deepEqual(doc.credentials[c.cred_id].tools, ['new4_node_status']);
  assert.equal(doc.credentials[c.cred_id].rotated_from, b.cred_id);
  const widen = await n.cli('--cred', 'rotate', c.cred_id, '--tools', 'new4_node_status,new4_shell_exec');
  assert.equal(widen.out.error, 'cannot_widen');
  await n.stop();
});

test('rotate_keeps_lease_isolation [G1 G3]: a lease taken by the old cred_id is lease_denied for the new one', async () => {
  const n = await node('leaserot');
  const a = await n.issue('--tools', 'new4_lease,new4_release');
  const uri = 'new4://alpha/room1/screen/desktop';
  const l = await signed(n, a, 'new4_lease', { uri, actor: 'old', seconds: 30 });
  assert.equal(l.status, 200, l.text);
  const r = await n.cli('--cred', 'rotate', a.cred_id, '--grace', '60');
  const b = { cred_id: r.out.cred_id, pem: await fs.readFile(r.out.key_file, 'utf8') };
  const denied = await signed(n, b, 'new4_release', { uri, lease_id: l.body.data.lease_id });
  assert.equal(denied.status, 403); assert.equal(denied.body.error, 'lease_denied');
  assert.equal((await signed(n, a, 'new4_release', { uri, lease_id: l.body.data.lease_id })).status, 200, 'control: the old credential still owns its lease');
  await n.stop();
});

test('gateway.test.mjs pin [G8]: legacy_v1_trusted_client_unchanged: v1 accepted, principal=keyId, its shell tool honoured, non-loopback bearer accepted', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ type: 'spki', format: 'pem' }), pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const n = await node('legacyv1', { strict: false, extra: { bearer_scope: undefined, credentials_strict: undefined, trusted_clients: { phone1: { public_key: pub, tools: ['new4_node', 'new4_shell_exec'] } } } });
  const k = { cred_id: 'phone1', pem };
  const a = await signed(n, k, 'new4_node', {}, { v2: false });
  assert.equal(a.status, 200, a.text);
  const s = await signed(n, k, 'new4_shell_exec', { node_id: 'room1', command: 'true', operation_id: op() }, { v2: false });
  assert.equal(s.status, 200, s.text);
  const rows = (await n.rows()).filter((x) => x.operation === 'new4_shell_exec');
  assert.ok(rows.length && rows.every((x) => x.principal === undefined || x.principal === 'phone1'));
  assert.equal(rows.find((x) => x.phase === 'intent').principal, 'phone1');
  assert.equal((await signed(n, k, 'new4_node_status', { node_id: 'room1' }, { v2: false })).body.error, 'capability_denied');
  const res = await stubCall(n, '100.64.9.9', { authorization: 'Bearer ' + TOKEN }, { name: 'new4_node', arguments: {} });
  assert.equal(res.status, 200, 'legacy: the bearer from a non-loopback peer works as today');
  assert.equal(fss.existsSync(path.join(n.root, 'config', 'credentials.json')), false, 'node.json and the store are not rewritten');
  await n.stop();
});

// ---------------------------------------------------------------- negative

test('revoked_refused_no_restart [G3 G7]: after revoke the next request gets a 401 byte-identical to an unknown key; receipt reason=revoked', async () => {
  const n = await node('revoke');
  const a = await n.issue('--tools', 'new4_node_status');
  assert.equal((await signed(n, a, 'new4_node_status', { node_id: 'room1' })).status, 200);
  const r = await n.cli('--cred', 'revoke', a.cred_id);
  assert.deepEqual(r.out, { ok: true, revoked: true, cred_id: a.cred_id, seq: 1 });
  const x = await signed(n, a, 'new4_node_status', { node_id: 'room1' });
  const d = await n.lastDenied();
  const u = await signed(n, { cred_id: 'c_unknownunknownunkno', pem: a.pem }, 'new4_node_status', { node_id: 'room1' });
  assert.equal(x.status, 401); assert.equal(x.text, u.text); assert.equal(x.text, '{"error":"unauthorized"}');
  assert.equal(d.reason, 'revoked'); assert.equal(d.cred_id, a.cred_id);
  const du = await n.lastDenied();
  assert.equal(du.reason, 'unknown'); assert.equal(du.cred_id, null, 'an unknown X-New4-Key value is never written');
  await n.stop();
});

test('revoked_stays_revoked_after_restart [G3 G7]: a new Gateway on the same root refuses it; an older credentials.json backup cannot resurrect it', async () => {
  const n = await node('revrestart');
  const a = await n.issue('--tools', 'new4_node_status');
  const backup = await fs.readFile(path.join(n.root, 'config', 'credentials.json'));
  await n.cli('--cred', 'revoke', a.cred_id, '--reason', 'compromise');
  await n.stop(); await n.start();
  assert.equal((await signed(n, a, 'new4_node_status', { node_id: 'room1' })).status, 401);
  assert.equal((await n.lastDenied()).reason, 'revoked');
  assert.equal((await n.rows()).filter((x) => x.phase === 'cred_store').at(-1).revocations, 1);
  await fs.writeFile(path.join(n.root, 'config', 'credentials.json'), backup);
  await n.stop(); await n.start();
  assert.equal((await signed(n, a, 'new4_node_status', { node_id: 'room1' })).status, 401, 'the revocation log wins over a restored backup');
  assert.equal((await n.lastDenied()).reason, 'revoked');
  await n.stop();
});

test('revocation_log_tampered_fails_closed [G3 G7]: a flipped byte, a deleted middle line or a deleted last line gives 503 unavailable; the loopback bearer can still read', async () => {
  const n = await node('tamper');
  const live = await n.issue('--tools', 'new4_node_status');
  for (let i = 0; i < 3; i++) { const x = await n.issue('--tools', 'new4_node'); await n.cli('--cred', 'revoke', x.cred_id); }
  const f = path.join(n.root, 'config', 'revoked.jsonl'), good = await fs.readFile(f, 'utf8');
  const lines = good.trim().split('\n');
  const variants = {
    flip: good.replace('"reason":"revoke"', '"reason":"revokf"'),
    middle: [lines[0], lines[2]].join('\n') + '\n',
    last: [lines[0], lines[1]].join('\n') + '\n',
    unfinished: good.trimEnd(),
  };
  assert.equal(verifyLines(variants.last.trim().split('\n')), null, 'the chain alone cannot see a deleted tail');
  for (const [label, text] of Object.entries(variants)) {
    await fs.writeFile(f, text);
    const r = await signed(n, live, 'new4_node_status', { node_id: 'room1' });
    assert.equal(r.status, 503, label); assert.equal(r.text, '{"error":"unavailable"}', label);
    assert.equal((await n.lastDenied()).reason, 'store_degraded', label);
    assert.equal((await bearer(n, 'new4_node')).status, 200, label + ': loopback bearer still reads');
    assert.equal((await n.cli('--cred', 'verify')).code, 1, label + ': --cred verify reports it');
    // failed mutations leave both the checkpoint and log intact for repair.
    const doc = await n.doc();
    for (const args of [
      ['issue', '--kind', 'peer', '--principal', 'agent:test', '--tools', 'new4_node'],
      ['rotate', live.cred_id, '--grace', '0'],
      ['revoke', live.cred_id],
    ]) {
      assert.equal((await n.cli('--cred', ...args)).out.error, 'store_degraded', label);
    }
    assert.deepEqual(await n.doc(), doc, label);
    assert.equal(await fs.readFile(f, 'utf8'), text, label);
    await fs.writeFile(f, good);
    assert.equal((await signed(n, live, 'new4_node_status', { node_id: 'room1' })).status, 200, label + ': restored');
  }
  assert.equal((await n.cli('--cred', 'verify')).code, 0);
  await n.stop();
});

test('expired_refused [G2 G7]: a past expiry, now === expires_at, a future not_before and (strict) a missing expiry are refused', async () => {
  const n = await node('expired');
  const a = await n.issue('--tools', 'new4_node_status');
  await n.edit(a.cred_id, (r) => { r.not_before = Date.now() - 5000; r.expires_at = Date.now() - 1000; });
  assert.equal((await signed(n, a, 'new4_node_status', { node_id: 'room1' })).status, 401);
  assert.equal((await n.lastDenied()).reason, 'expired');
  const st = C.loadStore(n.g), rec = st.creds.get(a.cred_id);
  assert.equal(C.resolveCred(st, a.cred_id, rec.expires_at, n.g).reason, 'expired', 'now === expires_at is refused');
  assert.equal(C.resolveCred(st, a.cred_id, rec.expires_at - 1, n.g).ok, true);
  await n.edit(a.cred_id, (r) => { r.expires_at = Date.now() + 60000; r.not_before = Date.now() + 30000; });
  assert.equal((await signed(n, a, 'new4_node_status', { node_id: 'room1' })).status, 401);
  assert.equal((await n.lastDenied()).reason, 'not_yet_valid');
  await n.edit(a.cred_id, (r) => { r.not_before = Date.now() - 1; delete r.expires_at; });
  assert.equal((await signed(n, a, 'new4_node_status', { node_id: 'room1' })).status, 401);
  assert.equal((await n.lastDenied()).reason, 'no_expiry_in_strict');
  await n.stop();
});

test('wrong_realm_refused [G2 G7]: a realm-beta record on an alpha node is refused, and so is a v2 signature made for realm beta', async () => {
  const n = await node('realm');
  const a = await n.issue('--tools', 'new4_node_status');
  const b = await n.issue('--tools', 'new4_node_status');
  await n.edit(a.cred_id, (r) => { r.realm = 'beta'; });
  assert.equal((await signed(n, a, 'new4_node_status', { node_id: 'room1' })).status, 401);
  assert.equal((await n.lastDenied()).reason, 'wrong_realm');
  assert.equal((await signed(n, b, 'new4_node_status', { node_id: 'room1' }, { realm: 'beta' })).status, 401);
  assert.equal((await n.lastDenied()).reason, 'bad_signature');
  assert.equal((await signed(n, b, 'new4_node_status', { node_id: 'room1' })).status, 200, 'control');
  await n.stop();
});

test('wrong_audience_and_cross_node_replay [G2 G7]: audience room2 is refused on room1; a request captured for A and replayed to B (same key, audience B) is refused', async () => {
  const A = await node('audA', { node_id: 'room1' });
  const B = await node('audB', { node_id: 'room2' });
  const a = await A.issue('--tools', 'new4_node');
  const wrong = await A.issue('--tools', 'new4_node');
  await A.edit(wrong.cred_id, (r) => { r.audience = 'room2'; });
  assert.equal((await signed(A, wrong, 'new4_node', {})).status, 401);
  assert.equal((await A.lastDenied()).reason, 'wrong_audience');
  const rec = (await A.doc()).credentials[a.cred_id];
  await fs.writeFile(path.join(B.root, 'config', 'credentials.json'), JSON.stringify({ schema: 'new4.credentials/1', node_id: 'room2', realm: 'alpha', credentials: { [a.cred_id]: { ...rec, audience: 'room2' } } }));
  const captured = signedReq(A, a, 'new4_node', {});
  assert.equal((await captured.send(A)).status, 200);
  const replay = await captured.send(B);
  assert.equal(replay.status, 401, 'only the v2 audience binding can refuse this');
  assert.equal((await B.lastDenied()).reason, 'bad_signature');
  assert.equal((await signed(B, a, 'new4_node', {})).status, 200, 'control: a request signed for B is accepted by B');
  await A.stop(); await B.stop();
});

test('forged_refused [G7]: wrong key, flipped signature, tampered body, tampered path, unknown cred_id and strict v1 each get 401', async () => {
  const n = await node('forged');
  const a = await n.issue('--tools', 'new4_node,new4_node_status');
  const other = crypto.generateKeyPairSync('ed25519').privateKey.export({ type: 'pkcs8', format: 'pem' });
  const cases = [];
  cases.push(['wrong key', await signedReq(n, a, 'new4_node', {}, { key: other }).send()]);
  const flip = signedReq(n, a, 'new4_node', {});
  const sig = Buffer.from(flip.headers['X-New4-Signature'], 'base64url'); sig[5] ^= 1; flip.headers['X-New4-Signature'] = sig.toString('base64url');
  cases.push(['flipped signature', await flip.send()]);
  cases.push(['tampered body', await signedReq(n, a, 'new4_node', {}).send(n, { body: JSON.stringify({ name: 'new4_node_status', arguments: { node_id: 'room1' } }) })]);
  cases.push(['tampered path', await signedReq(n, a, null, { jsonrpc: '2.0', id: 1, method: 'tools/list' }, { url: '/mcp' }).send(n, { url: '/v1/call' })]);
  cases.push(['unknown cred_id', await signed(n, { cred_id: 'c_zzzzzzzzzzzzzzzzzzzz', pem: a.pem }, 'new4_node', {})]);
  cases.push(['v1 from a non-legacy credential', await signed(n, a, 'new4_node', {}, { v2: false })]);
  for (const [label, r] of cases) { assert.equal(r.status, 401, label); assert.equal(r.text, '{"error":"unauthorized"}', label); }
  const reasons = (await n.rows()).filter((x) => x.phase === 'denied').map((x) => x.reason);
  assert.deepEqual(reasons, ['bad_signature', 'bad_signature', 'bad_signature', 'bad_signature', 'unknown', 'v1_refused']);
  await n.stop();
});

test('replayed_refused [G7]: repeated nonce, stale stamp, future stamp, and requests signed before a restart (now and 4 s ahead) are refused', async () => {
  const n = await node('replay');
  const a = await n.issue('--tools', 'new4_node');
  const once = signedReq(n, a, 'new4_node', {});
  assert.equal((await once.send()).status, 200);
  assert.equal((await once.send()).status, 401); assert.equal((await n.lastDenied()).reason, 'replay');
  assert.equal((await signed(n, a, 'new4_node', {}, { time: Date.now() - 61000 })).status, 401); assert.equal((await n.lastDenied()).reason, 'stale');
  assert.equal((await signed(n, a, 'new4_node', {}, { time: Date.now() + 5500 })).status, 401); assert.equal((await n.lastDenied()).reason, 'future');
  assert.equal((await signed(n, a, 'new4_node', {}, { time: Date.now() + 4000 })).status, 200, 'inside the 5 s future skew');
  const before = signedReq(n, a, 'new4_node', {});
  const ahead = signedReq(n, a, 'new4_node', {}, { time: Date.now() + 4000 });
  await n.stop(); await n.start({ bootAt: undefined });
  const r1 = await before.send(); assert.equal(r1.status, 401); assert.equal((await n.lastDenied()).reason, 'boot_floor');
  const r2 = await ahead.send(); assert.equal(r2.status, 401); assert.equal((await n.lastDenied()).reason, 'boot_floor');
  await n.stop();
});

test('no_query_tokens [G4a]: query strings and fragments get 400; the receipt route is "other" with no query text; signed-client refuses such URLs', async () => {
  const n = await node('query');
  const raw = (p) => new Promise((resolve) => {
    const s = net.connect(n.port, '127.0.0.1', () => s.write(`POST ${p} HTTP/1.1\r\nHost: 127.0.0.1:${n.port}\r\nAuthorization: Bearer ${TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}`));
    let d = ''; s.on('data', (c) => (d += c)); s.on('end', () => resolve(d)); s.on('error', () => resolve(d));
  });
  const Q = '?';
  for (const p of ['/v1/call' + Q + 'token=x', '/mcp' + Q + 'access_token=x', '/v1/call#k']) {
    const d = await raw(p);
    assert.match(d, /^HTTP\/1\.1 400/, p); assert.match(d, /query_not_allowed/, p);
    const row = await n.lastDenied();
    assert.equal(row.route, 'other'); assert.equal(row.error, 'query_not_allowed');
  }
  const log = await fs.readFile(n.log, 'utf8');
  assert.ok(!log.includes('token=x') && !log.includes('access_token') && !log.includes('#k'));
  assert.throws(() => signedHeaders('POST', 'http://127.0.0.1:1/v1/call' + Q + 't=abc', '{}', 'x', 'k'), /query_not_allowed/);
  assert.throws(() => signedHeaders('POST', 'http://127.0.0.1:1/v1/call#frag', '{}', 'x', 'k'), /query_not_allowed/);
  await n.stop();
});

/** Calls the exported production handler with a stub socket: peerAddress(req) reads req.socket.remoteAddress. */
function stubCall(n, remoteAddress, headers, body) {
  const data = Buffer.from(JSON.stringify(body));
  const r = Readable.from([data]);
  Object.assign(r, { url: '/v1/call', method: 'POST', socket: { remoteAddress }, headers: { host: `127.0.0.1:${n.port}`, 'content-type': 'application/json', ...Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])) } });
  return new Promise((resolve) => {
    const res = { status: 0, writeHead(s) { this.status = s; }, end(t) { resolve({ status: this.status, text: t, body: t ? JSON.parse(t) : null }); } };
    handler(n.g, TOKEN, { port: n.port, bootAt: Date.now() - 10000 })(r, res);
  });
}

test('bearer_not_root [G4d G8]: strict: a non-loopback bearer gets 401, the loopback bearer gets shell_denied without an ask and new4_node works; legacy: unchanged', async () => {
  const n = await node('bearer');
  for (const addr of ['100.64.1.2', '192.168.1.5', '10.0.0.1', '::ffff:100.64.1.2']) {
    const r = await stubCall(n, addr, { authorization: 'Bearer ' + TOKEN }, { name: 'new4_node', arguments: {} });
    assert.equal(r.status, 401, addr); assert.equal(r.text, '{"error":"unauthorized"}');
  }
  assert.equal((await n.lastDenied()).reason, 'bearer_not_loopback');
  assert.equal((await stubCall(n, '127.0.0.1', { authorization: 'Bearer ' + TOKEN }, { name: 'new4_node', arguments: {} })).status, 200, 'the stub path is the production path');
  const sh = await bearer(n, 'new4_shell_exec', { node_id: 'room1', command: 'id', operation_id: op() });
  assert.equal(sh.status, 403); assert.equal(sh.body.error, 'shell_denied'); assert.equal(sh.body.message, 'owner ask required');
  const ps = await bearer(n, 'new4_process_start', { node_id: 'room1', executable: '/bin/sh', args: ['-c', 'id'], operation_id: op() });
  assert.equal(ps.body.error, 'shell_denied');
  assert.equal((await bearer(n, 'new4_node')).status, 200);
  const ctx = { kind: 'owner-local', principal: 'owner-local', auth: 'bearer', remote: '100.64.1.2' };
  await assert.rejects(n.g.execute('new4_node', {}, 'owner-local', ctx), { status: 401 }, 'authorize() re-checks loopback');
  await n.stop();
  const L = await node('bearer-legacy', { strict: false, extra: { bearer_scope: undefined, credentials_strict: undefined } });
  assert.equal((await stubCall(L, '100.64.1.2', { authorization: 'Bearer ' + TOKEN }, { name: 'new4_node', arguments: {} })).status, 200);
  assert.equal((await bearer(L, 'new4_shell_exec', { node_id: 'room1', command: 'true', operation_id: op() })).status, 200, 'legacy owner-local shell as today');
  await L.stop();
});

test('authorize_before_routing [G5]: an unauthorized shell_exec for an ssh peer never starts ssh (stub ssh on PATH drops a marker)', async () => {
  const bin = path.join(tmp, 'stubbin'), marker = path.join(tmp, 'ssh-was-called');
  await fs.mkdir(bin, { recursive: true });
  await fs.writeFile(path.join(bin, 'ssh'), `#!/bin/sh\ntouch '${marker}'\ncat >/dev/null\nexit 0\n`, { mode: 0o755 });
  const oldPath = process.env.PATH; process.env.PATH = bin + path.delimiter + oldPath;
  try {
    const n = await node('routing', { extra: { native_nodes: [{ node_id: 'peer1', route: 'ssh', ssh_config: '/dev/null', ssh_alias: 'peer1', command: 'new4-gate --stdio' }] } });
    const cred = await n.issue('--tools', 'new4_node_status');
    const a = await bearer(n, 'new4_shell_exec', { node_id: 'peer1', command: 'id', operation_id: op() });
    assert.equal(a.body.error, 'shell_denied');
    const b = await signed(n, cred, 'new4_shell_exec', { node_id: 'peer1', command: 'id', operation_id: op() });
    assert.equal(b.body.error, 'capability_denied');
    const ctx = { kind: 'cred', cred: n.g.store.creds.get(cred.cred_id), principal: 'cred:' + cred.cred_id, auth: 'cred', remote: '127.0.0.1' };
    await assert.rejects(n.g.execute('new4_shell_exec', { node_id: 'peer1', command: 'id', operation_id: op() }, ctx.principal, ctx), { code: 'capability_denied' });
    assert.equal(fss.existsSync(marker), false, 'ssh was never started');
    const o = op(); await C.writeAsko({ root: n.root, c: n.cfg }, { op: o, principal: 'owner-local', tool: 'new4_shell_exec', args: { node_id: 'peer1', command: 'id' } });
    await bearer(n, 'new4_shell_exec', { node_id: 'peer1', command: 'id', operation_id: o });
    assert.equal(fss.existsSync(marker), true, 'control: an authorized call does reach the stub ssh');
    await n.stop();
  } finally { process.env.PATH = oldPath; }
});

test('unconstrained_shell_not_issuable [G5]: shell tools without a constraint, wildcards, catch-all or unanchored regexes and shell argv are refused', async () => {
  const n = await node('unconstrained');
  const bad = [
    [['--tools', 'new4_shell_exec'], 'unconstrained'],
    [['--tools', '*'], 'unconstrained'],
    [['--tools', 'new4_node,new4_*'], 'unconstrained'],
    [['--tools', 'new4_shell_exec', '--shell-cmd', '^.*$'], 'unconstrained'],
    [['--tools', 'new4_shell_exec', '--shell-cmd', '^(id|true)$'], 'unconstrained'],
    [['--tools', 'new4_shell_exec', '--shell-cmd', 'echo new4-mark-[0-9a-f]{24}'], 'unanchored'],
    [['--tools', 'new4_process_start'], 'unconstrained'],
    [['--tools', 'new4_process_start', '--shell-argv', '["/bin/sh","-c","id"]'], 'unconstrained'],
    [['--tools', 'new4_process_start', '--shell-argv', '["/usr/bin/env","id"]'], 'unconstrained'],
    [['--tools', 'new4_no_such_tool'], 'unknown_tool'],
    [['--tools', 'new4_node', '--ttl', '31d'], 'usage'],
    [['--kind', 'peer', '--tools', 'new4_node', '--public-key', '/dev/null'], 'usage'],
  ];
  for (const [argv, code] of bad) {
    const r = await n.cli('--cred', 'issue', '--principal', 'p', ...argv);
    assert.notEqual(r.code, 0, argv.join(' ')); assert.equal(r.out.error, code, argv.join(' '));
  }
  assert.equal(fss.existsSync(path.join(n.root, 'config', 'credentials.json')), false, 'nothing was written');
  await n.stop();
});

test('private_key_never_printed [G4b G4c]: issue output has no PEM, the key file is 0600, a second issue to the same --out fails, --out under .git is refused', async () => {
  const n = await node('privkey');
  const env = { NEW4_GATE_ROOT: n.root };
  const out = path.join(tmp, 'privkey-out', 'k1.key');
  const r = await run(['--cred', 'issue', '--principal', 'phone', '--tools', 'new4_node', '--out', out], env);
  assert.equal(r.code, 0, r.out + r.err);
  assert.ok(!/BEGIN|PRIVATE/.test(r.out + r.err), 'no key material printed');
  const j = JSON.parse(r.out); assert.equal(j.key_file, out);
  assert.equal((await fs.stat(out)).mode & 0o777, 0o600);
  assert.equal((await fs.stat(out + '.json')).mode & 0o777, 0o600);
  assert.match(await fs.readFile(out, 'utf8'), /BEGIN PRIVATE KEY/);
  const pem = await fs.readFile(out, 'utf8');
  assert.ok(!(await fs.readFile(path.join(n.root, 'config', 'credentials.json'), 'utf8')).includes(pem.split('\n')[1]), 'the store holds public material only');
  const again = await run(['--cred', 'issue', '--principal', 'phone', '--tools', 'new4_node', '--out', out], env);
  assert.notEqual(again.code, 0, 'wx: an existing key file is never overwritten');
  const repo = path.join(tmp, 'privkey-repo'); await fs.mkdir(path.join(repo, '.git'), { recursive: true }); await fs.mkdir(path.join(repo, 'sub'), { recursive: true });
  const g1 = await run(['--cred', 'issue', '--principal', 'phone', '--tools', 'new4_node', '--out', path.join(repo, 'sub', 'k.key')], env);
  assert.equal(JSON.parse(g1.out).error, 'unsafe_out');
  const g2 = await run(['--cred', 'issue', '--principal', 'phone', '--tools', 'new4_node', '--out', path.join(tmp, 'app', 'assets', 'k.key')], env);
  assert.equal(JSON.parse(g2.out).error, 'unsafe_out');
  const pub = path.join(tmp, 'privkey-out', 'device.pub');
  await fs.writeFile(pub, crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }));
  const d = await run(['--cred', 'issue', '--principal', 'phone', '--tools', 'new4_node', '--public-key', pub], env);
  assert.equal(JSON.parse(d.out).key_file, null, 'with --public-key the device keeps its own private key');
  await n.stop();
});

test('receipts_and_logs_redacted [G4c]: bearer, nonce, signature, PEM and a sentinel command never reach receipts, revoked.jsonl, state/ or stderr', async () => {
  const sentinelToken = 'SENTINEL_BEARER_' + crypto.randomBytes(24).toString('hex');
  const n = await node('redact', { token: sentinelToken });
  const a = await n.issue('--tools', 'new4_node,new4_shell_exec', '--shell-cmd', '^true SENTINEL_SECRET_xyz$');
  const req1 = signedReq(n, a, 'new4_shell_exec', { node_id: 'room1', command: 'true SENTINEL_SECRET_xyz', operation_id: op() });
  assert.equal((await req1.send()).status, 200);
  assert.equal((await req1.send()).status, 401, 'replayed: a denied receipt is written too');
  await req(n.port, 'POST', '/v1/call', { authorization: 'Bearer ' + sentinelToken + 'x', 'content-type': 'application/json' }, '{}');
  const cli = await run(['--call', 'new4_shell_exec', JSON.stringify({ node_id: 'room1', command: 'true SENTINEL_SECRET_xyz', operation_id: op() })], { NEW4_GATE_ROOT: n.root });
  assert.equal(cli.code, 0, cli.out);
  await n.cli('--cred', 'revoke', a.cred_id);
  await n.g.receipt({ phase: 'read', operation: 'probe', ok: true, authorization: 'Bearer ' + sentinelToken, note: 'carries ' + sentinelToken, pem: '-----BEGIN ' + 'PRIVATE KEY-----' });
  const probe = (await n.rows()).at(-1);
  assert.equal('authorization' in probe, false); assert.equal(probe.note, '[redacted]'); assert.equal(probe.pem, '[redacted]');
  const texts = [cli.err];
  const walk = async (d) => { for (const e of await fs.readdir(d, { withFileTypes: true })) { const p = path.join(d, e.name); if (e.isDirectory()) await walk(p); else texts.push(await fs.readFile(p, 'utf8')); } };
  await walk(path.join(n.root, 'state'));
  texts.push(await fs.readFile(path.join(n.root, 'config', 'revoked.jsonl'), 'utf8'));
  const all = texts.join('\n');
  for (const needle of [sentinelToken, req1.headers['X-New4-Nonce'], req1.headers['X-New4-Signature'], 'BEGIN', 'PRIVATE KEY', 'SENTINEL_SECRET_xyz', a.pem.split('\n')[1]]) assert.ok(!all.includes(needle), 'leaked: ' + needle.slice(0, 4));
  const rows = await n.rows();
  assert.ok(rows.some((r) => r.operation === 'new4_shell_exec' && r.phase === 'result' && /^[0-9a-f]{64}$/.test(r.command_sha256)));
  await n.stop();
});

test('store_fail_closed [G7]: a corrupt credentials.json in strict mode gives 503 unavailable for signed calls and act-as, never an admit', async () => {
  const n = await node('corrupt');
  const a = await n.issue('--tools', 'new4_node');
  const peer = await n.issue('--kind', 'peer', '--tools', 'new4_node');
  assert.equal((await signed(n, a, 'new4_node', {})).status, 200);
  await fs.writeFile(path.join(n.root, 'config', 'credentials.json'), '{"credentials": {');
  const r = await signed(n, a, 'new4_node', {});
  assert.equal(r.status, 503); assert.equal(r.text, '{"error":"unavailable"}');
  assert.equal((await n.lastDenied()).reason, 'store_degraded');
  assert.equal((await bearer(n, 'new4_node', {}, { 'x-new4-act-as': peer.cred_id })).status, 503);
  assert.equal((await n.cli('--cred', 'issue', '--principal', 'p', '--tools', 'new4_node')).out.error, 'store_degraded', 'writes refuse a corrupt store');
  await n.stop(); await n.start();
  assert.equal((await n.rows()).filter((x) => x.phase === 'cred_store').at(-1).degraded, true);
  await n.stop();
});

test('concurrent_issue_revoke [G3]: 20 parallel issues and 20 parallel revokes lose no record and no tombstone; a stale lock is stolen', async () => {
  const n = await node('concurrent');
  const issued = await Promise.all(Array.from({ length: 20 }, () => n.cli('--cred', 'issue', '--principal', 'p', '--kind', 'peer', '--tools', 'new4_node')));
  assert.ok(issued.every((r) => r.code === 0));
  const ids = issued.map((r) => r.out.cred_id);
  assert.equal(new Set(ids).size, 20);
  assert.deepEqual(Object.keys((await n.doc()).credentials).sort(), [...ids].sort());
  const revoked = await Promise.all(ids.map((id) => n.cli('--cred', 'revoke', id)));
  assert.ok(revoked.every((r) => r.code === 0));
  const lines = (await fs.readFile(path.join(n.root, 'config', 'revoked.jsonl'), 'utf8')).trim().split('\n');
  assert.equal(lines.length, 20); assert.equal(verifyLines(lines), null);
  assert.deepEqual(lines.map((l) => JSON.parse(l).cred_id).sort(), [...ids].sort());
  const doc = await n.doc();
  assert.equal(doc.revocations_head.seq, 20); assert.ok(Object.values(doc.credentials).every((c) => c.status === 'revoked'));
  const lock = path.join(n.root, 'config', 'credentials.lock');
  await fs.writeFile(lock, ''); const old = new Date(Date.now() - 60000); await fs.utimes(lock, old, old);
  const t0 = Date.now(); const s = await n.cli('--cred', 'issue', '--principal', 'p', '--kind', 'peer', '--tools', 'new4_node');
  assert.equal(s.code, 0); assert.ok(Date.now() - t0 < 5000, 'stale lock stolen');
  assert.equal(fss.existsSync(lock), false);
  await n.stop();
});

test('credential lifecycle CLI [G1 G3]: list marks legacy rows, verify passes, the store files are 0600', async () => {
  const { publicKey } = crypto.generateKeyPairSync('ed25519');
  const n = await node('listing', { strict: false, extra: { trusted_clients: { oldphone: { public_key: publicKey.export({ type: 'spki', format: 'pem' }), tools: ['new4_node'] } } } });
  const a = await n.issue('--tools', 'new4_node');
  await n.cli('--cred', 'revoke', 'oldphone');
  const l = await n.cli('--cred', 'list');
  const rows = Object.fromEntries(l.out.credentials.map((r) => [r.cred_id, r]));
  assert.equal(rows.oldphone.status, 'revoked'); assert.equal(rows[a.cred_id].status, 'active');
  assert.equal((await n.cli('--cred', 'verify')).out.revocations, 1);
  for (const f of ['credentials.json', 'revoked.jsonl']) assert.equal((await fs.stat(path.join(n.root, 'config', f))).mode & 0o777, 0o600, f);
  assert.equal((await fs.stat(path.join(n.root, 'clients'))).mode & 0o777, 0o700);
  const { privateKey } = crypto.generateKeyPairSync('ed25519');
  assert.equal((await signed(n, { cred_id: 'oldphone', pem: privateKey.export({ type: 'pkcs8', format: 'pem' }) }, 'new4_node', {}, { v2: false })).status, 401, 'a legacy key can be revoked too');
  assert.equal((await n.lastDenied()).reason, 'revoked');
  await n.stop();
});

// ---------------------------------------------------------------- adversarial review hardening tests

function trickleSignedReq(port, headers, raw, delayMs = 150) {
  return new Promise((resolve, reject) => {
    const r = http.request({
      host: '127.0.0.1', port, path: '/v1/call', method: 'POST', agent: false,
      headers: { host: `127.0.0.1:${port}`, 'content-length': Buffer.byteLength(raw), ...headers },
    }, (res) => {
      let s = ''; res.on('data', (c) => (s += c));
      res.on('end', () => { let body = null; try { body = JSON.parse(s); } catch {} resolve({ status: res.statusCode, text: s, body }); });
    });
    r.on('error', reject);
    r.write(raw.slice(0, 4));
    setTimeout(() => r.end(raw.slice(4)), delayMs);
  });
}

test('slow_body_concurrent_replay_blocked [H1]: 5 concurrent slow-body signed duplicates yield 1x 200 and 4x 401 replay', async () => {
  const n = await node('slowreplay');
  const cred = await n.issue('--tools', 'new4_node');
  const sr = signedReq(n, cred, 'new4_node', {});
  const results = await Promise.all(Array.from({ length: 5 }, () => trickleSignedReq(n.port, sr.headers, sr.raw, 150)));
  const statuses = results.map((r) => r.status).sort((a, b) => a - b);
  assert.deepEqual(statuses, [200, 401, 401, 401, 401]);
  assert.equal((await signed(n, cred, 'new4_node', {})).status, 200, 'fresh request with new nonce still succeeds');
  await n.stop();
});

test('revoked_and_expired_during_upload_refused [H2]: mid-body revoke and mid-body expiry both refuse before execution', async () => {
  const n = await node('midbody');
  const a = await n.issue('--tools', 'new4_node');
  const sr1 = signedReq(n, a, 'new4_node', {});
  const p1 = new Promise((resolve, reject) => {
    const r = http.request({
      host: '127.0.0.1', port: n.port, path: '/v1/call', method: 'POST', agent: false,
      headers: { host: `127.0.0.1:${n.port}`, 'content-length': Buffer.byteLength(sr1.raw), ...sr1.headers },
    }, (res) => { let s = ''; res.on('data', (c) => (s += c)); res.on('end', () => resolve({ status: res.statusCode, text: s })); });
    r.on('error', reject);
    r.write(sr1.raw.slice(0, 4));
    setTimeout(async () => { await n.cli('--cred', 'revoke', a.cred_id, '--reason', 'compromise'); r.end(sr1.raw.slice(4)); }, 150);
  });
  const r1 = await p1;
  assert.equal(r1.status, 401);
  assert.equal((await n.lastDenied()).reason, 'revoked');

  const b = await n.issue('--tools', 'new4_node', '--ttl', '1s');
  const sr2 = signedReq(n, b, 'new4_node', {});
  const r2 = await trickleSignedReq(n.port, sr2.headers, sr2.raw, 1300);
  assert.equal(r2.status, 401);
  assert.equal((await n.lastDenied()).reason, 'expired');
  await n.stop();
});

test('cross_node_confused_deputy_blocked [H3 L1]: hub-scoped cred cannot forward to peer unless --nodes grants it; ssh stderr never leaks', async () => {
  const bin = path.join(tmp, 'deputy-stubbin'), marker = path.join(tmp, 'deputy-ssh-called');
  await fs.mkdir(bin, { recursive: true });
  await fs.writeFile(path.join(bin, 'ssh'), `#!/bin/sh\ntouch '${marker}'\ncat >/dev/null\necho "secret-ssh-config-path: /var/priv/router_cfg" >&2\nexit 255\n`, { mode: 0o755 });
  const oldPath = process.env.PATH; process.env.PATH = bin + path.delimiter + oldPath;
  try {
    const n = await node('hub', {
      node_id: 'hub',
      extra: { native_nodes: [{ node_id: 'peer2', route: 'ssh', ssh_config: path.join(tmp, 'secret-cfg-dir', 'router_cfg'), ssh_alias: 'p', command: 'new4-gate --stdio' }] },
    });
    const hubOnly = await n.issue('--tools', 'new4_shell_exec,new4_file_read', '--shell-cmd', '^echo hello$');
    const s1 = await signed(n, hubOnly, 'new4_shell_exec', { node_id: 'peer2', command: 'echo hello', operation_id: op('dep') });
    assert.equal(s1.status, 403); assert.equal(s1.body.error, 'capability_denied');
    const s2 = await signed(n, hubOnly, 'new4_file_read', { node_id: 'hub', uri: 'new4://alpha/peer2/file/work/x' });
    assert.equal(s2.status, 403); assert.equal(s2.body.error, 'capability_denied');
    assert.equal(fss.existsSync(marker), false, 'ssh never spawned for hub-only cred');
    const widen = await n.cli('--cred', 'rotate', hubOnly.cred_id, '--nodes', 'hub,peer2');
    assert.equal(widen.out.error, 'cannot_widen');

    const withPeer = await n.issue('--tools', 'new4_shell_exec', '--nodes', 'hub,peer2', '--shell-cmd', '^echo hello$');
    const s3 = await signed(n, withPeer, 'new4_shell_exec', { node_id: 'peer2', command: 'echo hello', operation_id: op('depok') });
    assert.equal(fss.existsSync(marker), true, 'control: explicit --nodes grant reaches peer transport');
    assert.equal(s3.status, 400);
    assert.equal(s3.body.error, 'ssh_failed');
    assert.ok(!JSON.stringify(s3.body).includes('secret-cfg-dir') && !JSON.stringify(s3.body).includes('router_cfg') && !JSON.stringify(s3.body).includes('secret-ssh-config-path'), 'raw ssh stderr and config path omitted');
    await n.stop();
  } finally { process.env.PATH = oldPath; }
});

test('child_env_allowlist_and_stdout_omitted_at_rest [M1]: secrets are not passed to shell children or persisted in native replay files', async () => {
  const prev = {
    MY_PASSWORD: process.env.MY_PASSWORD,
    DATABASE_URL: process.env.DATABASE_URL,
    GITHUB_PAT: process.env.GITHUB_PAT,
    SSH_AUTH_SOCK: process.env.SSH_AUTH_SOCK,
    SESSION_COOKIE: process.env.SESSION_COOKIE,
    NEW4_INTERNAL: process.env.NEW4_INTERNAL,
  };
  process.env.MY_PASSWORD = 'pw-leak-marker';
  process.env.DATABASE_URL = 'postgres://user:dbpw-leak-marker@host/db';
  process.env.GITHUB_PAT = 'pat-leak-marker';
  process.env.SSH_AUTH_SOCK = path.join(tmp, 'sock-leak-marker');
  process.env.SESSION_COOKIE = 'cookie-leak-marker';
  process.env.NEW4_INTERNAL = 'n4-leak-marker';
  try {
    const n = await node('envallow');
    const cred = await n.issue('--tools', 'new4_shell_exec', '--shell-cmd', '^env$');
    const oid = op('envchk');
    const r1 = await signed(n, cred, 'new4_shell_exec', { node_id: 'room1', command: 'env', operation_id: oid });
    assert.equal(r1.status, 200, r1.text);
    for (const marker of ['pw-leak-marker', 'dbpw-leak-marker', 'pat-leak-marker', 'sock-leak-marker', 'cookie-leak-marker', 'n4-leak-marker']) {
      assert.ok(!r1.body.data.stdout.includes(marker), 'env marker blocked from child: ' + marker);
    }
    const saved = await fs.readFile(path.join(n.root, 'state', 'realmdoor', 'native', oid + '.json'), 'utf8');
    const parsed = JSON.parse(saved);
    assert.equal(parsed.result.data.stdout, undefined, 'raw stdout omitted from replay file on disk');
    assert.equal(parsed.result.data.output_omitted_at_rest, true);
    assert.match(parsed.result.data.stdout_sha256, /^[0-9a-f]{64}$/);
    const replay = await signed(n, cred, 'new4_shell_exec', { node_id: 'room1', command: 'env', operation_id: oid });
    assert.equal(replay.status, 200);
    assert.equal(replay.body.replayed, true);
    await n.stop();
  } finally {
    for (const [k, v] of Object.entries(prev)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
  }
});

test('operation_receipt_and_receipts_principal_isolated [M2]: scoped cred cannot read owner or other principal results', async () => {
  const n = await node('iso');
  const ownerOp = op('own');
  const ownerCred = await n.issue('--tools', 'new4_shell_exec,new4_operation_receipt', '--shell-cmd', '^echo SECRET_ALPHA$');
  const lowCred = await n.issue('--tools', 'new4_operation_receipt,new4_receipts');
  const r = await signed(n, ownerCred, 'new4_shell_exec', { node_id: 'room1', command: 'echo SECRET_ALPHA', operation_id: ownerOp });
  assert.equal(r.status, 200);
  const stolen = await signed(n, lowCred, 'new4_operation_receipt', { node_id: 'room1', operation_id: ownerOp });
  assert.equal(stolen.status, 403); assert.equal(stolen.body.error, 'capability_denied');
  const ownRead = await signed(n, ownerCred, 'new4_operation_receipt', { node_id: 'room1', operation_id: ownerOp });
  assert.equal(ownRead.status, 200);
  const list = await signed(n, lowCred, 'new4_receipts', { limit: 50 });
  assert.equal(list.status, 200);
  assert.ok(list.body.data.receipts.every((row) => row.principal === 'cred:' + lowCred.cred_id || row.cred_id === lowCred.cred_id));
  assert.ok(!list.body.data.receipts.some((row) => row.cred_id === ownerCred.cred_id));
  await n.stop();
});

test('legacy_v1_boot_and_skew_preserved [H4 M3]: trusted_clients v1 works immediately after boot and with +30s skew', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const pub = publicKey.export({ type: 'spki', format: 'pem' }), pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const n = await node('legacyskew', { strict: false, bootAt: Date.now(), extra: { bearer_scope: undefined, credentials_strict: undefined, trusted_clients: { leg: { public_key: pub, tools: ['new4_node'] } } } });
  const nowCall = await signed(n, { cred_id: 'leg', pem }, 'new4_node', {}, { v2: false, time: Date.now() });
  assert.equal(nowCall.status, 200, 'legacy v1 not refused by strict boot floor');
  const skewCall = await signed(n, { cred_id: 'leg', pem }, 'new4_node', {}, { v2: false, time: Date.now() + 30000 });
  assert.equal(skewCall.status, 200, 'legacy v1 keeps 60s clock skew tolerance');
  await n.stop();
});

test('wrapper_tool_recursion_authorizes_underlying_effect [L2]: new4_input_keyboard without new4_input grant is capability_denied', async () => {
  const n = await node('wrap');
  const cred = await n.issue('--tools', 'new4_input_keyboard,new4_lease');
  const uri = 'new4://alpha/room1/screen/desktop';
  const lease = await signed(n, cred, 'new4_lease', { uri, actor: 'wraptest', seconds: 15 });
  assert.equal(lease.status, 200);
  const res = await signed(n, cred, 'new4_input_keyboard', { node_id: 'room1', uri, sight_id: 's1', lease_id: lease.body.data.lease_id, operation_id: op('wrap'), action: 'key', key: 'enter' });
  assert.equal(res.status, 403);
  assert.equal(res.body.error, 'capability_denied');
  await n.stop();
});
