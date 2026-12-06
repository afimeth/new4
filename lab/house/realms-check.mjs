// Lab driver, run on the controller (the Fedora "house" container): drives the real fabric router
// against the real workers (the Debian "room"/"beta1" containers).
//   node realms-check.mjs alpha-work FILE | refusals RECEIPTS | foreign RECEIPTS | conflict | lease | offline NODE RECEIPTS
// Prints one PASS/FAIL line per observation and exits 1 if any FAIL. Nothing here is mocked:
// the router is fabric/src/fabric-router.mjs, peers are reached over pinned-key SSH.
import {spawn} from 'node:child_process';
import readline from 'node:readline';
import crypto from 'node:crypto';

const ROUTER = '/opt/new4/fabric/src/fabric-router.mjs';
const ALPHA = '/etc/new4/nodes.toml';
const FOREIGN = '/etc/new4/nodes-foreign.toml';
const ALPHA_NODES = ['room1', 'room2', 'room3', 'room4'];
let failed = 0;
const pass = m => console.log(`PASS  ${m}`);
const fail = m => { console.log(`FAIL  ${m}`); failed++; };
const check = (ok, good, bad) => (ok ? pass(good) : fail(bad), ok);
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const opId = tag => `realms-${tag}-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
const text = x => { try { return JSON.parse(x.result?.content?.find(c => c.type === 'text')?.text ?? 'null'); } catch { return null; } };
const errCode = x => x?.error?.data?.code ?? null;

/** The router as a real child process speaking MCP over stdio, like any MCP client would use it. */
function startRouter(file, receipts) {
  const p = spawn(process.execPath, [ROUTER, file, ...(receipts ? ['--receipts', receipts] : [])], {stdio: ['pipe', 'pipe', 'pipe']});
  const waiters = new Map(), events = [];
  let id = 0;
  readline.createInterface({input: p.stdout}).on('line', l => { let m; try { m = JSON.parse(l); } catch { return; } waiters.get(m.id)?.(m); waiters.delete(m.id); });
  readline.createInterface({input: p.stderr}).on('line', l => { try { events.push(JSON.parse(l)); } catch {} });
  const call = (method, params, ms = 90000) => new Promise(res => {
    const i = ++id;
    const t = setTimeout(() => { waiters.delete(i); res({error: {message: 'driver_timeout'}}); }, ms);
    waiters.set(i, m => { clearTimeout(t); res(m); });
    p.stdin.write(JSON.stringify({jsonrpc: '2.0', id: i, method, ...(params ? {params} : {})}) + '\n');
  });
  return {
    events, call,
    tool: (name, args = {}) => call('tools/call', {name, arguments: args}),
    async init() {
      const r = await call('initialize', {protocolVersion: '2025-11-25', capabilities: {}, clientInfo: {name: 'realms-check', version: '0'}});
      p.stdin.write(JSON.stringify({jsonrpc: '2.0', method: 'notifications/initialized'}) + '\n');
      return r;
    },
    stop: () => new Promise(res => { p.once('close', res); p.stdin.end(); setTimeout(() => p.kill(), 3000).unref(); }),
  };
}

async function alphaWork() {
  // Positive cross-node work is read-only on purpose: the bearer token still grants broad execution,
  // so effects through the router wait for the credentials brick.
  const r = startRouter(ALPHA);
  const init = await r.init();
  check(init.result?.serverInfo?.name === 'new4-fabric-router', `router started on the controller with ${ALPHA} (version ${init.result?.serverInfo?.version})`, `router did not initialize: ${JSON.stringify(init).slice(0, 200)}`);
  const st = (await r.tool('new4_fabric_status')).result?.structuredContent;
  const names = st?.nodes?.map(n => n.node) ?? [];
  check(st?.realm === 'alpha' && JSON.stringify(names) === JSON.stringify(ALPHA_NODES) && st.nodes.every(n => n.reachable === true),
    `fabric status: realm ${st?.realm}, workers ${names.join(',')} all reachable (rtt ms ${st?.nodes?.map(n => n.rtt_ms).join(',')})`,
    `fabric status: ${JSON.stringify(st).slice(0, 300)}`);
  const tools = (await r.call('tools/list')).result?.tools ?? [];
  const en = n => JSON.stringify(tools.find(t => t.name === n)?.inputSchema?.properties?.node_id?.enum);
  check(en('new4_shell_exec') === JSON.stringify(ALPHA_NODES) && en('new4_node') === JSON.stringify(ALPHA_NODES),
    `catalog: ${tools.length} tools, node_id enum is exactly the configured workers ${en('new4_node')}`, `catalog enums: shell ${en('new4_shell_exec')} node ${en('new4_node')}`);
  const who = text(await r.tool('new4_node'));
  check(who?.data?.node_id === 'room1' && who?.data?.realm === 'alpha', `untargeted new4_node went to the default worker: node_id ${who?.data?.node_id}, realm ${who?.data?.realm}`, `new4_node: ${JSON.stringify(who).slice(0, 200)}`);

  const n2 = text(await r.tool('new4_node', {node_id: 'room2'}));
  const rc2 = n2?.receipt;
  check(n2?.ok === true && n2.data?.node_id === 'room2' && n2.data?.realm === 'alpha' && rc2?.phase === 'read' && rc2?.node_id === 'room2' && /^[0-9a-f]{64}$/.test(rc2?.hash ?? ''),
    `scoped read on worker room2 by node_id: new4_node answered realm alpha, read receipt seq ${rc2?.seq} hash ${rc2?.hash?.slice(0, 16)}`, `new4_node room2: ${JSON.stringify(n2).slice(0, 300)}`);
  if (rc2?.hash) console.log(`RECEIPT room2 ${rc2.hash}`);

  const file = process.argv[3], uri = `new4://alpha/room3/file/work/${file}`;
  const md = text(await r.tool('new4_file_metadata', {uri}));
  const rc3 = md?.receipt;
  check(md?.ok === true && md.data?.uri === uri && md.data?.kind === 'file' && md.data?.bytes > 0 && rc3?.phase === 'read' && rc3?.uri === uri && rc3?.node_id === 'room3',
    `scoped read on worker room3 routed by the URI alone: ${uri} is a ${md?.data?.bytes}-byte file, read receipt seq ${rc3?.seq} hash ${rc3?.hash?.slice(0, 16)}`,
    `file metadata room3: ${JSON.stringify(md).slice(0, 300)}`);
  if (rc3?.hash) console.log(`RECEIPT room3 ${rc3.hash}`);
  await r.stop();
}

async function refusals() {
  const r = startRouter(ALPHA, process.argv[3]);
  await r.init();
  const cases = [
    ['beta node by node_id', 'new4_shell_exec', {node_id: 'beta1', command: 'id', operation_id: opId('neg')}, 'unknown_node'],
    ['beta node by optional node_id', 'new4_node', {node_id: 'beta1'}, 'unknown_node'],
    ['beta realm and beta node in uri', 'new4_capture', {uri: 'new4://beta/beta1/screen/desktop'}, 'wrong_realm'],
    ['beta realm with an alpha node name', 'new4_file_metadata', {uri: 'new4://beta/room1/file/work/x.txt'}, 'wrong_realm'],
    ['beta realm in a resolve reference', 'new4_resolve', {reference: 'new4://beta/beta1/screen/desktop'}, 'wrong_realm'],
    ['beta node inside an alpha uri', 'new4_file_read', {node_id: 'room1', uri: 'new4://alpha/beta1/file/work/x'}, 'unknown_node'],
    ['malformed uri', 'new4_capture', {uri: 'new4://alpha/room1/../etc'}, 'invalid_target_uri'],
  ];
  for (const [label, name, args, want] of cases) {
    const t0 = performance.now();
    const x = await r.tool(name, args);
    check(errCode(x) === want, `refused ${label}: ${name} -> ${errCode(x)} in ${Math.round(performance.now() - t0)} ms ("${x.error?.message?.slice(0, 90)}")`, `${label}: want ${want}, got ${JSON.stringify(x).slice(0, 200)}`);
  }
  const forwarded = r.events.filter(e => e.event === 'call').length;
  check(forwarded === 0, `none of the ${cases.length} refused calls was forwarded to any gateway (0 call events in the router log)`, `${forwarded} refused calls were forwarded`);
  const ctl = text(await r.tool('new4_node', {node_id: 'room1'}));
  check(ctl?.data?.node_id === 'room1', 'control: the same router still serves room1 after the refusals', `control: ${JSON.stringify(ctl).slice(0, 200)}`);
  await r.stop();
}

async function foreign() {
  // A misconfigured nodes file: it claims beta1 for realm alpha. The gateway's own identity decides.
  const r = startRouter(FOREIGN, process.argv[3]);
  await r.init();
  const op = opId('foreign');
  for (const [name, args] of [['new4_node', {node_id: 'beta1'}], ['new4_shell_exec', {node_id: 'beta1', command: 'echo should-not-run', operation_id: op}]]) {
    const x = await r.tool(name, args);
    check(errCode(x) === 'peer_wrong_realm', `nodes file lists beta1 under realm alpha: ${name} refused at connect -> ${errCode(x)} ("${x.error?.message?.slice(0, 100)}")`, `${name} to beta1: ${JSON.stringify(x).slice(0, 200)}`);
  }
  const forwarded = r.events.filter(e => e.event === 'call' && e.node === 'beta1').length;
  check(forwarded === 0, 'nothing was forwarded to beta1', `${forwarded} calls forwarded to beta1`);
  const ctl = text(await r.tool('new4_node', {node_id: 'room1'}));
  check(ctl?.data?.realm === 'alpha', 'control: room1 in the same file is served (realm alpha)', `control: ${JSON.stringify(ctl).slice(0, 200)}`);
  console.log(`FOREIGN_OP ${op}`);
  await r.stop();
}

async function conflict() {
  // A mutation that has no effect: stopping a process this gateway never started. It still goes
  // through the operation-id path (intent, result, fingerprint), which is what id_conflict guards.
  const r = startRouter(ALPHA);
  await r.init();
  const op = opId('conflict');
  const ax = await r.tool('new4_process_stop', {node_id: 'room1', process_id: `none-${op}`, operation_id: op});
  const a = text(ax);
  check(ax.result?.isError === true && a?.error === 'process_denied', `worker room1: no-op operation ${op} recorded once (new4_process_stop of an unknown process -> ${a?.error})`, `first call: ${JSON.stringify(ax).slice(0, 200)}`);
  const bx = await r.tool('new4_process_stop', {node_id: 'room1', process_id: `other-${op}`, operation_id: op});
  const b = text(bx);
  check(bx.result?.isError === true && b?.error === 'id_conflict', `same operation id, different payload -> ${b?.error} ("${b?.message}")`, `second call: ${JSON.stringify(bx).slice(0, 200)}`);
  const c = text(await r.tool('new4_process_stop', {node_id: 'room1', process_id: `none-${op}`, operation_id: op}));
  check(c?.replayed === true && c?.error === 'process_denied', 'same id with the original payload is answered from the stored result (replayed:true), not run again', `replay: ${JSON.stringify(c).slice(0, 200)}`);
  console.log(`CONFLICT_OP ${op}`);
  await r.stop();
}

async function lease() {
  // A lease id the gateway never issued (or one held by someone else) must not unlock anything.
  const r = startRouter(ALPHA);
  await r.init();
  const fake = `stale-${crypto.randomBytes(16).toString('hex')}`;
  const x = await r.tool('new4_release', {uri: 'new4://alpha/room1/screen/desktop', lease_id: fake});
  const v = text(x);
  check(x.result?.isError === true && v?.error === 'lease_denied', `worker room1 refused an unknown lease on release -> ${v?.error}`, `release: ${JSON.stringify(x).slice(0, 200)}`);
  const y = await r.tool('new4_input', {uri: 'new4://alpha/room1/screen/desktop', sight_id: 'none', lease_id: fake, operation_id: opId('lease'), action: 'click'});
  const w = text(y);
  check(y.result?.isError === true && ['lease_denied', 'input_disabled'].includes(w?.error), `worker room1 refused input with that lease -> ${w?.error}`, `input: ${JSON.stringify(y).slice(0, 200)}`);
  console.log(`LEASE_ID ${fake}`);
  await r.stop();
}

async function offline(node) {
  // In-process so every real spawn of a peer transport can be counted. The spawn is the real one.
  const {loadConfig, createRouter} = await import(ROUTER);
  const cfg = {...loadConfig(ALPHA), keepalive_ms: 1000, receipts_file: process.argv[4]};
  const starts = {};
  const {spawn: realSpawn} = await import('node:child_process');
  const counted = (bin, args, opts) => { const n = Object.keys(cfg.peers).find(k => cfg.peers[k][1] === args); starts[n] = (starts[n] || 0) + 1; return realSpawn(bin, args, opts); };
  const r = createRouter(cfg, {spawnProcess: counted});
  const call = name => r.handle({jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'new4_node', arguments: {node_id: name}}});
  const BOUND = 20000;
  let t0 = performance.now(), e1 = null;
  try { await call(node); } catch (e) { e1 = e; }
  const ms1 = Math.round(performance.now() - t0);
  check(e1?.code === 'peer_unavailable' && e1.message.includes(node) && ms1 < BOUND,
    `${node} stopped: call failed in ${ms1} ms (bound ${BOUND} ms) with ${e1?.code}: "${e1?.message?.slice(0, 160)}"`, `${node} offline: ${ms1} ms, ${e1 ? e1.message : 'no error'}`);
  check(starts[node] === 1, `one transport attempt for that call (spawns of ${node}: ${starts[node]})`, `spawns of ${node}: ${starts[node]}`);
  await new Promise(res => setTimeout(res, 5000));
  check(starts[node] === 1, `no retry loop: after 5 s with a 1 s keepalive, spawns of ${node} are still ${starts[node]}`, `retry seen: spawns of ${node} = ${starts[node]}`);
  t0 = performance.now(); let e2 = null;
  try { await call(node); } catch (e) { e2 = e; }
  check(e2?.code === 'peer_unavailable' && starts[node] === 2, `a second call is again exactly one attempt (${Math.round(performance.now() - t0)} ms, spawns ${starts[node]})`, `second call: spawns ${starts[node]}, ${e2?.message}`);
  const other = ALPHA_NODES.find(n => n !== node);
  const ok = await r.handle({jsonrpc: '2.0', id: 2, method: 'tools/call', params: {name: 'new4_node', arguments: {node_id: other}}}).catch(e => ({error: e.message}));
  check(text(ok)?.data?.node_id === other, `the other nodes are unaffected: ${other} answers`, `${other}: ${JSON.stringify(ok).slice(0, 200)}`);
  r.close();
}

const [cmd, arg] = process.argv.slice(2);
const run = {'alpha-work': alphaWork, refusals, foreign, conflict, lease, offline: () => offline(arg)}[cmd];
if (!run) { console.error('usage: realms-check.mjs alpha-work FILE | refusals RECEIPTS | foreign RECEIPTS | conflict | lease | offline NODE RECEIPTS'); process.exit(2); }
await run();
process.exit(failed ? 1 : 0);
