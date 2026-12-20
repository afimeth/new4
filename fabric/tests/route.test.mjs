// Routing tests for the generic fabric router. Neutral fixtures: realm "alpha", nodes a1 and a2.
// Run: node --test fabric/tests/route.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import {route, buildCatalog, createRouter, isNativeGateway, loadConfig, normalizeConfig, parseNodesToml, routingContext} from '../src/fabric-router.mjs';

const peers = {a1: ['node', []], a2: ['ssh', []]};
const ctx = {realm: 'alpha', peers, defaultNode: 'a1'};
// a2 as a "dedicated" node: it serves its own a2_* tools plus a few shared ones until it is seen
// running a native gateway. This is how one deployment runs a gateway of another kind (fabric/profiles/).
const SHARED = ['new4_node', 'new4_receipts', 'new4_pointer', 'new4_resolve'];
const dedicated = {a2: {prefix: 'a2_', shared_tools: SHARED}};
const dctx = {...ctx, dedicated};

// ---- routing behaviour (translated from the 0.4 owner-edition tests)
test('dedicated a2_* goes to a2 unchanged', () => assert.deepEqual(route('a2_health', {}, dctx), {node: 'a2', args: {}}));
test('node_id routes native tools', () => assert.equal(route('new4_shell_exec', {node_id: 'a2', command: 'id', operation_id: 'x'}, ctx).node, 'a2'));
test('uri routes screen tools', () => assert.equal(route('new4_capture', {uri: 'new4://alpha/a2/screen/desktop'}, ctx).node, 'a2'));
test('dedicated node: shared pointer tool via uri', () => assert.equal(route('new4_pointer', {uri: 'new4://alpha/a2/screen/desktop'}, dctx).node, 'a2'));
test('file uri routes', () => assert.equal(route('new4_file_metadata', {uri: 'new4://alpha/a1/file/work/a.txt'}, {...ctx, defaultNode: 'a2'}).node, 'a1'));
test('optional node_id is stripped', () => assert.deepEqual(route('new4_node', {node_id: 'a2'}, dctx), {node: 'a2', args: {}}));
test('default node when none given', () => assert.equal(route('new4_node', {}, ctx).node, 'a1'));
test('resolve by reference', () => assert.equal(route('new4_resolve', {reference: 'new4://alpha/a2/windows/shell'}, dctx).node, 'a2'));
test('resolve: a shortcut (no URI) goes to the default node', () => assert.equal(route('new4_resolve', {reference: 'eye'}, ctx).node, 'a1'));
test('node_id/uri mismatch rejected', () => assert.throws(() => route('new4_file_read', {node_id: 'a2', uri: 'new4://alpha/a1/file/work/a'}, ctx), /uri_node_mismatch/));
test('native-only tool not sent to a dedicated node', () => assert.throws(() => route('new4_shell_exec', {node_id: 'a2', command: 'x', operation_id: 'y'}, dctx), /tool_not_on_node/));
test('dedicated tool never to another node', () => assert.throws(() => route('a2_windows_exec', {node_id: 'a1'}, dctx), /tool_not_on_node/));
test('unknown node rejected', () => assert.throws(() => route('new4_node', {node_id: 'evil'}, ctx), /unknown_node/));
test('bad uri rejected', () => assert.throws(() => route('new4_capture', {uri: 'new4://alpha/a1/../x'}, ctx), /invalid_target_uri/));
test('node not in config rejected', () => assert.throws(() => route('new4_node', {node_id: 'a2'}, {realm: 'alpha', peers: {a1: ['n', []]}, defaultNode: 'a1'}), /unknown_node/));
test('catalog: enums from config + fabric tool + stable order', () => {
  const c = buildCatalog({native: [{name: 'new4_shell_exec', inputSchema: {type: 'object', properties: {node_id: {type: 'string'}}}}, {name: 'new4_node', inputSchema: {type: 'object', properties: {}}}],
    dedicated: {a2: {tools: [{name: 'a2_health', inputSchema: {type: 'object'}}, {name: 'new4_node', inputSchema: {}}]}}}, dctx);
  assert.deepEqual(c.map(t => t.name), ['a2_health', 'new4_fabric_status', 'new4_node', 'new4_shell_exec']);
  assert.deepEqual(c.find(t => t.name === 'new4_shell_exec').inputSchema.properties.node_id.enum, ['a1']);
  assert.deepEqual(c.find(t => t.name === 'new4_node').inputSchema.properties.node_id.enum, ['a1', 'a2']);
});
test('catalog without dedicated nodes: every configured node is a native target', () => {
  const c = buildCatalog({native: [{name: 'new4_shell_exec', inputSchema: {type: 'object', properties: {node_id: {type: 'string'}}}}]}, ctx);
  assert.deepEqual(c.find(t => t.name === 'new4_shell_exec').inputSchema.properties.node_id.enum, ['a1', 'a2']);
});

// Regression (Issue A in the 0.4 history): with a dedicated node as default, new4_node_list (no
// node_id, no uri) was sent to it although it does not host the tool.
const bctx = {...dctx, defaultNode: 'a2'};
test('dedicated default: untargeted native tool goes to a native node', () => assert.deepEqual(route('new4_node_list', {}, bctx), {node: 'a1', args: {}}));
test('dedicated default: fallback takes the first configured native node in config order', () => {
  assert.equal(route('new4_node_list', {}, {realm: 'alpha', peers: {a2: ['n', []], a1: ['n', []]}, defaultNode: 'a2', dedicated}).node, 'a1');
  assert.equal(route('new4_node_list', {}, {realm: 'alpha', peers: {a2: ['n', []], a3: ['n', []], a1: ['n', []]}, defaultNode: 'a2', dedicated}).node, 'a3');
});
test('dedicated default: shared tools still default to it', () => assert.equal(route('new4_node', {}, bctx).node, 'a2'));
test('dedicated default: explicit dedicated target for a native tool still fails closed', () => assert.throws(() => route('new4_node_status', {node_id: 'a2'}, bctx), /tool_not_on_node/));
test('dedicated default with no native peer: still fails closed', () => assert.throws(() => route('new4_node_list', {}, {realm: 'alpha', peers: {a2: ['n', []]}, defaultNode: 'a2', dedicated}), /tool_not_on_node/));

// Failure handling: a peer that never answers a call times out once and the call is never replayed.
function fakeGateway({realm = 'alpha', nodeId, answerCalls = false, writes = []} = {}) {
  return (bin, args) => {
    const node = nodeId ?? bin;
    const p = new EventEmitter(); p.stdin = new PassThrough(); p.stdout = new PassThrough(); p.stderr = new PassThrough(); p.kill = () => {};
    p.stdin.on('data', b => { for (const l of String(b).split('\n').filter(Boolean)) { const m = JSON.parse(l); writes.push(m.params?.name ?? m.method);
      const reply = result => p.stdout.write(JSON.stringify({jsonrpc: '2.0', id: m.id, result}) + '\n');
      if (m.method === 'initialize') reply({serverInfo: {name: 'fake'}});
      else if (m.method === 'tools/call' && m.params?.name === 'new4_node') reply({content: [{type: 'text', text: JSON.stringify({ok: true, data: {node_id: node, realm}})}]});
      else if (m.method === 'tools/call' && answerCalls) reply({content: [{type: 'text', text: JSON.stringify({ok: true})}], isError: false});
    } });
    return p;
  };
}
test('silent peer: tools/call -> peer_timeout, written once, no replay', async () => {
  const writes = [];
  const r = createRouter({realm: 'alpha', default_node: 'a1', peers: {a1: ['a1', []]}}, {spawnProcess: fakeGateway({writes}), timeoutMs: 150});
  await assert.rejects(r.handle({jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'new4_shell_exec', arguments: {node_id: 'a1', command: 'sleep 9', operation_id: 'timeout-test-1'}}}), /peer_timeout/);
  await new Promise(res => setTimeout(res, 300));
  assert.equal(writes.filter(m => m === 'new4_shell_exec').length, 1);
  r.close();
});

// A dedicated node that is seen running a native gateway takes every native tool.
const lctx = {...dctx, native: {a2: true}};
test('dedicated node running native: shell routes to it', () => assert.equal(route('new4_shell_exec', {node_id: 'a2', command: 'id', operation_id: 'x'}, lctx).node, 'a2'));
test('dedicated node running native: screen uri routes to it', () => assert.equal(route('new4_capture', {uri: 'new4://alpha/a2/screen/desktop'}, lctx).node, 'a2'));
test('dedicated node running native as default: untargeted tool stays on it', () => assert.equal(route('new4_node_list', {}, {...lctx, defaultNode: 'a2'}).node, 'a2'));
test('dedicated node running native: its a2_* tools still never go to another node', () => assert.throws(() => route('a2_windows_exec', {node_id: 'a1'}, lctx), /tool_not_on_node/));
test('detect native gateway', () => { assert.equal(isNativeGateway([{name: 'new4_shell_exec'}]), true); assert.equal(isNativeGateway([{name: 'a2_health'}, {name: 'new4_node'}]), false); assert.equal(isNativeGateway(null), false); });
test('catalog: dedicated node running native joins the native enums', () => {
  const c = buildCatalog({native: [{name: 'new4_shell_exec', inputSchema: {type: 'object', properties: {node_id: {type: 'string'}}}}], dedicated: {a2: {tools: [], native: true}}}, dctx);
  assert.deepEqual(c.find(t => t.name === 'new4_shell_exec').inputSchema.properties.node_id.enum, ['a1', 'a2']);
});

// Nodes added only through config route by uri and node_id (no code change).
test('a node added in config routes by uri and node_id', () => {
  const c = {...ctx, peers: {...peers, a3: ['ssh', []]}};
  assert.equal(route('new4_capture', {uri: 'new4://alpha/a3/screen/desktop'}, c).node, 'a3');
  assert.equal(route('new4_shell_exec', {node_id: 'a3', command: 'id', operation_id: 'x'}, c).node, 'a3');
});
test('several nodes added in config route by uri and node_id', () => {
  const c = {...ctx, peers: {...peers, a3: ['ssh', []], a4: ['ssh', []]}};
  for (const n of ['a3', 'a4']) {
    assert.equal(route('new4_capture', {uri: `new4://alpha/${n}/screen/desktop`}, c).node, n);
    assert.equal(route('new4_shell_exec', {node_id: n, command: 'id', operation_id: 'x'}, c).node, n);
  }
});

// ---- negative: wrong realm, unknown node, malformed URI. No fallback to the default node.
test('wrong realm in a uri is refused', () => {
  assert.throws(() => route('new4_capture', {uri: 'new4://beta/a1/screen/desktop'}, ctx), /^RouteError: wrong_realm|wrong_realm/);
  assert.throws(() => route('new4_file_metadata', {uri: 'new4://beta/a2/file/work/a.txt'}, ctx), /wrong_realm/);
});
test('wrong realm is refused even when node_id agrees', () => assert.throws(() => route('new4_file_read', {node_id: 'a1', uri: 'new4://beta/a1/file/work/a'}, ctx), /wrong_realm/));
test('wrong realm in a resolve reference is refused (no default-node fallback)', () => {
  assert.throws(() => route('new4_resolve', {reference: 'new4://beta/a1/screen/desktop'}, ctx), /wrong_realm/);
  assert.throws(() => route('new4_resolve', {reference: '  NEW4://BETA/a1/x'}, ctx), /wrong_realm/);
});
test('wrong realm on a dedicated tool uri is refused', () => assert.throws(() => route('a2_files_read', {uri: 'new4://beta/a2/file/work/a'}, dctx), /wrong_realm/));
test('the error carries a code', () => {
  try { route('new4_capture', {uri: 'new4://beta/a1/screen/desktop'}, ctx); assert.fail('no throw'); }
  catch (e) { assert.equal(e.code, 'wrong_realm'); }
});
test('unknown node in a uri is refused', () => {
  assert.throws(() => route('new4_capture', {uri: 'new4://alpha/beta1/screen/desktop'}, ctx), /unknown_node/);
  assert.throws(() => route('new4_resolve', {reference: 'new4://alpha/zz/x'}, ctx), /unknown_node/);
});
test('unknown node_id on a native tool is refused, never sent to the default node', () => {
  assert.throws(() => route('new4_shell_exec', {node_id: 'beta1', command: 'id', operation_id: 'x1234567'}, ctx), /unknown_node/);
  assert.throws(() => route('new4_receipts', {node_id: 'beta1'}, ctx), /unknown_node/);
  assert.throws(() => route('new4_shell_exec', {node_id: '', command: 'id', operation_id: 'x1234567'}, ctx), /unknown_node/);
});
test('a non-string node_id or uri is refused, not ignored', () => {
  assert.throws(() => route('new4_shell_exec', {node_id: 5, command: 'id', operation_id: 'x1234567'}, ctx), /unknown_node/);
  assert.throws(() => route('new4_node', {node_id: null}, ctx), /unknown_node/);
  assert.throws(() => route('new4_capture', {uri: {}}, ctx), /invalid_target_uri/);
});
test('a node name from another realm is unknown even in a correct-realm uri', () => assert.throws(() => route('new4_file_read', {node_id: 'a1', uri: 'new4://alpha/beta1/file/work/a'}, ctx), /unknown_node/));
for (const uri of ['new4://alpha', 'new4://alpha/a1', 'new4://alpha/a1/', 'http://alpha/a1/screen/desktop', 'new4:alpha/a1/screen/desktop',
  'new4://alpha/a1/screen/', 'new4://alpha/a1/screen/a/b', 'new4://alpha/a1/file/work', 'new4://alpha/a1/file/work/', 'new4://alpha/a1/file/work/../x',
  'new4://alpha/a1/file/work/./x', 'new4://alpha/a1/file/work//x', 'new4://alpha/a1/file/work/%2e%2e/x', 'new4://alpha/a1/file/work/a%2Fb',
  'new4://alpha/a1/file/work/%E0%A4%A', 'new4://alpha/a1/screen/desktop?x=1', 'new4://alpha/a1/screen/desktop#f', 'new4://Alpha/a1/screen/desktop',
  'new4://alpha/A1/screen/desktop', 'new4:///a1/screen/desktop', 'new4://alpha//screen/desktop', 'new4://al pha/a1/screen/desktop', '']) {
  test(`malformed uri refused: ${JSON.stringify(uri)}`, () => assert.throws(() => route('new4_capture', {uri}, ctx), /invalid_target_uri/));
}
test('malformed resolve reference refused', () => {
  assert.throws(() => route('new4_resolve', {reference: 'new4:/alpha/a1'}, ctx), /invalid_target_uri/);
  assert.throws(() => route('new4_resolve', {reference: 'new4://alpha'}, ctx), /invalid_target_uri/);
});
test('invalid tool name and arguments refused', () => {
  assert.throws(() => route('New4-node', {}, ctx), /invalid_tool_name/);
  assert.throws(() => route('new4_node', [], ctx), /invalid_arguments/);
});

// ---- configuration: realm and peers only from config
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'new4-fabric-test-'));
const write = (name, text) => { const p = path.join(tmp, name); fs.writeFileSync(p, text); return p; };
const NODES = `# a stranger's nodes file
realm = "alpha"
known_hosts = "/etc/new4/ssh/known_hosts"

[[node]]
name = "a1"
transport = "local"
prefix = "/home/me/.local/share/new4-environment"

[[node]]
name = "a2"
transport = "ssh"
host = "a2.lan"
user = "new4"
port = 2222   # optional
identity_file = '/etc/new4/ssh/id_ed25519'
prefix = "/home/new4/.local/share/new4-environment"
`;
test('config: a TOML nodes file gives realm, nodes, default node and gateway commands', () => {
  const c = loadConfig(write('nodes.toml', NODES));
  assert.equal(c.realm, 'alpha');
  assert.deepEqual(Object.keys(c.peers), ['a1', 'a2']);
  assert.equal(c.default_node, 'a1');
  assert.deepEqual(c.peers.a1, ['/home/me/.local/share/new4-environment/bin/new4-gate', ['--stdio']]);
  const [bin, args] = c.peers.a2;
  assert.equal(bin, 'ssh');
  for (const o of ['BatchMode=yes', 'StrictHostKeyChecking=yes', 'UserKnownHostsFile=/etc/new4/ssh/known_hosts', 'IdentitiesOnly=yes', 'PasswordAuthentication=no']) assert.ok(args.includes(o), o);
  assert.deepEqual(args.slice(-8), ['-i', '/etc/new4/ssh/id_ed25519', '-p', '2222', '-l', 'new4', '--', 'a2.lan', `'/home/new4/.local/share/new4-environment/bin/new4-gate' '--stdio'`].slice(-8));
  assert.equal(args.at(-1), `'/home/new4/.local/share/new4-environment/bin/new4-gate' '--stdio'`);
});
test('config: the same nodes file as JSON', () => {
  const doc = parseNodesToml(NODES);
  const c = loadConfig(write('nodes.json', JSON.stringify({...doc, default_node: 'a2'})));
  assert.equal(c.realm, 'alpha'); assert.equal(c.default_node, 'a2');
});
test('config: router json pointing at a nodes file, with router-only options', () => {
  write('nodes2.toml', NODES);
  const c = loadConfig(write('router.json', JSON.stringify({nodes_file: 'nodes2.toml', hub: 'h', dedicated: {a2: {prefix: 'a2_', shared_tools: ['new4_node']}}, catalog_cache: 'state/cache.json'})));
  assert.equal(c.realm, 'alpha'); assert.equal(c.hub, 'h'); assert.equal(c.catalog_cache, path.join(tmp, 'state/cache.json'));
  assert.deepEqual(c.dedicated, {a2: {prefix: 'a2_', shared_tools: ['new4_node']}});
});
test('config: refuses a nodes file without a realm', () => assert.throws(() => loadConfig(write('norealm.toml', NODES.replace('realm = "alpha"', ''))), /config_realm_missing/));
test('config: refuses an explicit config without a realm', () => assert.throws(() => normalizeConfig({peers, default_node: 'a1'}), /config_realm_missing/));
test('config: refuses a realm or node name that is not one URI segment', () => {
  assert.throws(() => normalizeConfig({realm: 'Alpha', peers}), /config_realm_invalid/);
  assert.throws(() => normalizeConfig({realm: 'al/pha', peers}), /config_realm_invalid/);
  assert.throws(() => normalizeConfig({realm: 'alpha', peers: {'A_1': ['n', []]}}), /config_node_name_invalid/);
});
test('config: refuses a default node that is not configured', () => assert.throws(() => normalizeConfig({realm: 'alpha', peers, default_node: 'zz'}), /config_default_node_invalid/));
test('config: refuses a realm conflict between router json and nodes file', () => {
  write('nodes3.toml', NODES);
  assert.throws(() => loadConfig(write('router2.json', JSON.stringify({nodes_file: 'nodes3.toml', realm: 'beta'}))), /config_realm_conflict/);
});
test('config: refuses unknown fields, unsafe values and unsupported TOML', () => {
  assert.throws(() => loadConfig(write('u1.toml', NODES + 'colour = "red"\n')), /config_unknown_field/);
  assert.throws(() => loadConfig(write('u2.toml', NODES.replace('host = "a2.lan"', 'host = "-oProxyCommand=x"'))), /config_node_invalid/);
  assert.throws(() => loadConfig(write('u3.toml', NODES.replace('prefix = "/home/me', 'prefix = "rel'))), /config_node_invalid/);
  assert.throws(() => loadConfig(write('u4.toml', NODES + '[server]\nx = 1\n')), /config_toml_unsupported/);
  assert.throws(() => loadConfig(write('u5.toml', NODES + 'xs = [1, 2]\n')), /config_toml_unsupported/);
  assert.throws(() => loadConfig(write('u6.toml', 'realm = "alpha"\nrealm = "beta"\n')), /config_toml_duplicate_key/);
  assert.throws(() => normalizeConfig({realm: 'alpha', peers, dedicated: {zz: {prefix: 'zz_'}}}), /config_dedicated_invalid/);
});
test('config: routingContext exposes only configured nodes', () => {
  const c = loadConfig(write('nodes4.toml', NODES));
  assert.throws(() => route('new4_shell_exec', {node_id: 'beta1', command: 'id', operation_id: 'x1234567'}, routingContext(c)), /unknown_node/);
  assert.equal(route('new4_shell_exec', {node_id: 'a2', command: 'id', operation_id: 'x1234567'}, routingContext(c)).node, 'a2');
});

// ---- router level: refusals never reach a peer; identity and offline handling
test('router: refused calls start no peer process', async () => {
  let spawned = 0;
  const r = createRouter({realm: 'alpha', peers: {a1: ['a1', []], a2: ['a2', []]}}, {spawnProcess: (...a) => { spawned++; return fakeGateway()(...a); }});
  for (const [args, code] of [[{node_id: 'beta1', command: 'id', operation_id: 'neg-00001'}, 'unknown_node'], [{uri: 'new4://beta/a1/screen/desktop'}, 'wrong_realm'], [{uri: 'new4://alpha/a1/../x'}, 'invalid_target_uri']]) {
    const name = args.uri ? 'new4_capture' : 'new4_shell_exec';
    await assert.rejects(r.handle({jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name, arguments: args}}), e => e.code === code);
  }
  assert.equal(spawned, 0);
  r.close();
});
test('router: a gateway from another realm is refused at connect (peer_wrong_realm), nothing forwarded', async () => {
  const writes = [];
  const r = createRouter({realm: 'alpha', peers: {a1: ['a1', []]}}, {spawnProcess: fakeGateway({realm: 'beta', writes, answerCalls: true})});
  await assert.rejects(r.handle({jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'new4_shell_exec', arguments: {node_id: 'a1', command: 'id', operation_id: 'wr-000001'}}}), e => e.code === 'peer_wrong_realm');
  assert.equal(writes.includes('new4_shell_exec'), false);
  r.close();
});
test('router: a gateway with another node id is refused at connect (peer_identity_mismatch)', async () => {
  const r = createRouter({realm: 'alpha', peers: {a1: ['a1', []]}}, {spawnProcess: fakeGateway({nodeId: 'a9', answerCalls: true})});
  await assert.rejects(r.handle({jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'new4_node', arguments: {}}}), e => e.code === 'peer_identity_mismatch');
  r.close();
});
test('router: verified gateway gets the call', async () => {
  const writes = [];
  const r = createRouter({realm: 'alpha', peers: {a1: ['a1', []]}}, {spawnProcess: fakeGateway({writes, answerCalls: true})});
  const x = await r.handle({jsonrpc: '2.0', id: 7, method: 'tools/call', params: {name: 'new4_shell_exec', arguments: {node_id: 'a1', command: 'id', operation_id: 'ok-000001'}}});
  assert.equal(x.id, 7); assert.equal(x.result.isError, false);
  assert.deepEqual(writes, ['initialize', 'notifications/initialized', 'new4_node', 'new4_shell_exec']);
  r.close();
});
test('router: an unreachable node fails once with peer_unavailable and the reason; keepalive does not retry it', async () => {
  let starts = 0;
  const dead = () => {
    starts++;
    const p = new EventEmitter(); p.stdin = new PassThrough(); p.stdout = new PassThrough(); p.stderr = new PassThrough(); p.kill = () => {};
    setTimeout(() => { p.stderr.write('ssh: Could not resolve hostname a2: Name or service not known\n'); setTimeout(() => p.emit('close', 255), 5); }, 5);
    return p;
  };
  const r = createRouter({realm: 'alpha', peers: {a1: ['a1', []], a2: ['a2', []]}, keepalive_ms: 100}, {spawnProcess: dead});
  const t0 = Date.now();
  await assert.rejects(r.handle({jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'new4_shell_exec', arguments: {node_id: 'a2', command: 'id', operation_id: 'off-00001'}}}),
    e => e.code === 'peer_unavailable' && /a2 \(peer_exit_255: ssh: Could not resolve hostname a2/.test(e.message));
  assert.ok(Date.now() - t0 < 1000);
  await new Promise(res => setTimeout(res, 450));
  assert.equal(starts, 1);
  r.close();
});

// ---- router receipts: every refused or failed call leaves a hash-chained receipt with codes only
import {verifyLines} from '../../realmdoor/src/realmdoor.mjs';
test('router: refusals and unreachable peers are receipted, chain verifies, no arguments or messages in it', async () => {
  const file = path.join(tmp, 'router-receipts', 'receipts.jsonl');
  const dead = () => { const p = new EventEmitter(); p.stdin = new PassThrough(); p.stdout = new PassThrough(); p.stderr = new PassThrough(); p.kill = () => {};
    setTimeout(() => { p.stderr.write('ssh: connect to host /secret/path refused\n'); p.emit('close', 255); }, 5); return p; };
  const r = createRouter({realm: 'alpha', peers: {a1: ['a1', []]}, receipts_file: file}, {spawnProcess: dead});
  const calls = [['new4_shell_exec', {node_id: 'beta1', command: 'cat /etc/shadow', operation_id: 'rc-0000001'}, 'unknown_node'],
    ['new4_capture', {uri: 'new4://beta/a1/screen/desktop'}, 'wrong_realm'], ['new4_capture', {uri: 'new4://alpha/a1/../x'}, 'invalid_target_uri'],
    ['Bad-Name', {}, 'invalid_tool_name'], ['new4_node', {node_id: 'a1'}, 'peer_unavailable']];
  for (const [name, args, code] of calls) await assert.rejects(r.handle({jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name, arguments: args}}), e => e.code === code);
  r.close();
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  assert.equal(verifyLines(lines), null);
  const rows = lines.map(l => JSON.parse(l));
  assert.deepEqual(rows.map(x => [x.phase, x.operation, x.node, x.error]), [
    ['refused', 'new4_shell_exec', null, 'unknown_node'], ['refused', 'new4_capture', null, 'wrong_realm'], ['refused', 'new4_capture', null, 'invalid_target_uri'],
    ['refused', 'invalid', null, 'invalid_tool_name'], ['refused', 'new4_node', 'a1', 'peer_unavailable']]);
  assert.ok(rows.every(x => x.realm === 'alpha' && x.writer === 'new4-fabric-router'));
  const text = lines.join('\n');
  for (const leak of ['beta1', '/etc/shadow', 'new4://', '/secret/path', 'Bad-Name', tmp]) assert.ok(!text.includes(leak), `receipt leaks ${leak}`);
  // A second router on the same file continues the chain.
  const r2 = createRouter({realm: 'alpha', peers: {a1: ['a1', []]}, receipts_file: file}, {spawnProcess: dead});
  await assert.rejects(r2.handle({jsonrpc: '2.0', id: 1, method: 'tools/call', params: {name: 'new4_node', arguments: {node_id: 'zz'}}}));
  r2.close();
  const all = fs.readFileSync(file, 'utf8').trim().split('\n');
  assert.equal(all.length, 6); assert.equal(verifyLines(all), null);
});
