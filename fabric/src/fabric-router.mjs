#!/usr/bin/env node
/**
 * New4 fabric router 0.5 — one stdio MCP surface over the Realmdoor gateways of one realm.
 *
 * The realm and the node list come only from configuration, never from this file:
 *   - a nodes file in the format new4ctl reads (TOML, or JSON by .json extension; see
 *     crates/new4ctl/src/nodes.rs), with a top-level `realm`, or
 *   - an explicit router config object (JSON) with `realm` and `peers` (or `nodes_file`).
 *
 * The router is stateless: leases, sights and operation ids live on the destination node's
 * gateway, which stays the execution and authorization authority. A timed-out call has an
 * unknown outcome and is never replayed here. Every call that names a target (node_id, a
 * new4:// URI or reference) is routed to exactly that target or refused: wrong_realm,
 * unknown_node, invalid_target_uri, uri_node_mismatch, tool_not_on_node. Only calls that
 * name no target go to the default node.
 *
 * With `receipts_file` (or --receipts FILE) every refused or failed call leaves a hash-chained
 * receipt in the Realmdoor log format (new4ctl verify / verify-receipts.mjs check it). Receipts
 * carry codes and configured names only: never arguments, messages, paths or tokens.
 *
 * Optional, behind config only: "dedicated" nodes that serve their own prefixed tool set
 * (for example a gateway of another kind). See fabric/profiles/ for one deployment that uses it.
 */
import {spawn} from 'node:child_process';
import readline from 'node:readline';
import fs from 'node:fs';
import crypto from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

export const VERSION = '0.5.0-fabric';
// Realm and node names are one URI segment each, the same alphabet install.sh / realmdoor --init produce.
const NAME_RE = /^[a-z0-9][a-z0-9-]{0,62}$/;
const TOOL_RE = /^[a-z0-9_]+$/;
// Native tools without a node_id field; the router adds an optional one and strips it.
const OPTIONAL_NODE_TOOLS = new Set(['new4_node', 'new4_receipts']);
// A gateway that advertises new4_shell_exec is a native Realmdoor gateway.
export const isNativeGateway = tools => Array.isArray(tools) && tools.some(t => t?.name === 'new4_shell_exec');

export class RouteError extends Error {
  constructor(code, detail) { super(detail ? `${code}: ${detail}` : code); this.code = code; }
}
const err = (code, detail) => new RouteError(code, detail);

const FABRIC_TOOL = {
  name: 'new4_fabric_status',
  description: 'Read-only. Reports the realm, which router answered this call, the router version, and every configured node\'s reachability with a measured MCP ping round-trip. Executes nothing on any node.',
  inputSchema: {type: 'object', properties: {}, additionalProperties: false},
  annotations: {readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false},
};

const log = (event, extra = {}) => {
  try { process.stderr.write(JSON.stringify({event, at: new Date().toISOString(), ...extra}) + '\n'); } catch {}
};
const stable = v => Array.isArray(v) ? v.map(stable)
  : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, stable(v[k])])) : v;
const isObj = v => v !== null && typeof v === 'object' && !Array.isArray(v);

// ---------------------------------------------------------------------------------------------
// Configuration

/**
 * The subset of TOML that nodes files use: comments, `key = value` with basic or literal
 * strings, integers and booleans, and `[[node]]` tables. Anything else is refused, so a file
 * this accepts means the same thing to new4ctl's full TOML parser.
 */
export function parseNodesToml(text) {
  const doc = {}; let table = doc;
  const lines = String(text).split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const where = `config_toml_line_${i + 1}`;
    let s = lines[i].trim();
    if (!s || s.startsWith('#')) continue;
    if (/^\[\[\s*node\s*\]\]\s*(#.*)?$/.test(s)) { table = {}; (doc.node ??= []).push(table); continue; }
    if (s.startsWith('[')) throw err('config_toml_unsupported', `${where}: only [[node]] tables are allowed`);
    const m = /^([A-Za-z0-9_-]+)\s*=\s*(.*)$/.exec(s);
    if (!m) throw err('config_toml_unsupported', where);
    const [, key, rest] = m;
    let value, tail;
    if (rest.startsWith('"')) {
      let j = 1, out = '';
      for (; j < rest.length && rest[j] !== '"'; j++) {
        if (rest[j] !== '\\') { out += rest[j]; continue; }
        const e = rest[++j];
        const simple = {'"': '"', '\\': '\\', n: '\n', t: '\t', r: '\r'}[e];
        if (simple !== undefined) out += simple;
        else if (e === 'u' && /^[0-9a-fA-F]{4}$/.test(rest.slice(j + 1, j + 5))) { out += String.fromCharCode(parseInt(rest.slice(j + 1, j + 5), 16)); j += 4; }
        else throw err('config_toml_unsupported', `${where}: escape`);
      }
      if (rest[j] !== '"') throw err('config_toml_unsupported', `${where}: unterminated string`);
      value = out; tail = rest.slice(j + 1);
    } else if (rest.startsWith("'")) {
      const j = rest.indexOf("'", 1);
      if (j < 0) throw err('config_toml_unsupported', `${where}: unterminated string`);
      value = rest.slice(1, j); tail = rest.slice(j + 1);
    } else {
      const v = /^([^\s#]+)(.*)$/.exec(rest);
      if (!v) throw err('config_toml_unsupported', where);
      if (/^[+-]?\d+$/.test(v[1])) value = Number(v[1]);
      else if (v[1] === 'true' || v[1] === 'false') value = v[1] === 'true';
      else throw err('config_toml_unsupported', `${where}: value`);
      tail = v[2];
    }
    if (!/^\s*(#.*)?$/.test(tail)) throw err('config_toml_unsupported', `${where}: trailing text`);
    if (Object.hasOwn(table, key)) throw err('config_toml_duplicate_key', `${where}: ${key}`);
    table[key] = value;
  }
  return doc;
}

const PLAIN_RE = /^[A-Za-z0-9._:-]+$/;
const plain = (field, v, node) => {
  if (typeof v !== 'string' || !PLAIN_RE.test(v) || v.startsWith('-')) throw err('config_node_invalid', `${node}: ${field}`);
  return v;
};
const absPath = (field, v, node) => {
  if (typeof v !== 'string' || !path.isAbsolute(v) || /[\s\0-\x1f]/.test(v)) throw err('config_node_invalid', `${node}: ${field} must be an absolute path without whitespace`);
  return v;
};
const shQuote = s => `'${String(s).replace(/'/g, `'\\''`)}'`;

/** The command that opens a stdio MCP session with a node's gateway, mirroring new4ctl's transport. */
export function gatewayCommand(n) {
  const gate = path.posix.join(n.prefix, 'bin/new4-gate');
  if (n.transport === 'local') return [gate, ['--stdio']];
  const opts = ['BatchMode=yes', 'StrictHostKeyChecking=yes', `UserKnownHostsFile=${n.known_hosts}`, 'GlobalKnownHostsFile=/dev/null',
    'UpdateHostKeys=no', 'IdentitiesOnly=yes', 'IdentityAgent=none', 'PasswordAuthentication=no', 'KbdInteractiveAuthentication=no',
    'ConnectTimeout=8', 'ServerAliveInterval=10', 'ServerAliveCountMax=3', 'LogLevel=ERROR'];
  return ['ssh', ['-F', 'none', ...opts.flatMap(o => ['-o', o]), '-T', '-i', n.identity_file, '-p', String(n.port), '-l', n.user,
    '--', n.host, `${shQuote(gate)} ${shQuote('--stdio')}`]];
}

const NODES_TOP = new Set(['known_hosts', 'realm', 'default_node', 'node']);
const NODE_KEYS = new Set(['name', 'transport', 'prefix', 'host', 'user', 'port', 'identity_file', 'known_hosts']);

/** A parsed nodes file -> {realm, default_node, peers}. Same rules as new4ctl, plus URI-safe names. */
export function fromNodesFile(doc) {
  if (!isObj(doc)) throw err('config_invalid');
  for (const k of Object.keys(doc)) if (!NODES_TOP.has(k)) throw err('config_unknown_field', k);
  if (doc.realm === undefined) throw err('config_realm_missing', 'the nodes file needs a top-level realm for the router');
  if (!Array.isArray(doc.node) || !doc.node.length) throw err('config_no_nodes');
  const peers = {};
  for (const n of doc.node) {
    if (!isObj(n)) throw err('config_node_invalid');
    for (const k of Object.keys(n)) if (!NODE_KEYS.has(k)) throw err('config_unknown_field', `node.${k}`);
    const name = n.name;
    if (typeof name !== 'string' || !NAME_RE.test(name)) throw err('config_node_name_invalid', String(name));
    if (Object.hasOwn(peers, name)) throw err('config_node_duplicate', name);
    absPath('prefix', n.prefix, name);
    let spec;
    if (n.transport === 'local') {
      if (['host', 'user', 'port', 'identity_file'].some(k => n[k] !== undefined)) throw err('config_node_invalid', `${name}: local transport takes only name and prefix`);
      spec = {transport: 'local', prefix: n.prefix};
    } else if (n.transport === 'ssh') {
      const port = n.port ?? 22;
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw err('config_node_invalid', `${name}: port`);
      spec = {transport: 'ssh', prefix: n.prefix, host: plain('host', n.host, name), user: plain('user', n.user, name), port,
        identity_file: absPath('identity_file', n.identity_file, name), known_hosts: absPath('known_hosts', n.known_hosts ?? doc.known_hosts, name)};
    } else throw err('config_node_invalid', `${name}: transport must be local or ssh`);
    peers[name] = gatewayCommand(spec);
  }
  return {realm: doc.realm, default_node: doc.default_node, peers};
}

const ROUTER_KEYS = new Set(['realm', 'hub', 'default_node', 'peers', 'nodes_file', 'dedicated', 'catalog_cache', 'catalog_seed', 'keepalive_ms', 'verify_identity', 'receipts_file']);

/** Validate a router config object (or a nodes file) and return the normalised form the router runs on. */
export function normalizeConfig(doc, base = process.cwd()) {
  if (!isObj(doc)) throw err('config_invalid');
  if (Array.isArray(doc.node)) return normalizeConfig(fromNodesFile(doc), base);
  for (const k of Object.keys(doc)) if (!ROUTER_KEYS.has(k)) throw err('config_unknown_field', k);
  const at = f => (typeof f === 'string' && f ? path.resolve(base, f) : undefined);
  let {realm, default_node: defaultNode, peers} = doc;
  if (doc.nodes_file !== undefined) {
    if (peers !== undefined) throw err('config_invalid', 'give peers or nodes_file, not both');
    const nf = loadNodesFile(at(doc.nodes_file));
    if (realm !== undefined && realm !== nf.realm) throw err('config_realm_conflict', `${realm} vs nodes file ${nf.realm}`);
    realm = nf.realm; peers = nf.peers; defaultNode ??= nf.default_node;
  }
  if (realm === undefined) throw err('config_realm_missing');
  if (typeof realm !== 'string' || !NAME_RE.test(realm)) throw err('config_realm_invalid', String(realm));
  if (!isObj(peers) || !Object.keys(peers).length) throw err('config_no_nodes');
  const out = {};
  for (const [node, spec] of Object.entries(peers)) {
    if (!NAME_RE.test(node)) throw err('config_node_name_invalid', node);
    if (!Array.isArray(spec) || typeof spec[0] !== 'string' || !Array.isArray(spec[1]) || spec[1].some(a => typeof a !== 'string') || (spec[2] !== undefined && !isObj(spec[2]))) throw err('config_peer_invalid', node);
    out[node] = spec;
  }
  defaultNode ??= Object.keys(out)[0];
  if (!Object.hasOwn(out, defaultNode)) throw err('config_default_node_invalid', String(defaultNode));
  const dedicated = {};
  for (const [node, d] of Object.entries(doc.dedicated ?? {})) {
    if (!Object.hasOwn(out, node)) throw err('config_dedicated_invalid', `${node} is not a configured node`);
    if (!isObj(d) || typeof d.prefix !== 'string' || !/^[a-z0-9]+_$/.test(d.prefix)) throw err('config_dedicated_invalid', `${node}: prefix like "name_"`);
    const shared = d.shared_tools ?? [];
    if (!Array.isArray(shared) || shared.some(t => typeof t !== 'string' || !TOOL_RE.test(t))) throw err('config_dedicated_invalid', `${node}: shared_tools`);
    dedicated[node] = {prefix: d.prefix, shared_tools: shared};
  }
  const prefixes = Object.values(dedicated).map(d => d.prefix);
  if (new Set(prefixes).size !== prefixes.length) throw err('config_dedicated_invalid', 'duplicate prefix');
  if (doc.hub !== undefined && typeof doc.hub !== 'string') throw err('config_invalid', 'hub');
  if (doc.keepalive_ms !== undefined && (!Number.isInteger(doc.keepalive_ms) || doc.keepalive_ms < 100)) throw err('config_invalid', 'keepalive_ms');
  return {realm, hub: doc.hub, default_node: defaultNode, peers: out, dedicated,
    catalog_cache: at(doc.catalog_cache), catalog_seed: at(doc.catalog_seed), keepalive_ms: doc.keepalive_ms, verify_identity: doc.verify_identity !== false,
    receipts_file: at(doc.receipts_file)};
}

function loadNodesFile(file) {
  const text = fs.readFileSync(file, 'utf8');
  return fromNodesFile(file.endsWith('.json') ? JSON.parse(text) : parseNodesToml(text));
}

/** Read a nodes file (.toml or .json in new4ctl format) or a router config (.json with peers or nodes_file). */
export function loadConfig(file) {
  const text = fs.readFileSync(file, 'utf8');
  const doc = file.endsWith('.json') ? JSON.parse(text) : parseNodesToml(text);
  return normalizeConfig(doc, path.dirname(path.resolve(file)));
}

// ---------------------------------------------------------------------------------------------
// Routing

/** The routing view of a config: which nodes exist, which are dedicated, which of those currently run a native gateway. */
export function routingContext(cfg, native = {}) {
  return {realm: cfg.realm, peers: cfg.peers, defaultNode: cfg.default_node, dedicated: cfg.dedicated || {}, native};
}

const URI_SHAPE = /^new4:\/\/([^/?#]*)\/([^/?#]*)\/(screen\/[^/?#]+|file\/[^?#]+)$/;
const REF_SHAPE = /^new4:\/\/([^/?#]*)\/([^/?#]*)(?:[/?#]|$)/i;

function checkRealmNode(realm, node, ctx) {
  if (!NAME_RE.test(realm) || !NAME_RE.test(node)) throw err('invalid_target_uri');
  if (realm !== ctx.realm) throw err('wrong_realm', `URI realm '${realm}' is not this router's realm '${ctx.realm}'`);
  if (!Object.hasOwn(ctx.peers, node)) throw err('unknown_node', `'${node}' is not a configured node of realm '${ctx.realm}'`);
  return node;
}

/** The node a new4:// resource URI names. Throws invalid_target_uri, wrong_realm or unknown_node. */
export function uriNode(uri, ctx) {
  const m = typeof uri === 'string' ? URI_SHAPE.exec(uri) : null;
  if (!m) throw err('invalid_target_uri');
  for (const raw of m[3].split('/')) {
    let seg; try { seg = decodeURIComponent(raw); } catch { throw err('invalid_target_uri'); }
    if (!seg || seg === '.' || seg === '..' || /[\\/\0]/.test(seg)) throw err('invalid_target_uri');
  }
  if (m[3].startsWith('file/') && m[3].split('/').length < 3) throw err('invalid_target_uri');
  return checkRealmNode(m[1], m[2], ctx);
}

/** Which node a call belongs to, and the arguments to forward. Throws on anything ambiguous; never guesses a named target. */
export function route(name, args, ctx) {
  const {peers, defaultNode} = ctx;
  if (typeof ctx.realm !== 'string' || !NAME_RE.test(ctx.realm)) throw err('config_realm_invalid');
  if (typeof name !== 'string' || !TOOL_RE.test(name)) throw err('invalid_tool_name');
  if (!isObj(args)) throw err('invalid_arguments');
  const dedicated = ctx.dedicated || {};
  const known = n => typeof n === 'string' && Object.hasOwn(peers, n);
  // A dedicated node serves only its own tools (plus shared ones) until it is seen running a native gateway.
  const restricted = n => Object.hasOwn(dedicated, n) && !ctx.native?.[n];
  const serves = (n, tool) => !restricted(n) || tool.startsWith(dedicated[n].prefix) || dedicated[n].shared_tools.includes(tool);
  if (args.node_id !== undefined && !known(args.node_id)) throw err('unknown_node', `'${String(args.node_id).slice(0, 64)}' is not a configured node of realm '${ctx.realm}'`);
  if (args.uri !== undefined && typeof args.uri !== 'string') throw err('invalid_target_uri');
  const owner = Object.keys(dedicated).find(n => name.startsWith(dedicated[n].prefix));
  let node, forward = args;
  if (owner) {
    // Contradictory targets fail closed rather than silently picking one.
    if (args.node_id !== undefined && args.node_id !== owner) throw err('tool_not_on_node');
    if (args.uri !== undefined && uriNode(args.uri, ctx) !== owner) throw err('tool_not_on_node');
    node = owner;
  } else if (OPTIONAL_NODE_TOOLS.has(name)) {
    const {node_id, ...rest} = args;
    node = node_id ?? defaultNode; forward = rest;
  } else if (args.node_id !== undefined) {
    node = args.node_id;
    // A native tool carrying both must agree; the gateway re-checks.
    if (args.uri !== undefined && uriNode(args.uri, ctx) !== node) throw err('uri_node_mismatch');
  } else if (args.uri !== undefined) {
    node = uriNode(args.uri, ctx);
  } else if (name === 'new4_resolve' && typeof args.reference === 'string' && /^\s*new4:/i.test(args.reference)) {
    const m = REF_SHAPE.exec(args.reference.trim());
    if (!m) throw err('invalid_target_uri');
    node = checkRealmNode(m[1].toLowerCase(), m[2].toLowerCase(), ctx);
  } else {
    // No explicit target (e.g. new4_node_list, a configured shortcut). If the default node is a
    // restricted dedicated node, use the first configured node that serves the tool. Explicit
    // targets never get this fallback.
    node = defaultNode;
    if (!serves(node, name)) node = Object.keys(peers).find(n => serves(n, name)) ?? node;
  }
  if (!known(node)) throw err('unknown_node');
  if (!serves(node, name)) throw err('tool_not_on_node');
  return {node, args: forward};
}

/** The advertised catalog: native tools with node enums from config, dedicated nodes' own tools, fabric status. */
export function buildCatalog(cache, ctx) {
  const nodes = Object.keys(ctx.peers);
  const dedicated = ctx.dedicated || {};
  const nativeNodes = nodes.filter(n => !Object.hasOwn(dedicated, n) || cache?.dedicated?.[n]?.native === true);
  const out = [];
  for (const t of cache?.native || []) {
    if (Object.values(dedicated).some(d => t.name?.startsWith(d.prefix))) continue;
    const props = t.inputSchema?.properties || {};
    if (OPTIONAL_NODE_TOOLS.has(t.name)) {
      out.push({...t, description: (t.description || '') + ' Optional node_id selects the device (default: the realm\'s default node).',
        inputSchema: {...t.inputSchema, properties: {...props, node_id: {type: 'string', enum: nodes}}}});
    } else if (props.node_id) {
      out.push({...t, inputSchema: {...t.inputSchema, properties: {...props, node_id: {...props.node_id, type: 'string', enum: nativeNodes}}}});
    } else out.push(t);
  }
  for (const [n, d] of Object.entries(dedicated)) {
    for (const t of cache?.dedicated?.[n]?.tools || []) if (typeof t?.name === 'string' && t.name.startsWith(d.prefix) && t.inputSchema) out.push(t);
  }
  out.push(FABRIC_TOOL);
  return out.sort((a, b) => a.name.localeCompare(b.name));
}

// ---------------------------------------------------------------------------------------------
// Router

export function createRouter(input, {spawnProcess = spawn, timeoutMs = 65000, catalogTimeoutMs = 10000} = {}) {
  // normalizeConfig is idempotent, so a config from loadConfig passes through unchanged.
  const cfg = normalizeConfig(input);
  const peers = cfg.peers;
  const defaultNode = cfg.default_node;
  const dedicated = cfg.dedicated;
  const stats = Object.fromEntries(Object.keys(peers).map(n => [n, {ok: null, rtt_ms: null, error: null, at: null, starts: 0}]));
  const children = new Map();
  let next = 0, closed = false;
  let cache = readCache();
  const fp = c => JSON.stringify(stable(buildCatalog(c, ctx())));
  let fingerprint = cache ? fp(cache) : '[]';
  let refreshing = null;
  const listeners = new Set();
  const startedAt = Date.now();
  const receipt = openReceipts(cfg);

  function ctx() {
    return routingContext(cfg, Object.fromEntries(Object.keys(dedicated).map(n => [n, cache?.dedicated?.[n]?.native === true])));
  }
  function readCache() {
    for (const f of [cfg.catalog_cache, cfg.catalog_seed]) {
      try {
        if (!f) continue;
        const c = JSON.parse(fs.readFileSync(f, 'utf8'));
        if (c.realm === cfg.realm && Array.isArray(c.native)) return {native: c.native, dedicated: isObj(c.dedicated) ? c.dedicated : {}, source: f === cfg.catalog_cache ? 'cache' : 'seed'};
      } catch {}
    }
    return null;
  }
  function writeCache(c) {
    if (!cfg.catalog_cache) return;
    try {
      fs.mkdirSync(path.dirname(cfg.catalog_cache), {recursive: true});
      const tmp = cfg.catalog_cache + '.' + process.pid + '.tmp';
      fs.writeFileSync(tmp, JSON.stringify({realm: cfg.realm, native: c.native, dedicated: c.dedicated, at: new Date().toISOString(), hub: cfg.hub}));
      fs.renameSync(tmp, cfg.catalog_cache);
    } catch (e) { log('catalog_cache_write_failed', {error: e.code || e.name}); }
  }

  function start(node) {
    if (closed) throw err('router_closed');
    const [bin, args, env] = peers[node];
    const p = spawnProcess(bin, args, {windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'], env: env ? {...process.env, ...env} : process.env});
    stats[node].starts++;
    log('peer_start', {node, attempt: stats[node].starts});
    const c = {p, pending: new Map(), dead: false, retired: false, stderrTail: '', reader: readline.createInterface({input: p.stdout})};
    children.set(node, c);
    const die = e => {
      if (c.dead) return;
      c.dead = true;
      for (const k of c.pending.values()) { clearTimeout(k.timer); k.reject(e); }
      c.pending.clear();
      stats[node].ok = false; stats[node].error = String(e?.message || e).slice(0, 160); stats[node].at = new Date().toISOString();
    };
    c.retire = () => { if (c.retired) return; c.retired = true; c.reader.close(); try { p.stdin.end(); } catch {} p.kill(); };
    c.reader.on('line', line => {
      let m; try { m = JSON.parse(line); } catch { return; }
      if (!m || typeof m !== 'object') return;
      const k = c.pending.get(m.id);
      if (k) { c.pending.delete(m.id); clearTimeout(k.timer); k.resolve(m); }
    });
    p.on('error', die);
    // 'close' comes after stdout/stderr are drained, so the stderr tail is complete.
    p.on('close', code => { die(Error('peer_exit_' + code)); log('peer_exit', {node, code}); });
    p.stderr.on('data', b => {
      const last = String(b).split(/\r?\n/).map(s => s.trim()).filter(Boolean).at(-1);
      if (last) c.stderrTail = last.slice(0, 200);
    });
    p.stdin.on('error', die);
    c.request = (method, params, ms = timeoutMs) => {
      if (c.dead) return Promise.reject(err('peer_unavailable', node));
      const id = ++next;
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => { c.pending.delete(id); reject(Error('peer_timeout')); }, ms);
        c.pending.set(id, {resolve, reject, timer});
        p.stdin.write(JSON.stringify({jsonrpc: '2.0', id, method, ...(params ? {params} : {})}) + '\n', e => {
          if (e) { clearTimeout(timer); c.pending.delete(id); reject(e); }
        });
      });
    };
    c.ready = (async () => {
      const r = await c.request('initialize', {protocolVersion: '2025-11-25', capabilities: {}, clientInfo: {name: 'new4-fabric-router', version: VERSION}}, catalogTimeoutMs);
      if (r.error || !r.result) throw Error('peer_initialize_failed');
      p.stdin.write(JSON.stringify({jsonrpc: '2.0', method: 'notifications/initialized'}) + '\n');
      if (!cfg.verify_identity) return;
      // The gateway must be the node and realm the config says it is; otherwise nothing is routed to it.
      const who = await c.request('tools/call', {name: 'new4_node', arguments: {}}, catalogTimeoutMs);
      let d; try { d = JSON.parse(who.result?.content?.find(x => x.type === 'text')?.text ?? 'null')?.data; } catch {}
      if (!d || typeof d !== 'object') throw err('peer_identity_unverified', `${node} did not report its identity`);
      if (d.realm !== cfg.realm) throw err('peer_wrong_realm', `${node} reports realm '${String(d.realm).slice(0, 64)}', router realm is '${cfg.realm}'`);
      if (d.node_id !== node) throw err('peer_identity_mismatch', `configured as '${node}', gateway says '${String(d.node_id).slice(0, 64)}'`);
    })().catch(e => { die(e); c.retire(); throw e; });
    c.ready.catch(() => {});
    return c;
  }

  async function rpc(node, method, params, ms = timeoutMs) {
    if (!Object.hasOwn(peers, node)) throw err('unknown_node', node);
    let c = children.get(node);
    if (!c || c.dead) c = start(node);
    let t;
    try { await Promise.race([c.ready, new Promise((_, rej) => { t = setTimeout(() => rej(Error('peer_timeout')), ms); })]); }
    catch (e) {
      if (e instanceof RouteError && e.code.startsWith('peer_') && e.code !== 'peer_unavailable') throw e;
      // One attempt per call, no retry: report why the node could not be reached.
      throw err('peer_unavailable', `${node} (${e.message}${c.stderrTail ? ': ' + c.stderrTail : ''})`);
    } finally { clearTimeout(t); }
    return await c.request(method, params, ms);
  }

  async function ping(node, ms = 5000) {
    const t0 = performance.now();
    try {
      const r = await rpc(node, 'ping', undefined, ms);
      if (r.error) throw Error('peer_rpc_error');
      Object.assign(stats[node], {ok: true, rtt_ms: Math.round((performance.now() - t0) * 10) / 10, error: null, at: new Date().toISOString()});
    } catch (e) {
      Object.assign(stats[node], {ok: false, rtt_ms: null, error: String(e.message).slice(0, 160), at: new Date().toISOString()});
    }
    return {node, ...stats[node]};
  }

  async function refreshCatalog() {
    if (refreshing) return refreshing;
    refreshing = (async () => {
      const prev = cache || {native: [], dedicated: {}};
      let native = null; const ded = {};
      const order = [...new Set([defaultNode, ...Object.keys(peers)])].filter(n => !Object.hasOwn(dedicated, n));
      const tasks = [(async () => {
        for (const n of order) {
          try { const r = await rpc(n, 'tools/list', undefined, catalogTimeoutMs); if (Array.isArray(r.result?.tools)) { native = r.result.tools; return; } } catch {}
        }
      })()];
      for (const n of Object.keys(dedicated)) tasks.push((async () => {
        try {
          const r = await rpc(n, 'tools/list', undefined, catalogTimeoutMs);
          if (Array.isArray(r.result?.tools)) {
            const isNative = isNativeGateway(r.result.tools);
            ded[n] = {native: isNative, tools: r.result.tools.filter(t => t.name?.startsWith(dedicated[n].prefix))};
            if (isNative && !native) native = r.result.tools.filter(t => !t.name?.startsWith(dedicated[n].prefix));
          }
        } catch {}
      })());
      await Promise.all(tasks);
      // A transport failure is not a capability revocation: keep the last good parts.
      const live = Object.keys(ded).length;
      const want = Object.keys(dedicated).length;
      const nextCache = {native: native ?? prev.native, dedicated: {...prev.dedicated, ...ded},
        source: native && live === want ? 'live' : (native || live) ? 'partial' : (prev.source || 'none')};
      if (native || live) writeCache(nextCache);
      cache = nextCache;
      const f = fp(cache);
      if (f !== fingerprint) {
        fingerprint = f;
        log('catalog_changed', {tools: buildCatalog(cache, ctx()).length, source: cache.source});
        if (!closed) for (const l of listeners) { try { l(); } catch {} }
      }
      return cache;
    })();
    try { return await refreshing; } finally { refreshing = null; }
  }

  async function tools() {
    if (cache && cache.native?.length) { void refreshCatalog().catch(() => {}); return buildCatalog(cache, ctx()); }
    return buildCatalog(await refreshCatalog(), ctx());
  }

  async function fabricStatus() {
    const nodes = await Promise.all(Object.keys(peers).map(n => ping(n)));
    return {
      realm: cfg.realm, hub: cfg.hub ?? os.hostname(), router_version: VERSION, host: os.hostname(), platform: process.platform,
      uptime_s: Math.round((Date.now() - startedAt) / 1000), default_node: defaultNode,
      catalog: {source: cache?.source || 'none', tools: cache ? buildCatalog(cache, ctx()).length : 0,
        dedicated: Object.fromEntries(Object.keys(dedicated).map(n => [n, cache?.dedicated?.[n] ? (cache.dedicated[n].native ? 'native' : 'dedicated') : 'unknown']))},
      nodes: nodes.map(s => ({node: s.node, reachable: s.ok, rtt_ms: s.rtt_ms, error: s.error, transport: peers[s.node][0].includes('ssh') ? 'ssh' : 'local', process_starts: s.starts})),
      observed_at: new Date().toISOString(),
    };
  }

  async function handle(q) {
    if (!q || typeof q !== 'object' || Array.isArray(q)) throw err('invalid_mcp');
    const id = q.id ?? null, ok = result => ({jsonrpc: '2.0', id, result});
    if (q.method === 'initialize') {
      // Warm every peer in the background so the first real call is not a cold start.
      for (const n of Object.keys(peers)) void ping(n, catalogTimeoutMs);
      return ok({protocolVersion: q.params?.protocolVersion || '2025-11-25', capabilities: {tools: {listChanged: true}}, serverInfo: {name: 'new4-fabric-router', version: VERSION}});
    }
    if (q.method === 'notifications/initialized') { void refreshCatalog().catch(() => {}); return null; }
    if (q.method?.startsWith?.('notifications/')) return null;
    if (q.method === 'ping') return ok({});
    if (q.method === 'tools/list') return ok({tools: await tools()});
    if (q.method !== 'tools/call') return {jsonrpc: '2.0', id, error: {code: -32601, message: 'method_not_found'}};
    const name = q.params?.name, args = q.params?.arguments ?? {};
    if (name === 'new4_fabric_status') {
      const s = await fabricStatus();
      return ok({content: [{type: 'text', text: JSON.stringify(s, null, 1)}], structuredContent: s, isError: false});
    }
    // A dedicated node's kind is learned from its live tools/list; refresh once if it is not known yet.
    if (Object.keys(dedicated).some(n => typeof cache?.dedicated?.[n]?.native !== 'boolean')) await refreshCatalog().catch(() => {});
    const tool = typeof name === 'string' && TOOL_RE.test(name) && name.length <= 80 ? name : 'invalid';
    let r, x;
    try { r = route(name, args, ctx()); }
    catch (e) { receipt({phase: 'refused', operation: tool, node: null, error: e.code || 'route_failed'}); throw e; }
    const t0 = performance.now();
    try { x = await rpc(r.node, 'tools/call', {name, arguments: r.args}); }
    catch (e) {
      // peer_timeout: the call may have run; the gateway's own receipt is the authority on what happened.
      const code = e.code || (e.message === 'peer_timeout' ? 'peer_timeout' : 'peer_failed');
      receipt({phase: code === 'peer_timeout' ? 'unknown' : 'refused', operation: tool, node: r.node, error: code});
      throw e;
    }
    log('call', {tool: name, node: r.node, ms: Math.round(performance.now() - t0), ok: !x.error && !x.result?.isError});
    return {...x, id};
  }

  const keepalive = setInterval(() => { for (const n of Object.keys(peers)) if (children.get(n) && !children.get(n).dead) void ping(n); }, cfg.keepalive_ms || 45000);
  keepalive.unref?.();

  function close() {
    if (closed) return;
    closed = true; clearInterval(keepalive);
    for (const c of children.values()) { for (const k of c.pending.values()) { clearTimeout(k.timer); k.reject(err('router_closed')); } c.pending.clear(); c.retire(); }
    children.clear(); listeners.clear();
  }
  return {config: cfg, handle, close, rpc, ping, fabricStatus, refreshCatalog, subscribe: l => { listeners.add(l); return () => listeners.delete(l); }};
}

/** Append-only, hash-chained router receipts; a no-op without receipts_file. */
function openReceipts(cfg) {
  const file = cfg.receipts_file;
  if (!file) return () => null;
  const boot = crypto.randomUUID();
  const sha = x => crypto.createHash('sha256').update(x).digest('hex');
  let prev = '0'.repeat(64), seq = 0, broken = null;
  fs.mkdirSync(path.dirname(file), {recursive: true, mode: 0o700});
  try {
    const lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean);
    for (const l of lines) {
      const row = JSON.parse(l); const {hash, ...rest} = row;
      if (rest.previous !== prev || rest.seq !== seq + 1 || sha(JSON.stringify(rest)) !== hash) throw Error('chain');
      prev = hash; seq = rest.seq;
    }
  } catch (e) {
    if (e.code !== 'ENOENT') {
      // Same rule as the gateway: a broken log is kept aside untouched and a new chain starts.
      broken = path.basename(file) + '.broken-' + Date.now();
      fs.renameSync(file, path.join(path.dirname(file), broken)); prev = '0'.repeat(64); seq = 0;
    }
  }
  const write = data => {
    const entry = {seq: seq + 1, at: new Date().toISOString(), writer: 'new4-fabric-router', realm: cfg.realm, boot_id: boot, ...data, previous: prev};
    const h = sha(JSON.stringify(entry)); const row = {...entry, hash: h};
    try {
      const fd = fs.openSync(file, 'a', 0o600);
      try { fs.writeSync(fd, JSON.stringify(row) + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
      seq++; prev = h; return row;
    } catch (e) { log('receipt_write_failed', {error: e.code || e.name}); return null; }
  };
  if (broken) write({phase: 'chain_broken', operation: 'receipt_chain_check', error: 'chain_broken', kept_as: broken});
  return write;
}

export function runStdio({input = process.stdin, output = process.stdout, router}) {
  if (process.platform === 'win32' && os.getPriority(0) > os.constants.priority.PRIORITY_NORMAL) {
    try { os.setPriority(0, os.constants.priority.PRIORITY_NORMAL); } catch {}
  }
  const unsub = router.subscribe(() => output.write(JSON.stringify({jsonrpc: '2.0', method: 'notifications/tools/list_changed'}) + '\n'));
  const reader = readline.createInterface({input, crlfDelay: Infinity});
  const pending = new Set();
  reader.on('line', line => {
    const task = (async () => {
      let q;
      try { q = JSON.parse(line); } catch { output.write(JSON.stringify({jsonrpc: '2.0', id: null, error: {code: -32700, message: 'invalid_json'}}) + '\n'); return; }
      try { const r = await router.handle(q); if (r && q.id !== undefined) output.write(JSON.stringify(r) + '\n'); }
      catch (e) {
        if (q?.id !== undefined) output.write(JSON.stringify({jsonrpc: '2.0', id: q.id ?? null,
          error: {code: -32001, message: String(e.message).slice(0, 300), ...(e instanceof RouteError ? {data: {code: e.code}} : {})}}) + '\n');
      }
    })();
    pending.add(task); task.finally(() => pending.delete(task));
  });
  reader.on('close', () => { Promise.allSettled([...pending]).finally(() => { unsub(); router.close(); }); });
  return reader;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const argv = process.argv.slice(2);
  const ri = argv.indexOf('--receipts');
  const receiptsFile = ri >= 0 ? argv.splice(ri, 2)[1] : undefined;
  const file = argv[0] || process.env.NEW4_FABRIC_CONFIG;
  if (!file) { log('router_config_missing', {usage: 'fabric-router.mjs <nodes.toml | nodes.json | router.json> [--receipts FILE]'}); process.exit(2); }
  let cfg;
  try { cfg = loadConfig(file); if (receiptsFile) cfg = normalizeConfig({...cfg, receipts_file: path.resolve(receiptsFile)}); } catch (e) { log('router_config_invalid', {error: e.code || e.name, message: String(e.message).slice(0, 200)}); process.exit(2); }
  log('router_start', {version: VERSION, realm: cfg.realm, hub: cfg.hub ?? os.hostname(), peers: Object.keys(cfg.peers)});
  runStdio({router: createRouter(cfg)});
}
