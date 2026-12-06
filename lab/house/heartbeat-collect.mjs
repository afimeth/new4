// Heartbeat collector, run on the controller. For the workers in ONE nodes file (alpha only by
// default) it asks every worker for its real new4_node reply over the same pinned-key SSH path that
// new4ctl uses (it runs `new4ctl mesh status`, which is one new4_node call per worker), and writes one
// beat per reachable worker into heartbeat.db with the alexandria library.
//   node heartbeat-collect.mjs --dir DIR [--nodes FILE] [--realm alpha] [--ttl-ms 6000] [--epoch 1]
//                              [--seconds N] [--interval-ms 2000]     (rounds until N seconds passed; one round if no --seconds)
// Prints one line per worker per round: BEAT / REFUSED / SKIP / DOWN. Exit 0 unless the collector itself broke.
// Limit: the controller writes the beats; a worker does not sign its own beat (credentials brick).
import {spawnSync} from 'node:child_process';
import {openDb, recordBeat} from '/opt/new4/alexandria/src/index.mjs';

const a = process.argv.slice(2);
const opt = (k, d) => { const i = a.indexOf(`--${k}`); return i >= 0 ? a[i + 1] : d; };
const dir = opt('dir'); if (!dir) { console.error('--dir required'); process.exit(2); }
const nodes = opt('nodes', '/etc/new4/nodes.toml');
const realm = opt('realm', 'alpha');
const ttl = Number(opt('ttl-ms', 6000));
const epoch = Number(opt('epoch', 1));
const seconds = Number(opt('seconds', 0));
const interval = Number(opt('interval-ms', 2000));
const sleep = ms => new Promise(r => setTimeout(r, ms));

function round() {
  const r = spawnSync('new4ctl', ['mesh', 'status', '--nodes', nodes], {encoding: 'utf8'});
  if (r.error) { console.error(`collector: cannot run new4ctl: ${r.error.message}`); process.exit(2); }
  const db = openDb(dir, 'heartbeat');
  try {
    for (const line of r.stdout.split('\n')) {
      const m = line.match(/^(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(yes|no.*)$/);
      if (!m || m[1] === 'NODE') continue;
      const [, node, nrealm, version, boot, , reach] = m;
      if (reach !== 'yes') { console.log(`DOWN     ${node} ${reach}`); continue; }
      if (nrealm !== realm) { console.log(`SKIP     ${node} realm ${nrealm} is not ${realm}`); continue; }
      try {
        const b = recordBeat(db, {
          node_id: node, boot_id: boot, lease_epoch: epoch, source_clock: new Date().toISOString(), ttl_ms: ttl,
          capability_state: {present: true, used: false, authenticated: false, healthy: true, quota: null},
          provenance: {collector: 'heartbeat-collect.mjs', transport: 'ssh-pinned:new4ctl-mesh-status(new4_node)', realm: nrealm, version},
        });
        console.log(`BEAT     ${node} boot ${boot} epoch ${epoch} deadline ${b.freshness_deadline}`);
      } catch (e) { console.log(`REFUSED  ${node} boot ${boot} ${e.code ?? 'ERROR'}: ${e.message}`); }
    }
  } finally { db.close(); }
}

const end = Date.now() + seconds * 1000;
do { round(); if (Date.now() < end) await sleep(interval); } while (Date.now() < end);
