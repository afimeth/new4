#!/usr/bin/env node
// Alexandria CLI (brand B4). Output is JSON. Exit 1 + JSON on stderr for refusals.
import * as A from '../src/index.mjs';

const USAGE = `alexandria <command>
  init <dir> | migrate <dir>
  beat       --dir D --node N --boot B --epoch E --source-clock C [--ttl-ms 30000|--deadline ISO] [--capability JSON] [--provenance JSON] [--observed-at ISO]
  event      --dir D --source S [--id ID] [--kind OBSERVATION|REGISTRATION|PLAN|IMPORT] [--observed-at ISO] [--event-time ISO] [--valid-from ISO] [--valid-to ISO]
             [--parent ID[,ID]] [--supersedes ID] [--verification UNVERIFIED|VERIFIED|REFUTED] [--uncertainty-ms N] [--value JSON] [--provenance JSON]
  candidate  --dir D --id H --entity E --relation R --basis TEXT [--value JSON] [--evidence ref,ref] [--state CANDIDATE|UNKNOWN] [--valid-from ISO] [--valid-to ISO]
             [--contradict REF --on H]   (record contradicting evidence for H instead of inserting)
  verify     --dir D --id H --verifier WHO --evidence REF
  liveness   --dir D [--node N] [--at ISO]
  query-time <from> <to> --dir D
(--dir defaults to $ALEXANDRIA_DIR)`;

function parse(argv) {
  const pos = []; const f = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i].startsWith('--')) { const k = argv[i].slice(2); const v = argv[i + 1]; if (v === undefined || v.startsWith('--')) f[k] = true; else { f[k] = v; i++; } } else pos.push(argv[i]);
  }
  return { pos, f };
}
const json = (s, what) => { if (s === undefined) return undefined; try { return JSON.parse(s); } catch { throw new A.AlexandriaError('BAD_ARG', `${what} is not JSON`); } };
const print = (o) => console.log(JSON.stringify(o, null, 1));

function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const { pos, f } = parse(rest);
  const dir = f.dir ?? process.env.ALEXANDRIA_DIR;
  const need = (k) => { if (f[k] === undefined || f[k] === true) throw new A.AlexandriaError('BAD_ARG', `--${k} required`); return f[k]; };
  const withDb = (kind, fn) => { if (!dir) throw new A.AlexandriaError('BAD_ARG', '--dir required'); const db = A.openDb(dir, kind); try { return fn(db); } finally { db.close(); } };
  switch (cmd) {
    case 'init': if (!pos[0]) throw new A.AlexandriaError('BAD_ARG', 'init <dir>'); return print(A.initDir(pos[0]));
    case 'migrate': if (!pos[0]) throw new A.AlexandriaError('BAD_ARG', 'migrate <dir>'); return print(A.migrateDir(pos[0]));
    case 'beat': return print(withDb('heartbeat', (db) => A.recordBeat(db, {
      node_id: need('node'), boot_id: need('boot'), lease_epoch: need('epoch'), source_clock: need('source-clock'),
      observed_at: f['observed-at'], ttl_ms: f['ttl-ms'], freshness_deadline: f.deadline,
      capability_state: json(f.capability, '--capability') ?? { present: true, used: false, authenticated: false, healthy: true, quota: null },
      provenance: json(f.provenance, '--provenance') ?? { writer: 'alexandria-cli' } })));
    case 'event': return print(withDb('time', (db) => A.appendEvent(db, {
      event_id: f.id, source_id: need('source'), kind: f.kind, observed_at: f['observed-at'], event_time_utc: f['event-time'],
      valid_from: f['valid-from'], valid_to: f['valid-to'], causal_parents: f.parent ? String(f.parent).split(',') : undefined,
      supersedes: f.supersedes, verification_state: f.verification, clock_uncertainty_ms: f['uncertainty-ms'] === undefined ? undefined : Number(f['uncertainty-ms']),
      value: json(f.value, '--value'), provenance: json(f.provenance, '--provenance') })));
    case 'candidate': return print(withDb('consciousness', (db) => {
      if (f.contradict) return A.addEvidence(db, need('on'), f.contradict, 'CONTRADICTS');
      return A.addCandidate(db, { hypothesis_id: need('id'), entity: need('entity'), relation: need('relation'), confidence_basis: need('basis'),
        value: json(f.value, '--value'), evidence_refs: f.evidence ? String(f.evidence).split(',') : [], state: f.state,
        valid_from: f['valid-from'], valid_to: f['valid-to'] });
    }));
    case 'verify': return print(withDb('consciousness', (db) => A.verify(db, need('id'), need('verifier'), need('evidence'))));
    case 'liveness': return print(withDb('heartbeat', (db) => A.liveness(db, { at: f.at, node_id: f.node })));
    case 'query-time': if (pos.length < 2) throw new A.AlexandriaError('BAD_ARG', 'query-time <from> <to>');
      return print(withDb('time', (db) => A.queryTime(db, pos[0], pos[1])));
    default: console.log(USAGE); if (cmd && cmd !== 'help') process.exitCode = 2;
  }
}
try { main(); } catch (e) {
  console.error(JSON.stringify({ error: e.code ?? 'ERROR', message: e.message })); process.exitCode = 1;
}
