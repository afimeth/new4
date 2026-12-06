import { randomUUID } from 'node:crypto';
import { AlexandriaError, iso, nowIso, stable, tx, wrap } from './db.mjs';

const PHASES = ['REGISTRATION', 'OBSERVATION', 'PLAN', 'IMPORT'];
const opt = (x) => (x === undefined || x === null || x === '' ? null : iso(x));

/**
 * Append one event. Exact retries (same content, any recorded_at) are no-ops; a different
 * body under an existing event_id is refused. Supersession = a new row with `supersedes`.
 */
export function appendEvent(db, ev, { now = nowIso() } = {}) {
  if (!ev.source_id) throw new AlexandriaError('BAD_EVENT', 'source_id required');
  const event_id = ev.event_id ?? `evt:${randomUUID()}`;
  const phase = ev.kind ?? ev.temporal_phase ?? 'OBSERVATION';
  if (!PHASES.includes(phase)) throw new AlexandriaError('BAD_EVENT', `kind must be one of ${PHASES}`);
  const parents = ev.causal_parents ?? (ev.causal_parent ? [ev.causal_parent] : []);
  const rec = {
    event_id, kind: phase, source_id: ev.source_id,
    surface_ref: ev.surface_ref ?? ev.source_id, session_ref: ev.session_ref ?? 'session:unspecified',
    workflow_epoch: ev.workflow_epoch ?? 'epoch:unspecified', correlation_id: ev.correlation_id ?? event_id,
    event_time_utc: opt(ev.event_time_utc), observed_at: iso(ev.observed_at ?? now),
    valid_from: opt(ev.valid_from), valid_to: opt(ev.valid_to),
    causal_parent: parents[0] ?? null, causal_parents: parents, supersedes: ev.supersedes ?? null,
    verification_state: ev.verification_state ?? 'UNVERIFIED',
    clock_uncertainty_ms: ev.clock_uncertainty_ms ?? null,
    value: ev.value ?? null, provenance: ev.provenance ?? [],
  };
  const body = stable(rec);
  return wrap(() => tx(db, () => {
    const ex = db.prepare('SELECT row_json FROM events WHERE event_id=?').get(event_id);
    if (ex) {
      const old = JSON.parse(ex.row_json); delete old.recorded_at_utc;
      if (stable(old) === body) return { event_id, duplicate: true };
      throw new AlexandriaError('CONFLICTING_RETRY', `event_id ${event_id} exists with different content`);
    }
    const row_json = JSON.stringify({ ...rec, recorded_at_utc: now });
    db.prepare(`INSERT INTO events(event_id,surface_ref,session_ref,event_time_utc,recorded_at_utc,workflow_epoch,correlation_id,temporal_phase,row_json,
      source_id,observed_at,valid_from,valid_to,causal_parent,supersedes,verification_state,clock_uncertainty_ms)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      event_id, rec.surface_ref, rec.session_ref, rec.event_time_utc, now, rec.workflow_epoch, rec.correlation_id, phase, row_json,
      rec.source_id, rec.observed_at, rec.valid_from, rec.valid_to, rec.causal_parent, rec.supersedes, rec.verification_state, rec.clock_uncertainty_ms);
    const link = db.prepare('INSERT INTO causal_links(child,parent,relation) VALUES (?,?,?)');
    for (const p of parents) link.run(event_id, p, 'CAUSAL_PARENT');
    if (rec.supersedes) link.run(event_id, rec.supersedes, 'SUPERSEDES');
    if (phase === 'REGISTRATION') {
      db.prepare('INSERT INTO registrations(event_id,surface_ref,session_ref,surface_t0) VALUES (?,?,?,?)').run(event_id, rec.surface_ref, rec.session_ref, rec.observed_at);
    }
    const f = db.prepare('SELECT clock_flag, skew_ms FROM events_flagged WHERE event_id=?').get(event_id);
    return { event_id, duplicate: false, clock_flag: f.clock_flag, skew_ms: f.skew_ms };
  }));
}

/** Events whose effective time (event_time_utc, else observed_at) lies in [from,to]. */
export function queryTime(db, from, to) {
  return db.prepare(`SELECT event_id, source_id, temporal_phase AS kind, event_time_utc, observed_at, recorded_at_utc, valid_from, valid_to,
      causal_parent, supersedes, verification_state, clock_uncertainty_ms, clock_flag, row_json
    FROM events_flagged WHERE COALESCE(event_time_utc, observed_at) >= ? AND COALESCE(event_time_utc, observed_at) <= ?
    ORDER BY COALESCE(event_time_utc, observed_at), event_id`).all(iso(from), iso(to));
}

/** Whole supersession chain (root first) that contains event_id. */
export function supersessionChain(db, event_id) {
  let root = event_id;
  const up = db.prepare('SELECT supersedes FROM events WHERE event_id=?');
  for (;;) {
    const r = up.get(root);
    if (!r) throw new AlexandriaError('NOT_FOUND', `no event ${root}`);
    if (!r.supersedes) break;
    root = r.supersedes;
  }
  return db.prepare(`SELECT c.depth, e.event_id, e.observed_at, e.verification_state, e.supersedes, e.row_json
    FROM supersession_chain c JOIN events e USING(event_id) WHERE c.root_id=? ORDER BY c.depth`).all(root);
}
