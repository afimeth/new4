import { AlexandriaError, iso, nowIso, stable, wrap } from './db.mjs';

const BOOLS = ['present', 'used', 'authenticated', 'healthy'];

export function normaliseCapability(c) {
  const o = typeof c === 'string' ? JSON.parse(c) : c;
  if (!o || typeof o !== 'object') throw new AlexandriaError('BAD_BEAT', 'capability_state must be an object');
  for (const k of BOOLS) if (typeof o[k] !== 'boolean') throw new AlexandriaError('BAD_BEAT', `capability_state.${k} must be boolean`);
  if (!('quota' in o)) throw new AlexandriaError('BAD_BEAT', 'capability_state.quota required (null if unknown)');
  return o;
}

/** Record a beat. Lower lease_epoch or an older boot_id than the node's latest is refused by the DB itself. */
export function recordBeat(db, b, { now = nowIso() } = {}) {
  const observed_at = iso(b.observed_at ?? now);
  const deadline = b.freshness_deadline ?? new Date(new Date(observed_at).getTime() + Number(b.ttl_ms ?? 30000)).toISOString();
  const epoch = Number(b.lease_epoch);
  if (!Number.isInteger(epoch)) throw new AlexandriaError('BAD_BEAT', 'lease_epoch must be an integer');
  return wrap(() => {
    const r = db.prepare(`INSERT INTO beats(node_id,boot_id,observed_at,recorded_at,source_clock,lease_epoch,capability_state,freshness_deadline,provenance)
      VALUES (?,?,?,?,?,?,?,?,?)`).run(b.node_id, b.boot_id, observed_at, now, b.source_clock, epoch,
      stable(normaliseCapability(b.capability_state)), iso(deadline), stable(b.provenance ?? {}));
    return { beat_id: Number(r.lastInsertRowid), node_id: b.node_id, lease_epoch: epoch, freshness_deadline: iso(deadline) };
  });
}

/** Latest beat per node with PASS/STALE judged at `at` (default: now). Same rule as the liveness view. */
export function liveness(db, { at = nowIso(), node_id = null } = {}) {
  const t = iso(at);
  return db.prepare(`SELECT node_id, boot_id, lease_epoch, observed_at, freshness_deadline, capability_state,
      CASE WHEN ? > freshness_deadline THEN 'STALE' ELSE 'PASS' END AS status
    FROM latest_beats WHERE (? IS NULL OR node_id = ?) ORDER BY node_id`).all(t, node_id, node_id)
    .map((r) => ({ ...r, capability_state: JSON.parse(r.capability_state) }));
}
