import { AlexandriaError, iso, nowIso, stable, tx, wrap } from './db.mjs';

const opt = (x) => (x === undefined || x === null || x === '' ? null : iso(x));

/** Insert a bounded current candidate. Always CANDIDATE or UNKNOWN; never VERIFIED. */
export function addCandidate(db, c, { now = nowIso() } = {}) {
  for (const k of ['hypothesis_id', 'entity', 'relation', 'confidence_basis']) if (!c[k]) throw new AlexandriaError('BAD_CANDIDATE', `${k} required`);
  const state = c.state ?? 'CANDIDATE';
  if (state === 'VERIFIED') throw new AlexandriaError('NO_AUTO_VERIFY', 'use verify() with a verifier and an evidence_ref');
  const refs = c.evidence_refs ?? [];
  if (!Array.isArray(refs) || refs.some((r) => typeof r !== 'string' || !r)) throw new AlexandriaError('BAD_CANDIDATE', 'evidence_refs must be an array of non-empty strings');
  const state_key = c.state_key ?? `${c.entity}#${c.relation}`;
  return wrap(() => {
    db.prepare(`INSERT INTO current_candidates(state_key,event_id,value_json,evidence_class,provenance_json,hypothesis_id,entity,relation,
      confidence_basis,evidence_refs,state,valid_from,valid_to,recorded_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      state_key, c.event_id ?? `hyp:${c.hypothesis_id}`, stable(c.value ?? null), c.evidence_class ?? 'UNSPECIFIED', stable(c.provenance ?? {}),
      c.hypothesis_id, c.entity, c.relation, c.confidence_basis, stable(refs), state, opt(c.valid_from), opt(c.valid_to), now);
    const conflict = !!db.prepare('SELECT 1 FROM conflicts WHERE state_key=?').get(state_key);
    return { hypothesis_id: c.hypothesis_id, state_key, state, in_conflict: conflict };
  });
}

/** Add supporting or contradicting evidence. Contradictions are retained next to support. */
export function addEvidence(db, hypothesis_id, evidence_ref, polarity = 'SUPPORTS', note = null, { now = nowIso() } = {}) {
  return wrap(() => {
    db.prepare('INSERT INTO evidence(hypothesis_id,evidence_ref,polarity,note,recorded_at) VALUES (?,?,?,?,?)').run(hypothesis_id, evidence_ref, polarity, note, now);
    return { hypothesis_id, evidence_ref, polarity };
  });
}

/** The only path to VERIFIED: names a verifier and an evidence_ref (recorded as SUPPORTS evidence). */
export function verify(db, hypothesis_id, verifier, evidence_ref, { now = nowIso() } = {}) {
  if (!verifier || !String(verifier).trim()) throw new AlexandriaError('VERIFY_NEEDS_EVIDENCE', 'verifier required');
  if (!evidence_ref || !String(evidence_ref).trim()) throw new AlexandriaError('VERIFY_NEEDS_EVIDENCE', 'evidence_ref required');
  return wrap(() => tx(db, () => {
    const h = db.prepare('SELECT state FROM current_candidates WHERE hypothesis_id=?').get(hypothesis_id);
    if (!h) throw new AlexandriaError('NOT_FOUND', `no hypothesis ${hypothesis_id}`);
    db.prepare('INSERT OR IGNORE INTO evidence(hypothesis_id,evidence_ref,polarity,recorded_at) VALUES (?,?,?,?)').run(hypothesis_id, evidence_ref, 'SUPPORTS', now);
    db.prepare("UPDATE current_candidates SET state='VERIFIED', verified_by=?, verified_evidence_ref=?, verified_at=? WHERE hypothesis_id=?").run(verifier, evidence_ref, now, hypothesis_id);
    return { hypothesis_id, state: 'VERIFIED', verified_by: verifier, verified_evidence_ref: evidence_ref };
  }));
}

export function listCandidates(db) {
  return db.prepare('SELECT * FROM current_candidates ORDER BY state_key, hypothesis_id').all();
}
export function listConflicts(db) {
  const out = [];
  for (const c of db.prepare('SELECT state_key, first_detected_at FROM conflicts ORDER BY state_key').all()) {
    out.push({ ...c,
      members: db.prepare('SELECT hypothesis_id, value_json, state FROM current_candidates WHERE state_key=? ORDER BY hypothesis_id').all(c.state_key),
      contradictions: db.prepare(`SELECT x.hypothesis_id, x.against_hypothesis_id, x.evidence_ref, x.basis FROM contradictions x
        JOIN current_candidates h ON h.hypothesis_id = x.hypothesis_id WHERE h.state_key=? ORDER BY x.contradiction_id`).all(c.state_key) });
  }
  return out;
}
