-- consciousness.db 001_init: bounded CURRENT candidates and retained conflicts (not event history; history lives in time.db).
-- Provenance: current_candidates and conflicts start from the CONSCIOUSNESS_SCHEMA in
--   an earlier internal prototype (temporal/sqlite.sql (+ README.md, projection.json))
--   Only the schema was reused, no corpus data.
-- Labels: PROTOTYPE / PROPOSED (architect-requested) / PROPOSED.
-- Nothing is promoted to VERIFIED automatically: only an explicit verify naming a verifier and an evidence_ref.

CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO metadata(key,value) VALUES ('max_candidates','1000');  -- PROPOSED bound on active candidates

CREATE TABLE current_candidates (
 -- PROTOTYPE columns
 state_key TEXT NOT NULL,
 event_id TEXT NOT NULL,             -- the time.db event (or other source ref) this candidate came from
 value_json TEXT NOT NULL CHECK (json_valid(value_json)),
 evidence_class TEXT NOT NULL,
 provenance_json TEXT NOT NULL CHECK (json_valid(provenance_json)),
 -- PROPOSED columns
 hypothesis_id TEXT NOT NULL UNIQUE CHECK (length(hypothesis_id) > 0),
 entity TEXT NOT NULL CHECK (length(entity) > 0),
 relation TEXT NOT NULL CHECK (length(relation) > 0),
 confidence_basis TEXT NOT NULL CHECK (length(confidence_basis) > 0),  -- why we believe it, in words; no invented numeric confidence
 evidence_refs TEXT NOT NULL CHECK (json_valid(evidence_refs) AND json_type(evidence_refs) = 'array'),
 state TEXT NOT NULL DEFAULT 'CANDIDATE' CHECK (state IN ('CANDIDATE','UNKNOWN','VERIFIED')),
 valid_from TEXT CHECK (valid_from IS NULL OR valid_from GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),   -- temporal scope
 valid_to TEXT CHECK (valid_to IS NULL OR valid_to GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 -- PROPOSED columns
 recorded_at TEXT NOT NULL CHECK (recorded_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 verified_by TEXT,
 verified_evidence_ref TEXT,
 verified_at TEXT,
 PRIMARY KEY (state_key, event_id),  -- PROTOTYPE
 CHECK (valid_from IS NULL OR valid_to IS NULL OR valid_to >= valid_from)
);
CREATE INDEX candidates_by_entity ON current_candidates(entity, relation);

-- PROPOSED: evidence is append-only; contradicting evidence sits beside supporting evidence.
CREATE TABLE evidence (
 evidence_id INTEGER PRIMARY KEY AUTOINCREMENT,
 hypothesis_id TEXT NOT NULL REFERENCES current_candidates(hypothesis_id),
 evidence_ref TEXT NOT NULL CHECK (length(evidence_ref) > 0),
 polarity TEXT NOT NULL CHECK (polarity IN ('SUPPORTS','CONTRADICTS')),
 note TEXT,
 recorded_at TEXT NOT NULL CHECK (recorded_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 UNIQUE (hypothesis_id, evidence_ref, polarity)
);
-- PROPOSED contradictions: retained, never overwritten
CREATE TABLE contradictions (
 contradiction_id INTEGER PRIMARY KEY AUTOINCREMENT,
 hypothesis_id TEXT NOT NULL REFERENCES current_candidates(hypothesis_id),
 against_hypothesis_id TEXT REFERENCES current_candidates(hypothesis_id),
 evidence_ref TEXT,
 basis TEXT NOT NULL CHECK (basis IN ('SAME_STATE_KEY_DIFFERENT_VALUE','CONTRADICTING_EVIDENCE')),
 recorded_at TEXT NOT NULL CHECK (recorded_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z')
);
-- PROTOTYPE conflicts(state_key PRIMARY KEY), extended with first_detected_at (PROPOSED)
CREATE TABLE conflicts (state_key TEXT PRIMARY KEY, first_detected_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));

-- PROPOSED triggers
CREATE TRIGGER cand_insert_not_verified BEFORE INSERT ON current_candidates
 WHEN NEW.state = 'VERIFIED' OR NEW.verified_by IS NOT NULL OR NEW.verified_evidence_ref IS NOT NULL OR NEW.verified_at IS NOT NULL
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_NO_AUTO_VERIFY: candidates are inserted unverified; only verify() promotes'); END;
CREATE TRIGGER cand_bounded BEFORE INSERT ON current_candidates
 WHEN (SELECT COUNT(*) FROM current_candidates WHERE valid_to IS NULL OR valid_to > strftime('%Y-%m-%dT%H:%M:%fZ','now'))
      >= (SELECT CAST(value AS INTEGER) FROM metadata WHERE key = 'max_candidates')
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_BOUNDED: active candidate limit reached'); END;
CREATE TRIGGER cand_no_replace BEFORE INSERT ON current_candidates
 WHEN EXISTS (SELECT 1 FROM current_candidates WHERE hypothesis_id = NEW.hypothesis_id OR (state_key = NEW.state_key AND event_id = NEW.event_id))
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: candidate exists, replace refused'); END;
CREATE TRIGGER cand_no_delete BEFORE DELETE ON current_candidates BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_RETAINED: DELETE refused on candidates'); END;
-- only state/verification columns and a shortened valid_to may change
CREATE TRIGGER cand_immutable BEFORE UPDATE ON current_candidates
 WHEN NEW.state_key IS NOT OLD.state_key OR NEW.event_id IS NOT OLD.event_id OR NEW.value_json IS NOT OLD.value_json
   OR NEW.evidence_class IS NOT OLD.evidence_class OR NEW.provenance_json IS NOT OLD.provenance_json
   OR NEW.hypothesis_id IS NOT OLD.hypothesis_id OR NEW.entity IS NOT OLD.entity OR NEW.relation IS NOT OLD.relation
   OR NEW.confidence_basis IS NOT OLD.confidence_basis OR NEW.evidence_refs IS NOT OLD.evidence_refs
   OR NEW.valid_from IS NOT OLD.valid_from OR NEW.recorded_at IS NOT OLD.recorded_at
   OR (NEW.valid_to IS NOT OLD.valid_to AND OLD.valid_to IS NOT NULL AND (NEW.valid_to IS NULL OR NEW.valid_to > OLD.valid_to))
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_RETAINED: candidate content is immutable'); END;
CREATE TRIGGER cand_verified_terminal BEFORE UPDATE ON current_candidates
 WHEN OLD.state = 'VERIFIED' AND (NEW.state <> 'VERIFIED' OR NEW.verified_by IS NOT OLD.verified_by OR NEW.verified_evidence_ref IS NOT OLD.verified_evidence_ref)
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_RETAINED: VERIFIED record is not rewritten'); END;
CREATE TRIGGER cand_verify_gate BEFORE UPDATE ON current_candidates
 WHEN NEW.state = 'VERIFIED' AND OLD.state <> 'VERIFIED' AND (
   NEW.verified_by IS NULL OR trim(NEW.verified_by) = '' OR NEW.verified_evidence_ref IS NULL OR trim(NEW.verified_evidence_ref) = ''
   OR NEW.verified_at IS NULL
   OR NOT EXISTS (SELECT 1 FROM evidence WHERE hypothesis_id = NEW.hypothesis_id AND evidence_ref = NEW.verified_evidence_ref AND polarity = 'SUPPORTS'))
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_VERIFY_NEEDS_EVIDENCE: VERIFIED requires verifier and a recorded supporting evidence_ref'); END;
CREATE TRIGGER cand_after_insert AFTER INSERT ON current_candidates BEGIN
 INSERT INTO evidence(hypothesis_id, evidence_ref, polarity, recorded_at)
  SELECT NEW.hypothesis_id, j.value, 'SUPPORTS', NEW.recorded_at FROM json_each(NEW.evidence_refs) j WHERE j.type = 'text' AND length(j.value) > 0;
 -- same state_key, different value, overlapping temporal scope => both kept, contradiction recorded, conflict listed
 INSERT INTO contradictions(hypothesis_id, against_hypothesis_id, basis, recorded_at)
  SELECT NEW.hypothesis_id, c.hypothesis_id, 'SAME_STATE_KEY_DIFFERENT_VALUE', NEW.recorded_at
  FROM current_candidates c
  WHERE c.state_key = NEW.state_key AND c.hypothesis_id <> NEW.hypothesis_id AND c.value_json <> NEW.value_json
    AND (c.valid_from IS NULL OR NEW.valid_to IS NULL OR c.valid_from <= NEW.valid_to)
    AND (NEW.valid_from IS NULL OR c.valid_to IS NULL OR NEW.valid_from <= c.valid_to);
 INSERT OR IGNORE INTO conflicts(state_key) SELECT NEW.state_key WHERE EXISTS (SELECT 1 FROM contradictions WHERE hypothesis_id = NEW.hypothesis_id);
END;
CREATE TRIGGER evidence_after_insert AFTER INSERT ON evidence WHEN NEW.polarity = 'CONTRADICTS' BEGIN
 INSERT INTO contradictions(hypothesis_id, evidence_ref, basis, recorded_at) VALUES (NEW.hypothesis_id, NEW.evidence_ref, 'CONTRADICTING_EVIDENCE', NEW.recorded_at);
 INSERT OR IGNORE INTO conflicts(state_key) SELECT state_key FROM current_candidates WHERE hypothesis_id = NEW.hypothesis_id;
END;
CREATE TRIGGER evidence_no_update BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_RETAINED: UPDATE refused on evidence'); END;
CREATE TRIGGER evidence_no_delete BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_RETAINED: DELETE refused on evidence'); END;
CREATE TRIGGER contradictions_no_update BEFORE UPDATE ON contradictions BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_RETAINED: UPDATE refused on contradictions'); END;
CREATE TRIGGER contradictions_no_delete BEFORE DELETE ON contradictions BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_RETAINED: DELETE refused on contradictions'); END;
CREATE TRIGGER conflicts_no_update BEFORE UPDATE ON conflicts BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_RETAINED: UPDATE refused on conflicts'); END;
CREATE TRIGGER conflicts_no_delete BEFORE DELETE ON conflicts BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_RETAINED: DELETE refused on conflicts'); END;

CREATE VIEW conflict_members AS
 SELECT f.state_key, c.hypothesis_id, c.value_json, c.state, c.entity, c.relation
 FROM conflicts f JOIN current_candidates c ON c.state_key = f.state_key;
