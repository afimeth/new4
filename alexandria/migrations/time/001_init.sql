-- time.db 001_init: append-only temporal history.
-- Provenance: schema derived from an earlier internal prototype (temporal/sqlite.sql (+ README.md, events.jsonl format, projection.json). Only the schema was reused, no corpus data.
-- Labels: PROTOTYPE = taken from that sqlite.sql; PROPOSED = architect-requested; PROPOSED = added by this brick.

-- PROTOTYPE
CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
INSERT INTO metadata(key,value) VALUES ('max_clock_skew_ms','1000');  -- PROTOTYPE projection.json max_clock_skew_ms

CREATE TABLE events (
 -- PROTOTYPE columns
 event_id TEXT PRIMARY KEY,
 surface_ref TEXT NOT NULL,
 session_ref TEXT NOT NULL,
 event_time_utc TEXT CHECK (event_time_utc IS NULL OR event_time_utc GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 recorded_at_utc TEXT NOT NULL CHECK (recorded_at_utc GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 workflow_epoch TEXT NOT NULL,
 correlation_id TEXT NOT NULL,
 temporal_phase TEXT NOT NULL CHECK (temporal_phase IN ('REGISTRATION','OBSERVATION','PLAN','IMPORT')),  -- PROPOSED: closed set from owner README
 row_json TEXT NOT NULL CHECK (json_valid(row_json)),
 -- PROPOSED columns requested by the architect
 source_id TEXT NOT NULL CHECK (length(source_id) > 0),
 observed_at TEXT NOT NULL CHECK (observed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 valid_from TEXT CHECK (valid_from IS NULL OR valid_from GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 valid_to TEXT CHECK (valid_to IS NULL OR valid_to GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 causal_parent TEXT REFERENCES events(event_id),
 supersedes TEXT REFERENCES events(event_id),
 verification_state TEXT NOT NULL DEFAULT 'UNVERIFIED' CHECK (verification_state IN ('UNVERIFIED','VERIFIED','REFUTED')),
 clock_uncertainty_ms INTEGER CHECK (clock_uncertainty_ms IS NULL OR clock_uncertainty_ms >= 0),  -- NULL = unknown, never an invented 0
 CHECK (valid_from IS NULL OR valid_to IS NULL OR valid_to >= valid_from),
 CHECK (causal_parent IS NULL OR causal_parent <> event_id),
 CHECK (supersedes IS NULL OR supersedes <> event_id)
);
-- PROTOTYPE indexes
CREATE INDEX events_by_time ON events(event_time_utc, event_id);
CREATE INDEX events_by_surface ON events(surface_ref, session_ref, recorded_at_utc);
CREATE INDEX events_by_correlation ON events(correlation_id, workflow_epoch);
-- PROPOSED indexes
CREATE INDEX events_by_observed ON events(observed_at, event_id);
CREATE UNIQUE INDEX events_one_successor ON events(supersedes) WHERE supersedes IS NOT NULL;  -- chain, never a fork

-- PROTOTYPE
CREATE TABLE registrations (event_id TEXT PRIMARY KEY REFERENCES events(event_id),
 surface_ref TEXT NOT NULL, session_ref TEXT NOT NULL, surface_t0 TEXT NOT NULL,
 UNIQUE(surface_ref, session_ref));
CREATE TABLE causal_links (child TEXT NOT NULL REFERENCES events(event_id),
 parent TEXT NOT NULL REFERENCES events(event_id), relation TEXT NOT NULL,
 PRIMARY KEY(child, parent, relation));

-- PROPOSED: append-only enforcement. BEFORE INSERT guards exist because INSERT OR REPLACE
-- deletes the old row without firing DELETE triggers.
CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: UPDATE refused on events'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: DELETE refused on events'); END;
CREATE TRIGGER events_no_replace BEFORE INSERT ON events WHEN EXISTS (SELECT 1 FROM events WHERE event_id = NEW.event_id)
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: event_id already exists, replace refused'); END;
CREATE TRIGGER registrations_no_update BEFORE UPDATE ON registrations BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: UPDATE refused on registrations'); END;
CREATE TRIGGER registrations_no_delete BEFORE DELETE ON registrations BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: DELETE refused on registrations'); END;
CREATE TRIGGER registrations_no_replace BEFORE INSERT ON registrations WHEN EXISTS (SELECT 1 FROM registrations WHERE event_id = NEW.event_id OR (surface_ref = NEW.surface_ref AND session_ref = NEW.session_ref))
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: registration exists, replace refused'); END;
CREATE TRIGGER causal_links_no_update BEFORE UPDATE ON causal_links BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: UPDATE refused on causal_links'); END;
CREATE TRIGGER causal_links_no_delete BEFORE DELETE ON causal_links BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: DELETE refused on causal_links'); END;
CREATE TRIGGER causal_links_no_replace BEFORE INSERT ON causal_links WHEN EXISTS (SELECT 1 FROM causal_links WHERE child = NEW.child AND parent = NEW.parent AND relation = NEW.relation)
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: link exists, replace refused'); END;

-- PROPOSED: read views
-- Flags observations whose observed_at lies after recorded_at by more than the skew allowance
-- (owner threshold or the event's own clock_uncertainty_ms, whichever is larger).
CREATE VIEW events_flagged AS
 SELECT e.*, s.skew_ms,
  CASE WHEN s.skew_ms > MAX((SELECT CAST(value AS REAL) FROM metadata WHERE key='max_clock_skew_ms'), COALESCE(e.clock_uncertainty_ms,0))
       THEN 'FUTURE_OBSERVATION' ELSE NULL END AS clock_flag
 FROM events e JOIN (SELECT event_id, (julianday(observed_at) - julianday(recorded_at_utc)) * 86400000.0 AS skew_ms FROM events) s USING(event_id);
CREATE VIEW supersession_chain AS
 WITH RECURSIVE c(root_id, event_id, depth) AS (
  SELECT event_id, event_id, 0 FROM events WHERE supersedes IS NULL
  UNION ALL SELECT c.root_id, e.event_id, c.depth + 1 FROM events e JOIN c ON e.supersedes = c.event_id)
 SELECT root_id, event_id, depth FROM c;
CREATE VIEW events_current AS
 SELECT * FROM events e WHERE NOT EXISTS (SELECT 1 FROM events n WHERE n.supersedes = e.event_id);
