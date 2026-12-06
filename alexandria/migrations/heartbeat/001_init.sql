-- heartbeat.db 001_init: node liveness beats with lease/boot ordering.
-- Provenance: freshness/skew/lease vocabulary follows the design in
--   an earlier internal prototype (temporal/ (sqlite.sql, README.md, projection.json))
--   (max_observation_age, clock-skew threshold, "stale/future records have exclusion reasons").
--   The beats schema itself has no prototype counterpart: it is PROPOSED (architect fields) + PROPOSED.

CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);

-- PROPOSED columns (architect-requested); beat_id and recorded_at are PROPOSED
CREATE TABLE beats (
 beat_id INTEGER PRIMARY KEY AUTOINCREMENT,
 node_id TEXT NOT NULL CHECK (length(node_id) > 0),
 boot_id TEXT NOT NULL CHECK (length(boot_id) > 0),
 observed_at TEXT NOT NULL CHECK (observed_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 recorded_at TEXT NOT NULL CHECK (recorded_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 source_clock TEXT NOT NULL CHECK (length(source_clock) > 0),
 lease_epoch INTEGER NOT NULL CHECK (lease_epoch >= 0),
 capability_state TEXT NOT NULL CHECK (json_valid(capability_state)
   AND json_type(capability_state,'$.present') IN ('true','false')
   AND json_type(capability_state,'$.used') IN ('true','false')
   AND json_type(capability_state,'$.authenticated') IN ('true','false')
   AND json_type(capability_state,'$.healthy') IN ('true','false')
   AND json_type(capability_state,'$.quota') IS NOT NULL),
 freshness_deadline TEXT NOT NULL CHECK (freshness_deadline GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9].[0-9][0-9][0-9]Z'),
 provenance TEXT NOT NULL CHECK (json_valid(provenance)),
 CHECK (freshness_deadline > observed_at)
);
CREATE INDEX beats_by_node ON beats(node_id, beat_id);

-- PROPOSED: ordering state, maintained only by the triggers below
CREATE TABLE boots (node_id TEXT NOT NULL, boot_id TEXT NOT NULL, boot_seq INTEGER NOT NULL, first_seen_at TEXT NOT NULL, PRIMARY KEY(node_id, boot_id));
CREATE TABLE nodes (node_id TEXT PRIMARY KEY, latest_boot_id TEXT NOT NULL, latest_lease_epoch INTEGER NOT NULL, last_beat_id INTEGER NOT NULL);

-- PROPOSED: reject a lower lease_epoch than the latest for that node
CREATE TRIGGER beats_reject_stale_epoch BEFORE INSERT ON beats
 WHEN EXISTS (SELECT 1 FROM nodes n WHERE n.node_id = NEW.node_id AND NEW.lease_epoch < n.latest_lease_epoch)
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_STALE_LEASE_EPOCH: lease_epoch lower than latest for node'); END;
-- PROPOSED: reject a known boot_id that is older than the node's latest boot
CREATE TRIGGER beats_reject_old_boot BEFORE INSERT ON beats
 WHEN EXISTS (SELECT 1 FROM boots b JOIN nodes n ON n.node_id = b.node_id
              WHERE b.node_id = NEW.node_id AND b.boot_id = NEW.boot_id
                AND b.boot_seq < (SELECT boot_seq FROM boots WHERE node_id = n.node_id AND boot_id = n.latest_boot_id))
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_OLD_BOOT_ID: boot_id older than the latest boot of node'); END;
CREATE TRIGGER beats_no_replace BEFORE INSERT ON beats WHEN NEW.beat_id IS NOT NULL AND EXISTS (SELECT 1 FROM beats WHERE beat_id = NEW.beat_id)
 BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: replace refused'); END;
CREATE TRIGGER beats_track AFTER INSERT ON beats BEGIN
 INSERT OR IGNORE INTO boots(node_id, boot_id, boot_seq, first_seen_at)
  VALUES (NEW.node_id, NEW.boot_id, (SELECT COALESCE(MAX(boot_seq),0) + 1 FROM boots WHERE node_id = NEW.node_id), NEW.recorded_at);
 INSERT INTO nodes(node_id, latest_boot_id, latest_lease_epoch, last_beat_id) VALUES (NEW.node_id, NEW.boot_id, NEW.lease_epoch, NEW.beat_id)
  ON CONFLICT(node_id) DO UPDATE SET
   latest_boot_id = (SELECT boot_id FROM boots WHERE node_id = NEW.node_id ORDER BY boot_seq DESC LIMIT 1),
   latest_lease_epoch = MAX(latest_lease_epoch, NEW.lease_epoch),
   last_beat_id = NEW.beat_id;
END;
CREATE TRIGGER beats_no_update BEFORE UPDATE ON beats BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: UPDATE refused on beats'); END;
CREATE TRIGGER beats_no_delete BEFORE DELETE ON beats BEGIN SELECT RAISE(ABORT,'ALEXANDRIA_APPEND_ONLY: DELETE refused on beats'); END;

-- PROPOSED: latest beat per node, and liveness against the real clock.
CREATE VIEW latest_beats AS SELECT b.* FROM beats b JOIN nodes n ON n.last_beat_id = b.beat_id;
CREATE VIEW liveness AS
 SELECT node_id, boot_id, lease_epoch, observed_at, freshness_deadline, capability_state,
  CASE WHEN strftime('%Y-%m-%dT%H:%M:%fZ','now') > freshness_deadline THEN 'STALE' ELSE 'PASS' END AS status
 FROM latest_beats;
