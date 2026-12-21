-- A boot identifies a single running kernel, scoped to its logical node.
-- The generated key is safe for links and never contains the kernel UUID.
ALTER TABLE node_probe_counters
 DROP CONSTRAINT node_probe_counters_pkey,
 ADD PRIMARY KEY(node_id,boot_id),
 ADD COLUMN machine_id bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
 ADD COLUMN metrics jsonb,
 ADD COLUMN updated_at timestamptz,
 ADD COLUMN last_seen timestamptz,
 ADD COLUMN active_connections bigint;
UPDATE node_probe_counters c SET metrics=n.probe,updated_at=n.probe_received_at,
 last_seen=n.last_seen,active_connections=n.active_connections FROM nodes n WHERE n.id=c.node_id;
CREATE INDEX node_probe_live ON node_probe_counters(node_id,last_seen);

-- Pre-upgrade resource samples cannot reliably be assigned to one machine.
-- Keep them in the legacy bucket until the normal ten-minute cleanup.
ALTER TABLE node_probe_history DROP CONSTRAINT node_probe_history_pkey,
 ADD COLUMN machine_id bigint NOT NULL DEFAULT 0,
 ADD PRIMARY KEY(node_id,machine_id,reported_at);

-- Simultaneous samples need separate observation durations.
ALTER TABLE node_probe_traffic_hourly DROP CONSTRAINT node_probe_traffic_hourly_pkey,
 ADD COLUMN machine_id bigint NOT NULL DEFAULT 0,
 ADD PRIMARY KEY(node_id,bucket_at,machine_id);
UPDATE node_probe_traffic_hourly h SET machine_id=c.machine_id
 FROM node_probe_counters c WHERE c.node_id=h.node_id;

INSERT INTO schema_version VALUES(46);
