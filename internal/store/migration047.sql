-- Task zero preserves legacy configuration, observations and notification baselines.
CREATE SEQUENCE node_ddns_task_seq;
ALTER TABLE node_ddns_observations DROP CONSTRAINT node_ddns_observations_node_id_fkey, DROP CONSTRAINT node_ddns_observations_pkey;
ALTER TABLE node_ddns ADD COLUMN task_id bigint NOT NULL DEFAULT 0, DROP CONSTRAINT node_ddns_pkey;
ALTER TABLE node_ddns ADD PRIMARY KEY(node_id,task_id);
ALTER TABLE node_ddns_observations ADD COLUMN task_id bigint NOT NULL DEFAULT 0;
ALTER TABLE node_ddns_observations ADD PRIMARY KEY(node_id,task_id),
 ADD FOREIGN KEY(node_id,task_id) REFERENCES node_ddns(node_id,task_id) ON DELETE CASCADE;
ALTER TABLE node_ip_state ADD COLUMN task_id bigint NOT NULL DEFAULT 0, DROP CONSTRAINT node_ip_state_pkey;
ALTER TABLE node_ip_state ADD PRIMARY KEY(node_id,task_id);
INSERT INTO schema_version VALUES(47);
