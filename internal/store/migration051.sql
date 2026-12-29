ALTER TABLE nodes
 ADD COLUMN maintenance_revision bigint NOT NULL DEFAULT 0,
 ADD COLUMN reserved_ports text NOT NULL DEFAULT '',
 ADD COLUMN reserved_ranges int4multirange NOT NULL DEFAULT '{}',
 ADD COLUMN source_ip text NOT NULL DEFAULT '';
ALTER TABLE rules ADD COLUMN admission_revision bigint NOT NULL DEFAULT 0;

-- Existing group rules retain peers. New assignments only see non-maintenance members.
CREATE OR REPLACE VIEW rule_outbound_routes AS
 SELECT r.id AS rule_id,n.id AS egress_node_id,1 AS weight,'active'::text AS role
 FROM rules r JOIN nodes n ON n.id=r.egress_node_id AND n.enabled AND n.tunnel_exit_enabled
 JOIN node_tunnel_links l ON l.ingress_node_id=r.node_id AND l.egress_node_id=n.id
 JOIN user_nodes a ON a.user_id=r.user_id AND a.node_id=n.id
 WHERE n.id<>r.node_id AND (r.protocol='udp' OR n.tunnel_protocol NOT IN ('plain_udp','dtls_udp','random_udp'))
 UNION ALL
 SELECT r.id,n.id,m.weight,m.role
 FROM rules r JOIN user_node_groups ug ON ug.user_id=r.user_id AND ug.group_id=r.egress_group_id
 JOIN node_groups g ON g.id=ug.group_id AND g.enabled
 JOIN node_group_members m ON m.group_id=g.id AND m.role<>'disabled'
 JOIN nodes n ON n.id=m.node_id AND n.enabled AND n.tunnel_exit_enabled AND n.id<>r.node_id
 JOIN node_tunnel_links l ON l.ingress_node_id=r.node_id AND l.egress_node_id=n.id
 JOIN user_nodes a ON a.user_id=r.user_id AND a.node_id=n.id
 WHERE (r.protocol='udp' OR n.tunnel_protocol NOT IN ('plain_udp','dtls_udp','random_udp'))
 AND (n.maintenance_revision=0 OR r.admission_revision<n.maintenance_revision);

CREATE TABLE traffic_daily (
 day date NOT NULL, user_id bigint NOT NULL, rule_id bigint NOT NULL,
 node_id bigint NOT NULL, egress_id bigint NOT NULL, rate bigint NOT NULL,
 traffic numeric(30,0) NOT NULL,
 PRIMARY KEY(day,user_id,rule_id,node_id,egress_id,rate)
) WITH (fillfactor=75, autovacuum_vacuum_scale_factor=0.02);
CREATE INDEX traffic_daily_user_day ON traffic_daily(user_id,day DESC,rule_id);
INSERT INTO schema_version VALUES(51);
