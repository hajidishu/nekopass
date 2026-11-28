SET LOCAL lock_timeout = '2s';

DROP TABLE IF EXISTS usage_events;
ALTER TABLE rule_events RENAME TO rule_events_legacy;

CREATE TABLE rule_traffic_minute (
 bucket_at timestamptz NOT NULL,
 node_id bigint NOT NULL,
 rule_id bigint NOT NULL,
 user_id bigint NOT NULL,
 traffic_bytes bigint NOT NULL CHECK(traffic_bytes>0),
 PRIMARY KEY(bucket_at,node_id,rule_id)
) WITH (fillfactor=85,autovacuum_vacuum_scale_factor=0.02);
CREATE INDEX rule_traffic_minute_rule_time ON rule_traffic_minute(rule_id,bucket_at);
CREATE INDEX rule_traffic_minute_user_time ON rule_traffic_minute(user_id,bucket_at);

CREATE TABLE rule_traffic_retirement (
 id boolean PRIMARY KEY CHECK(id),
 drop_after timestamptz NOT NULL
);
INSERT INTO rule_traffic_retirement VALUES(true,clock_timestamp()+interval '24 hours');

CREATE VIEW rule_traffic_chart AS
 SELECT bucket_at AS observed_at,rule_id,user_id,traffic_bytes FROM rule_traffic_minute
 UNION ALL
 SELECT created_at,rule_id,user_id,traffic_bytes FROM rule_events_legacy;

INSERT INTO schema_version VALUES(42);
