CREATE TABLE incremental_nodes (
 node_id bigint PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE
);
CREATE TABLE traffic_reports (
 node_id bigint NOT NULL,
 report_id uuid NOT NULL,
 PRIMARY KEY(node_id,report_id)
);
CREATE TABLE billing_routes (
 id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 node_id bigint NOT NULL,
 rule_id bigint NOT NULL,
 user_id bigint NOT NULL,
 egress_id bigint NOT NULL,
 rate bigint NOT NULL CHECK(rate BETWEEN 0 AND 20000000),
 UNIQUE(node_id,rule_id,egress_id,rate)
);
CREATE TABLE usage_periods (
 user_id bigint NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 epoch bigint NOT NULL,
 started_unix bigint NOT NULL,
 PRIMARY KEY(user_id,epoch)
);
CREATE INDEX usage_periods_lookup ON usage_periods(user_id,started_unix DESC,epoch DESC);
INSERT INTO usage_periods(user_id,epoch,started_unix) SELECT id,quota_epoch,0 FROM users;
CREATE FUNCTION record_usage_period() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF TG_OP='UPDATE' AND NEW.quota_epoch>OLD.quota_epoch AND NEW.reset_anchor_at=OLD.reset_anchor_at
 AND NEW.reset_index>OLD.reset_index THEN
  INSERT INTO usage_periods
  SELECT NEW.id,period,
   floor(extract(epoch FROM ((OLD.reset_anchor_at AT TIME ZONE INTERVAL '+08:00')+
    make_interval(months=>(OLD.reset_index+period-OLD.quota_epoch-1)::int)) AT TIME ZONE INTERVAL '+08:00'))::bigint
  FROM generate_series(OLD.quota_epoch+1,NEW.quota_epoch) AS period;
 ELSIF TG_OP='INSERT' OR NEW.quota_epoch<>OLD.quota_epoch THEN
  INSERT INTO usage_periods VALUES(NEW.id,NEW.quota_epoch,floor(extract(epoch FROM clock_timestamp()))::bigint);
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER record_usage_period AFTER INSERT OR UPDATE OF quota_epoch ON users
 FOR EACH ROW EXECUTE FUNCTION record_usage_period();
CREATE TABLE incremental_usage (
 node_id bigint NOT NULL,
 user_id bigint NOT NULL REFERENCES users(id),
 epoch bigint NOT NULL,
 traffic bigint NOT NULL CHECK(traffic>=0),
 weighted_bytes numeric NOT NULL CHECK(weighted_bytes>=0),
 PRIMARY KEY(node_id,user_id,epoch)
);
CREATE INDEX incremental_usage_user_epoch ON incremental_usage(user_id,epoch);
CREATE OR REPLACE VIEW current_grants AS
 SELECT g.* FROM grants g JOIN users u ON u.id=g.user_id AND u.quota_epoch=g.quota_epoch
 UNION ALL SELECT g.* FROM deleted_node_grants g JOIN users u ON u.id=g.user_id AND u.quota_epoch=g.quota_epoch
 UNION ALL
 SELECT g.node_id,g.user_id,0::bigint AS issued,0::bigint AS spent,0::bigint AS released,g.traffic,
        ceil(g.weighted_bytes/10000)::bigint AS unlimited_spent,false AS unlimited_open,g.epoch AS quota_epoch,
        ceil(g.weighted_bytes/10000)::bigint AS charged_bytes
 FROM incremental_usage g JOIN users u ON u.id=g.user_id AND u.quota_epoch=g.epoch;

CREATE TABLE tunnel_handshake_claims (
 node_id bigint NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
 digest bytea NOT NULL CHECK(octet_length(digest)=32),
 expires_unix bigint NOT NULL,
 PRIMARY KEY(node_id,digest)
);
CREATE INDEX tunnel_handshake_claims_expiry ON tunnel_handshake_claims(expires_unix);

CREATE TABLE node_ddns_observations (
 node_id bigint PRIMARY KEY REFERENCES node_ddns(node_id) ON DELETE CASCADE,
 generation bigint NOT NULL,
 checked_unix bigint NOT NULL,
 observation jsonb NOT NULL,
 next_attempt_at timestamptz NOT NULL DEFAULT now(),
 working_until timestamptz NOT NULL DEFAULT '-infinity'
);
CREATE INDEX node_ddns_observations_due ON node_ddns_observations(next_attempt_at);
ALTER TABLE node_ip_recovery ADD COLUMN observation jsonb NOT NULL DEFAULT '{}';
ALTER TABLE node_ip_recovery ADD COLUMN durable jsonb;
INSERT INTO schema_version VALUES(43);
