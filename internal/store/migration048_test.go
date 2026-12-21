package store

import (
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestDDNSFamilyMigration(t *testing.T) {
	dsn := os.Getenv("NEKOPASS_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires a dedicated PostgreSQL test database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || !strings.HasSuffix(cfg.Database, "_test") {
		t.Fatal("requires a dedicated test database")
	}
	ctx := t.Context()
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `CREATE SCHEMA ddns_family_fixture;
 SET LOCAL search_path=ddns_family_fixture;
 CREATE TABLE schema_version(version integer);
 CREATE SEQUENCE node_ddns_task_seq START 15;
 CREATE TABLE node_ddns(node_id bigint,task_id bigint,config jsonb,generation bigint,status jsonb,status_received_at timestamptz,PRIMARY KEY(node_id,task_id));
 CREATE TABLE node_ddns_observations(node_id bigint,task_id bigint);
 CREATE TABLE node_ip_state(node_id bigint,task_id bigint,generation bigint,checked_unix bigint,ipv4 text DEFAULT '',ipv6 text DEFAULT '',ddns_state text);
 INSERT INTO node_ddns VALUES(5,0,'{"record_name":"dual.example.com","ipv4":true,"ipv6":true,"ignore_temporary":true,"enabled":true,"token":"test"}',7,'{"ipv4":"192.0.2.5","ipv6":"2001:db8::5"}',now()),
 (5,3,'{"ip_source":"interface","selection":"ip","ipv4":true,"match":"10.0.0.8"}',2,'{}',NULL);
 INSERT INTO node_ip_state VALUES(5,0,7,1234,'192.0.2.5','2001:db8::5','ok');
 INSERT INTO node_ddns_observations VALUES(5,0);`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, migration048); err != nil {
		t.Fatal(err)
	}
	var ok bool
	if err = tx.QueryRow(ctx, `SELECT
 (SELECT count(*)=3 FROM node_ddns) AND
 (SELECT config->>'ipv6'='false' AND generation=8 AND status->>'ipv4'='192.0.2.5' AND NOT status?'ipv6' FROM node_ddns WHERE task_id=0) AND
 (SELECT config->>'ipv4'='false' AND config->>'ignore_temporary'='true' AND config->>'token'='test' AND status->>'ipv6'='2001:db8::5' AND NOT status?'ipv4' FROM node_ddns WHERE task_id=15) AND
 (SELECT ipv4='' AND ipv6='2001:db8::5' FROM node_ip_state WHERE task_id=15) AND
 (SELECT ipv6='' AND ipv4='192.0.2.5' FROM node_ip_state WHERE task_id=0) AND
 (SELECT config->>'match'='10.0.0.8/32' AND config->>'selection'='cidr' FROM node_ddns WHERE task_id=3) AND
 NOT EXISTS(SELECT FROM node_ddns_observations)`).Scan(&ok); err != nil || !ok {
		t.Fatal("DDNS split lost addresses or configuration", err)
	}
}
