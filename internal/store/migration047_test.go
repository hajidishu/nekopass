package store

import (
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestDDNSMultiMigration(t *testing.T) {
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
	if _, err = tx.Exec(ctx, `CREATE SCHEMA ddns_upgrade_fixture;
 SET LOCAL search_path=ddns_upgrade_fixture;
 CREATE TABLE schema_version(version integer);
 CREATE TABLE node_ddns(node_id bigint PRIMARY KEY, config jsonb);
 CREATE TABLE node_ddns_observations(node_id bigint PRIMARY KEY REFERENCES node_ddns(node_id) ON DELETE CASCADE,checked_unix bigint);
 CREATE TABLE node_ip_state(node_id bigint PRIMARY KEY,ipv4 text);
 INSERT INTO node_ddns VALUES(5,'{"record_name":"existing.example.com"}');
 INSERT INTO node_ddns_observations VALUES(5,1234);
 INSERT INTO node_ip_state VALUES(5,'192.0.2.5')`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, migration047); err != nil {
		t.Fatal(err)
	}
	var ok bool
	if err = tx.QueryRow(ctx, `SELECT config->>'record_name'='existing.example.com' AND checked_unix=1234 AND ipv4='192.0.2.5'
 FROM node_ddns JOIN node_ip_state USING(node_id,task_id) JOIN node_ddns_observations USING(node_id,task_id) WHERE node_id=5 AND task_id=0`).Scan(&ok); err != nil || !ok {
		t.Fatal("legacy task lost", err)
	}
}
