package store

import (
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestIPv6SlotsMigration(t *testing.T) {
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
	if _, err = tx.Exec(ctx, `CREATE TEMP TABLE schema_version(version int);
 CREATE TEMP TABLE node_ip_recovery(config jsonb,v6_status jsonb,v6_observation jsonb);
 CREATE TEMP TABLE node_ddns(config jsonb);
 INSERT INTO node_ip_recovery VALUES('{"ipv6_source":"2001:db8::1"}','{"phase":"verify","current":"2001:db8::2","new_ip":"2001:db8::3"}','{"checked":12}');
 INSERT INTO node_ddns VALUES('{"ipv6":true,"ip_source":"recovery","ordinal":0}')`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, migration050); err != nil {
		t.Fatal(err)
	}
	var ok bool
	if err = tx.QueryRow(ctx, `SELECT config->'ipv6_ordinals'='[1]'::jsonb AND v6_status#>>'{slots,1,current}'='2001:db8::2'
 AND v6_status#>>'{slots,1,phase}'='verify' AND v6_observation='{}'::jsonb
 AND (SELECT config->>'ordinal'='1' FROM node_ddns) FROM node_ip_recovery`).Scan(&ok); err != nil || !ok {
		t.Fatal("pending IPv6 address lost", err)
	}
}
