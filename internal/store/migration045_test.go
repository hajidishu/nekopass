package store

import (
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestBillingAnchorMigration(t *testing.T) {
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
	// Shadow the live tables on this connection with the fields used by schema 44.
	if _, err = tx.Exec(ctx, `CREATE TEMP TABLE schema_version(version integer);
 CREATE TEMP TABLE users(id integer, subscription_managed boolean, reset_index integer,
 reset_anchor_at timestamptz, next_reset_at timestamptz, reset_override_at timestamptz,
 renewal_reset_at timestamptz, subscription_expires_at timestamptz, quota_epoch bigint);
 INSERT INTO users VALUES
 (1,true,1,'2026-01-01','2026-02-01','2026-01-10',NULL,'2027-01-01',7),
 (2,true,2,'2026-01-01','2026-03-01',NULL,'2026-02-01',NULL,8),
 (3,true,0,'2026-01-01',NULL,NULL,NULL,NULL,9);`); err != nil {
		t.Fatal(err)
	}
	if _, err = tx.Exec(ctx, migration045); err != nil {
		t.Fatal(err)
	}
	var ok bool
	err = tx.QueryRow(ctx, `SELECT
 (SELECT billing_anchor_at='2026-01-01' AND next_reset_at='2026-01-10' AND subscription_expires_at='2027-01-01' AND quota_epoch=7 FROM users WHERE id=1)
 AND (SELECT billing_anchor_at='2026-01-01' AND next_reset_at='2026-03-01' AND subscription_expires_at IS NULL AND quota_epoch=8 FROM users WHERE id=2)
 AND (SELECT billing_anchor_at IS NULL AND next_reset_at IS NULL AND quota_epoch=9 FROM users WHERE id=3)`).Scan(&ok)
	if err != nil || !ok {
		t.Fatal("billing migration changed existing subscriptions", err)
	}
}
