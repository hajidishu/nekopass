package control

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nekopass/nekopass/internal/iprecovery"
	pb "github.com/nekopass/nekopass/internal/protocol"
)

func (s *Server) recoveryAddress(ctx context.Context, node int64, v6 bool, ordinal int) (string, error) {
	var raw, state []byte
	if err := s.Pool.QueryRow(ctx, "SELECT config,v6_status FROM node_ip_recovery WHERE node_id=$1", node).Scan(&raw, &state); err != nil {
		return "", errors.New("自动换 IP 未配置")
	}
	cfg := iprecovery.DefaultConfig()
	if json.Unmarshal(raw, &cfg) != nil || cfg.Normalize() != nil {
		return "", errors.New("自动换 IP 配置无效")
	}
	if v6 {
		var book iprecovery.SlotBook
		if !cfg.IPv6Enabled || json.Unmarshal(state, &book) != nil || !iprecovery.PublicIPv6(book.Slots[ordinal].DNSAddress()) {
			return "", errors.New("等待节点确认托管 IPv6")
		}
		return book.Slots[ordinal].DNSAddress(), nil
	}
	if !cfg.Enabled {
		return "", errors.New("IPv4 自动更换未开启")
	}
	client := iprecovery.NewClient().(*iprecovery.Client)
	defer client.Close()
	inst, err := client.Resolve(ctx, cfg)
	if err != nil {
		return "", err
	}
	return client.IP(ctx, cfg.ForInstance(inst))
}

func (s *Server) runRecoveryDNS(ctx context.Context) {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := s.syncRecoveryDNS(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("follow recovery DNS", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (s *Server) syncRecoveryDNS(ctx context.Context) error {
	type due struct {
		Node, Task, Generation int64
		V6                     bool
		Revision               int64
		Ordinal                int
	}
	rows, err := s.Pool.Query(ctx, `SELECT d.node_id,d.task_id,d.generation,d.config->>'ipv6'='true',r.generation,coalesce(nullif(d.config->>'ordinal','0'),'1')::int
 FROM node_ddns d JOIN node_ip_recovery r USING(node_id)
 LEFT JOIN node_ddns_observations o ON o.node_id=d.node_id AND o.task_id=d.task_id AND o.generation=d.generation
 WHERE d.config->>'enabled'='true' AND d.config->>'ip_source'='recovery'
 AND (o.checked_unix IS NULL OR o.checked_unix+(d.config->>'interval_seconds')::bigint<=extract(epoch FROM now())
 OR (d.config->>'ipv6'='true' AND r.config->>'ipv6_enabled'='true' AND r.v6_status->'slots'->coalesce(nullif(d.config->>'ordinal','0'),'1')->>'current'<>'' AND o.observation->>'observed_ipv6' IS NULL)
 OR (d.config->>'ipv6'='true' AND r.v6_status->'slots'->coalesce(nullif(d.config->>'ordinal','0'),'1')->>'phase'='dns' AND
 (o.observation->>'observed_ipv6' IS DISTINCT FROM r.v6_status->'slots'->coalesce(nullif(d.config->>'ordinal','0'),'1')->>'new_ip' OR (d.status->>'state'='error' AND o.checked_unix+30<=extract(epoch FROM now()))))
 OR (d.config->>'ipv4'='true' AND (r.durable->>'last_changed_unix')::bigint>=o.checked_unix))
 ORDER BY o.checked_unix NULLS FIRST LIMIT 100`)
	if err != nil {
		return err
	}
	tasks, err := pgx.CollectRows(rows, pgx.RowToStructByPos[due])
	if err != nil {
		return err
	}
	type result struct {
		ip  string
		err error
	}
	type addressKey struct {
		node    int64
		ordinal int
		v6      bool
	}
	cache := map[addressKey]result{}
	for _, t := range tasks {
		key := addressKey{t.Node, t.Ordinal, t.V6}
		value, ok := cache[key]
		if !ok {
			value.ip, value.err = s.recoveryAddress(ctx, t.Node, t.V6, t.Ordinal)
			cache[key] = value
		}
		report := &pb.DDNSStatus{TaskId: t.Task, Generation: t.Generation, CheckedUnix: time.Now().Unix()}
		if value.err != nil {
			report.Error = value.err.Error()
		} else if t.V6 {
			report.ObservedIpv6 = value.ip
		} else {
			report.ObservedIpv4 = value.ip
		}
		err = pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
			var current bool
			if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM node_ip_recovery WHERE node_id=$1 AND generation=$2)", t.Node, t.Revision).Scan(&current); err != nil || !current {
				return err
			}
			return queueDDNS(ctx, tx, t.Node, report, true)
		})
		if err != nil {
			return err
		}
	}
	return nil
}
