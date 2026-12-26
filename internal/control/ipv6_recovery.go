package control

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nekopass/nekopass/internal/iprecovery"
	pb "github.com/nekopass/nekopass/internal/protocol"
)

func acceptV6Observations(ctx context.Context, tx pgx.Tx, node int64, configs []*pb.IPRecoveryConfig, reports []*pb.IPRecoveryStatus) error {
	expected := map[int32]*pb.IPRecoveryConfig{}
	for _, cfg := range configs {
		expected[cfg.Ordinal] = cfg
	}
	samples := map[int32]iprecovery.Sample6{}
	for _, r := range reports {
		cfg := expected[r.GetOrdinal()]
		if cfg == nil || r.Generation != cfg.Generation || r.OldIp != cfg.SourceIp || r.CheckedUnix <= 0 || r.CheckedUnix > time.Now().Unix()+5 {
			continue
		}
		o := iprecovery.Sample6{Checked: r.CheckedUnix, Source: r.OldIp, Reachable: r.Reachable}
		switch r.State {
		case "error":
			o.Error = truncate(r.Error, 140)
			if o.Error == "" {
				o.Error = "IPv6 检测不可用"
			}
		case "healthy", "unreachable":
			if r.Reachable != (r.State == "healthy") {
				continue
			}
		default:
			continue
		}
		samples[r.Ordinal] = o
	}
	if len(samples) == 0 {
		return nil
	}
	data, _ := json.Marshal(samples)
	_, err := tx.Exec(ctx, `UPDATE node_ip_recovery SET v6_observation=v6_observation || $3::jsonb
 WHERE node_id=$1 AND generation=$2 AND config->>'ipv6_enabled'='true' AND NOT v6_observation @> $3::jsonb`, node, configs[0].Generation, data)
	return err
}

func (s *Server) dueV6(ctx context.Context) ([]int64, error) {
	rows, err := s.Pool.Query(ctx, `SELECT node_id FROM node_ip_recovery JOIN nodes ON nodes.id=node_id WHERE config->>'ipv6_enabled'='true'
 AND protocol_version>=$1 AND last_seen>now()-interval '20 seconds'
 AND (COALESCE((v6_status->>'refresh_at')::bigint,0)<=extract(epoch from now())
 OR EXISTS(SELECT 1 FROM jsonb_each(v6_observation) x WHERE (x.value->>'checked')::bigint>
 COALESCE((v6_status->'slots'->x.key->>'checked_unix')::bigint,0) AND (x.value->>'checked')::bigint>=extract(epoch from now())-20))`, pb.IPv6SlotsVersion)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

func (s *Server) runV6Workers(ctx context.Context) {
	var active sync.Map
	client := iprecovery.NewClient().(*iprecovery.Client)
	defer client.Close()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		ids, err := s.dueV6(ctx)
		if err == nil {
			for _, id := range ids {
				if _, busy := active.LoadOrStore(id, true); busy {
					continue
				}
				go func() {
					defer active.Delete(id)
					if e := s.processV6(ctx, id, client); e != nil && !errors.Is(e, pgx.ErrNoRows) && ctx.Err() == nil {
						slog.Warn("IPv6 recovery", "node", id, "error", e)
					}
				}()
			}
		}
		if err != nil && ctx.Err() == nil {
			slog.Warn("IPv6 recovery poll", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) processV6(ctx context.Context, node int64, cloud iprecovery.IPv6API) error {
	var config, raw, sample []byte
	cfg := iprecovery.DefaultConfig()
	err := s.Pool.QueryRow(ctx, `SELECT config,generation,v6_status,v6_observation FROM node_ip_recovery WHERE node_id=$1 AND config->>'ipv6_enabled'='true'`, node).Scan(&config, &cfg.Generation, &raw, &sample)
	if err != nil {
		return err
	}
	var book iprecovery.SlotBook
	var samples map[int]iprecovery.Sample6
	if json.Unmarshal(config, &cfg) != nil || cfg.Normalize() != nil || json.Unmarshal(raw, &book) != nil || json.Unmarshal(sample, &samples) != nil || book.Slots == nil {
		return errors.New("IPv6 换址状态无效")
	}
	now := time.Now()
	if now.Unix() >= book.RefreshAt && !book.Busy(0) {
		inst, lookupErr := cloud.Resolve(ctx, cfg)
		if lookupErr == nil {
			var ips []string
			ips, lookupErr = cloud.Addresses(ctx, cfg.ForInstance(inst))
			if lookupErr == nil {
				lookupErr = book.Bind(inst, ips, cfg, now.Unix())
			}
		}
		book.RefreshAt = now.Unix() + 60
		if lookupErr != nil {
			for n, v := range book.Slots {
				if v.Current == "" {
					v.State = "error"
					v.Error = lookupErr.Error()
					book.Slots[n] = v
				}
			}
		}
		encoded, _ := json.Marshal(book)
		result, e := s.Pool.Exec(ctx, "UPDATE node_ip_recovery SET v6_status=$3 WHERE node_id=$1 AND generation=$2 AND v6_status=$4", node, cfg.Generation, encoded, raw)
		if e != nil || result.RowsAffected() != 1 {
			return e
		}
		raw = encoded
	}
	for _, ordinal := range cfg.IPv6Ordinals {
		state := book.Slots[ordinal]
		obs := samples[ordinal]
		cfg.IPv6Source = state.Current
		if state.Current == "" || obs.Source != state.Source(cfg) {
			continue
		}
		key := strconv.Itoa(ordinal)
		runner := iprecovery.IPv6Runner{Config: cfg, API: cloud, DeferChange: book.Busy(ordinal)}
		runner.DNSReady = func(ctx context.Context, ip string) (bool, error) {
			var ready bool
			err := s.Pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM node_ddns WHERE node_id=$1
 AND config->>'enabled'='true' AND config->>'ipv6'='true' AND config->>'ip_source'='recovery' AND COALESCE(NULLIF(config->>'ordinal','0'),'1')=$3
 AND (status->>'state' IS DISTINCT FROM 'ok' OR status->>'ipv6' IS DISTINCT FROM $2))`, node, ip, key).Scan(&ready)
			return ready, err
		}
		runner.Save = func(next iprecovery.IPv6State) error {
			if next.LastChangedUnix > state.LastChangedUnix {
				if ordinal <= len(book.Addresses) {
					book.Addresses[ordinal-1] = next.Current
				}
				book.Changed = next.LastChangedUnix
			}
			if next.Phase == "uncertain" && next.Current != "" && ordinal <= len(book.Addresses) {
				book.Addresses[ordinal-1] = next.Current
			}
			if state.Phase != "" && next.Phase == "" && next.Current == "" {
				book.RefreshAt = 0
			}
			book.Slots[ordinal] = next
			data, _ := json.Marshal(book)
			tx, err := s.Pool.Begin(ctx)
			if err != nil {
				return err
			}
			defer tx.Rollback(ctx)
			tag, err := tx.Exec(ctx, `UPDATE node_ip_recovery SET v6_status=$3 WHERE node_id=$1 AND generation=$2 AND v6_status=$4 AND config->>'ipv6_enabled'='true'`, node, cfg.Generation, data, raw)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return errors.New("IPv6 任务已变更")
			}
			if next.LastChangedUnix > state.LastChangedUnix {
				var linked bool
				if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM node_ddns WHERE node_id=$1 AND config->>'enabled'='true' AND config->>'ipv6'='true' AND config->>'ip_source'='recovery' AND COALESCE(NULLIF(config->>'ordinal','0'),'1')=$2)`, node, key).Scan(&linked); err != nil {
					return err
				}
				if !linked {
					settings, err := readSystemSettings(ctx, tx)
					if err != nil {
						return err
					}
					if _, err = tx.Exec(ctx, `INSERT INTO node_ip_state(node_id,task_id,ipv6) VALUES($1,$3,$2)
 ON CONFLICT(node_id,task_id) DO UPDATE SET ipv6=$2,checked_unix=0`, node, next.OldIP, -int64(ordinal)); err != nil {
						return err
					}
					if err = recordTaskIPs(ctx, tx, node, -int64(ordinal), cfg.Generation, next.LastChangedUnix, "", next.NewIP, "off", "", settings); err != nil {
						return err
					}
				}
			}
			if err = tx.Commit(ctx); err != nil {
				return err
			}
			raw = data
			state = next
			return nil
		}
		if err := runner.Step(ctx, state, obs, time.Now()); err != nil {
			return err
		}
	}
	return nil
}
