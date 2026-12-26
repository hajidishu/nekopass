package control

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nekopass/nekopass/internal/ddns"
	pb "github.com/nekopass/nekopass/internal/protocol"
)

func acceptDDNSObservation(ctx context.Context, tx pgx.Tx, node int64, report *pb.DDNSStatus) error {
	return queueDDNS(ctx, tx, node, report, false)
}
func queueDDNS(ctx context.Context, tx pgx.Tx, node int64, report *pb.DDNSStatus, follow bool) error {
	if report.GetCheckedUnix() <= 0 || report.CheckedUnix > time.Now().Add(time.Minute).Unix() {
		return nil
	}
	var raw []byte
	err := tx.QueryRow(ctx, "SELECT config FROM node_ddns WHERE node_id=$1 AND generation=$2 AND task_id=$3", node, report.Generation, report.TaskId).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var cfg ddns.Config
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	if (cfg.IPSource == ddns.IPSourceRecovery) != follow || !cfg.Enabled || validateDDNSAddresses(cfg, report) != nil {
		return nil
	}
	observation := &pb.DDNSStatus{
		TaskId: report.TaskId, Generation: report.Generation, CheckedUnix: report.CheckedUnix,
		ObservedIpv4: report.ObservedIpv4, ObservedIpv6: report.ObservedIpv6,
		Error: truncate(report.Error, 500),
	}
	data, err := json.Marshal(observation)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO node_ddns_observations(node_id,generation,checked_unix,observation,task_id)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(node_id,task_id) DO UPDATE SET generation=excluded.generation,checked_unix=excluded.checked_unix,
 observation=excluded.observation,next_attempt_at=now()
 WHERE (node_ddns_observations.generation,node_ddns_observations.checked_unix)<(excluded.generation,excluded.checked_unix)`,
		node, observation.Generation, observation.CheckedUnix, data, report.TaskId)
	return err
}

func (s *Server) RunDDNS(ctx context.Context) {
	go s.runRecoveryDNS(ctx)
	for range 4 {
		go s.runDDNSWorker(ctx)
	}
}

func (s *Server) runDDNSWorker(ctx context.Context) {
	client := ddns.NewClient()
	defer client.Close()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		if err := s.reconcileDDNS(ctx, client); err != nil && !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
			slog.Warn("DDNS observation", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) reconcileDDNS(parent context.Context, client *ddns.Client) error {
	ctx, cancel := context.WithTimeout(parent, 45*time.Second)
	defer cancel()
	var node int64
	var claimedUntil time.Time
	var config, observation, previous []byte
	err := s.Pool.QueryRow(ctx, `WITH next AS (
 SELECT o.node_id,o.task_id FROM node_ddns_observations o JOIN node_ddns d USING(node_id,task_id)
 WHERE o.generation=d.generation AND o.next_attempt_at<=now() AND o.working_until<=now() AND d.config->>'enabled'='true'
 ORDER BY o.next_attempt_at,o.node_id LIMIT 1 FOR UPDATE OF o SKIP LOCKED
 ) UPDATE node_ddns_observations o SET working_until=now()+interval '2 minutes'
 FROM next,node_ddns d WHERE o.node_id=next.node_id AND o.task_id=next.task_id AND d.task_id=o.task_id AND d.node_id=o.node_id
 RETURNING o.node_id,d.config,o.observation,d.status,o.working_until`).Scan(&node, &config, &observation, &previous, &claimedUntil)
	if err != nil {
		return err
	}
	var cfg ddns.Config
	var report, last pb.DDNSStatus
	if err = json.Unmarshal(config, &cfg); err != nil {
		return err
	}
	if err = json.Unmarshal(observation, &report); err != nil {
		return err
	}
	_ = json.Unmarshal(previous, &last)
	report.Ipv4, report.Ipv6, report.UpdatedUnix = last.Ipv4, last.Ipv6, min(last.UpdatedUnix, report.CheckedUnix)
	zone := cfg.ZoneID
	successes := 0
	var failures []string
	if report.Error != "" {
		failures = append(failures, report.Error)
	}
	for _, family := range []struct {
		enabled       bool
		address, kind string
		applied       *string
	}{{cfg.IPv4, report.ObservedIpv4, "A", &report.Ipv4}, {cfg.IPv6, report.ObservedIpv6, "AAAA", &report.Ipv6}} {
		if !family.enabled || family.address == "" {
			continue
		}
		var syncErr error
		if zone == "" {
			zone, syncErr = client.Zone(ctx, cfg)
		}
		if syncErr == nil {
			var changed bool
			changed, syncErr = client.Sync(ctx, cfg, zone, family.kind, family.address)
			if changed && syncErr == nil {
				report.UpdatedUnix = report.CheckedUnix
			}
		}
		if syncErr != nil {
			failures = append(failures, family.kind+"："+syncErr.Error())
			continue
		}
		*family.applied = family.address
		successes++
	}
	report.State = "ok"
	if successes == 0 {
		report.State = "error"
	} else if len(failures) != 0 {
		report.State = "partial"
	}
	report.Error = strings.Join(failures, "；")
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = acceptDDNSReport(ctx, tx, node, &report); err != nil {
		return err
	}
	// A newer observation can arrive during the Cloudflare request.
	if _, err = tx.Exec(ctx, `UPDATE node_ddns_observations SET working_until='-infinity',
 next_attempt_at=CASE WHEN generation=$2 AND checked_unix=$3 THEN 'infinity'::timestamptz ELSE next_attempt_at END
 WHERE node_id=$1 AND working_until=$4 AND task_id=$5`, node, report.Generation, report.CheckedUnix, claimedUntil, report.TaskId); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
