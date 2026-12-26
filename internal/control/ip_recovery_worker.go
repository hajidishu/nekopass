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

func acceptRecoveryObservation(ctx context.Context, tx pgx.Tx, node int64, report *pb.IPRecoveryStatus) error {
	if report.GetCheckedUnix() <= 0 || report.CheckedUnix > time.Now().Add(time.Minute).Unix() {
		return nil
	}
	if report.State != "healthy" && report.State != "unreachable" && report.State != "error" {
		return nil
	}
	data, err := json.Marshal(&pb.IPRecoveryStatus{
		Generation: report.Generation, CheckedUnix: report.CheckedUnix, State: report.State, Reachable: report.Reachable,
	})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE node_ip_recovery SET observation=$3
 WHERE node_id=$1 AND generation=$2 AND config->>'enabled'='true'
 AND (COALESCE((observation->>'generation')::bigint,0),COALESCE((observation->>'checked_unix')::bigint,0))<($2,$4)`,
		node, report.Generation, data, report.CheckedUnix)
	return err
}

type recoveryWorker struct {
	generation int64
	reset      int64
	cancel     context.CancelFunc
	done       chan struct{}
}

func (s *Server) RunIPRecovery(ctx context.Context) {
	go s.runV6Workers(ctx)
	workers := make(map[int64]recoveryWorker)
	defer func() {
		for _, worker := range workers {
			worker.cancel()
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for ctx.Err() == nil {
		if err := s.syncRecoveryWorkers(ctx, workers); err != nil && ctx.Err() == nil {
			slog.Warn("IP recovery worker configuration", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (s *Server) syncRecoveryWorkers(ctx context.Context, workers map[int64]recoveryWorker) error {
	rows, err := s.Pool.Query(ctx, `SELECT r.node_id,r.config,r.generation,r.reset_sequence
 FROM node_ip_recovery r JOIN incremental_nodes n USING(node_id) WHERE r.config->>'enabled'='true'`)
	if err != nil {
		return err
	}
	desired := make(map[int64]iprecovery.Config)
	for rows.Next() {
		var node int64
		var config []byte
		cfg := iprecovery.DefaultConfig()
		if err = rows.Scan(&node, &config, &cfg.Generation, &cfg.ResetSequence); err != nil {
			rows.Close()
			return err
		}
		if json.Unmarshal(config, &cfg) == nil && cfg.Normalize() == nil {
			desired[node] = cfg
		}
	}
	if err = rows.Err(); err != nil {
		return err
	}
	for node, worker := range workers {
		select {
		case <-worker.done:
			delete(workers, node)
		default:
			cfg, enabled := desired[node]
			if !enabled || cfg.Generation != worker.generation || cfg.ResetSequence != worker.reset {
				worker.cancel()
			}
		}
	}
	for node, cfg := range desired {
		if _, exists := workers[node]; exists {
			continue
		}
		task, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		workers[node] = recoveryWorker{generation: cfg.Generation, reset: cfg.ResetSequence, cancel: cancel, done: done}
		go func() {
			defer close(done)
			defer cancel()
			s.runRecovery(task, node, cfg)
		}()
	}
	return nil
}

type recoveryStore struct {
	ctx  context.Context
	s    *Server
	node int64
}

func (s recoveryStore) LoadRecovery(string) (iprecovery.Durable, error) {
	var data, oldStatus []byte
	var result iprecovery.Durable
	err := s.s.Pool.QueryRow(s.ctx, "SELECT durable,status FROM node_ip_recovery WHERE node_id=$1", s.node).Scan(&data, &oldStatus)
	if err != nil {
		return result, err
	}
	if len(data) != 0 {
		err = json.Unmarshal(data, &result)
		return result, err
	}
	// Preserve the cooldown and avoid initiating a second change while a legacy
	// request might still be running at cutover.
	var previous iprecovery.Status
	if err = json.Unmarshal(oldStatus, &previous); err != nil {
		return result, err
	}
	result.LastAttemptUnix, result.LastChangedUnix = previous.LastAttemptUnix, previous.LastChangedUnix
	result.OldIP, result.NewIP = previous.OldIP, previous.NewIP
	switch previous.State {
	case "changing", "waiting", "uncertain":
		result.Pending = true
		result.LegacyTargetUnknown = true
	}
	return result, nil
}

func (s recoveryStore) SaveRecovery(_ string, value iprecovery.Durable) error {
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	tag, err := s.s.Pool.Exec(s.ctx, `UPDATE node_ip_recovery SET durable=$4 WHERE node_id=$1
 AND generation=$2 AND reset_sequence=$3 AND config->>'enabled'='true'`, s.node, value.Generation, value.ResetSequence, data)
	if err == nil && tag.RowsAffected() == 0 {
		return errors.New("IP recovery settings changed")
	}
	return err
}

func (s *Server) runRecovery(ctx context.Context, node int64, cfg iprecovery.Config) {
	var last int64
	runner := iprecovery.Runner{
		Config: cfg, Store: recoveryStore{ctx: ctx, s: s, node: node}, API: iprecovery.NewClient(),
		Probe: func(ctx context.Context, _ string) (bool, error) {
			var raw []byte
			if err := s.Pool.QueryRow(ctx, "SELECT observation FROM node_ip_recovery WHERE node_id=$1 AND generation=$2",
				node, cfg.Generation).Scan(&raw); err != nil {
				return false, err
			}
			var obs pb.IPRecoveryStatus
			if json.Unmarshal(raw, &obs) != nil || obs.Generation != cfg.Generation || time.Now().Unix()-obs.CheckedUnix > 20 {
				return false, errors.New("no recent node reachability report")
			}
			if obs.CheckedUnix <= last {
				return false, iprecovery.ErrNoNewObservation
			}
			last = obs.CheckedUnix
			if obs.State == "error" {
				return false, errors.New("node ICMP probe unavailable")
			}
			return obs.State == "healthy" && obs.Reachable, nil
		},
		Publish: func(v iprecovery.Status) {
			if err := s.publishRecoveryStatus(ctx, node, &pb.IPRecoveryStatus{
				Generation: v.Generation, State: v.State, Failures: int32(v.Failures), Reachable: v.Reachable,
				CheckedUnix: v.CheckedUnix, LastAttemptUnix: v.LastAttemptUnix, LastChangedUnix: v.LastChangedUnix,
				CooldownUntilUnix: v.CooldownUntilUnix, OldIp: v.OldIP, NewIp: v.NewIP, Error: v.Error,
				InstanceId: v.InstanceID, AccountId: v.AccountID, RegionName: v.RegionName,
			}); err != nil && ctx.Err() == nil {
				slog.Warn("persist IP recovery status", "node", node, "error", err)
			}
		},
	}
	runner.Run(ctx)
}

func (s *Server) publishRecoveryStatus(ctx context.Context, node int64, report *pb.IPRecoveryStatus) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = acceptIPRecoveryReport(ctx, tx, node, report); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
