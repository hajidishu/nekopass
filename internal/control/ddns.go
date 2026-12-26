package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/nekopass/nekopass/internal/ddns"
	pb "github.com/nekopass/nekopass/internal/protocol"
)

func (s *Server) nodeDDNS(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, ok := resourceID(w, r)
	if !ok {
		return
	}
	var name string
	var protocol int
	var online bool
	if err := s.Pool.QueryRow(r.Context(), "SELECT name,protocol_version,COALESCE(last_seen>now()-interval '12 seconds',false) FROM nodes WHERE id=$1", id).Scan(&name, &protocol, &online); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			fail(w, 404, "节点不存在")
		} else {
			s.dbError(w, err)
		}
		return
	}
	rows, err := s.Pool.Query(r.Context(), "SELECT task_id,config,generation,status,status_received_at FROM node_ddns WHERE node_id=$1 ORDER BY task_id", id)
	if err != nil {
		s.dbError(w, err)
		return
	}
	defer rows.Close()
	result := map[string]any{"node_id": id, "node_name": name, "protocol_version": protocol, "online": online, "config": ddns.DefaultConfig(), "generation": 0, "status": map[string]any{}, "status_received_at": nil}
	tasks := []map[string]any{}
	for rows.Next() {
		var task, generation int64
		var data, status []byte
		var received *time.Time
		if err = rows.Scan(&task, &data, &generation, &status, &received); err != nil {
			s.dbError(w, err)
			return
		}
		cfg := ddns.DefaultConfig()
		if json.Unmarshal(data, &cfg) != nil {
			fail(w, 500, "DDNS 配置无法读取")
			return
		}
		row := map[string]any{"config": cfg, "generation": generation, "status": json.RawMessage(status), "status_received_at": received}
		if task == 0 {
			for k, v := range row {
				result[k] = v
			}
		}
		row["task_id"] = task
		tasks = append(tasks, row)
	}
	if rows.Err() != nil {
		s.dbError(w, rows.Err())
		return
	}
	result["tasks"] = tasks
	writeJSON(w, 200, result)
}

func ddnsTaskID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	raw := r.PathValue("task")
	if raw == "" {
		return 0, true
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		fail(w, 400, "任务编号无效")
		return 0, false
	}
	return n, true
}

func (s *Server) deleteDDNS(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	node, ok := resourceID(w, r)
	if !ok {
		return
	}
	task, ok := ddnsTaskID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	tx, err := s.ruleTx(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, "DELETE FROM node_ddns WHERE node_id=$1 AND task_id=$2", node, task)
	if err != nil {
		s.dbError(w, err)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 404, "任务不存在")
		return
	}
	if _, err = tx.Exec(ctx, "DELETE FROM node_ip_state WHERE node_id=$1 AND task_id=$2", node, task); err != nil {
		s.dbError(w, err)
		return
	}
	if err = finishRules(ctx, tx); err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"deleted": true})
}

func (s *Server) saveNodeDDNS(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, ok := resourceID(w, r)
	if !ok {
		return
	}
	task, ok := ddnsTaskID(w, r)
	if !ok {
		return
	}
	// Accept address flags from older clients without applying them.
	in := struct {
		ddns.Config
		UseForIngress bool `json:"use_for_ingress"`
		UseForEgress  bool `json:"use_for_egress"`
	}{Config: ddns.DefaultConfig()}
	if !decode(w, r, &in) {
		return
	}
	cfg := in.Config
	if err := cfg.Normalize(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	if err := cfg.ValidateSelection(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	s.persistDDNS(w, r, id, task, cfg, nil)
}

// A discovery result is valid only for this save and this exact domain.
// Explicit Zone IDs never require Zone Read permissions.
func resolveDDNSZones(ctx context.Context, client *ddns.Client, cfg ddns.Config, peers []ddns.Config) (map[string]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	zones := map[string]string{}
	for _, candidate := range append(peers, cfg) {
		if candidate.ZoneID != "" || zones[candidate.Token] != "" {
			continue
		}
		zone, err := client.Zone(ctx, candidate)
		if err != nil {
			return nil, err
		}
		zones[candidate.Token] = zone
	}
	return zones, nil
}

func (s *Server) persistDDNS(w http.ResponseWriter, r *http.Request, id, task int64, cfg ddns.Config, zones map[string]string) {
	ctx := r.Context()
	tx, err := s.ruleTx(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	var exists int64
	var version int32
	if err = tx.QueryRow(ctx, "SELECT id,protocol_version FROM nodes WHERE id=$1 FOR UPDATE", id).Scan(&exists, &version); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			fail(w, 404, "节点不存在")
		} else {
			s.dbError(w, err)
		}
		return
	}
	if cfg.Enabled && cfg.IPSource == ddns.IPSourceRecovery {
		var active bool
		key := "enabled"
		if cfg.IPv6 {
			key = "ipv6_enabled"
		}
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM node_ip_recovery WHERE node_id=$1 AND config->>$2::text='true' AND ($2::text='enabled' OR config->'ipv6_ordinals' @> jsonb_build_array($3::integer)))`, id, key, cfg.Ordinal).Scan(&active); err != nil {
			s.dbError(w, err)
			return
		}
		if !active {
			fail(w, 409, "对应的地址类型或序号未启用自动换 IP")
			return
		}
	}
	if cfg.Enabled && cfg.IPSource == ddns.IPSourceInterface && version < pb.DDNSInterfaceVersion {
		fail(w, 409, "请先升级节点端，再使用通过网卡获取 IP")
		return
	}
	create := r.Method == "POST"
	if cfg.Enabled && (create || task > 0 || cfg.CustomSource() || cfg.RecordID != "") && version < pb.MultiDDNSVersion {
		fail(w, 409, "请先升级节点端以使用多 IP DDNS")
		return
	}
	if create {
		if err = tx.QueryRow(ctx, "SELECT nextval('node_ddns_task_seq')").Scan(&task); err != nil {
			s.dbError(w, err)
			return
		}
	} else if r.PathValue("task") != "" {
		var found bool
		if err = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM node_ddns WHERE node_id=$1 AND task_id=$2)", id, task).Scan(&found); err != nil {
			s.dbError(w, err)
			return
		}
		if !found {
			fail(w, 404, "任务已删除")
			return
		}
	}
	if cfg.Enabled {
		rows, err := tx.Query(ctx, `SELECT config FROM node_ddns WHERE (node_id,task_id)<>($1,$2)
 AND config->>'enabled'='true' AND config->>'record_name'=$3
 AND (($4 AND config->>'ipv4'='true') OR ($5 AND config->>'ipv6'='true'))
 AND ($6::text='' OR lower(COALESCE(config->>'record_id','')) IN ('',$6))`, id, task, cfg.RecordName, cfg.IPv4, cfg.IPv6, cfg.RecordID)
		if err != nil {
			s.dbError(w, err)
			return
		}
		peers, err := pgx.CollectRows(rows, pgx.RowTo[ddns.Config])
		if err != nil {
			s.dbError(w, err)
			return
		}
		zoneOf := func(c ddns.Config) string {
			if c.ZoneID != "" {
				return c.ZoneID
			}
			return zones[c.Token]
		}
		var unresolved bool
		for _, peer := range peers {
			current, other := zoneOf(cfg), zoneOf(peer)
			if current == "" || other == "" {
				if cfg.ZoneID != "" || peer.ZoneID != "" || cfg.Token != peer.Token {
					unresolved = true
					continue
				}
			} else if !strings.EqualFold(current, other) {
				continue
			}
			fail(w, 409, "同一 Cloudflare Zone 下的同名同类型任务需要分别指定不同的 Record ID")
			return
		}
		if unresolved {
			if zones != nil {
				fail(w, 409, "DDNS 任务已变更，请重新保存")
				return
			}
			// Never hold the global rule lock while contacting Cloudflare.
			if err = tx.Rollback(ctx); err != nil {
				s.dbError(w, err)
				return
			}
			client := ddns.NewClient()
			defer client.Close()
			resolved, err := resolveDDNSZones(ctx, client, cfg, peers)
			if err != nil {
				fail(w, 409, "无法确认同名任务的 Cloudflare Zone，请检查 Zone 读取权限或填写 Zone ID")
				return
			}
			s.persistDDNS(w, r, id, task, cfg, resolved)
			return
		}
	}
	data, _ := json.Marshal(cfg)
	state := "disabled"
	if cfg.Enabled {
		state = "pending"
	}
	var generation int64
	err = tx.QueryRow(ctx, `INSERT INTO node_ddns(node_id,task_id,config,generation,status) VALUES($1,$4,$2,1,jsonb_build_object('state',$3::text))
 ON CONFLICT(node_id,task_id) DO UPDATE SET config=$2,generation=node_ddns.generation+1,status=jsonb_build_object('state',$3::text),status_received_at=NULL RETURNING generation`, id, data, state, task).Scan(&generation)
	if err != nil {
		s.dbError(w, err)
		return
	}
	if cfg.Enabled {
		if _, err = tx.Exec(ctx, `UPDATE nodes SET config_revision=(SELECT value+1 FROM revision WHERE id=1) WHERE id=$1`, id); err != nil {
			s.dbError(w, err)
			return
		}
	}
	if err = finishRules(ctx, tx); err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"generation": generation, "task_id": task})
}

func (s *Server) runNodeDDNS(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, ok := resourceID(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	tx, err := s.ruleTx(ctx)
	if err != nil {
		s.dbError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	task, ok := ddnsTaskID(w, r)
	if !ok {
		return
	}
	var generation int64
	err = tx.QueryRow(ctx, "UPDATE node_ddns SET generation=generation+1,status=jsonb_build_object('state','pending'),status_received_at=NULL WHERE node_id=$1 AND task_id=$2 AND config->>'enabled'='true' RETURNING generation", id, task).Scan(&generation)
	if errors.Is(err, pgx.ErrNoRows) {
		fail(w, 409, "请先保存并启用 DDNS")
		return
	}
	if err != nil {
		s.dbError(w, err)
		return
	}
	if err = finishRules(ctx, tx); err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"generation": generation, "task_id": task})
}

func discoveryConfig(cfg ddns.Config) *pb.DDNSConfig {
	return &pb.DDNSConfig{Enabled: cfg.Enabled, Provider: cfg.Provider, RecordName: cfg.RecordName, Ipv4: cfg.IPv4, Ipv6: cfg.IPv6, IntervalSeconds: int32(cfg.IntervalSeconds), Ttl: int32(cfg.TTL), Ipv4Url: cfg.IPv4URL, Ipv6Url: cfg.IPv6URL, IpSource: cfg.IPSource, IgnorePrivateIps: cfg.IPSource == ddns.IPSourceInterface && cfg.IgnorePrivateIPs && cfg.Selection != "ip", Device: cfg.Device, Selection: cfg.Selection, Match: cfg.Match, Ordinal: int32(cfg.Ordinal), IgnoreTemporary: cfg.IgnoreTemporary}
}

func appendDDNSControl(ctx context.Context, tx pgx.Tx, node int64, out *pb.ControlMessage) error {
	rows, err := tx.Query(ctx, "SELECT d.config,d.generation,n.protocol_version,d.task_id FROM node_ddns d JOIN nodes n ON n.id=d.node_id WHERE d.node_id=$1 ORDER BY d.task_id", node)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var data []byte
		var generation, task int64
		var version int32
		if err = rows.Scan(&data, &generation, &version, &task); err != nil {
			return err
		}
		cfg := ddns.DefaultConfig()
		if json.Unmarshal(data, &cfg) != nil || cfg.Normalize() != nil {
			return errors.New("DDNS 配置无效")
		}
		if cfg.IPSource == ddns.IPSourceRecovery {
			continue
		}
		c := discoveryConfig(cfg)
		c.Generation = generation
		c.TaskId = task
		if task != 0 {
			if version >= pb.MultiDDNSVersion && cfg.Enabled {
				out.Node.DdnsTasks = append(out.Node.DdnsTasks, c)
			}
			continue
		}
		if cfg.IPSource == ddns.IPSourceInterface && version < pb.DDNSInterfaceVersion || cfg.CustomSource() && version < pb.MultiDDNSVersion || cfg.RecordID != "" && version < pb.IncrementalUsageVersion {
			c.Enabled = false
		}
		if version < pb.IncrementalUsageVersion && c.Enabled {
			c.Token = cfg.Token
			c.ZoneId = cfg.ZoneID
		}
		out.Node.Ddns = c
	}
	return rows.Err()
}

func acceptDDNSReport(ctx context.Context, tx pgx.Tx, node int64, r *pb.DDNSStatus) error {
	if r == nil {
		return nil
	}
	if r.Generation < 1 || r.CheckedUnix < 0 || r.UpdatedUnix < 0 || r.UpdatedUnix > r.CheckedUnix {
		return errors.New("DDNS 状态时间无效")
	}
	if r.State != "ok" && r.State != "error" && r.State != "partial" && r.State != "pending" && r.State != "disabled" {
		return errors.New("DDNS 状态无效")
	}
	var generation int64
	var config []byte
	var previous []byte
	err := tx.QueryRow(ctx, "SELECT generation,config,status FROM node_ddns WHERE node_id=$1 AND task_id=$2 FOR UPDATE", node, r.TaskId).Scan(&generation, &config, &previous)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && generation != r.Generation {
		return nil
	}
	if err != nil {
		return err
	}
	var last struct {
		Checked int64 `json:"checked_unix"`
	}
	if json.Unmarshal(previous, &last) == nil && r.CheckedUnix < last.Checked {
		return nil
	}
	cfg := ddns.DefaultConfig()
	if err = json.Unmarshal(config, &cfg); err != nil {
		return err
	}
	if err = validateDDNSAddresses(cfg, r); err != nil {
		return err
	}
	report := map[string]any{"generation": r.Generation, "state": r.State, "ipv4": r.Ipv4, "ipv6": r.Ipv6, "observed_ipv4": r.ObservedIpv4, "observed_ipv6": r.ObservedIpv6, "checked_unix": r.CheckedUnix, "updated_unix": r.UpdatedUnix, "error": truncate(strings.TrimSpace(r.Error), 500)}
	data, _ := json.Marshal(report)
	if _, err = tx.Exec(ctx, "UPDATE node_ddns SET status=$3,status_received_at=now() WHERE node_id=$1 AND generation=$2 AND task_id=$4", node, r.Generation, data, r.TaskId); err != nil {
		return err
	}
	if !cfg.Enabled {
		return nil
	}
	settings, err := readSystemSettings(ctx, tx)
	if err != nil {
		return err
	}
	v4, v6 := r.ObservedIpv4, r.ObservedIpv6
	if v4 == "" {
		v4 = r.Ipv4
	}
	if v6 == "" {
		v6 = r.Ipv6
	}
	state := r.State
	if state == "ok" && (v4 != "" && v4 != r.Ipv4 || v6 != "" && v6 != r.Ipv6) {
		state = "partial"
	}
	return recordTaskIPs(ctx, tx, node, r.TaskId, generation, r.CheckedUnix, v4, v6, state, cfg.RecordName, settings)
}

func validateDDNSAddresses(cfg ddns.Config, r *pb.DDNSStatus) error {
	for _, value := range []struct {
		address string
		v6      bool
	}{{r.Ipv4, false}, {r.Ipv6, true}, {r.ObservedIpv4, false}, {r.ObservedIpv6, true}} {
		if value.address == "" {
			continue
		}
		address, err := netip.ParseAddr(value.address)
		if err != nil || !cfg.AllowsAddress(address, value.v6) {
			return errors.New("DDNS 地址无效")
		}
	}
	return nil
}
