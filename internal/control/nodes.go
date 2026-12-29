package control

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/nekopass/nekopass/internal/billing"
	"github.com/nekopass/nekopass/internal/store"
	"github.com/nekopass/nekopass/internal/tunnel"
	"net"
	"net/http"
	"path"
	"regexp"
	"strings"
)

type NodeInput struct {
	NodeBandwidth
	NodeAdmission
	Mux                    *tunnel.MuxConfig   `json:"mux,omitempty"`
	DenyUDPIngressCreation *bool               `json:"deny_udp_ingress_creation,omitempty"`
	TLSInboundOnly         *bool               `json:"tls_inbound_only,omitempty"`
	IngressMultiplier      *billing.Rate       `json:"ingress_multiplier,omitempty"`
	EgressMultiplier       *billing.Rate       `json:"egress_multiplier,omitempty"`
	UDPIdleTimeoutSeconds  int                 `json:"udp_idle_timeout_seconds"`
	TLS                    *TunnelTLSConfig    `json:"tls"`
	Random                 *TunnelRandomConfig `json:"random"`
	Token                  string              `json:"token"`
	Name                   string              `json:"name"`
	PublicAddress          string              `json:"public_address"`
	Notes                  string              `json:"notes"`
	Enabled                bool                `json:"enabled"`
	GroupIDs               []int64             `json:"group_ids"`
	ListenHost             string              `json:"listen_host"`
	PortMin                int                 `json:"port_min"`
	PortMax                int                 `json:"port_max"`
	MaxConnections         int64               `json:"max_connections"`
	DialTimeoutSeconds     int                 `json:"dial_timeout_seconds"`
	IdleTimeoutSeconds     int                 `json:"idle_timeout_seconds"`
	ProbeIntervalSeconds   int                 `json:"probe_interval_seconds"`
	DiskPath               string              `json:"disk_path"`
	NetworkInterfaces      []string            `json:"network_interfaces"`
	AllowDirect            bool                `json:"allow_direct"`
	IngressEnabled         bool                `json:"ingress_enabled"`
	TunnelExitEnabled      bool                `json:"tunnel_exit_enabled"`
	TunnelTransport        string              `json:"tunnel_transport"`
	TunnelSecurity         string              `json:"tunnel_security"`
	TunnelProtocol         string              `json:"tunnel_protocol"`
	TunnelListenHost       string              `json:"tunnel_listen_host"`
	TunnelListenPort       int                 `json:"tunnel_listen_port"`
	TunnelPublicHost       string              `json:"tunnel_public_host"`
	AllowedIngressIDs      []int64             `json:"allowed_ingress_ids"`
}

var nodeTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}$`)

func validNodeToken(v string) bool { return nodeTokenPattern.MatchString(v) }

func (s *Server) nodes(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	rows, e := s.Pool.Query(r.Context(), `SELECT to_char(n.ingress_rate::numeric/10000,'FM9990.0000') AS ingress_multiplier,to_char(n.egress_rate::numeric/10000,'FM9990.0000') AS egress_multiplier,n.bandwidth_up_mbps,n.bandwidth_down_mbps,n.brutal_enabled,n.client_tcp_brutal_enabled,n.id,n.name,n.agent_version,n.update_supported,(SELECT jsonb_build_object('generation',u.generation,'version',u.version,'state',CASE WHEN u.state IN ('queued','running') AND u.requested_at<now()-interval '15 minutes' THEN 'unconfirmed' ELSE u.state END,'error',CASE WHEN u.state IN ('queued','running') AND u.requested_at<now()-interval '15 minutes' THEN '超过 15 分钟未收到更新结果，请检查节点连接及更新日志' ELSE u.error END,'requested_at',u.requested_at,'updated_at',u.updated_at) FROM node_updates u WHERE u.node_id=n.id) AS update_status,n.token,(n.instance_id<>'') AS bound,n.public_address,n.notes,n.enabled,n.listen_host,n.port_min,n.port_max,n.max_connections,n.dial_timeout_seconds,n.idle_timeout_seconds,n.udp_idle_timeout_seconds,n.probe_interval_seconds,n.disk_path,n.network_interfaces,n.maintenance_revision<>0 AS maintenance,n.reserved_ports,n.source_ip,n.ingress_enabled,n.deny_udp_ingress_creation,n.tls_inbound_only,n.allow_direct,n.tunnel_exit_enabled,n.tunnel_protocol,CASE WHEN n.tunnel_protocol IN ('plain_h2','tls_h2','random_h2') THEN 'h2' WHEN n.tunnel_protocol='tls_h3' THEN 'h3' WHEN n.tunnel_protocol IN ('plain_udp','dtls_udp','random_udp') THEN 'raw_udp' ELSE 'raw_tcp' END AS tunnel_transport,CASE WHEN n.tunnel_protocol IN ('tls_tcp','tls_h2','dtls_udp','tls_h3') THEN 'tls' WHEN n.tunnel_protocol IN ('random_tcp','random_h2','random_udp') THEN 'random' ELSE 'none' END AS tunnel_security,n.mux_config AS mux,n.random_config AS random,n.tls_config AS tls,n.tls_status,n.tls_error,n.tls_not_after,n.protocol_version,n.tunnel_listen_host,n.tunnel_listen_port,n.tunnel_public_host,n.last_seen,n.applied_revision,n.config_revision,n.sync_error,CASE WHEN n.last_seen>now()-interval '12 seconds' THEN COALESCE(live.active,n.active_connections) ELSE 0 END AS active_connections,live.metrics AS probe,live.updated_at AS probe_received_at,live.machine_count,COALESCE(n.last_seen>now()-interval '12 seconds',false) AS online,COALESCE((SELECT array_agg(group_id ORDER BY group_id) FROM node_group_members WHERE node_id=n.id),'{}') AS group_ids,COALESCE((SELECT array_agg(ingress_node_id ORDER BY ingress_node_id) FROM node_tunnel_links WHERE egress_node_id=n.id),'{}') AS allowed_ingress_ids,(SELECT count(*) FROM rules WHERE node_id=n.id) AS rule_count FROM nodes n `+liveProbeJoin+` ORDER BY n.id`)
	s.sendRows(w, rows, e)
}
func (s *Server) saveNode(w http.ResponseWriter, r *http.Request) { s.saveNodePart(w, r, "full") }
func (s *Server) saveNodePart(w http.ResponseWriter, r *http.Request, part string) {
	if !admin(w, r) {
		return
	}
	v := NodeInput{Enabled: true, ListenHost: "0.0.0.0", PortMin: 1024, PortMax: 65535, MaxConnections: 10000, DialTimeoutSeconds: 8, IdleTimeoutSeconds: 300, ProbeIntervalSeconds: 5, DiskPath: "/", NetworkInterfaces: []string{}, IngressEnabled: true, AllowDirect: true, TunnelProtocol: "plain_tcp", TunnelListenHost: "0.0.0.0"}
	var partial any
	switch part {
	case "basic":
		partial = &NodeBasicInput{}
	case "protocols":
		partial = &NodeProtocolsInput{}
	}
	if partial == nil {
		if !decode(w, r, &v) {
			return
		}
	} else if !decode(w, r, partial) {
		return
	}
	ctx := r.Context()
	tx, e := s.ruleTx(ctx)
	if e != nil {
		s.dbError(w, e)
		return
	}
	defer tx.Rollback(ctx)
	if e = revokeOverlappingAPIKey(ctx, tx); e != nil {
		s.dbError(w, e)
		return
	}
	id, validID := resourceID(w, r)
	if !validID {
		return
	}
	var retainedHash string
	if partial != nil {
		if id == 0 {
			fail(w, 404, "节点不存在")
			return
		}
		v, retainedHash, e = loadNodeInput(ctx, tx, id)
		if errors.Is(e, pgx.ErrNoRows) {
			fail(w, 404, "节点不存在")
			return
		}
		if e != nil {
			s.dbError(w, e)
			return
		}
		data, _ := json.Marshal(partial)
		if e = json.Unmarshal(data, &v); e != nil {
			fail(w, 400, "节点配置参数无效")
			return
		}
	}
	if v.TunnelTransport != "" || v.TunnelSecurity != "" {
		v.TunnelProtocol, e = tunnel.Compose(v.TunnelTransport, v.TunnelSecurity)
		if e != nil {
			fail(w, 400, "传输协议或安全性无效")
			return
		}
	}
	v.TunnelTransport, v.TunnelSecurity = tunnel.Split(v.TunnelProtocol)
	if e = v.NodeBandwidth.load(ctx, tx, id); e != nil {
		if errors.Is(e, pgx.ErrNoRows) {
			fail(w, 404, "节点不存在")
			return
		}
		s.dbError(w, e)
		return
	}
	if e = v.NodeBandwidth.validate(v.TunnelProtocol); e != nil {
		fail(w, 400, e.Error())
		return
	}
	if e = loadMux(ctx, tx, id, &v.Mux); e != nil {
		s.dbError(w, e)
		return
	}
	if e = v.Mux.Validate(); e != nil {
		fail(w, 400, "Mux 参数无效：每连接会话数 1–4096、连接上限 0–1024、空闲回收时间 10–3600 秒")
		return
	}
	if tunnel.UDP(v.TunnelProtocol) && !tunnel.Random(v.TunnelProtocol) && v.TLS != nil && v.TLS.Fingerprint != "" && v.TLS.Fingerprint != "off" {
		fail(w, 400, "DTLS 不支持现有 uTLS 指纹选项")
		return
	}
	if v.UDPIdleTimeoutSeconds == 0 {
		v.UDPIdleTimeoutSeconds = 60
	}
	v.Name = strings.TrimSpace(v.Name)
	if v.Token != "" && !validNodeToken(v.Token) {
		fail(w, 400, "节点密钥须为 8–128 位英文字母、数字、下划线或连字符")
		return
	}
	if v.AllowedIngressIDs == nil {
		v.AllowedIngressIDs = []int64{}
	}
	if v.UDPIdleTimeoutSeconds < 10 || v.UDPIdleTimeoutSeconds > 3600 {
		fail(w, 400, "UDP 空闲超时须为 10–3600 秒")
		return
	}
	if v.Name == "" || len(v.Name) > 80 || len(v.Notes) > 4000 || (v.PublicAddress != "" && !ValidTarget(v.PublicAddress)) || net.ParseIP(v.ListenHost) == nil || v.PortMin < 1024 || v.PortMax > 65535 || v.PortMin > v.PortMax || v.MaxConnections < 0 || v.MaxConnections > 1000000 || v.DialTimeoutSeconds < 1 || v.DialTimeoutSeconds > 120 || v.IdleTimeoutSeconds < 10 || v.IdleTimeoutSeconds > 86400 || v.ProbeIntervalSeconds < 2 || v.ProbeIntervalSeconds > 60 || !path.IsAbs(v.DiskPath) || len(v.DiskPath) > 512 || len(v.NetworkInterfaces) > 32 || len(v.GroupIDs) > 1000 || len(v.AllowedIngressIDs) > 1000 || !tunnel.Valid(v.TunnelProtocol) || net.ParseIP(v.TunnelListenHost) == nil || (v.TunnelListenPort != 0 && (v.TunnelListenPort < 1 || v.TunnelListenPort > 65535)) || (v.TunnelPublicHost != "" && !ValidTarget(v.TunnelPublicHost)) || (v.TunnelExitEnabled && (v.TunnelListenPort == 0 || v.TunnelPublicHost == "")) {
		fail(w, 400, "节点配置参数无效")
		return
	}
	for _, iface := range v.NetworkInterfaces {
		if len(iface) == 0 || len(iface) > 64 || strings.ContainsAny(iface, " /\t\r\n") {
			fail(w, 400, "网卡名称无效")
			return
		}
	}
	previousProtocol := ""
	if id != 0 {
		if e = tx.QueryRow(ctx, "SELECT tunnel_protocol FROM nodes WHERE id=$1", id).Scan(&previousProtocol); e != nil {
			fail(w, 404, "节点不存在")
			return
		}
	}
	if id != 0 {
		var blocked bool
		if !v.IngressEnabled {
			if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rules WHERE node_id=$1)", id).Scan(&blocked); e != nil {
				s.dbError(w, e)
				return
			}
			if blocked {
				fail(w, 409, "此节点仍作为入口被规则使用，请先迁移或删除这些规则")
				return
			}
		}
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rules WHERE node_id=$1 AND egress_node_id IS NULL AND egress_group_id IS NULL)", id).Scan(&blocked); e != nil {
			s.dbError(w, e)
			return
		}
		if !v.AllowDirect && blocked {
			fail(w, 409, "此入口仍有直转规则，请先修改规则出口")
			return
		}
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rules WHERE egress_node_id=$1)", id).Scan(&blocked); e != nil {
			s.dbError(w, e)
			return
		}
		if !v.TunnelExitEnabled && blocked {
			fail(w, 409, "此出口仍被规则使用，请先修改规则出口")
			return
		}
		if v.TunnelExitEnabled && v.TunnelListenPort != 0 {
			if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rule_ports WHERE node_id=$1 AND listen_port=$2 AND protocol=ANY($3::text[]))", id, v.TunnelListenPort, tunnel.Networks(v.TunnelProtocol)).Scan(&blocked); e != nil {
				s.dbError(w, e)
				return
			}
			if blocked {
				fail(w, 409, "隧道端口与此节点的转发规则端口冲突")
				return
			}
		}
	}
	if v.TunnelExitEnabled && tunnel.UDP(v.TunnelProtocol) && id != 0 {
		var blocked bool
		if err := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rules WHERE egress_node_id=$1 AND protocol<>'udp')", id).Scan(&blocked); err != nil {
			s.dbError(w, err)
			return
		}
		if blocked {
			fail(w, 409, "请先迁移此出口的 TCP 规则，再切换 raw(udp)")
			return
		}
	}
	links := map[int64]bool{}
	for _, ingress := range v.AllowedIngressIDs {
		if ingress <= 0 || ingress == id || links[ingress] {
			fail(w, 400, "入口节点列表无效或重复")
			return
		}
		links[ingress] = true
		var exists bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1 AND ingress_enabled)", ingress).Scan(&exists); e != nil {
			s.dbError(w, e)
			return
		}
		if !exists {
			fail(w, 400, "关联的节点不存在或未启用入口功能")
			return
		}
	}
	token := v.Token
	preserveToken := part == "protocols"
	if basic, ok := partial.(*NodeBasicInput); ok && basic.Token == nil {
		preserveToken = true
	}
	if token == "" && !preserveToken {
		token = Secret()
	}
	tokenHash := Hash(token)
	if preserveToken {
		tokenHash = retainedHash
	}
	var managementKey bool
	if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM site_settings WHERE api_key_hash=$1 AND api_key_hash<>'')", tokenHash).Scan(&managementKey); e != nil {
		s.dbError(w, e)
		return
	}
	if managementKey {
		fail(w, 400, "节点密钥不能复用管理 API 密钥，请使用独立节点密钥")
		return
	}
	var tokenChanged bool
	if id == 0 {
		tokenChanged = true
		e = tx.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,token) VALUES($1,$2,$3) RETURNING id", v.Name, tokenHash, token).Scan(&id)
	} else {
		var conflict bool
		e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rules WHERE node_id=$1 AND tls_inbound_id IS NULL AND listen_port NOT BETWEEN $2 AND $3)", id, v.PortMin, v.PortMax).Scan(&conflict)
		if e == nil && conflict {
			fail(w, 409, "已有规则端口超出新范围，请先修改这些规则")
			return
		}
		var previousHash string
		if e == nil {
			e = tx.QueryRow(ctx, "SELECT token_hash FROM nodes WHERE id=$1 FOR UPDATE", id).Scan(&previousHash)
		}
		tokenChanged = e == nil && previousHash != tokenHash
	}
	if e != nil {
		s.dbError(w, e)
		return
	}
	interfaces, _ := json.Marshal(v.NetworkInterfaces)
	muxData, _ := json.Marshal(v.Mux)
	if _, e = tx.Exec(ctx, "UPDATE nodes SET mux_config=$2 WHERE id=$1", id, muxData); e != nil {
		s.dbError(w, e)
		return
	}
	tag, e := tx.Exec(ctx, `UPDATE nodes SET name=$2,public_address=$3,notes=$4,enabled=$5,listen_host=$6,port_min=$7,port_max=$8,max_connections=$9,dial_timeout_seconds=$10,idle_timeout_seconds=$11,probe_interval_seconds=$12,disk_path=$13,network_interfaces=$14,allow_direct=$15,tunnel_exit_enabled=$16,tunnel_protocol=$17,tunnel_listen_host=$18,tunnel_listen_port=$19,tunnel_public_host=$20,token=$21,token_hash=$22,ingress_enabled=$23,config_revision=(SELECT value+1 FROM revision WHERE id=1) WHERE id=$1`, id, v.Name, v.PublicAddress, v.Notes, v.Enabled, v.ListenHost, v.PortMin, v.PortMax, v.MaxConnections, v.DialTimeoutSeconds, v.IdleTimeoutSeconds, v.ProbeIntervalSeconds, v.DiskPath, interfaces, v.AllowDirect, v.TunnelExitEnabled, v.TunnelProtocol, v.TunnelListenHost, v.TunnelListenPort, v.TunnelPublicHost, token, tokenHash, v.IngressEnabled)
	if e != nil {
		s.dbError(w, e)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 404, "节点不存在")
		return
	}
	if _, err := tx.Exec(ctx, "UPDATE nodes SET udp_idle_timeout_seconds=$2 WHERE id=$1", id, v.UDPIdleTimeoutSeconds); err != nil {
		s.dbError(w, err)
		return
	}
	if err := v.NodeAdmission.save(ctx, tx, id); err != nil {
		fail(w, 400, publicOperationError(err))
		return
	}
	if _, err := tx.Exec(ctx, "UPDATE nodes SET deny_udp_ingress_creation=COALESCE($2,deny_udp_ingress_creation) WHERE id=$1", id, v.DenyUDPIngressCreation); err != nil {
		s.dbError(w, err)
		return
	}
	if v.TLSInboundOnly != nil {
		if err := setTLSInboundPolicy(ctx, tx, id, *v.TLSInboundOnly); err != nil {
			s.dbError(w, err)
			return
		}
	}
	if _, err := tx.Exec(ctx, "UPDATE nodes SET bandwidth_up_mbps=$2,bandwidth_down_mbps=$3,brutal_enabled=$4,client_tcp_brutal_enabled=$5 WHERE id=$1", id, *v.BandwidthUpMbps, *v.BandwidthDownMbps, *v.BrutalEnabled, *v.ClientTCPBrutalEnabled); err != nil {
		s.dbError(w, err)
		return
	}
	if _, err := tx.Exec(ctx, "UPDATE nodes SET ingress_rate=COALESCE($2,ingress_rate),egress_rate=COALESCE($3,egress_rate) WHERE id=$1", id, rateUnits(v.IngressMultiplier), rateUnits(v.EgressMultiplier)); err != nil {
		s.dbError(w, err)
		return
	}
	if e = prepareNodeRandom(ctx, tx, id, &v); e != nil {
		fail(w, 400, publicOperationError(e))
		return
	}
	if e = prepareNodeTLS(ctx, tx, id, &v); e != nil {
		fail(w, 400, publicOperationError(e))
		return
	}
	if tokenChanged {
		if _, e = tx.Exec(ctx, "DELETE FROM node_install_tickets WHERE node_id=$1 AND used_at IS NULL", id); e != nil {
			s.dbError(w, e)
			return
		}
	}
	if !v.IngressEnabled {
		// No rules use this node as ingress, so retire its unused outgoing links.
		if _, e = tx.Exec(ctx, "DELETE FROM node_tunnel_links WHERE ingress_node_id=$1", id); e != nil {
			s.dbError(w, e)
			return
		}
	}
	if _, e = tx.Exec(ctx, "DELETE FROM node_tunnel_links l WHERE egress_node_id=$1 AND NOT (ingress_node_id=ANY($2::bigint[])) AND NOT EXISTS(SELECT 1 FROM rules r WHERE r.node_id=l.ingress_node_id AND r.egress_node_id=l.egress_node_id)", id, v.AllowedIngressIDs); e != nil {
		s.dbError(w, e)
		return
	}
	var still int
	if e = tx.QueryRow(ctx, "SELECT count(*) FROM node_tunnel_links WHERE egress_node_id=$1 AND NOT (ingress_node_id=ANY($2::bigint[]))", id, v.AllowedIngressIDs).Scan(&still); e != nil {
		s.dbError(w, e)
		return
	}
	if still > 0 {
		fail(w, 409, "已有规则使用即将移除的入口关联，请先修改规则")
		return
	}
	for ingress := range links {
		if _, e = tx.Exec(ctx, "INSERT INTO node_tunnel_links(ingress_node_id,egress_node_id,token) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", ingress, id, Secret()); e != nil {
			s.dbError(w, e)
			return
		}
		// A credential previously carried in plaintext must not remain valid
		// after switching to TLS, even if an observer recorded the old tunnel.
		if previousProtocol != "" && previousProtocol != v.TunnelProtocol {
			if _, e = tx.Exec(ctx, "UPDATE node_tunnel_links SET token=$3 WHERE ingress_node_id=$1 AND egress_node_id=$2", ingress, id, Secret()); e != nil {
				s.dbError(w, e)
				return
			}
		}
	}
	if _, e = tx.Exec(ctx, "DELETE FROM node_group_members WHERE node_id=$1 AND NOT(group_id=ANY(COALESCE($2::bigint[],'{}')))", id, v.GroupIDs); e != nil {
		s.dbError(w, e)
		return
	}
	for _, g := range v.GroupIDs {
		if _, e = tx.Exec(ctx, "INSERT INTO node_group_members(group_id,node_id) VALUES($1,$2) ON CONFLICT DO NOTHING", g, id); e != nil {
			s.dbError(w, e)
			return
		}
	}
	if e = finishRules(ctx, tx); e != nil {
		s.dbError(w, e)
		return
	}
	result := map[string]any{"id": id, "token": token, "random": v.Random}
	writeJSON(w, 200, result)
}
func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, validID := resourceID(w, r)
	if !validID {
		return
	}
	forceValue := r.URL.Query().Get("force")
	if forceValue != "" && forceValue != "true" && forceValue != "false" {
		fail(w, 400, "force 参数须为 true 或 false")
		return
	}
	force := forceValue == "true"
	ctx := r.Context()
	tx, e := s.ruleTx(ctx)
	if e != nil {
		s.dbError(w, e)
		return
	}
	defer tx.Rollback(ctx)
	if e = revokeOverlappingAPIKey(ctx, tx); e != nil {
		s.dbError(w, e)
		return
	}
	var enabled, online, synchronized, hasRules, hasLedger bool
	e = tx.QueryRow(ctx, `SELECT enabled,COALESCE(last_seen>now()-interval '12 seconds',false),applied_revision>=config_revision,
 EXISTS(SELECT 1 FROM rules WHERE node_id=$1 OR egress_node_id=$1),
 EXISTS(SELECT 1 FROM grants WHERE node_id=$1) OR EXISTS(SELECT 1 FROM rule_usage WHERE node_id=$1)
 FROM nodes WHERE id=$1 FOR UPDATE`, id).Scan(&enabled, &online, &synchronized, &hasRules, &hasLedger)
	if errors.Is(e, pgx.ErrNoRows) {
		fail(w, 404, "节点不存在")
		return
	}
	if e != nil {
		s.dbError(w, e)
		return
	}
	if enabled {
		fail(w, 409, "请先停用节点，再执行删除")
		return
	}
	if hasRules {
		fail(w, 409, "此节点仍被转发规则用作入口或出口，请先迁移或删除相关规则")
		return
	}
	if online && !synchronized {
		fail(w, 409, "节点仍在线，请等待停用配置同步后再删除")
		return
	}
	if hasLedger && !force {
		writeJSON(w, 409, map[string]any{"error": "此节点有历史用量或额度授权，请二次确认强制删除；已用流量和未归还额度会保留", "code": "node_delete_confirmation_required"})
		return
	}
	if hasLedger {
		if e = archiveNodeAccounting(ctx, tx, id, current(r).ID); e != nil {
			s.dbError(w, e)
			return
		}
	}
	if _, e = tx.Exec(ctx, "DELETE FROM nodes WHERE id=$1", id); e != nil {
		s.dbError(w, e)
		return
	}
	if e = finishRules(ctx, tx); e != nil {
		s.dbError(w, e)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func archiveNodeAccounting(ctx context.Context, tx pgx.Tx, node, actor int64) error {
	// The node row lock serializes this snapshot with the last Agent report.
	// Keep issued/released/spent/traffic unchanged: deleting a host must not
	// make existing usage or unreturned quota grants available to spend again.
	statements := []string{
		"INSERT INTO deleted_nodes(id,name,deleted_by) SELECT id,name,$2 FROM nodes WHERE id=$1",
		"INSERT INTO deleted_node_grants SELECT * FROM grants WHERE node_id=$1",
		"UPDATE deleted_node_grants SET unlimited_open=false WHERE node_id=$1",
		"INSERT INTO deleted_node_rule_usage SELECT * FROM rule_usage WHERE node_id=$1",
		"DELETE FROM grants WHERE node_id=$1",
		"DELETE FROM rule_usage WHERE node_id=$1",
	}
	for i, statement := range statements {
		args := []any{node}
		if i == 0 {
			args = append(args, actor)
		}
		if _, err := tx.Exec(ctx, statement, args...); err != nil {
			return err
		}
	}
	return nil
}

// Earlier releases stored only a hash. A successful node authentication lets us
// retain that original key for the admin UI without rotating a running node.
func (s *Server) nodeForToken(ctx context.Context, token string) (store.Node, error) {
	node, e := s.query.FindNodeByToken(ctx, Hash(token))
	if e != nil {
		return node, e
	}
	if node.Token == "" {
		if _, e = s.Pool.Exec(ctx, "UPDATE nodes SET token=$2 WHERE id=$1 AND token='' AND token_hash=$3", node.ID, token, Hash(token)); e != nil {
			return node, e
		}
		node.Token = token
	}
	return node, nil
}

func (s *Server) nodeGroups(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	rows, e := s.Pool.Query(r.Context(), `SELECT g.id,g.name,g.description,g.enabled,g.sort_order,g.strategy,g.health_interval_seconds,g.health_failures,g.health_successes,COALESCE((SELECT jsonb_agg(jsonb_build_object('node_id',node_id,'role',role,'weight',weight) ORDER BY node_id) FROM node_group_members WHERE group_id=g.id),'[]') AS members,COALESCE((SELECT array_agg(node_id ORDER BY node_id) FROM node_group_members WHERE group_id=g.id),'{}') AS node_ids,(SELECT count(*) FROM plan_node_groups WHERE group_id=g.id) AS plan_count FROM node_groups g ORDER BY g.sort_order,g.id`)
	s.sendRows(w, rows, e)
}
func (s *Server) saveNodeGroup(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	v := nodeGroupInput{Strategy: "least_connections", HealthIntervalSeconds: 5, HealthFailures: 3, HealthSuccesses: 2}
	if !decode(w, r, &v) {
		return
	}
	if err := v.normalize(); err != nil {
		fail(w, 400, err.Error())
		return
	}
	v.Name = strings.TrimSpace(v.Name)
	if v.Name == "" || len(v.Name) > 160 || len(v.Description) > 4000 || len(v.NodeIDs) > 10000 {
		fail(w, 400, "节点组参数无效")
		return
	}
	ctx := r.Context()
	tx, e := s.ruleTx(ctx)
	if e != nil {
		s.dbError(w, e)
		return
	}
	defer tx.Rollback(ctx)
	id, validID := resourceID(w, r)
	if !validID {
		return
	}
	if id == 0 {
		e = tx.QueryRow(ctx, "INSERT INTO node_groups(name) VALUES($1) RETURNING id", v.Name).Scan(&id)
		if e != nil {
			s.dbError(w, e)
			return
		}
	}
	tag, e := tx.Exec(ctx, "UPDATE node_groups SET name=$2,description=$3,enabled=$4,sort_order=$5,strategy=$6,health_interval_seconds=$7,health_failures=$8,health_successes=$9 WHERE id=$1", id, v.Name, v.Description, v.Enabled, v.SortOrder, v.Strategy, v.HealthIntervalSeconds, v.HealthFailures, v.HealthSuccesses)
	if e != nil {
		s.dbError(w, e)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 404, "节点组不存在")
		return
	}
	if _, e = tx.Exec(ctx, "DELETE FROM node_group_members WHERE group_id=$1 AND NOT(node_id=ANY(COALESCE($2::bigint[],'{}')))", id, v.NodeIDs); e != nil {
		s.dbError(w, e)
		return
	}
	for _, n := range v.NodeIDs {
		if _, e = tx.Exec(ctx, "INSERT INTO node_group_members(group_id,node_id) VALUES($1,$2) ON CONFLICT DO NOTHING", id, n); e != nil {
			s.dbError(w, e)
			return
		}
	}
	for _, m := range v.Members {
		if _, e = tx.Exec(ctx, "UPDATE node_group_members SET role=$3,weight=$4 WHERE group_id=$1 AND node_id=$2", id, m.NodeID, m.Role, m.Weight); e != nil {
			s.dbError(w, e)
			return
		}
	}
	if e = finishRules(ctx, tx); e != nil {
		s.dbError(w, e)
		return
	}
	writeJSON(w, 200, map[string]int64{"id": id})
}
func (s *Server) deleteNodeGroup(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	id, validID := resourceID(w, r)
	if !validID {
		return
	}
	ctx := r.Context()
	tx, e := s.ruleTx(ctx)
	if e != nil {
		s.dbError(w, e)
		return
	}
	defer tx.Rollback(ctx)
	tag, e := tx.Exec(ctx, "DELETE FROM node_groups WHERE id=$1 AND NOT EXISTS(SELECT 1 FROM plan_node_groups WHERE group_id=$1) AND NOT EXISTS(SELECT 1 FROM user_node_groups WHERE group_id=$1) AND NOT EXISTS(SELECT 1 FROM rules WHERE egress_group_id=$1)", id)
	if e != nil {
		s.dbError(w, e)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 409, "节点组不存在或正在被套餐或用户使用")
		return
	}
	if e = finishRules(ctx, tx); e != nil {
		s.dbError(w, e)
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// This user-facing endpoint deliberately excludes addresses, configuration, tokens and sync errors.
func (s *Server) nodeStatus(w http.ResponseWriter, r *http.Request) {
	u := current(r)
	rows, e := s.Pool.Query(r.Context(), `SELECT g.id AS group_id,g.name AS group_name,n.id,n.name,n.enabled,COALESCE(n.last_seen>now()-interval '12 seconds',false) AS online,
 live.metrics,live.updated_at,live.machines,`+probeNodeColumns+`
 FROM user_entitlements u JOIN plans p ON p.id=u.plan_id AND p.enabled
  JOIN user_node_groups pg ON pg.user_id=u.id JOIN node_groups g ON g.id=pg.group_id AND g.enabled
 JOIN node_group_members m ON m.group_id=g.id JOIN nodes n ON n.id=m.node_id
 `+probeNodeJoins+` WHERE u.id=$1 AND u.enabled AND (u.expires_at IS NULL OR u.expires_at>now()) ORDER BY g.sort_order,g.id,n.id`, u.ID)
	s.sendRows(w, rows, e)
}

func rateUnits(v *billing.Rate) any {
	if v == nil {
		return nil
	}
	return int64(*v)
}
