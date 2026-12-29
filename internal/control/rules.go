package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/nekopass/nekopass/internal/networkpolicy"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/store"
	"github.com/nekopass/nekopass/internal/tlsinbound"
	"github.com/nekopass/nekopass/internal/tunnel"
)

type RuleInput struct {
	TLSInboundID      int64                `json:"tls_inbound_id"`
	SNINames          []string             `json:"sni_names"`
	TLSALPN           []string             `json:"tls_alpn"`
	OriginTLS         tlsinbound.OriginTLS `json:"origin_tls"`
	Protocol          string               `json:"protocol"`
	UserID            int64                `json:"user_id"`
	NodeID            int64                `json:"node_id"`
	EgressGroupID     int64                `json:"egress_group_id"`
	EgressNodeID      int64                `json:"egress_node_id"`
	Name              string               `json:"name"`
	GroupID           int64                `json:"group_id"`
	ListenPort        int                  `json:"listen_port"`
	TargetHost        string               `json:"target_host,omitempty"`
	TargetPort        int                  `json:"target_port,omitempty"`
	Targets           []string             `json:"targets"`
	Balance           string               `json:"balance"`
	SpeedMbps         int64                `json:"speed_mbps"`
	IPLimit           int                  `json:"ip_limit"`
	ConnectionLimit   int                  `json:"connection_limit"`
	ProxyAccept       string               `json:"proxy_accept"`
	ProxySend         string               `json:"proxy_send"`
	ProxyTrustedCIDRs []string             `json:"proxy_trusted_cidrs"`
	Enabled           bool                 `json:"enabled"`
}

func (in *RuleInput) normalize() error {
	if in.Protocol == "" {
		in.Protocol = "tcp"
	}
	if in.Protocol == "tcp_udp" {
		return errors.New("请分别创建 TCP 和 UDP 规则，可使用同一个监听端口")
	}
	if in.Protocol != "tcp" && in.Protocol != "udp" {
		return errors.New("转发类型无效")
	}
	if in.Protocol != "tcp" && (in.ProxyAccept != "" && in.ProxyAccept != "off" || in.ProxySend != "" && in.ProxySend != "off") {
		return errors.New("UDP 规则暂不支持 Proxy Protocol")
	}
	if in.TLSInboundID < 0 {
		return errors.New("TLS 入口无效")
	}
	if in.TLSInboundID != 0 {
		if in.Protocol != "tcp" {
			return errors.New("TLS 入站仅支持 TCP")
		}
		var err error
		in.SNINames, err = tlsinbound.Names(in.SNINames)
		if err != nil {
			return err
		}
		if in.OriginTLS.Enabled || len(in.TLSALPN) != 0 {
			return errors.New("共享 TLS 入站只按 SNI 透传，不支持回源 TLS 或入站 ALPN 设置")
		}
		in.OriginTLS = tlsinbound.OriginTLS{}
		in.TLSALPN = []string{}
		in.ListenPort = 0
		in.ProxyAccept = "off"
	} else {
		in.SNINames = []string{}
		in.TLSALPN = []string{}
	}
	if err := tlsinbound.ALPN(in.TLSALPN); err != nil {
		return err
	}
	if in.Protocol != "tcp" && in.OriginTLS.Enabled {
		return errors.New("回源 TLS 仅支持 TCP")
	}
	if err := in.OriginTLS.Normalize(); err != nil {
		return err
	}
	if in.SpeedMbps != 0 || in.IPLimit != 0 || in.ConnectionLimit != 0 {
		return errors.New("规则限速、IP 和连接数限制跟随当前套餐")
	}
	if in.EgressGroupID < 0 || in.EgressGroupID != 0 && in.EgressNodeID != 0 || in.EgressNodeID < 0 || in.EgressNodeID == in.NodeID {
		return errors.New("出口节点无效")
	}
	if len(in.Targets) == 0 && in.TargetHost != "" {
		in.Targets = []string{net.JoinHostPort(in.TargetHost, strconv.Itoa(in.TargetPort))}
	}
	if len(in.Targets) == 0 || len(in.Targets) > 32 {
		return errors.New("请填写 1–32 个目标地址")
	}
	for i, t := range in.Targets {
		h, p, e := net.SplitHostPort(strings.TrimSpace(t))
		n, pe := strconv.Atoi(p)
		if e != nil || pe != nil || !ValidTarget(h) || n < 1 || n > 65535 {
			return fmt.Errorf("目标地址 %q 无效，格式为 host:port 或 [IPv6]:port", t)
		}
		in.Targets[i] = net.JoinHostPort(h, strconv.Itoa(n))
		if i == 0 {
			in.TargetHost = h
			in.TargetPort = n
		}
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		in.Name = in.Targets[0]
	}
	if len([]rune(in.Name)) > 128 {
		return errors.New("名称不能超过 128 个字符")
	}
	if in.ListenPort != 0 && (in.ListenPort < 1024 || in.ListenPort > 65535) {
		return errors.New("监听端口为 1024–65535，留空或 0 为随机分配")
	}
	if in.Balance == "" {
		in.Balance = "random"
	}
	if in.Balance != "random" && in.Balance != "round_robin" && in.Balance != "least_connections" {
		return errors.New("负载均衡策略无效")
	}
	if in.ProxyAccept == "" {
		in.ProxyAccept = "off"
	}
	if in.ProxySend == "" {
		in.ProxySend = "off"
	}
	if in.ProxyAccept != "off" && in.ProxyAccept != "v1" && in.ProxyAccept != "v2" && in.ProxyAccept != "auto" {
		return errors.New("Proxy Protocol 接收模式无效")
	}
	if in.ProxySend != "off" && in.ProxySend != "v1" && in.ProxySend != "v2" {
		return errors.New("Proxy Protocol 发送版本无效")
	}
	if in.SpeedMbps < 0 || in.SpeedMbps > 100000 || in.IPLimit < 0 || in.IPLimit > 1000000 || in.ConnectionLimit < 0 || in.ConnectionLimit > 1000000 {
		return errors.New("规则限制超出范围")
	}
	if in.ProxyTrustedCIDRs == nil {
		in.ProxyTrustedCIDRs = []string{}
	}
	if len(in.ProxyTrustedCIDRs) > 64 {
		return errors.New("信任网段最多 64 个")
	}
	for _, p := range in.ProxyTrustedCIDRs {
		if _, e := netip.ParsePrefix(p); e != nil {
			return errors.New("Proxy Protocol 信任来源必须为 CIDR 网段")
		}
	}
	if in.ProxyAccept != "off" && len(in.ProxyTrustedCIDRs) == 0 {
		return errors.New("管理员尚未配置 Proxy Protocol 信任网段")
	}
	return nil
}
func (s *Server) ruleTx(ctx context.Context) (pgx.Tx, error) {
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return nil, e
	}
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(734292)"); e != nil {
		tx.Rollback(ctx)
		return nil, e
	}
	return tx, nil
}
func putRule(ctx context.Context, tx pgx.Tx, actor store.User, id int64, in RuleInput) (int64, error) {
	if !actor.IsAdmin {
		in.UserID = actor.ID
	}
	settings, err := readSystemSettings(ctx, tx)
	if err != nil {
		return 0, err
	}
	// Never accept a tenant-supplied trust boundary, including imports/batches.
	in.ProxyTrustedCIDRs = settings.ProxyTrustedCIDRs
	if e := in.normalize(); e != nil {
		return 0, e
	}
	policy, err := networkpolicy.Compile(settings.TargetDenyCIDRs)
	if err != nil {
		return 0, err
	}
	for _, target := range in.Targets {
		host, _, _ := net.SplitHostPort(target)
		if ip, e := netip.ParseAddr(host); e == nil && policy.Denied(ip) {
			return 0, errors.New("目标 IP 位于管理员禁止的网段")
		}
	}
	var oldNodeID, oldExit, oldGroup, oldTLS, admission int64
	var oldPort int
	var oldProtocol string
	if id != 0 {
		var owner int64
		if e := tx.QueryRow(ctx, "SELECT user_id,node_id,protocol,listen_port,COALESCE(egress_node_id,0),COALESCE(egress_group_id,0),COALESCE(tls_inbound_id,0),admission_revision FROM rules WHERE id=$1 AND ($2 OR user_id=$3) FOR UPDATE", id, actor.IsAdmin, actor.ID).Scan(&owner, &oldNodeID, &oldProtocol, &oldPort, &oldExit, &oldGroup, &oldTLS, &admission); e != nil {
			return 0, errors.New("规则不存在或无权操作")
		}
		if owner != in.UserID {
			return 0, errors.New("不能变更规则所属用户")
		}
	}
	var limit int
	var usable bool
	if _, e := tx.Exec(ctx, "SELECT id FROM users WHERE id=$1 FOR UPDATE", in.UserID); e != nil {
		return 0, e
	}
	if e := tx.QueryRow(ctx, "SELECT max_rules,enabled AND (expires_at IS NULL OR expires_at>now()) FROM user_entitlements WHERE id=$1", in.UserID).Scan(&limit, &usable); e != nil {
		return 0, e
	}
	if !usable {
		return 0, errors.New("用户已停用或到期")
	}
	var allowed bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM user_nodes WHERE user_id=$1 AND node_id=$2)", in.UserID, in.NodeID).Scan(&allowed); e != nil {
		return 0, e
	}
	if !allowed {
		return 0, errors.New("用户没有此入口节点的权限")
	}
	var denyUDP, maintenance, reserved bool
	if e := tx.QueryRow(ctx, `SELECT ingress_enabled,deny_udp_ingress_creation,maintenance_revision<>0,
 reserved_ranges @> COALESCE((SELECT port FROM node_tls_inbounds WHERE id=$3 AND node_id=$1),$2::integer)
 FROM nodes WHERE id=$1`, in.NodeID, in.ListenPort, in.TLSInboundID).Scan(&allowed, &denyUDP, &maintenance, &reserved); e != nil {
		return 0, e
	}
	if !allowed {
		return 0, errors.New("此节点未启用入口功能，只能选择其他入口")
	}
	if maintenance && oldNodeID != in.NodeID {
		return 0, errors.New("入口节点维护中，暂不接受新规则")
	}
	if reserved && (oldNodeID != in.NodeID || oldPort != in.ListenPort || oldTLS != in.TLSInboundID || oldProtocol != in.Protocol) {
		return 0, errors.New("监听端口已由管理员保留")
	}
	if oldNodeID != in.NodeID || oldExit != in.EgressNodeID || oldGroup != in.EgressGroupID || oldProtocol != in.Protocol {
		if err := tx.QueryRow(ctx, "SELECT value+1 FROM revision WHERE id=1").Scan(&admission); err != nil {
			return 0, err
		}
	}
	// This is an admission policy: existing UDP rules on this ingress remain usable.
	// Copies, TCP-to-UDP changes and moves from another ingress need new admission.
	if denyUDP && in.Protocol == "udp" && !(id != 0 && oldNodeID == in.NodeID && oldProtocol == "udp") {
		return 0, errors.New("此节点禁止创建新的 UDP 入站规则，请选择其他入口")
	}
	if in.EgressGroupID != 0 {
		if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM user_node_groups ug JOIN node_groups g ON g.id=ug.group_id AND g.enabled JOIN node_group_members m ON m.group_id=g.id AND m.role<>'disabled' JOIN nodes n ON n.id=m.node_id AND n.enabled AND n.tunnel_exit_enabled JOIN node_tunnel_links l ON l.egress_node_id=n.id AND l.ingress_node_id=$2 JOIN user_nodes un ON un.node_id=n.id AND un.user_id=$1 WHERE ug.user_id=$1 AND ug.group_id=$3 AND n.id<>$2 AND (n.maintenance_revision=0 OR n.maintenance_revision>$5) AND ($4='udp' OR n.tunnel_protocol NOT IN ('plain_udp','dtls_udp','random_udp')))`, in.UserID, in.NodeID, in.EgressGroupID, in.Protocol, admission).Scan(&allowed); e != nil {
			return 0, e
		}
		if !allowed {
			return 0, errors.New("出口节点组无权限、没有可用出口或不支持当前转发类型")
		}
	} else if in.EgressNodeID == 0 {
		if e := tx.QueryRow(ctx, "SELECT allow_direct FROM nodes WHERE id=$1", in.NodeID).Scan(&allowed); e != nil {
			return 0, e
		}
		if !allowed {
			return 0, errors.New("此入口不允许直转，请选择出口节点")
		}
	} else {
		if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM node_tunnel_links l JOIN nodes n ON n.id=l.egress_node_id AND n.enabled AND n.tunnel_exit_enabled JOIN user_nodes u ON u.node_id=n.id AND u.user_id=$3 WHERE l.ingress_node_id=$1 AND l.egress_node_id=$2 AND (n.maintenance_revision=0 OR n.maintenance_revision>$4))`, in.NodeID, in.EgressNodeID, in.UserID, admission).Scan(&allowed); e != nil {
			return 0, e
		}
		if !allowed {
			return 0, errors.New("出口节点维护中、未关联、不可用或用户无权使用")
		}
	}
	if in.EgressNodeID != 0 {
		var mode string
		if err := tx.QueryRow(ctx, "SELECT tunnel_protocol FROM nodes WHERE id=$1", in.EgressNodeID).Scan(&mode); err != nil {
			return 0, err
		}
		if tunnel.UDP(mode) && in.Protocol != "udp" {
			return 0, errors.New("raw(udp) 出口只支持 UDP 转发")
		}
	}
	if in.GroupID != 0 {
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM rule_groups WHERE id=$1 AND user_id=$2)", in.GroupID, in.UserID).Scan(&allowed); e != nil {
			return 0, e
		}
		if !allowed {
			return 0, errors.New("分组不属于该用户")
		}
	}
	if id == 0 {
		var count int
		if e := tx.QueryRow(ctx, "SELECT count(*) FROM rules WHERE user_id=$1", in.UserID).Scan(&count); e != nil {
			return 0, e
		}
		if limit > 0 && count >= limit {
			return 0, errors.New("规则数量已达上限")
		}
	}
	if err := validateTLSRule(ctx, tx, &in, id); err != nil {
		return 0, err
	}
	var portMin, portMax, reservedPort int
	var exitMode string
	if err := tx.QueryRow(ctx, "SELECT port_min,port_max,CASE WHEN tunnel_exit_enabled THEN tunnel_listen_port ELSE 0 END,tunnel_protocol FROM nodes WHERE id=$1", in.NodeID).Scan(&portMin, &portMax, &reservedPort, &exitMode); err != nil {
		return 0, err
	}
	portConflict := false
	for _, network := range tunnel.Networks(exitMode) {
		if network == in.Protocol {
			portConflict = true
		}
	}
	if portConflict && reservedPort != 0 && in.ListenPort == reservedPort {
		return 0, errors.New("监听端口与节点的隧道端口冲突")
	}
	if in.ListenPort != 0 && (in.ListenPort < portMin || in.ListenPort > portMax) {
		return 0, fmt.Errorf("监听端口须在节点允许范围 %d–%d 内", portMin, portMax)
	}
	if in.ListenPort == 0 && in.TLSInboundID == 0 {
		// The rule transaction lock serializes allocation, including import and switch operations.
		if e := tx.QueryRow(ctx, `SELECT p FROM generate_series($3::integer,$4::integer) p WHERE NOT ((SELECT reserved_ranges FROM nodes WHERE id=$1) @> p) AND (NOT $6 OR p<>$7) AND NOT EXISTS(SELECT 1 FROM rule_ports WHERE node_id=$1 AND listen_port=p AND COALESCE(rule_id,0)<>$2 AND ($5='tcp_udp' OR protocol=$5)) ORDER BY random() LIMIT 1`, in.NodeID, id, portMin, portMax, in.Protocol, portConflict, reservedPort).Scan(&in.ListenPort); e != nil {
			return 0, errors.New("没有可分配端口")
		}
	}
	targets, _ := json.Marshal(in.Targets)
	trusted, _ := json.Marshal(in.ProxyTrustedCIDRs)
	sni, _ := json.Marshal(in.SNINames)
	alpn, _ := json.Marshal(in.TLSALPN)
	origin, _ := json.Marshal(in.OriginTLS)
	if id == 0 {
		if e := tx.QueryRow(ctx, `INSERT INTO rules(user_id,node_id,listen_port,target_host,target_port,enabled,egress_node_id,protocol,tls_inbound_id,sni_names,tls_alpn,origin_tls) VALUES($1,$2,$3,$4,$5,$6,NULLIF($7,0),$8,NULLIF($9,0),$10,$11,$12) RETURNING id`, in.UserID, in.NodeID, in.ListenPort, in.TargetHost, in.TargetPort, in.Enabled, in.EgressNodeID, in.Protocol, in.TLSInboundID, sni, alpn, origin).Scan(&id); e != nil {
			return 0, e
		}
	}
	_, e := tx.Exec(ctx, `UPDATE rules SET node_id=$2,name=$3,group_id=NULLIF($4,0),listen_port=$5,target_host=$6,target_port=$7,enabled=$8,targets=$9,balance=$10,speed_mbps=$11,ip_limit=$12,connection_limit=$13,proxy_accept=$14,proxy_send=$15,proxy_trusted_cidrs=$16,egress_node_id=NULLIF($17,0),protocol=$18,tls_inbound_id=NULLIF($19,0),sni_names=$20,tls_alpn=$21,origin_tls=$22,egress_group_id=NULLIF($23,0),admission_revision=$24,config_revision=(SELECT value+1 FROM revision WHERE id=1) WHERE id=$1`, id, in.NodeID, in.Name, in.GroupID, in.ListenPort, in.TargetHost, in.TargetPort, in.Enabled, targets, in.Balance, in.SpeedMbps, in.IPLimit, in.ConnectionLimit, in.ProxyAccept, in.ProxySend, trusted, in.EgressNodeID, in.Protocol, in.TLSInboundID, sni, alpn, origin, in.EgressGroupID, admission)
	if e == nil {
		_, e = tx.Exec(ctx, "INSERT INTO rule_usage(node_id,rule_id,user_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", in.NodeID, id, in.UserID)
	}
	return id, e
}
func finishRules(ctx context.Context, tx pgx.Tx) error {
	if e := store.New(tx).BumpRevision(ctx); e != nil {
		return e
	}
	return tx.Commit(ctx)
}
func (s *Server) saveRule(w http.ResponseWriter, r *http.Request) {
	var in RuleInput
	if !decode(w, r, &in) {
		return
	}
	id, validID := resourceID(w, r)
	if !validID {
		return
	}
	tx, e := s.ruleTx(r.Context())
	if e != nil {
		s.dbError(w, e)
		return
	}
	defer tx.Rollback(r.Context())
	id, e = putRule(r.Context(), tx, ruleActor(r), id, in)
	if e != nil {
		fail(w, 400, publicOperationError(e))
		return
	}
	if e = finishRules(r.Context(), tx); e != nil {
		s.dbError(w, e)
		return
	}
	writeJSON(w, 200, map[string]int64{"id": id})
}

func (s *Server) renameRule(w http.ResponseWriter, r *http.Request) {
	id, ok := resourceID(w, r)
	if !ok {
		return
	}
	var in struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &in) {
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len([]rune(name)) > 128 {
		fail(w, 400, "规则名称须为 1 至 128 个字符")
		return
	}
	tag, err := s.Pool.Exec(r.Context(), "UPDATE rules SET name=$3 WHERE id=$1 AND user_id=$2", id, ruleActor(r).ID, name)
	if err != nil {
		s.dbError(w, err)
		return
	}
	if tag.RowsAffected() == 0 {
		fail(w, 404, "规则不存在")
		return
	}
	writeJSON(w, 200, map[string]int64{"id": id})
}
func (s *Server) rules(w http.ResponseWriter, r *http.Request) {
	u := ruleActor(r)
	settings, e := s.readSettings(r.Context())
	if e != nil {
		s.dbError(w, e)
		return
	}
	rows, e := s.Pool.Query(r.Context(), `SELECT r.id,r.user_id,r.node_id,COALESCE(r.egress_node_id,0) AS egress_node_id,COALESCE(r.egress_group_id,0) AS egress_group_id,COALESCE(eg.name,'') AS egress_group_name,COALESCE(en.name,'') AS egress_node_name,COALESCE(en.tunnel_protocol,'') AS egress_tunnel_protocol,r.protocol,r.listen_host,COALESCE(ti.port,r.listen_port) AS listen_port,COALESCE(r.tls_inbound_id,0) AS tls_inbound_id,r.sni_names,r.tls_alpn,r.origin_tls,r.target_host,r.target_port,r.enabled,r.name,r.group_id,r.targets,r.balance,r.proxy_accept,r.proxy_send,r.proxy_trusted_cidrs,r.traffic_baseline,r.config_revision,u.rule_speed_bps/125000 AS speed_mbps,u.rule_ip_limit AS ip_limit,u.rule_connection_limit AS connection_limit,u.username,n.name AS node_name,n.public_address,n.last_seen,n.sync_error,n.applied_revision,
 COALESCE(g.name,'') AS group_name,GREATEST(COALESCE((SELECT sum(t.traffic) FROM all_rule_usage t WHERE t.rule_id=r.id),0)::bigint-r.traffic_baseline,0) AS traffic_bytes,
 CASE WHEN NOT r.enabled THEN 'disabled' WHEN NOT u.account_enabled THEN 'user_disabled' WHEN u.plan_id IS NULL THEN 'no_plan' WHEN NOT u.plan_enabled THEN 'plan_disabled' WHEN u.expires_at<=now() THEN 'expired' WHEN NOT n.ingress_enabled OR NOT EXISTS(SELECT 1 FROM user_nodes un WHERE un.user_id=r.user_id AND un.node_id=r.node_id) OR (r.egress_node_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM user_nodes un WHERE un.user_id=r.user_id AND un.node_id=r.egress_node_id)) THEN 'unauthorized'
 WHEN r.egress_group_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM rule_outbound_routes o WHERE o.rule_id=r.id) THEN 'unauthorized'
 WHEN r.egress_group_id IS NOT NULL AND n.protocol_version<24 THEN 'upgrade_required'
 WHEN r.egress_group_id IS NOT NULL AND gc.compatible=0 THEN 'upgrade_required'
 WHEN r.egress_group_id IS NOT NULL AND gc.usable=0 AND gc.online_compatible>0 THEN 'bandwidth_required'
 WHEN n.protocol_version<25 AND r.egress_group_id IS NULL AND n.ingress_rate+COALESCE(en.egress_rate,0)<>10000 THEN 'upgrade_required'
 WHEN u.quota_bytes>=0 AND (r.egress_group_id IS NULL AND n.ingress_rate+COALESCE(en.egress_rate,0)>0 OR r.egress_group_id IS NOT NULL AND gc.free_usable=0) AND (u.quota_bytes<=u.traffic_base_bytes+COALESCE((SELECT sum(charged_bytes) FROM current_grants WHERE user_id=u.id),0) OR u.quota_bytes<u.traffic_base_bytes+COALESCE((SELECT sum(issued-released+unlimited_spent) FROM current_grants WHERE user_id=u.id),0)) THEN 'quota_exhausted'
 WHEN r.egress_group_id IS NOT NULL AND gc.online_usable=0 THEN 'offline'
	 WHEN n.last_seen IS NULL OR n.last_seen<now()-interval '12 seconds' OR (en.id IS NOT NULL AND (en.last_seen IS NULL OR en.last_seen<now()-interval '12 seconds')) THEN 'offline'
	 WHEN $3 AND (n.protocol_version<14 OR (en.id IS NOT NULL AND en.protocol_version<14)) THEN 'upgrade_required'
 WHEN (r.tls_inbound_id IS NOT NULL AND n.protocol_version<21) OR (r.origin_tls->>'enabled'='true' AND n.protocol_version<20) THEN 'upgrade_required'
 WHEN r.tls_inbound_id IS NULL AND n.tls_inbound_only AND r.protocol='tcp' THEN 'tls_required'
 WHEN r.tls_inbound_id IS NOT NULL AND ti.config->>'enabled'<>'true' THEN 'inbound_disabled'
 WHEN (r.proxy_accept<>'off' OR ti.config->>'proxy_accept'='auto') AND $4 THEN 'proxy_untrusted'
 WHEN en.tunnel_protocol='tls_tcp' AND en.tls_config->>'padding_enabled'='true' AND (n.protocol_version<23 OR en.protocol_version<23) THEN 'upgrade_required'
 WHEN (en.tunnel_protocol IN ('random_tcp','random_h2','random_udp','dtls_udp') OR en.tunnel_protocol='tls_tcp' AND en.tls_config->>'padding_enabled'='true' AND en.mux_config->>'enabled'='true') AND (n.protocol_version<$5 OR en.protocol_version<$5) THEN 'upgrade_required'
 WHEN en.mux_config->>'enabled'='true' AND en.tunnel_protocol IN ('plain_tcp','tls_tcp','random_tcp','plain_udp','dtls_udp','random_udp') AND (n.protocol_version<34 OR en.protocol_version<34) THEN 'upgrade_required'
 WHEN en.brutal_enabled AND en.tunnel_protocol IN ('tls_h3','plain_udp','dtls_udp','random_udp') AND (n.protocol_version<32 OR en.protocol_version<32) THEN 'upgrade_required'
 WHEN en.brutal_enabled AND en.tunnel_protocol IN ('tls_h3','plain_udp','dtls_udp','random_udp') AND (n.bandwidth_up_mbps=0 OR n.bandwidth_down_mbps=0 OR en.bandwidth_up_mbps=0 OR en.bandwidth_down_mbps=0) THEN 'bandwidth_required'
 WHEN en.tunnel_protocol='tls_h3' AND en.tls_config->'quic_padding'->>'enabled'='true' AND (n.protocol_version<29 OR en.protocol_version<29) THEN 'upgrade_required'
 WHEN en.tunnel_protocol='tls_h3' AND (n.protocol_version<28 OR en.protocol_version<28) THEN 'upgrade_required'
 WHEN en.tunnel_protocol='random_udp' AND (n.protocol_version<27 OR en.protocol_version<27) THEN 'upgrade_required'
 WHEN en.tunnel_protocol IN ('random_tcp','random_h2') AND (n.protocol_version<26 OR en.protocol_version<26) THEN 'upgrade_required'
 WHEN en.tunnel_protocol IN ('plain_udp','dtls_udp','random_udp') AND (n.protocol_version<17 OR en.protocol_version<17) THEN 'upgrade_required'
 WHEN r.protocol<>'tcp' AND (n.protocol_version<16 OR (en.id IS NOT NULL AND en.protocol_version<16)) THEN 'upgrade_required'
 WHEN r.proxy_accept='auto' AND n.protocol_version<10 THEN 'upgrade_required'
	 WHEN en.tunnel_protocol='tls_h2' AND (n.protocol_version<11 OR en.protocol_version<11) THEN 'upgrade_required'
 WHEN en.tunnel_protocol IN ('tls_tcp','plain_h2') AND (n.protocol_version<13 OR en.protocol_version<13) THEN 'upgrade_required'
	 WHEN n.sync_error<>'' OR COALESCE(en.sync_error,'')<>'' THEN 'failed' WHEN n.applied_revision<r.config_revision OR (en.id IS NOT NULL AND en.applied_revision<r.config_revision) THEN 'pending' ELSE 'active' END AS status
	 FROM rules r JOIN user_entitlements u ON u.id=r.user_id JOIN nodes n ON n.id=r.node_id LEFT JOIN nodes en ON en.id=r.egress_node_id LEFT JOIN node_groups eg ON eg.id=r.egress_group_id LEFT JOIN node_tls_inbounds ti ON ti.id=r.tls_inbound_id LEFT JOIN rule_groups g ON g.id=r.group_id
 LEFT JOIN LATERAL (
  SELECT count(*) FILTER(WHERE c.compatible) AS compatible,
   count(*) FILTER(WHERE c.compatible AND c.last_seen>now()-interval '12 seconds') AS online_compatible,
   count(*) FILTER(WHERE c.compatible AND c.bandwidth_ok) AS usable,
   count(*) FILTER(WHERE c.compatible AND c.bandwidth_ok AND c.last_seen>now()-interval '12 seconds') AS online_usable,
   count(*) FILTER(WHERE c.compatible AND c.bandwidth_ok AND c.rate=0) AS free_usable
  FROM (
   SELECT x.last_seen,n.ingress_rate+x.egress_rate AS rate,
    (n.protocol_version>=24 AND x.protocol_version>=24
     AND (n.protocol_version>=25 OR n.ingress_rate+x.egress_rate=10000)
     AND (x.tunnel_protocol<>'tls_h3' OR n.protocol_version>=28 AND x.protocol_version>=28)
     AND (x.tunnel_protocol<>'tls_h3' OR x.tls_config->'quic_padding'->>'enabled' IS DISTINCT FROM 'true' OR n.protocol_version>=29 AND x.protocol_version>=29)
     AND (x.tunnel_protocol NOT IN ('random_tcp','random_h2','random_udp','dtls_udp') AND NOT (x.tunnel_protocol='tls_tcp' AND COALESCE(x.tls_config->>'padding_enabled','false')='true' AND COALESCE(x.mux_config->>'enabled','false')='true') OR n.protocol_version>=$5 AND x.protocol_version>=$5)
     AND (x.mux_config->>'enabled' IS DISTINCT FROM 'true' OR x.tunnel_protocol NOT IN ('plain_tcp','tls_tcp','random_tcp','plain_udp','dtls_udp','random_udp') OR n.protocol_version>=34 AND x.protocol_version>=34)
     AND (NOT x.brutal_enabled OR x.tunnel_protocol NOT IN ('tls_h3','plain_udp','dtls_udp','random_udp') OR n.protocol_version>=32 AND x.protocol_version>=32)) AS compatible,
    (NOT x.brutal_enabled OR x.tunnel_protocol NOT IN ('tls_h3','plain_udp','dtls_udp','random_udp') OR n.bandwidth_up_mbps>0 AND n.bandwidth_down_mbps>0 AND x.bandwidth_up_mbps>0 AND x.bandwidth_down_mbps>0) AS bandwidth_ok
   FROM rule_outbound_routes o JOIN nodes x ON x.id=o.egress_node_id WHERE r.egress_group_id IS NOT NULL AND o.rule_id=r.id
  ) c
 ) gc ON true
 WHERE $1 OR r.user_id=$2 ORDER BY r.id DESC`, u.IsAdmin, u.ID, len(settings.TargetDenyCIDRs) > 0, len(settings.ProxyTrustedCIDRs) == 0, pb.EncryptedTunnelVersion)
	if e != nil {
		s.dbError(w, e)
		return
	}
	s.sendRowsWith(w, rows, nil, func(rule map[string]any) {
		rule["proxy_trusted_cidrs"] = settings.ProxyTrustedCIDRs
	})
}
func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) {
	id, validID := resourceID(w, r)
	if !validID {
		return
	}
	s.applyBatch(w, r, BatchInput{IDs: []int64{id}, Action: "delete"})
}

type BatchInput struct {
	IDs     []int64         `json:"ids"`
	Action  string          `json:"action"`
	GroupID int64           `json:"group_id"`
	NodeID  int64           `json:"node_id"`
	Patch   *RuleBatchPatch `json:"patch,omitempty"`
}

func (s *Server) batchRules(w http.ResponseWriter, r *http.Request) {
	var in BatchInput
	if !decode(w, r, &in) {
		return
	}
	s.applyBatch(w, r, in)
}
func (s *Server) applyBatch(w http.ResponseWriter, r *http.Request, in BatchInput) {
	if len(in.IDs) == 0 || len(in.IDs) > 500 {
		fail(w, 400, "请选择 1–500 条规则")
		return
	}
	unique := map[int64]bool{}
	for _, id := range in.IDs {
		if id <= 0 || unique[id] {
			fail(w, 400, "规则 ID 无效或重复")
			return
		}
		unique[id] = true
	}
	ctx := r.Context()
	u := ruleActor(r)
	tx, e := s.ruleTx(ctx)
	if e != nil {
		s.dbError(w, e)
		return
	}
	defer tx.Rollback(ctx)
	var count int
	e = tx.QueryRow(ctx, "SELECT count(*) FROM rules WHERE id=ANY($1) AND ($2 OR user_id=$3)", in.IDs, u.IsAdmin, u.ID).Scan(&count)
	if e != nil {
		s.dbError(w, e)
		return
	}
	if count != len(in.IDs) {
		fail(w, 403, "选择中包含不存在或无权操作的规则")
		return
	}
	switch in.Action {
	case "edit":
		if e = in.Patch.validate(); e != nil {
			break
		}
		for _, id := range in.IDs {
			var input RuleInput
			input, e = loadRule(ctx, tx, id)
			if e == nil {
				e = in.Patch.apply(&input)
			}
			if e == nil {
				_, e = putRule(ctx, tx, u, id, input)
			}
			if e != nil {
				break
			}
		}
	case "delete":
		_, e = tx.Exec(ctx, "DELETE FROM rules WHERE id=ANY($1)", in.IDs)
	case "enable", "disable":
		_, e = tx.Exec(ctx, "UPDATE rules SET enabled=$2,config_revision=(SELECT value+1 FROM revision WHERE id=1) WHERE id=ANY($1)", in.IDs, in.Action == "enable")
	case "clear":
		_, e = tx.Exec(ctx, "UPDATE rules r SET traffic_baseline=COALESCE((SELECT sum(traffic) FROM all_rule_usage WHERE rule_id=r.id),0) WHERE id=ANY($1)", in.IDs)
	case "group":
		if in.GroupID != 0 {
			var n int
			e = tx.QueryRow(ctx, "SELECT count(*) FROM rules r JOIN rule_groups g ON g.user_id=r.user_id AND g.id=$2 WHERE r.id=ANY($1)", in.IDs, in.GroupID).Scan(&n)
			if e == nil && n != len(in.IDs) {
				fail(w, 400, "规则和分组必须属于同一个用户")
				return
			}
		}
		if e == nil {
			_, e = tx.Exec(ctx, "UPDATE rules SET group_id=NULLIF($2,0) WHERE id=ANY($1)", in.IDs, in.GroupID)
		}
	case "switch":
		for _, id := range in.IDs {
			var input RuleInput
			input, e = loadRule(ctx, tx, id)
			if e != nil {
				break
			}
			if input.TLSInboundID != 0 {
				e = errors.New("共享 TLS 规则请逐条编辑并选择目标节点的 TLS 入口")
				break
			}
			input.NodeID = in.NodeID
			input.ListenPort = 0
			_, e = putRule(ctx, tx, u, id, input)
			if e != nil {
				break
			}
		}
	default:
		fail(w, 400, "未知批量操作")
		return
	}
	if e != nil {
		fail(w, 400, publicOperationError(e))
		return
	}
	if e = finishRules(ctx, tx); e != nil {
		s.dbError(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(in.IDs)})
}
func loadRule(ctx context.Context, tx pgx.Tx, id int64) (RuleInput, error) {
	var v RuleInput
	var targets, trusted, sni, alpn, origin []byte
	e := tx.QueryRow(ctx, `SELECT user_id,node_id,COALESCE(egress_node_id,0),COALESCE(egress_group_id,0),name,COALESCE(group_id,0),listen_port,targets,balance,speed_mbps,ip_limit,connection_limit,proxy_accept,proxy_send,proxy_trusted_cidrs,enabled,protocol,COALESCE(tls_inbound_id,0),sni_names,tls_alpn,origin_tls FROM rules WHERE id=$1`, id).Scan(&v.UserID, &v.NodeID, &v.EgressNodeID, &v.EgressGroupID, &v.Name, &v.GroupID, &v.ListenPort, &targets, &v.Balance, &v.SpeedMbps, &v.IPLimit, &v.ConnectionLimit, &v.ProxyAccept, &v.ProxySend, &trusted, &v.Enabled, &v.Protocol, &v.TLSInboundID, &sni, &alpn, &origin)
	if e == nil {
		e = json.Unmarshal(targets, &v.Targets)
	}
	if e == nil {
		e = json.Unmarshal(trusted, &v.ProxyTrustedCIDRs)
	}
	if e == nil {
		e = json.Unmarshal(sni, &v.SNINames)
	}
	if e == nil {
		e = json.Unmarshal(alpn, &v.TLSALPN)
	}
	if e == nil {
		e = json.Unmarshal(origin, &v.OriginTLS)
	}
	return v, e
}
func (s *Server) importRules(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Rules []RuleInput `json:"rules"`
	}
	if !decode(w, r, &in) {
		return
	}
	if len(in.Rules) == 0 || len(in.Rules) > 500 {
		fail(w, 400, "每次导入 1–500 条规则")
		return
	}
	ctx := r.Context()
	tx, e := s.ruleTx(ctx)
	if e != nil {
		s.dbError(w, e)
		return
	}
	defer tx.Rollback(ctx)
	ids := []int64{}
	for i, v := range in.Rules {
		protocols := []string{v.Protocol}
		if v.Protocol == "tcp_udp" {
			protocols = []string{"tcp", "udp"}
			if v.ListenPort == 0 {
				// Pick a common port while holding the rule transaction lock.
				err := tx.QueryRow(ctx, `SELECT p FROM nodes n CROSS JOIN LATERAL generate_series(n.port_min,n.port_max) p WHERE n.id=$1 AND NOT (n.reserved_ranges @> p) AND (NOT n.tunnel_exit_enabled OR n.tunnel_listen_port<>p) AND NOT EXISTS(SELECT 1 FROM rule_ports rp WHERE rp.node_id=n.id AND rp.listen_port=p) ORDER BY random() LIMIT 1`, v.NodeID).Scan(&v.ListenPort)
				if err != nil {
					fail(w, 400, fmt.Sprintf("第 %d 条：没有可分配的共同端口；本次导入未保存", i+1))
					return
				}
			}
		}
		if len(ids)+len(protocols) > 500 {
			fail(w, 400, "拆分后每次最多导入 500 条规则；本次导入未保存")
			return
		}
		for _, protocol := range protocols {
			v.Protocol = protocol
			id, err := putRule(ctx, tx, ruleActor(r), 0, v)
			if err != nil {
				fail(w, 400, fmt.Sprintf("第 %d 条：%s；本次导入未保存", i+1, publicOperationError(err)))
				return
			}
			ids = append(ids, id)
		}
	}
	if e = finishRules(ctx, tx); e != nil {
		s.dbError(w, e)
		return
	}
	writeJSON(w, 200, map[string]any{"ids": ids})
}
func (s *Server) ruleStats(w http.ResponseWriter, r *http.Request) {
	u := ruleActor(r)
	id, _ := strconv.ParseInt(r.URL.Query().Get("rule_id"), 10, 64)
	if id != 0 {
		var ok bool
		if e := s.Pool.QueryRow(r.Context(), "SELECT EXISTS(SELECT 1 FROM rules WHERE id=$1 AND user_id=$2)", id, u.ID).Scan(&ok); e != nil {
			s.dbError(w, e)
			return
		}
		if !ok {
			fail(w, 404, "规则不存在")
			return
		}
	}
	rows, e := s.Pool.Query(r.Context(), `SELECT date_trunc('hour',observed_at) AS time,sum(traffic_bytes)::bigint AS bytes
 FROM rule_traffic_chart WHERE observed_at>now()-interval '24 hours' AND user_id=$1 AND ($2::bigint=0 OR rule_id=$2)
 GROUP BY 1 ORDER BY 1`, u.ID, id)
	if e != nil {
		s.dbError(w, e)
		return
	}
	v, e := pgx.CollectRows(rows, pgx.RowToMap)
	if e != nil {
		s.dbError(w, e)
		return
	}
	writeJSON(w, 200, v)
}
