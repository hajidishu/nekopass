package control

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/tlsinbound"
	"github.com/nekopass/nekopass/internal/tunnel"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const GrantWindow int64 = 256 << 20
const MaxControlMessageBytes = 16 << 20

type StreamServer struct {
	pb.UnimplementedControlServer
	Server *Server
}

func agentToken(ctx context.Context) (string, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	tokens := md.Get("authorization")
	if len(tokens) != 1 || !strings.HasPrefix(tokens[0], "Bearer ") {
		return "", status.Error(codes.Unauthenticated, "node token required")
	}
	return strings.TrimPrefix(tokens[0], "Bearer "), nil
}

type reportDB interface {
	Begin(context.Context) (pgx.Tx, error)
}

func (s *StreamServer) Connect(stream pb.Control_ConnectServer) error {
	ctx := stream.Context()
	presentedToken, e := agentToken(ctx)
	if e != nil {
		return e
	}
	node, e := s.Server.nodeForToken(ctx, presentedToken)
	if errors.Is(e, pgx.ErrNoRows) {
		return status.Error(codes.Unauthenticated, "invalid node token")
	}
	if e != nil {
		return e
	}
	report, e := stream.Recv()
	if e != nil {
		return e
	}
	version := report.ProtocolVersion
	incremental := version >= pb.IncrementalUsageVersion
	var conn reportDB = s.Server.Pool
	if !incremental {
		// Old agents still share cumulative counters and require exclusivity.
		legacy, err := pgx.ConnectConfig(ctx, s.Server.Pool.Config().ConnConfig.Copy())
		if err != nil {
			return err
		}
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = legacy.Close(closeCtx)
		}()
		var locked bool
		if err = legacy.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", -node.ID).Scan(&locked); err != nil {
			return err
		}
		if !locked {
			return status.Error(codes.AlreadyExists, "legacy node already connected")
		}
		conn = legacy
	}
	for {
		if version < 5 {
			return status.Error(codes.FailedPrecondition, "upgrade Agent to protocol v5 or newer")
		}
		if report.ProtocolVersion != version || !incremental && (len(report.InstanceId) < 16 || len(report.InstanceId) > 128 || len(report.Usage) > 10000 || len(report.RuleUsage) > 100000 || len(report.RequestUsers) > 10000) {
			return status.Error(codes.InvalidArgument, "invalid report")
		}
		result, e := s.exchangeWithCredential(ctx, conn, node.ID, report, Hash(presentedToken))
		if e != nil {
			if _, ok := status.FromError(e); ok {
				return e
			}
			return status.Error(codes.FailedPrecondition, publicOperationError(e))
		}
		if version >= pb.MultiDDNSVersion {
			result.DdnsPreview = s.Server.ddnsPreviews.exchange(node.ID, report.DdnsPreview)
		}
		if report.ProtocolVersion >= pb.RuleDiagnosticVersion {
			result.RuleDiagnostic = s.Server.diagnostics.exchange(node.ID, result.Revision, report.RuleDiagnostic)
		}
		// gRPC checks its send limit after marshaling. Reject an oversized
		// snapshot here rather than allocating that entire wire buffer on each
		// reconnect before gRPC returns the same size-limit error.
		if proto.Size(result) > MaxControlMessageBytes {
			return status.Error(codes.ResourceExhausted, "node configuration exceeds 16 MiB; reduce rules or egress group size")
		}
		if e = stream.Send(result); e != nil {
			return e
		}
		if report, e = stream.Recv(); e != nil {
			return e
		}
	}
}

func (s *StreamServer) exchange(ctx context.Context, conn reportDB, nodeID int64, r *pb.AgentMessage) (*pb.ControlMessage, error) {
	return s.exchangeWithCredential(ctx, conn, nodeID, r, "")
}
func (s *StreamServer) exchangeWithCredential(ctx context.Context, conn reportDB, nodeID int64, r *pb.AgentMessage, expectedHash string) (*pb.ControlMessage, error) {
	incremental := r.ProtocolVersion >= pb.IncrementalUsageVersion
	if incremental {
		if e := recordAgentHeartbeat(ctx, conn, nodeID, r, expectedHash); e != nil {
			return nil, e
		}
	}
	tx, e := conn.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	if !incremental {
		if e = acceptLegacyReport(ctx, tx, nodeID, r, expectedHash); e != nil {
			return nil, e
		}
	}
	return s.buildControlSnapshot(ctx, tx, nodeID, r, incremental)
}

func acceptLegacyReport(ctx context.Context, tx pgx.Tx, nodeID int64, r *pb.AgentMessage, expectedHash string) error {
	var instance, currentHash string
	var previousProtocolVersion int32
	var incremental bool
	e := tx.QueryRow(ctx, "SELECT instance_id,token_hash,protocol_version,EXISTS(SELECT 1 FROM incremental_nodes WHERE node_id=$1) FROM nodes WHERE id=$1 FOR UPDATE", nodeID).Scan(&instance, &currentHash, &previousProtocolVersion, &incremental)
	if errors.Is(e, pgx.ErrNoRows) && expectedHash != "" {
		return status.Error(codes.Unauthenticated, "invalid node token")
	}
	if e != nil {
		return e
	}
	if incremental || previousProtocolVersion >= pb.IncrementalUsageVersion && expectedHash != "" {
		return status.Error(codes.Unauthenticated, "node switched to incremental reporting; upgrade Agent")
	}
	if expectedHash != "" && expectedHash != currentHash {
		return status.Error(codes.Unauthenticated, "invalid node token")
	}
	if r.ProtocolVersion > 0 && r.ProtocolVersion < 6 {
		var requiresTunnel bool
		e = tx.QueryRow(ctx, `SELECT n.tunnel_exit_enabled OR EXISTS(SELECT 1 FROM rules WHERE node_id=$1 AND egress_node_id IS NOT NULL) FROM nodes n WHERE n.id=$1`, nodeID).Scan(&requiresTunnel)
		if e != nil {
			return e
		}
		if requiresTunnel {
			return errors.New("upgrade this Agent to protocol v6 before using node-to-node tunnels")
		}
	}
	if r.ProtocolVersion > 0 && r.ProtocolVersion < 7 {
		var requiresTLS bool
		e = tx.QueryRow(ctx, `SELECT (n.tunnel_exit_enabled AND n.tunnel_protocol='tls_h2') OR EXISTS(SELECT 1 FROM rules r JOIN nodes exit ON exit.id=r.egress_node_id WHERE r.node_id=$1 AND exit.tunnel_protocol='tls_h2') FROM nodes n WHERE n.id=$1`, nodeID).Scan(&requiresTLS)
		if e != nil {
			return e
		}
		if requiresTLS {
			return errors.New("upgrade this Agent to protocol v7 before using TLS HTTP/2 tunnels")
		}
	}
	if e = validateStateRestore(r, expectedHash); e != nil {
		return e
	}
	if instance != "" && instance != r.InstanceId {
		if !r.RestoreState {
			return errors.New("node state identity changed; create a new node instead of deleting or cloning agent state")
		}
	}
	if r.RestoreState {
		if e = settleLostNodeState(ctx, tx, nodeID); e != nil {
			return e
		}
	}
	_, e = tx.Exec(ctx, "UPDATE nodes SET instance_id=$2,last_seen=now(),first_connected_at=COALESCE(first_connected_at,now()),applied_revision=$3,sync_error=$4,active_connections=$5,protocol_version=$6,acme_ack=$7 WHERE id=$1", nodeID, r.InstanceId, r.AppliedRevision, truncate(r.Error, 4000), r.ActiveConnections, r.ProtocolVersion, r.AcmeAck)
	if e != nil {
		return e
	}
	sort.Slice(r.Usage, func(i, j int) bool { return r.Usage[i].UserId < r.Usage[j].UserId })
	if r.ProtocolVersion < 25 {
		var incompatible bool
		if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM grants WHERE node_id=$1 AND charged_bytes<>traffic)", nodeID).Scan(&incompatible); e != nil {
			return e
		}
		if incompatible && previousProtocolVersion >= 25 {
			return errors.New("upgrade Agent to preserve metered accounting")
		}
		if _, e = tx.Exec(ctx, "UPDATE grants SET charged_bytes=traffic WHERE node_id=$1 AND charged_bytes<>traffic", nodeID); e != nil {
			return e
		}
	}
	for _, u := range r.Usage {
		charged := u.Traffic
		if r.ProtocolVersion >= 25 {
			charged = u.ChargedBytes
		}
		if u.QuotaEpoch < 0 || u.Spent < 0 || u.Released < 0 || u.Traffic < 0 || u.UnlimitedSpent < 0 || u.Spent > math.MaxInt64-u.UnlimitedSpent || charged < 0 || charged > u.Spent+u.UnlimitedSpent {
			return errors.New("invalid usage counters")
		}
		var issued, spent, released, traffic, unlimitedSpent, previousCharged int64
		var unlimitedOpen bool
		e = tx.QueryRow(ctx, "SELECT issued,spent,released,traffic,unlimited_spent,unlimited_open,charged_bytes FROM grants WHERE node_id=$1 AND user_id=$2 AND quota_epoch=$3 FOR UPDATE", nodeID, u.UserId, u.QuotaEpoch).Scan(&issued, &spent, &released, &traffic, &unlimitedSpent, &unlimitedOpen, &previousCharged)
		if errors.Is(e, pgx.ErrNoRows) && u.Spent == 0 && u.Released == 0 && u.Traffic == 0 && u.UnlimitedSpent == 0 {
			continue
		}
		if e != nil {
			return e
		}
		if u.UnlimitedSpent < unlimitedSpent || (u.UnlimitedSpent > unlimitedSpent && !unlimitedOpen) || u.Spent < spent || u.Released < released || u.Traffic < traffic || charged < previousCharged || u.Spent > issued || u.Released > issued-u.Spent {
			return errors.New("usage counters regressed or exceeded grant; retain the original agent state")
		}
		_, e = tx.Exec(ctx, "UPDATE grants SET spent=$3,released=$4,traffic=$5,unlimited_spent=$6,unlimited_open=unlimited_open AND $7,charged_bytes=$9 WHERE node_id=$1 AND user_id=$2 AND quota_epoch=$8", nodeID, u.UserId, u.Spent, u.Released, u.Traffic, u.UnlimitedSpent, u.QuotaUnlimited, u.QuotaEpoch, charged)
		if e != nil {
			return e
		}
	}
	var ruleIDs, owners, deltas []int64
	for _, u := range r.RuleUsage {
		if u.Traffic < 0 {
			return errors.New("negative rule usage")
		}
		var before, owner int64
		e = tx.QueryRow(ctx, "SELECT traffic,user_id FROM rule_usage WHERE node_id=$1 AND rule_id=$2 FOR UPDATE", nodeID, u.RuleId).Scan(&before, &owner)
		if errors.Is(e, pgx.ErrNoRows) {
			continue
		}
		if e != nil {
			return e
		}
		if u.Traffic > before {
			if _, e = tx.Exec(ctx, "UPDATE rule_usage SET traffic=$3 WHERE node_id=$1 AND rule_id=$2", nodeID, u.RuleId, u.Traffic); e != nil {
				return e
			}
			ruleIDs = append(ruleIDs, u.RuleId)
			owners = append(owners, owner)
			deltas = append(deltas, u.Traffic-before)
		}
	}
	if len(deltas) > 0 {
		// Older cumulative reports cannot identify the selected exit or rate.
		if _, e = tx.Exec(ctx, `INSERT INTO traffic_daily(day,user_id,rule_id,node_id,egress_id,rate,traffic)
 SELECT (now() AT TIME ZONE 'Asia/Shanghai')::date,user_id,rule_id,$1,-1,-1,sum(bytes)
 FROM unnest($2::bigint[],$3::bigint[],$4::bigint[]) d(rule_id,user_id,bytes)
 GROUP BY user_id,rule_id ORDER BY user_id,rule_id `+upsertDaily, nodeID, ruleIDs, owners, deltas); e != nil {
			return e
		}
		if _, e = tx.Exec(ctx, `INSERT INTO rule_traffic_minute(bucket_at,node_id,rule_id,user_id,traffic_bytes)
 SELECT date_trunc('minute',now(),'UTC'),$1::bigint,rule_id,user_id,sum(traffic_bytes)::bigint
 FROM unnest($2::bigint[],$3::bigint[],$4::bigint[]) AS delta(rule_id,user_id,traffic_bytes)
 GROUP BY rule_id,user_id
 ON CONFLICT(bucket_at,node_id,rule_id) DO UPDATE SET traffic_bytes=rule_traffic_minute.traffic_bytes+excluded.traffic_bytes`, nodeID, ruleIDs, owners, deltas); e != nil {
			return e
		}
	}
	// Every allocator locks the user row first. Concurrent nodes cannot over-allocate its quota.
	sort.Slice(r.RequestUsers, func(i, j int) bool { return r.RequestUsers[i] < r.RequestUsers[j] })
	seen := map[int64]bool{}
	for _, id := range r.RequestUsers {
		if seen[id] {
			continue
		}
		seen[id] = true
		var quota, speed, epoch, baseline int64
		if _, e = tx.Exec(ctx, "SELECT id FROM users WHERE id=$1 FOR UPDATE", id); e != nil {
			return e
		}
		e = tx.QueryRow(ctx, `SELECT quota_bytes,speed_bps,quota_epoch,traffic_base_bytes FROM user_entitlements WHERE id=$1 AND enabled AND (expires_at IS NULL OR expires_at>now())
   AND EXISTS(SELECT 1 FROM user_nodes WHERE user_id=$1 AND node_id=$2)`, id, nodeID).Scan(&quota, &speed, &epoch, &baseline)
		if errors.Is(e, pgx.ErrNoRows) {
			continue
		}
		if e != nil {
			return e
		}
		if quota < 0 {
			continue
		}
		var allocated int64
		e = tx.QueryRow(ctx, "SELECT COALESCE(sum(issued-released+unlimited_spent),0)::bigint FROM current_grants WHERE user_id=$1", id).Scan(&allocated)
		if e != nil {
			return e
		}
		_, e = tx.Exec(ctx, "INSERT INTO grants(node_id,user_id,quota_epoch) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", nodeID, id, epoch)
		if e != nil {
			return e
		}
		var available int64
		e = tx.QueryRow(ctx, "SELECT issued-spent-released FROM grants WHERE node_id=$1 AND user_id=$2 AND quota_epoch=$3", nodeID, id, epoch).Scan(&available)
		if e != nil {
			return e
		}
		window := max(GrantWindow, min(speed*10, 16<<30))
		if speed == 0 {
			window = 16 << 30
		}
		more := min(window-available, quota-baseline-allocated)
		if more > 0 {
			_, e = tx.Exec(ctx, "UPDATE grants SET issued=issued+$3 WHERE node_id=$1 AND user_id=$2 AND quota_epoch=$4", nodeID, id, more, epoch)
			if e != nil {
				return e
			}
		}
	}
	// Unlimited authorization is persisted before sending a policy, so offline
	// reports remain valid after a plan changes. A finite-mode report closes it.
	if _, e = tx.Exec(ctx, `INSERT INTO grants(node_id,user_id,unlimited_open,quota_epoch)
 SELECT $1,u.id,true,u.quota_epoch FROM user_entitlements u JOIN user_nodes n ON n.user_id=u.id AND n.node_id=$1 WHERE u.quota_bytes=-1
 ON CONFLICT(node_id,user_id,quota_epoch) DO UPDATE SET unlimited_open=true WHERE NOT grants.unlimited_open`, nodeID); e != nil {
		return e
	}
	if r.ProtocolVersion >= 25 {
		if _, e = tx.Exec(ctx, `INSERT INTO grants(node_id,user_id,quota_epoch) SELECT $1,u.id,u.quota_epoch FROM user_entitlements u JOIN user_nodes n ON n.user_id=u.id AND n.node_id=$1 ON CONFLICT DO NOTHING`, nodeID); e != nil {
			return e
		}
	}
	return nil
}

func (s *StreamServer) buildControlSnapshot(ctx context.Context, tx pgx.Tx, nodeID int64, r *pb.AgentMessage, incremental bool) (*pb.ControlMessage, error) {
	out := &pb.ControlMessage{Node: &pb.NodeConfig{}}
	if !incremental {
		out.AcknowledgedUsage = r.Usage
	}
	settings, e := readSystemSettings(ctx, tx)
	if e != nil {
		return nil, e
	}
	out.Node.SecurityConfigured = true
	out.Node.ProxyTrustedCidrs = settings.ProxyTrustedCIDRs
	out.Node.ProxyNyanpassCompat = settings.ProxyNyanpassCompat
	out.Node.TargetDenyCidrs = settings.TargetDenyCIDRs
	out.Node.ReportPublicIp = r.ProtocolVersion >= 18 && settings.Telegram.Enabled && settings.Telegram.Token != "" && len(settings.Telegram.NotificationChatIDs) > 0
	if e = tx.QueryRow(ctx, "SELECT udp_idle_timeout_seconds FROM nodes WHERE id=$1", nodeID).Scan(&out.Node.UdpIdleTimeoutSeconds); e != nil {
		return nil, e
	}
	var interfaces []byte
	e = tx.QueryRow(ctx, `SELECT id,enabled,listen_host,port_min,port_max,max_connections,dial_timeout_seconds,idle_timeout_seconds,probe_interval_seconds,disk_path,network_interfaces,tunnel_exit_enabled,tunnel_listen_host,tunnel_listen_port,tunnel_protocol,source_ip FROM nodes WHERE id=$1`, nodeID).Scan(&out.Node.NodeId, &out.Node.Enabled, &out.Node.ListenHost, &out.Node.PortMin, &out.Node.PortMax, &out.Node.MaxConnections, &out.Node.DialTimeoutSeconds, &out.Node.IdleTimeoutSeconds, &out.Node.ProbeIntervalSeconds, &out.Node.DiskPath, &interfaces, &out.Node.TunnelExitEnabled, &out.Node.TunnelListenHost, &out.Node.TunnelListenPort, &out.Node.TunnelProtocol, &out.Node.SourceIp)
	if e != nil {
		return nil, e
	}
	if e = json.Unmarshal(interfaces, &out.Node.NetworkInterfaces); e != nil {
		return nil, e
	}
	if r.Probe != nil && validProbe(r.Probe) {
		if e = acceptProbe(ctx, tx, nodeID, r.Probe, time.Now(), r.ActiveConnections); e != nil {
			return nil, e
		}
	}

	e = tx.QueryRow(ctx, "SELECT value FROM revision WHERE id=1").Scan(&out.Revision)
	if e != nil {
		return nil, e
	}
	rows, e := tx.Query(ctx, `SELECT u.id,(u.enabled AND ($2 OR u.quota_bytes<0 OR (u.traffic_base_bytes<u.quota_bytes AND u.traffic_base_bytes+COALESCE((SELECT sum(issued-released+unlimited_spent) FROM current_grants WHERE user_id=u.id),0)<=u.quota_bytes))),
 COALESCE(extract(epoch FROM CASE WHEN $2 THEN u.expires_at ELSE LEAST(u.expires_at,u.next_reset_at) END)::bigint,0),
 u.speed_bps,CASE WHEN $2 THEN 0 ELSE COALESCE(g.issued,0) END,u.max_connections,u.ip_limit,(u.quota_bytes=-1),u.quota_epoch
 FROM user_entitlements u
 JOIN user_nodes n ON n.user_id=u.id LEFT JOIN grants g ON g.user_id=u.id AND g.node_id=n.node_id AND g.quota_epoch=u.quota_epoch
 WHERE n.node_id=$1 ORDER BY u.id`, nodeID, incremental)
	if e != nil {
		return nil, e
	}
	for rows.Next() {
		u := &pb.UserPolicy{}
		if e = rows.Scan(&u.Id, &u.Enabled, &u.ExpiresUnix, &u.SpeedBps, &u.Issued, &u.MaxConnections, &u.IpLimit, &u.QuotaUnlimited, &u.QuotaEpoch); e != nil {
			rows.Close()
			return nil, e
		}
		out.Users = append(out.Users, u)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	rows, e = tx.Query(ctx, `SELECT r.id,r.user_id,nn.listen_host,r.listen_port,r.target_host,r.target_port,r.enabled,r.targets,r.balance,
 COALESCE(LEAST(NULLIF(r.speed_mbps*125000,0),NULLIF(u.rule_speed_bps,0)),0),
 COALESCE(LEAST(NULLIF(r.ip_limit,0),NULLIF(u.rule_ip_limit,0)),0),
	 COALESCE(LEAST(NULLIF(r.connection_limit,0),NULLIF(u.rule_connection_limit,0)),0),r.proxy_accept,r.proxy_send,r.proxy_trusted_cidrs,COALESCE(r.egress_node_id,0),COALESCE(en.tunnel_public_host,''),COALESCE(en.tunnel_listen_port,0),COALESCE(l.token,''),COALESCE(en.tunnel_protocol,''),u.quota_epoch,r.protocol,COALESCE(r.tls_inbound_id,0),r.sni_names,r.tls_alpn,r.origin_tls,COALESCE(r.egress_group_id,0) FROM rules r JOIN nodes nn ON nn.id=r.node_id JOIN user_entitlements u ON u.id=r.user_id JOIN user_nodes n ON n.user_id=r.user_id AND n.node_id=r.node_id LEFT JOIN nodes en ON en.id=r.egress_node_id AND en.enabled AND en.tunnel_exit_enabled LEFT JOIN node_tunnel_links l ON l.ingress_node_id=r.node_id AND l.egress_node_id=r.egress_node_id WHERE r.node_id=$1 AND nn.ingress_enabled ORDER BY r.id`, nodeID)
	if e != nil {
		return nil, e
	}
	for rows.Next() {
		v := &pb.Rule{}
		var targets, trusted, sni, alpn, origin []byte
		if e = rows.Scan(&v.Id, &v.UserId, &v.ListenHost, &v.ListenPort, &v.TargetHost, &v.TargetPort, &v.Enabled, &targets, &v.Balance, &v.SpeedBps, &v.IpLimit, &v.ConnectionLimit, &v.ProxyAccept, &v.ProxySend, &trusted, &v.EgressNodeId, &v.TunnelHost, &v.TunnelPort, &v.TunnelToken, &v.TunnelProtocol, &v.QuotaEpoch, &v.Protocol, &v.TlsInboundId, &sni, &alpn, &origin, &v.EgressGroupId); e != nil {
			rows.Close()
			return nil, e
		}
		if e = json.Unmarshal(targets, &v.Targets); e != nil {
			rows.Close()
			return nil, e
		}
		if e = json.Unmarshal(trusted, &v.ProxyTrustedCidrs); e != nil {
			rows.Close()
			return nil, e
		}
		var originConfig tlsinbound.OriginTLS
		if e = json.Unmarshal(sni, &v.SniNames); e == nil {
			e = json.Unmarshal(alpn, &v.TlsAlpn)
		}
		if e == nil {
			e = json.Unmarshal(origin, &originConfig)
		}
		if e != nil {
			rows.Close()
			return nil, e
		}
		v.OriginTls = &pb.OriginTLSConfig{Enabled: originConfig.Enabled, ServerName: originConfig.ServerName, RootCa: originConfig.RootCA, Alpn: originConfig.ALPN}
		if v.TlsInboundId != 0 && r.ProtocolVersion < 21 || originConfig.Enabled && r.ProtocolVersion < 20 {
			v.Enabled = false
		}
		v.ProxyTrustedCidrs = settings.ProxyTrustedCIDRs
		if v.ProxyAccept != "off" && len(settings.ProxyTrustedCIDRs) == 0 {
			v.Enabled = false
		}
		v.IngressNodeId = nodeID
		if incremental {
			v.QuotaEpoch = 0
		}
		// Older Agents cannot detect both PROXY header versions. Keep other rules
		// and the update channel usable, but never downgrade an enabled receiver.
		if v.ProxyAccept == "auto" && r.ProtocolVersion < 10 {
			v.Enabled = false
		}
		if v.EgressNodeId != 0 && (v.TunnelHost == "" || v.TunnelToken == "" || v.TunnelPort == 0) {
			v.Enabled = false
		}
		if v.Protocol != "tcp" && r.ProtocolVersion < 16 {
			v.Enabled = false
		}
		out.Rules = append(out.Rules, v)
	}
	e = rows.Err()
	rows.Close()
	if e != nil {
		return nil, e
	}
	if out.Node.TunnelExitEnabled {
		rows, e = tx.Query(ctx, `SELECT l.ingress_node_id,l.token FROM node_tunnel_links l JOIN nodes ingress ON ingress.id=l.ingress_node_id AND ingress.ingress_enabled WHERE l.egress_node_id=$1 ORDER BY l.ingress_node_id`, nodeID)
		if e != nil {
			return nil, e
		}
		for rows.Next() {
			v := &pb.TunnelLink{}
			if e = rows.Scan(&v.IngressNodeId, &v.Token); e != nil {
				rows.Close()
				return nil, e
			}
			out.TunnelLinks = append(out.TunnelLinks, v)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return nil, e
		}
		rows, e = tx.Query(ctx, `SELECT r.id,r.node_id,r.targets,r.user_id,
 CASE WHEN agent.node_id IS NOT NULL THEN 0 ELSE u.quota_epoch END,
 COALESCE(extract(epoch FROM CASE WHEN agent.node_id IS NOT NULL THEN u.expires_at ELSE LEAST(u.expires_at,u.next_reset_at) END)::bigint,0),r.protocol
 FROM rules r JOIN user_entitlements u ON u.id=r.user_id
 JOIN user_nodes ingress ON ingress.user_id=r.user_id AND ingress.node_id=r.node_id
 JOIN rule_outbound_routes outbound ON outbound.rule_id=r.id LEFT JOIN incremental_nodes agent ON agent.node_id=r.node_id
 WHERE outbound.egress_node_id=$1 AND EXISTS(SELECT 1 FROM nodes source WHERE source.id=r.node_id AND source.ingress_enabled)
 AND r.enabled AND u.enabled AND (u.expires_at IS NULL OR u.expires_at>now()) ORDER BY r.id`, nodeID)
		if e != nil {
			return nil, e
		}
		for rows.Next() {
			v := &pb.EgressRule{}
			var targets []byte
			if e = rows.Scan(&v.RuleId, &v.IngressNodeId, &targets, &v.UserId, &v.QuotaEpoch, &v.ExpiresUnix, &v.Protocol); e != nil {
				rows.Close()
				return nil, e
			}
			if e = json.Unmarshal(targets, &v.Targets); e != nil {
				rows.Close()
				return nil, e
			}
			if v.Protocol != "tcp" && r.ProtocolVersion < 16 {
				continue
			}
			out.EgressRules = append(out.EgressRules, v)
		}
		e = rows.Err()
		rows.Close()
		if e != nil {
			return nil, e
		}
	}
	if e = appendTLSInboundControl(ctx, tx, nodeID, out); e != nil {
		return nil, e
	}
	for _, rule := range out.Rules {
		if out.Node.TlsInboundOnly && rule.Protocol == "tcp" && rule.TlsInboundId == 0 {
			rule.Enabled = false
		}
	}
	originalRuleCount := len(out.Rules)
	groupDrafts, groupErr := appendGroupDrafts(ctx, tx, out)
	if groupErr != nil {
		return nil, groupErr
	}
	if e = appendTLSControl(ctx, tx, nodeID, out); e != nil {
		return nil, e
	}
	if e = appendRandomControl(ctx, tx, nodeID, out); e != nil {
		return nil, e
	}
	// Legacy agents terminate TLS. Do not send them shared listener resources.
	if e = appendBrutalControl(ctx, tx, r.ProtocolVersion, out); e != nil {
		return nil, e
	}
	if e = appendMuxControl(ctx, tx, r.ProtocolVersion, out); e != nil {
		return nil, e
	}
	if r.ProtocolVersion < 21 {
		out.Node.TlsInbounds = nil
	}

	tlsVersions := map[int64]int{}
	for _, rule := range out.Rules {
		if rule.EgressNodeId != 0 {
			version, known := tlsVersions[rule.EgressNodeId]
			if !known {
				if e = tx.QueryRow(ctx, "SELECT protocol_version FROM nodes WHERE id=$1", rule.EgressNodeId).Scan(&version); e != nil {
					return nil, e
				}
				tlsVersions[rule.EgressNodeId] = version
			}
			if rule.Protocol != "tcp" && version < 16 {
				rule.Enabled = false
			}
			if !encryptedRuleSupported(rule, r.ProtocolVersion, int32(version)) {
				rule.Enabled = false
			}
			if rule.TunnelProtocol == "tls_tcp" && rule.Tls.GetPaddingEnabled() && (r.ProtocolVersion < 23 || version < 23) {
				rule.Enabled = false
			}
			if rule.TunnelProtocol == "tls_h3" && rule.Tls.GetQuicPadding().GetEnabled() && (r.ProtocolVersion < 29 || version < 29) {
				rule.Enabled = false
			}
			if rule.Tls != nil {
				rule.Tls.SequenceAuth = r.ProtocolVersion >= 14 && version >= 14
			}
			if len(settings.TargetDenyCIDRs) > 0 && version < 14 {
				rule.Enabled = false
			}
			if r.ProtocolVersion < int32(tunnel.MinimumVersion(rule.TunnelProtocol)) || version < tunnel.MinimumVersion(rule.TunnelProtocol) {
				rule.Enabled = false
			}
		}
	}
	finishGroupDrafts(out, groupDrafts, r.ProtocolVersion, originalRuleCount)
	if r.ProtocolVersion < pb.EncryptedTunnelVersion && encryptedWireRequired(out.Node.TunnelProtocol, out.Node.Tls.GetPaddingEnabled(), out.Node.Mux.GetEnabled()) {
		out.Node.TunnelExitEnabled = false
		out.TunnelLinks = nil
		out.EgressRules = nil
	}
	if out.Node.TunnelProtocol == "tls_tcp" && out.Node.Tls.GetPaddingEnabled() && r.ProtocolVersion < 23 {
		out.Node.TunnelExitEnabled = false
	}
	if out.Node.TunnelProtocol == "tls_h3" && out.Node.Tls.GetQuicPadding().GetEnabled() && r.ProtocolVersion < 29 {
		out.Node.TunnelExitEnabled = false
		out.TunnelLinks = nil
		out.EgressRules = nil
	}
	if out.Node.TunnelExitEnabled && (tunnel.UDP(out.Node.TunnelProtocol) || tunnel.Random(out.Node.TunnelProtocol) || tunnel.H3(out.Node.TunnelProtocol)) && r.ProtocolVersion < int32(tunnel.MinimumVersion(out.Node.TunnelProtocol)) {
		out.Node.TunnelExitEnabled = false
		out.TunnelLinks = nil
		out.EgressRules = nil
	}
	if out.Node.TunnelExitEnabled && (out.Node.TunnelProtocol == "tls_tcp" || out.Node.TunnelProtocol == "plain_h2") && r.ProtocolVersion < 13 {
		out.Node.TunnelExitEnabled = false
		out.TunnelLinks = nil
		out.EgressRules = nil
	}
	// Older agents cannot enforce target ACLs; retain probe/update control, fail forwarding closed.
	if len(settings.TargetDenyCIDRs) > 0 && r.ProtocolVersion < 14 || out.Node.SourceIp != "" && r.ProtocolVersion < pb.SourceIPVersion {
		out.Node.Enabled = false
		out.Node.TunnelExitEnabled = false
		for _, rule := range out.Rules {
			rule.Enabled = false
		}
		out.EgressRules = nil
		out.TunnelLinks = nil
	}
	if e = appendMeteringControl(ctx, tx, nodeID, r.ProtocolVersion, out); e != nil {
		return nil, e
	}
	if incremental {
		if e = appendBillingRoutes(ctx, tx, nodeID, out.Rules); e != nil {
			return nil, e
		}
	}
	if e = appendIPRecoveryControl(ctx, tx, nodeID, out); e != nil {
		return nil, e
	}
	if e = appendDDNSControl(ctx, tx, nodeID, out); e != nil {
		return nil, e
	}
	if incremental {
		if config := out.Node.IpRecovery; config != nil {
			out.Node.IpRecovery = &pb.IPRecoveryConfig{Enabled: config.Enabled, Generation: config.Generation, TargetIp: config.TargetIp}
		}
		if r.ProtocolVersion >= pb.IPv6SlotsVersion && len(out.Node.Ipv6Slots) > 0 {
			if e = acceptV6Observations(ctx, tx, nodeID, out.Node.Ipv6Slots, r.Ipv6Reports); e != nil {
				return nil, e
			}
		}
		if e = acceptRecoveryObservation(ctx, tx, nodeID, r.IpRecoveryStatus); e != nil {
			return nil, e
		}
		if r.ProtocolVersion >= pb.MultiDDNSVersion {
			for _, report := range r.DdnsReports {
				if report.GetTaskId() > 0 {
					if e = acceptDDNSObservation(ctx, tx, nodeID, report); e != nil {
						return nil, e
					}
				}
			}
		}
		if e = acceptDDNSObservation(ctx, tx, nodeID, r.DdnsStatus); e != nil {
			return nil, e
		}
		if out.Node.IpRecovery.GetEnabled() || len(out.Node.Ipv6Slots) > 0 {
			if e = tx.QueryRow(ctx, `SELECT greatest(COALESCE((durable->>'last_changed_unix')::bigint,0),COALESCE((v6_status->>'last_changed_unix')::bigint,0))
 FROM node_ip_recovery WHERE node_id=$1`, nodeID).Scan(&out.Node.RefreshAddressesUnix); e != nil {
				return nil, e
			}
		}
	} else {
		if e = acceptIPRecoveryReport(ctx, tx, nodeID, r.IpRecoveryStatus); e != nil {
			return nil, e
		}
		if e = acceptDDNSReport(ctx, tx, nodeID, r.DdnsStatus); e != nil {
			return nil, e
		}
	}
	if e = acceptPublicIPReport(ctx, tx, nodeID, r.PublicIp, settings); e != nil {
		return nil, e
	}
	if e = updateControl(ctx, tx, nodeID, r, out); e != nil {
		return nil, e
	}
	if !incremental {
		if e = appendStateRestore(ctx, tx, nodeID, r, out); e != nil {
			return nil, e
		}
	}
	if e = tx.Commit(ctx); e != nil {
		return nil, e
	}
	return out, nil
}
func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
