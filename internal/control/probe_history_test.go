package control

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"strings"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/telegram"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

func TestProbeTrafficDayBoundaries(t *testing.T) {
	end := time.Date(2026, 10, 29, 0, 0, 5, 0, probeLocation)
	days := splitProbeTraffic(end.Add(-10*time.Second), end, 101, 203)
	if len(days) != 2 || days[0].RX != 50 || days[1].RX != 51 || days[0].TX != 101 || days[1].TX != 102 {
		t.Fatal(days)
	}
	for _, start := range []time.Time{end, end.Add(time.Second), end.Add(-40 * 24 * time.Hour)} {
		days = splitProbeTraffic(start, end, 100000, 200000)
		if len(days) == 0 || len(days) > 30 {
			t.Fatal("unbounded daily history", len(days))
		}
		for _, d := range days {
			if d.RX < 0 || d.TX < 0 {
				t.Fatal("negative allocation")
			}
		}
	}
	days = splitProbeTraffic(end.Add(-time.Second), end, math.MaxInt64, math.MaxInt64)
	if len(days) != 1 || days[0].RX != math.MaxInt64 {
		t.Fatal("large byte count overflow", days)
	}
}

func TestProbeValidatesNewFields(t *testing.T) {
	base := func() *pb.Probe {
		return &pb.Probe{SampledAt: 1, BootId: "boot-fixture", NetworkCountersReady: true, NetworkCounters: []*pb.InterfaceTraffic{{Name: "eth0", RxBytes: 100, TxBytes: 200}}}
	}
	if !validProbe(base()) {
		t.Fatal("valid counters rejected")
	}
	for _, change := range []func(*pb.Probe){
		func(p *pb.Probe) { p.DiskReadBytesPerSecond = math.NaN() }, func(p *pb.Probe) { p.DiskWriteBytesPerSecond = -1 }, func(p *pb.Probe) { p.UptimeSeconds = -1 },
		func(p *pb.Probe) { p.BootId = "" }, func(p *pb.Probe) { p.NetworkCounters[0].RxBytes = -1 }, func(p *pb.Probe) { p.NetworkCounters = append(p.NetworkCounters, p.NetworkCounters[0]) },
		func(p *pb.Probe) {
			p.NetworkCounters[0].RxBytes = math.MaxInt64
			p.NetworkCounters = append(p.NetworkCounters, &pb.InterfaceTraffic{Name: "eth1", RxBytes: 1})
		},
	} {
		p := base()
		change(p)
		if validProbe(p) {
			t.Fatal("invalid probe accepted")
		}
	}
}

func TestProbePersistentTrafficHistoryAndPrivacy(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	var node int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,public_address) VALUES($1,$2,'203.0.113.91') RETURNING id", Secret(), Secret()).Scan(&node); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", node) })
	group := testAuthorize(t, f.p, f.user, node)
	base := time.Now().Add(-2 * time.Minute)
	apply := func(at time.Time, boot, name string, rx, txBytes int64) {
		t.Helper()
		p := &pb.Probe{SampledAt: at.Unix(), CpuReady: true, CpuPercent: 25, MemoryReady: true, MemoryTotal: 100, MemoryUsed: 40, DiskReady: true, DiskTotal: 100, DiskUsed: 60, UptimeReady: true, UptimeSeconds: 100, BootId: boot, NetworkCountersReady: true, NetworkCounters: []*pb.InterfaceTraffic{{Name: name, RxBytes: rx, TxBytes: txBytes}}, DiskIoReady: true, DiskReadBytesPerSecond: 2e6, DiskWriteBytesPerSecond: 3e6}
		tr, err := f.p.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tr.Rollback(ctx)
		if err = acceptProbe(ctx, tr, node, p, at, 7); err != nil {
			t.Fatal(err)
		}
		if err = tr.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	}
	totals := func(wantRX, wantTX int64) {
		t.Helper()
		var rx, txBytes int64
		if err := f.p.QueryRow(ctx, "SELECT COALESCE(sum(rx_bytes),0)::bigint,COALESCE(sum(tx_bytes),0)::bigint FROM node_probe_traffic_daily WHERE node_id=$1", node).Scan(&rx, &txBytes); err != nil || rx != wantRX || txBytes != wantTX {
			t.Fatalf("got %d/%d, want %d/%d; %v", rx, txBytes, wantRX, wantTX, err)
		}
	}
	apply(base, "boot-a", "eth0", 1000, 2000)
	totals(0, 0)
	apply(base.Add(time.Second), "boot-a", "eth0", 1100, 2200)
	totals(100, 200)
	apply(base.Add(time.Second), "boot-a", "eth0", 1100, 2200)
	totals(100, 200) // Cached heartbeat is not counted twice.
	apply(base, "boot-a", "eth0", 9999, 9999)
	totals(100, 200) // Stale sample is ignored.
	apply(base.Add(2*time.Second), "boot-a", "eth0", 10, 20)
	totals(110, 220) // Counter reset.
	apply(base.Add(3*time.Second), "boot-b", "eth0", 30, 40)
	totals(110, 220) // A new boot gets its own baseline.
	apply(base.Add(4*time.Second), "boot-b", "eth1", 50000, 60000)
	totals(110, 220) // New interface is baselined.
	apply(base.Add(5*time.Second), "boot-b", "eth1", 50010, 60020)
	totals(120, 240)
	// A new controller object reads durable baselines, rather than starting over.
	f.s = New(f.p)
	for i := 6; i < 140; i++ {
		apply(base.Add(time.Duration(i)*time.Second), "boot-b", "eth1", 50010, 60020)
	}
	var count int
	if err := f.p.QueryRow(ctx, "SELECT count(*) FROM node_probe_history WHERE node_id=$1 AND machine_id=(SELECT machine_id FROM node_probe_counters WHERE node_id=$1 AND boot_id='boot-b')", node).Scan(&count); err != nil || count != 120 {
		t.Fatal("history was not bounded", count, err)
	}
	path := fmt.Sprintf("node-status/%d/history", node)
	securityStatus(t, f.request(0, path, "GET", nil), 401)
	securityStatus(t, f.request(f.other, path, "GET", nil), 404)
	w := f.request(f.user, path, "GET", nil)
	securityStatus(t, w, 200)
	var points []probeHistoryPoint
	if json.Unmarshal(w.Body.Bytes(), &points) != nil || len(points) != 120 || points[0].CPU == nil || *points[0].CPU != 25 {
		t.Fatal("chart history unreadable")
	}
	if points[0].DiskRead == nil || *points[0].DiskRead != 2e6 || points[0].DiskWrite == nil || *points[0].DiskWrite != 3e6 {
		t.Fatal("disk read/write history missing")
	}
	if _, err := f.p.Exec(ctx, "UPDATE node_probe_history SET disk_read_bytes_per_second=NULL,disk_write_bytes_per_second=NULL WHERE node_id=$1 AND reported_at=(SELECT min(reported_at) FROM node_probe_history WHERE node_id=$1 AND machine_id=(SELECT machine_id FROM node_probe_counters WHERE node_id=$1 AND boot_id='boot-b'))", node); err != nil {
		t.Fatal(err)
	}
	w = f.request(f.user, path, "GET", nil)
	securityStatus(t, w, 200)
	if json.Unmarshal(w.Body.Bytes(), &points) != nil || points[0].DiskRead != nil || points[0].DiskWrite != nil || points[len(points)-1].DiskRead == nil {
		t.Fatal("missing legacy I/O samples were turned into zeroes")
	}
	w = f.request(f.user, "node-status", "GET", nil)
	securityStatus(t, w, 200)
	if !strings.Contains(w.Body.String(), "traffic_30d_tx_bytes") || !strings.Contains(w.Body.String(), "uptime_seconds") {
		t.Fatal("new probe fields missing")
	}
	for _, value := range []string{"203.0.113.91", "boot-b", "network_counters", "eth1", "public_address", "token_hash"} {
		if strings.Contains(w.Body.String(), value) {
			t.Fatal("private probe data leaked", value)
		}
	}
	var preceding int
	if err := f.p.QueryRow(ctx, "SELECT count(*) FROM nodes WHERE id<$1", node).Scan(&preceding); err != nil {
		t.Fatal(err)
	}
	text, _, err := f.s.telegramNodes(ctx, preceding/2)
	if err != nil || !strings.Contains(text, "今日流量") || !strings.Contains(text, "首次上线") || !strings.Contains(text, "主磁盘 I/O") {
		t.Fatal("Telegram node details missing", err)
	}
	if _, err := f.p.Exec(ctx, "DELETE FROM user_node_groups WHERE user_id=$1 AND group_id=$2", f.user, group); err != nil {
		t.Fatal(err)
	}
	securityStatus(t, f.request(f.user, path, "GET", nil), 404)
}

func TestProbeFirstConnectionIsStable(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	var node int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash) VALUES($1,$2) RETURNING id", Secret(), Secret()).Scan(&node); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", node) })
	stream := &StreamServer{Server: f.s}
	instance := Secret()
	var first, timeAgain time.Time
	for i, target := range []*time.Time{&first, &timeAgain} {
		if _, err := stream.exchange(ctx, f.p, node, &pb.AgentMessage{InstanceId: instance, ProtocolVersion: pb.CurrentVersion, AppliedRevision: int64(i)}); err != nil {
			t.Fatal(err)
		}
		if err := f.p.QueryRow(ctx, "SELECT first_connected_at FROM nodes WHERE id=$1", node).Scan(target); err != nil {
			t.Fatal(err)
		}
	}
	if first.IsZero() || !first.Equal(timeAgain) {
		t.Fatal("first connection was overwritten")
	}
}

func TestProbeTrafficCalendarWindow(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	var node int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash) VALUES($1,$2) RETURNING id", Secret(), Secret()).Scan(&node); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", node) })
	testAuthorize(t, f.p, f.user, node)
	for _, d := range []struct {
		age    int
		rx, tx int64
	}{{0, 20, 30}, {1, 40, 50}, {29, 60, 70}, {30, 1000, 1000}} {
		if _, err := f.p.Exec(ctx, "INSERT INTO node_probe_traffic_daily(node_id,day,rx_bytes,tx_bytes) VALUES($1,(now() AT TIME ZONE 'Asia/Shanghai')::date-$2::integer,$3,$4)", node, d.age, d.rx, d.tx); err != nil {
			t.Fatal(err)
		}
	}
	w := f.request(f.user, "node-status", "GET", nil)
	securityStatus(t, w, 200)
	var nodes []struct {
		TodayRX int64 `json:"traffic_today_rx_bytes"`
		TodayTX int64 `json:"traffic_today_tx_bytes"`
		MonthRX int64 `json:"traffic_30d_rx_bytes"`
		MonthTX int64 `json:"traffic_30d_tx_bytes"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &nodes); err != nil || len(nodes) != 1 {
		t.Fatal("node traffic not readable", err)
	}
	if n := nodes[0]; n.TodayRX != 20 || n.TodayTX != 30 || n.MonthRX != 120 || n.MonthTX != 150 {
		t.Fatal("today or thirty-day boundary incorrect", n)
	}
}

func TestProbeSharedNodeMachines(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	token := Secret()
	var node int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash) VALUES($1,$2) RETURNING id", Secret(), Hash(token)).Scan(&node); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", node) })
	testAuthorize(t, f.p, f.user, node)
	// Keep separate control connections open under the same node credential.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	pb.RegisterControlServer(srv, &StreamServer{Server: f.s})
	go srv.Serve(ln)
	defer srv.Stop()
	streamCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	streamCtx = metadata.AppendToOutgoingContext(streamCtx, "authorization", "Bearer "+token)
	streams := map[string]pb.Control_ConnectClient{}
	now := time.Now().Truncate(time.Second)
	sample := func(boot string, sec int, cpu float64, rx, connections int64) {
		t.Helper()
		at := now.Add(time.Duration(sec) * time.Second)
		p := &pb.Probe{SampledAt: at.Unix(), BootId: boot, CpuReady: true, CpuPercent: cpu, MemoryReady: true, MemoryTotal: 100, MemoryUsed: int64(cpu),
			UptimeReady: true, UptimeSeconds: 500, ConnectionsReady: true, TcpConnections: connections, UdpSockets: 1, NetworkReady: true, RxMbps: cpu, TxMbps: cpu / 2,
			NetworkCountersReady: true, NetworkCounters: []*pb.InterfaceTraffic{{Name: "private-eth", RxBytes: rx, TxBytes: rx * 2}}}
		stream := streams[boot]
		if stream == nil {
			client, err := grpc.NewClient(ln.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { client.Close() })
			stream, err = pb.NewControlClient(client).Connect(streamCtx)
			if err != nil {
				t.Fatal(err)
			}
			streams[boot] = stream
		}
		if err := stream.Send(&pb.AgentMessage{ProtocolVersion: pb.CurrentVersion, Probe: p, ActiveConnections: connections}); err != nil {
			t.Fatal(err)
		}
		out, err := stream.Recv()
		if err != nil || out.GetNode().GetNodeId() != node {
			t.Fatalf("probe stream %s: %v", boot, err)
		}
	}
	sample("private-a", -5, 15, 100000, 10)
	sample("private-b", -5, 75, 200000, 20)
	sample("private-a", 0, 20, 100020, 15)
	sample("private-b", 0, 80, 200060, 25)
	sample("private-a", 0, 20, 100020, 15)
	type result struct {
		Machines []struct {
			ID      int64
			Metrics *pb.Probe
		}
		Metrics *pb.Probe
		RX      int64 `json:"traffic_30d_rx_bytes"`
		TX      int64 `json:"traffic_30d_tx_bytes"`
	}
	get := func() result {
		t.Helper()
		w := f.request(f.user, "node-status", "GET", nil)
		securityStatus(t, w, 200)
		var rows []result
		if strings.Contains(w.Body.String(), "private-") || json.Unmarshal(w.Body.Bytes(), &rows) != nil || len(rows) != 1 || rows[0].Metrics == nil {
			t.Fatal("invalid or private machine data")
		}
		return rows[0]
	}
	r := get()
	securityStatus(t, f.request(f.admin, "admin/nodes", "GET", nil), 200)
	if len(r.Machines) != 2 || r.Metrics.CpuReady || r.Metrics.TcpConnections != 40 || r.Metrics.UdpSockets != 2 || r.Metrics.RxMbps != 100 || r.Metrics.TxMbps != 50 || r.RX != 80 || r.TX != 160 {
		t.Fatalf("wrong aggregate: %+v", r)
	}
	for i, m := range r.Machines {
		path := fmt.Sprintf("node-status/%d/history?machine=%d", node, m.ID)
		securityStatus(t, f.request(f.other, path, "GET", nil), 404)
		w := f.request(f.user, path, "GET", nil)
		var points []probeHistoryPoint
		if json.Unmarshal(w.Body.Bytes(), &points) != nil || len(points) != 2 || points[1].CPU == nil || *points[1].CPU != []float64{20, 80}[i] {
			t.Fatal("mixed histories", w.Body.String())
		}
	}
	var n int
	if err := f.p.QueryRow(ctx, "SELECT count(*) FROM nodes WHERE id<$1", node).Scan(&n); err != nil {
		t.Fatal(err)
	}
	msg, kb, err := f.s.telegramNodes(ctx, n/2)
	if err != nil || !strings.Contains(msg, "2 台在线") || !strings.Contains(msg, "TCP 40") || !strings.HasPrefix(kb.Rows[0][0].Data, "machines:") {
		t.Fatal("missing Telegram totals", err, msg)
	}
	sample("private-c", 0, 10, 300000, 1)
	// Exercise the actual buttons with a local Telegram client, including
	// private-chat authorization, pagination and returning to the parent page.
	cfg := saveTelegramFixture(t, f)
	api := &fakeTelegram{}
	bot := telegram.User{ID: 12345, IsBot: true}
	callback := &telegram.Callback{ID: "probe-test", From: telegram.User{ID: 42}, Message: &telegram.Message{ID: 2, Date: 1, From: &bot, Chat: telegram.Chat{ID: 42, Type: "private"}}}
	click := func(data string) {
		t.Helper()
		callback.Data = data
		if err := f.s.handleTelegramUpdate(ctx, api, cfg.Telegram.Token, bot, telegram.Update{Callback: callback}, nil); err != nil {
			t.Fatal(err)
		}
	}
	openMachines := kb.Rows[0][0].Data
	callback.Message.Chat.Type = "supergroup"
	click(openMachines)
	callback.Message.Chat.Type = "private"
	callback.From.ID = 43
	click(openMachines)
	if api.edits != 0 || len(api.texts) != 1 || api.texts[0] != telegram.DeniedText {
		t.Fatal("machine details exposed outside admin chat")
	}
	callback.From.ID = 42
	click(openMachines)
	if api.edits != 1 || strings.Count(api.texts[1], "机器 #") != 2 {
		t.Fatal("first machine page missing")
	}
	click(api.keyboards[0].Rows[0][0].Data)
	if api.edits != 2 {
		t.Fatal("machine pagination failed")
	}
	msg, kb = api.texts[2], api.keyboards[1]
	if !strings.Contains(msg, "2 / 2") || strings.Contains(msg, "private-") || !strings.Contains(msg, "10.0%") || !strings.HasPrefix(kb.Rows[0][0].Data, "machines:") {
		t.Fatal("wrong Telegram machine page", msg)
	}
	click(kb.Rows[len(kb.Rows)-1][1].Data)
	if api.edits != 3 || !strings.Contains(api.texts[3], "3 台在线") {
		t.Fatal("did not return to node overview")
	}
	w := f.request(f.admin, "admin/dashboard?range=24h", "GET", nil)
	securityStatus(t, w, 200)
	var dash dashboardResponse
	if json.Unmarshal(w.Body.Bytes(), &dash) != nil || dash.Stats.Connections < 41 {
		t.Fatal("missing forwarding connections")
	}
	for _, v := range dash.Nodes {
		if v.ID == node && (v.MachineCount != 3 || len(v.History) != 0 || v.PeakCPU == nil || *v.PeakCPU != 80 || v.PeakMemory == nil || *v.PeakMemory != 80) {
			t.Fatal("incorrect multi-machine dashboard", v)
		}
	}
	if err := streams["private-b"].CloseSend(); err != nil {
		t.Fatal(err)
	}
	delete(streams, "private-b")
	if _, err = f.p.Exec(ctx, "UPDATE node_probe_counters SET last_seen=now()-interval '15 seconds' WHERE node_id=$1 AND boot_id<>'private-a'", node); err != nil {
		t.Fatal(err)
	}
	r = get()
	if len(r.Machines) != 1 || r.Metrics.CpuPercent != 20 || r.Metrics.TcpConnections != 15 || r.RX != 80 {
		t.Fatal("offline machine still included or traffic lost")
	}
	sample("private-b", 1, 80, 200070, 25)
	r = get()
	if len(r.Machines) != 2 || r.RX != 90 || r.TX != 180 {
		t.Fatal("lost baseline after reconnect")
	}
}
