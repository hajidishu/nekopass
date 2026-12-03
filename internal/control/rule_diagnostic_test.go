package control

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

func TestRuleDiagnosticScopeAndDispatch(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := context.Background()
	var node, id, revision int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,protocol_version,last_seen) VALUES($1,$2,$3,now()) RETURNING id", Secret(), Secret(), pb.RuleDiagnosticVersion).Scan(&node); err != nil {
		t.Fatal(err)
	}
	testAuthorize(t, f.p, f.user, node)
	securityStatus(t, f.request(f.user, "rules", "POST", RuleInput{NodeID: node, Targets: []string{"192.0.2.50:443"}, Enabled: true}), 200)
	if err := f.p.QueryRow(ctx, "SELECT id,(SELECT value FROM revision WHERE id=1) FROM rules WHERE user_id=$1", f.user).Scan(&id, &revision); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("rules/%d/diagnose", id)
	managed := fmt.Sprintf("admin/users/%d/%s", f.user, path)
	securityStatus(t, f.raw(f.other, path, "POST", `{}`), 404)
	securityStatus(t, f.raw(f.user, managed, "POST", `{}`), 403)
	securityStatus(t, f.raw(f.user, path, "POST", `{"target":"example.test:443"}`), 400)
	response := make(chan *httptest.ResponseRecorder, 1)
	go func() { response <- f.raw(f.admin, managed, "POST", `{}`) }()
	var task *pb.RuleDiagnosticTask
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if task = f.s.diagnostics.exchange(node, revision, nil); task != nil {
			break
		}
	}
	if task == nil || task.Target != "192.0.2.50:443" || task.UserId != f.user || task.RuleId != id {
		t.Fatalf("unexpected diagnostic task: %v", task)
	}
	if next := f.s.diagnostics.exchange(node, revision, nil); next != nil {
		t.Fatal("already dispatched task was repeated")
	}
	check := &pb.RuleDiagnosticResult{Id: task.Id, Ingress: &pb.DiagnosticCheck{Status: pb.DiagnosticStatus_DIAGNOSTIC_OK},
		Target: &pb.DiagnosticCheck{Status: pb.DiagnosticStatus_DIAGNOSTIC_POLICY}}
	f.s.diagnostics.exchange(node+1, revision, check)
	select {
	case <-response:
		t.Fatal("another node answered the diagnostic")
	default:
	}
	f.s.diagnostics.exchange(node, revision, check)
	select {
	case r := <-response:
		securityStatus(t, r, 200)
		var got map[string]string
		if err := json.Unmarshal(r.Body.Bytes(), &got); err != nil || len(got) != 1 || got["output"] != "目标地址受安全策略限制，已跳过 Ping。" {
			t.Fatalf("unexpected public diagnostic %s: %v", r.Body, err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("diagnostic response did not arrive")
	}
	securityStatus(t, f.raw(f.admin, managed, "POST", `{}`), 429)
}

func TestRuleDiagnosticPingOutputMasksIPAndPreservesSamples(t *testing.T) {
	result := &pb.RuleDiagnosticResult{Target: &pb.DiagnosticCheck{Status: pb.DiagnosticStatus_DIAGNOSTIC_OK, PingReplies: []*pb.DiagnosticPingReply{
		{Received: true, Bytes: 32, ElapsedMs: 197, HopLimit: 105},
		{},
		{Received: true, Bytes: 32, ElapsedMs: 191, HopLimit: 105},
		{Received: true, Bytes: 32, HopLimit: 105},
	}}}
	want := strings.Join([]string{
		"正在 Ping **.**.**.** 具有 32 字节的数据:",
		"",
		"来自 **.**.**.** 的回复: 字节=32 时间=197ms TTL=105",
		"请求超时。",
		"来自 **.**.**.** 的回复: 字节=32 时间=191ms TTL=105",
		"来自 **.**.**.** 的回复: 字节=32 时间<1ms TTL=105",
	}, "\n")
	if got := diagnosticOutput(result); got != want {
		t.Fatalf("unexpected Ping output:\n%s", got)
	}
}

func TestRuleDiagnosticCancelledJobIsNotDispatched(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	task := &pb.RuleDiagnosticTask{Id: "cancelled", Revision: 4}
	job := &diagnosticJob{ctx: ctx, task: task, done: make(chan *pb.RuleDiagnosticResult, 1)}
	diagnostics := &ruleDiagnostics{jobs: map[int64]*diagnosticJob{1: job}}
	if got := diagnostics.exchange(1, task.Revision, nil); got != nil || job.sent {
		t.Fatal("cancelled diagnostic was sent to the agent")
	}
	if result, status := diagnostics.run(ctx, 2, task); result != nil || status != pb.DiagnosticStatus_DIAGNOSTIC_TIMEOUT || len(diagnostics.jobs) != 1 {
		t.Fatal("cancelled diagnostic reserved a dispatch slot")
	}
}
