package control

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestNodeAdmissionAndHistoryRetention(t *testing.T) {
	f := newSecurityFixture(t)
	ctx := t.Context()
	var node int64
	if err := f.p.QueryRow(ctx, "INSERT INTO nodes(name,token_hash,port_min,port_max) VALUES($1,$2,24100,24103) RETURNING id", Secret(), Secret()).Scan(&node); err != nil {
		t.Fatal(err)
	}
	defer f.p.Exec(ctx, "DELETE FROM nodes WHERE id=$1", node)
	defer f.p.Exec(ctx, "DELETE FROM rules WHERE node_id=$1", node)
	defer f.p.Exec(ctx, "DELETE FROM traffic_daily WHERE node_id=$1", node)
	testAuthorize(t, f.p, f.user, node)
	configure := func(maintenance bool, ports, src string, status int) {
		t.Helper()
		v, _, err := loadNodeInput(ctx, f.p, node)
		if err != nil {
			t.Fatal(err)
		}
		v.NodeAdmission = NodeAdmission{&maintenance, &ports, &src}
		securityStatus(t, f.request(f.admin, fmt.Sprintf("admin/nodes/%d", node), "PUT", v), status)
	}
	configure(false, "24100-24102", "192.0.2.1", 200)
	configure(false, "65536", "", 400)
	configure(false, "", "invalid", 400)
	v, _, err := loadNodeInput(ctx, f.p, node)
	if err != nil || *v.SourceIP != "192.0.2.1" {
		t.Fatal(err)
	}
	rule := RuleInput{NodeID: node, Targets: []string{"8.8.8.8:53"}, ListenPort: 24102, Enabled: true}
	securityStatus(t, f.request(f.user, "rules", "POST", rule), 400)
	rule.ListenPort = 0
	w := f.request(f.user, "rules", "POST", rule)
	securityStatus(t, w, 200)
	var out struct{ ID int64 }
	if err = json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if err = f.p.QueryRow(ctx, "SELECT listen_port FROM rules WHERE id=$1", out.ID).Scan(&rule.ListenPort); err != nil || rule.ListenPort != 24103 {
		t.Fatal(err)
	}
	configure(true, "24103", "", 200)
	rule.Name = "kept"
	securityStatus(t, f.request(f.user, fmt.Sprintf("rules/%d", out.ID), "PUT", rule), 200)
	rule.ListenPort = 24101
	securityStatus(t, f.request(f.user, "rules", "POST", rule), 400)
	securityStatus(t, f.request(f.user, "rules/import", "POST", map[string]any{"rules": []RuleInput{rule}}), 400)
	configure(false, "24103", "", 200)
	securityStatus(t, f.request(f.user, "rules", "POST", rule), 200)
	if _, err = f.p.Exec(ctx, `INSERT INTO traffic_daily SELECT (now() AT TIME ZONE 'Asia/Shanghai')::date-i,$1,1,$2,0,10000,123 FROM generate_series(29,31) i`, f.user, node); err != nil {
		t.Fatal(err)
	}
	if _, err = f.s.pruneDaily(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err = f.p.QueryRow(ctx, "SELECT count(*) FROM traffic_daily WHERE node_id=$1", node).Scan(&n); err != nil || n != 1 {
		t.Fatal(n, err)
	}
}
