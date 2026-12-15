package agent

import (
	"bytes"
	"testing"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"google.golang.org/protobuf/proto"
)

func TestUsageQueueRetriesIdenticalBatchAndReleasesAcknowledgedTraffic(t *testing.T) {
	var queue usageQueue
	queue.add(10, 30)
	queue.add(20, 40)
	batch := queue.next()
	queue.add(10, 50)
	if len(batch.ReportId) != 16 || !proto.Equal(batch, queue.next()) {
		t.Fatal("unacknowledged traffic changed on retry")
	}
	if queue.acknowledge(&pb.TrafficReceipt{ReportId: bytes.Repeat([]byte{1}, 16)}) {
		t.Fatal("unexpected acknowledgement discarded traffic")
	}
	if !queue.acknowledge(&pb.TrafficReceipt{ReportId: batch.ReportId}) {
		t.Fatal("known report was not acknowledged")
	}
	next := queue.next()
	if bytes.Equal(batch.ReportId, next.ReportId) || len(next.Deltas) != 1 || next.Deltas[0].Bytes != 50 {
		t.Fatal("new traffic was lost or reused an identifier", next)
	}
	if !queue.acknowledge(&pb.TrafficReceipt{ReportId: next.ReportId}) || queue.next() != nil {
		t.Fatal("acknowledged counters were reported again")
	}
}

const fixtureRouteScale = 1 << 20

func fixturePeerRoute(rule, peer int64) int64 {
	return rule*fixtureRouteScale + peer
}

func (e *Engine) applyFixture(config *pb.ControlMessage) error {
	config = proto.Clone(config).(*pb.ControlMessage)
	for _, rule := range config.Rules {
		rule.BillingRouteId = rule.Id
		for _, peer := range rule.EgressPeers {
			peer.BillingRouteId = fixturePeerRoute(rule.Id, peer.NodeId)
		}
	}
	return e.Apply(config)
}

func (e *Engine) fixtureBytes(rule int64) int64 {
	return fixtureRouteBytes(&e.usage, rule, true)
}

func fixtureRouteBytes(queue *usageQueue, id int64, includeGroup bool) int64 {
	queue.mu.Lock()
	defer queue.mu.Unlock()
	match := func(route int64) bool { return route == id || includeGroup && route/fixtureRouteScale == id }
	var n int64
	for key, count := range queue.deltas {
		if match(key.route) {
			n += count
		}
	}
	for _, delta := range queue.pending.GetDeltas() {
		if match(delta.RouteId) {
			n += delta.Bytes
		}
	}
	return n
}
