package agent

import (
	"bytes"
	"crypto/rand"
	"sync"
	"time"

	pb "github.com/nekopass/nekopass/internal/protocol"
)

type trafficKey struct{ route, second int64 }

type usageQueue struct {
	mu      sync.Mutex
	deltas  map[trafficKey]int64
	pending *pb.TrafficBatch
}

func (q *usageQueue) batchCount() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	count := (len(q.deltas) + pb.MaxTrafficDeltas - 1) / pb.MaxTrafficDeltas
	if q.pending != nil {
		count++
	}
	return count
}

func (q *usageQueue) add(route int64, n int) {
	if route <= 0 || n <= 0 {
		return
	}
	key := trafficKey{route, time.Now().Unix()}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.deltas == nil {
		q.deltas = make(map[trafficKey]int64)
	}
	q.deltas[key] += int64(n)
}

func (q *usageQueue) next() *pb.TrafficBatch {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.pending != nil || len(q.deltas) == 0 {
		return q.pending
	}
	batch := &pb.TrafficBatch{
		ReportId: make([]byte, 16),
		Deltas:   make([]*pb.TrafficDelta, 0, min(len(q.deltas), pb.MaxTrafficDeltas)),
	}
	rand.Read(batch.ReportId)
	for key, count := range q.deltas {
		batch.Deltas = append(batch.Deltas, &pb.TrafficDelta{RouteId: key.route, OccurredUnix: key.second, Bytes: count})
		delete(q.deltas, key)
		if len(batch.Deltas) == pb.MaxTrafficDeltas {
			break
		}
	}
	if len(q.deltas) == 0 {
		q.deltas = nil
	}
	q.pending = batch
	return batch
}

func (q *usageQueue) acknowledge(receipt *pb.TrafficReceipt) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.pending == nil || !bytes.Equal(receipt.GetReportId(), q.pending.ReportId) {
		return false
	}
	q.pending = nil
	return true
}
