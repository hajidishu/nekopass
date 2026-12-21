package control

import (
	"context"
	"encoding/json"
	"errors"
	"math/bits"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	pb "github.com/nekopass/nekopass/internal/protocol"
)

var probeLocation = time.FixedZone("UTC+8", 8*3600)

// The heartbeat and sample have different lifetimes: an Agent may reuse a
// sample for up to a minute. Only export the public snapshot and a local key.
const liveProbeJoin = ` LEFT JOIN LATERAL (
 SELECT count(*) AS machine_count, max(updated_at) AS updated_at,
 CASE WHEN count(*)=1 THEN min(machine_id) END AS single_id,
 COALESCE(jsonb_agg(jsonb_build_object('id',machine_id,'metrics',p,'updated_at',updated_at,
 'last_report_at',last_seen) ORDER BY machine_id),'[]'::jsonb) AS machines,
 max(COALESCE((p->>'cpu_percent')::float8,0)) FILTER (WHERE (p->>'cpu_ready')::boolean) AS peak_cpu,
 max(100*COALESCE((p->>'memory_used')::float8,0)/NULLIF((p->>'memory_total')::float8,0)) FILTER (WHERE (p->>'memory_ready')::boolean) AS peak_memory,
 sum(active_connections) AS active,
 CASE WHEN count(*)=1 THEN (array_agg(p))[1]
 WHEN count(p)>0 THEN jsonb_build_object(
   'sampled_at',max((p->>'sampled_at')::bigint),
   'network_ready',bool_or(COALESCE((p->>'network_ready')::boolean,false)),
   'rx_mbps',sum(COALESCE((p->>'rx_mbps')::numeric,0)) FILTER (WHERE (p->>'network_ready')::boolean),
   'tx_mbps',sum(COALESCE((p->>'tx_mbps')::numeric,0)) FILTER (WHERE (p->>'network_ready')::boolean),
   'connections_ready',bool_or(COALESCE((p->>'connections_ready')::boolean,false)),
   'tcp_connections',LEAST(COALESCE(sum(COALESCE((p->>'tcp_connections')::bigint,0)) FILTER (WHERE (p->>'connections_ready')::boolean),0),9223372036854775807),
   'udp_sockets',LEAST(COALESCE(sum(COALESCE((p->>'udp_sockets')::bigint,0)) FILTER (WHERE (p->>'connections_ready')::boolean),0),9223372036854775807)
 ) END AS metrics
 FROM (SELECT machine_id,active_connections,last_seen,updated_at,
 CASE WHEN updated_at>now()-make_interval(secs=>GREATEST(n.probe_interval_seconds*3,15)) THEN metrics END AS p
 FROM node_probe_counters WHERE node_id=n.id AND last_seen>now()-interval '12 seconds') m
 ) live ON true `

const probeNodeColumns = `n.first_connected_at,n.last_seen AS last_report_at,
 COALESCE((live.metrics->>'uptime_seconds')::bigint,0) AS uptime_seconds,
 COALESCE((live.metrics->>'uptime_ready')::boolean,false) AS uptime_ready,
 (pt.month_rx IS NOT NULL OR EXISTS(SELECT 1 FROM node_probe_counters WHERE node_id=n.id AND counters<>'{}'::jsonb)) AS traffic_ready,
 COALESCE(pt.today_rx,0)::bigint AS traffic_today_rx_bytes,COALESCE(pt.today_tx,0)::bigint AS traffic_today_tx_bytes,
 LEAST(COALESCE(pt.month_rx,0),9223372036854775807)::bigint AS traffic_30d_rx_bytes,LEAST(COALESCE(pt.month_tx,0),9223372036854775807)::bigint AS traffic_30d_tx_bytes`

const probeNodeJoins = liveProbeJoin + ` LEFT JOIN LATERAL (SELECT
 sum(rx_bytes) FILTER(WHERE day=(now() AT TIME ZONE 'Asia/Shanghai')::date) AS today_rx,
 sum(tx_bytes) FILTER(WHERE day=(now() AT TIME ZONE 'Asia/Shanghai')::date) AS today_tx,
 sum(rx_bytes) AS month_rx,sum(tx_bytes) AS month_tx
 FROM node_probe_traffic_daily WHERE node_id=n.id AND day BETWEEN (now() AT TIME ZONE 'Asia/Shanghai')::date-29 AND (now() AT TIME ZONE 'Asia/Shanghai')::date) pt ON true `

type probeCounter struct {
	RX int64 `json:"rx"`
	TX int64 `json:"tx"`
}
type probeTrafficDay struct {
	Day    time.Time
	RX, TX int64
}

// Split samples spanning midnight proportionally while preserving exact totals.
// Ordinary intervals are seconds; a disconnected controller can span days.
func splitProbeTraffic(start, end time.Time, rx, tx int64) []probeTrafficDay {
	if !end.After(start) {
		start = end.Add(-time.Nanosecond)
	}
	total := end.Sub(start)
	first := start.In(probeLocation)
	day := time.Date(first.Year(), first.Month(), first.Day(), 0, 0, 0, 0, probeLocation)
	last := end.In(probeLocation)
	cutoff := time.Date(last.Year(), last.Month(), last.Day(), 0, 0, 0, 0, probeLocation).AddDate(0, 0, -29)
	if day.Before(cutoff) {
		day = cutoff
	}
	result := []probeTrafficDay{}
	proportion := func(n int64, d time.Duration) int64 {
		if d <= 0 {
			return 0
		}
		if d >= total {
			return n
		}
		hi, lo := bits.Mul64(uint64(n), uint64(d))
		value, _ := bits.Div64(hi, lo, uint64(total))
		return int64(value)
	}
	for day.Before(end) {
		next := day.AddDate(0, 0, 1)
		left, right := maxTime(day, start), minTime(next, end)
		if right.After(left) {
			// Subtract cumulative allocations so no rounding remainder is lost.
			r := proportion(rx, right.Sub(start)) - proportion(rx, left.Sub(start))
			w := proportion(tx, right.Sub(start)) - proportion(tx, left.Sub(start))
			result = append(result, probeTrafficDay{day, r, w})
		}
		day = next
	}
	return result
}
func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func acceptProbe(ctx context.Context, tx pgx.Tx, node int64, p *pb.Probe, now time.Time, active int64) error {
	// PostgreSQL timestamps retain microseconds. Use that same precision on
	// both ends of the durable interval so repeated samples cannot add drift.
	now = now.Truncate(time.Microsecond)
	// Lock in node order, including when a new boot has no row yet.
	if _, err := tx.Exec(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", node); err != nil {
		return err
	}
	var machine, sampled, uptime int64
	var received *time.Time
	var data []byte
	err := tx.QueryRow(ctx, `SELECT machine_id,sampled_at,received_at,counters,
 COALESCE((metrics->>'uptime_seconds')::bigint,-1) FROM node_probe_counters
 WHERE node_id=$1 AND boot_id=$2`, node, p.BootId).Scan(&machine, &sampled, &received, &data, &uptime)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if machine != 0 && ((p.UptimeReady && uptime >= 0 && p.UptimeSeconds < uptime) ||
		(sampled >= p.SampledAt && !(p.UptimeReady && uptime >= 0 && p.UptimeSeconds > uptime))) {
		// Heartbeats reuse the last sample. Do not move the traffic baseline.
		_, err = tx.Exec(ctx, `UPDATE node_probe_counters SET last_seen=$2,active_connections=$3 WHERE machine_id=$1`, machine, now, active)
		return err
	}
	public := publicProbe(p)
	raw, err := json.Marshal(public)
	if err != nil {
		return err
	}
	if machine == 0 {
		err = tx.QueryRow(ctx, `INSERT INTO node_probe_counters(node_id,boot_id,sampled_at,received_at,counters,metrics,updated_at,last_seen,active_connections)
 VALUES($1,$2,$3,$4,'{}',$5,$4,$4,$6) RETURNING machine_id`, node, p.BootId, p.SampledAt, now, raw, active).Scan(&machine)
	} else {
		_, err = tx.Exec(ctx, `UPDATE node_probe_counters SET sampled_at=$2,metrics=$3,updated_at=$4,last_seen=$4,active_connections=$5 WHERE machine_id=$1`, machine, p.SampledAt, raw, now, active)
	}
	if err != nil {
		return err
	}
	if p.NetworkCountersReady {
		hasPrevious := received != nil
		oldCounters := map[string]probeCounter{}
		if hasPrevious {
			if err = json.Unmarshal(data, &oldCounters); err != nil {
				return err
			}
		}
		current := map[string]probeCounter{}
		var rx, txBytes int64
		observed := false
		for _, counter := range p.NetworkCounters {
			v := probeCounter{counter.RxBytes, counter.TxBytes}
			current[counter.Name] = v
			if !hasPrevious {
				continue
			}
			prior, ok := oldCounters[counter.Name]
			if !ok {
				continue
			} // A newly selected interface starts a fresh baseline.
			observed = true
			if v.RX >= prior.RX {
				rx += v.RX - prior.RX
			} else {
				rx += v.RX
			}
			if v.TX >= prior.TX {
				txBytes += v.TX - prior.TX
			} else {
				txBytes += v.TX
			}
		}
		if hasPrevious && observed {
			start := *received
			for _, day := range splitProbeTraffic(start, now, rx, txBytes) {
				_, err = tx.Exec(ctx, `INSERT INTO node_probe_traffic_daily(node_id,day,rx_bytes,tx_bytes) VALUES($1,$2::date,$3,$4)
 ON CONFLICT(node_id,day) DO UPDATE SET rx_bytes=LEAST(9223372036854775807::numeric,node_probe_traffic_daily.rx_bytes::numeric+excluded.rx_bytes)::bigint,tx_bytes=LEAST(9223372036854775807::numeric,node_probe_traffic_daily.tx_bytes::numeric+excluded.tx_bytes)::bigint`, node, day.Day.Format("2006-01-02"), day.RX, day.TX)
				if err != nil {
					return err
				}
			}
			if now.After(start) {
				for _, hour := range splitDashboardHours(start, now, rx, txBytes) {
					_, err = tx.Exec(ctx, `INSERT INTO node_probe_traffic_hourly(node_id,bucket_at,rx_bytes,tx_bytes,observed_ns,machine_id) VALUES($1,$2,$3,$4,$5,$6)
 ON CONFLICT(node_id,bucket_at,machine_id) DO UPDATE SET rx_bytes=LEAST(9223372036854775807::numeric,node_probe_traffic_hourly.rx_bytes::numeric+excluded.rx_bytes)::bigint,tx_bytes=LEAST(9223372036854775807::numeric,node_probe_traffic_hourly.tx_bytes::numeric+excluded.tx_bytes)::bigint,observed_ns=LEAST(3600000000000,node_probe_traffic_hourly.observed_ns+excluded.observed_ns)`, node, hour.At, hour.RX, hour.TX, hour.ObservedNS, machine)
					if err != nil {
						return err
					}
				}
			}
		}
		data, err = json.Marshal(current)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE node_probe_counters SET counters=$2,received_at=$3 WHERE machine_id=$1`, machine, data, now)
		if err != nil {
			return err
		}
	}
	var cpu, memory, disk, diskRead, diskWrite *float64
	if p.CpuReady {
		v := p.CpuPercent
		cpu = &v
	}
	if p.MemoryReady && p.MemoryTotal > 0 {
		v := 100 * float64(p.MemoryUsed) / float64(p.MemoryTotal)
		memory = &v
	}
	if p.DiskReady && p.DiskTotal > 0 {
		v := 100 * float64(p.DiskUsed) / float64(p.DiskTotal)
		disk = &v
	}
	if p.DiskIoReady {
		diskRead, diskWrite = &p.DiskReadBytesPerSecond, &p.DiskWriteBytesPerSecond
	}
	if _, err = tx.Exec(ctx, "INSERT INTO node_probe_history(node_id,reported_at,cpu_percent,memory_percent,disk_percent,disk_read_bytes_per_second,disk_write_bytes_per_second,machine_id) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING", node, now, cpu, memory, disk, diskRead, diskWrite, machine); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM node_probe_history WHERE node_id=$1 AND (reported_at<$2 OR (machine_id=$3 AND reported_at<(SELECT reported_at FROM node_probe_history WHERE node_id=$1 AND machine_id=$3 ORDER BY reported_at DESC OFFSET 119 LIMIT 1)))`, node, now.Add(-10*time.Minute), machine); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, "DELETE FROM node_probe_counters WHERE node_id=$1 AND last_seen<$2", node, now.Add(-30*24*time.Hour)); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "DELETE FROM node_probe_traffic_daily WHERE node_id=$1 AND day<$2::date", node, now.In(probeLocation).AddDate(0, 0, -29).Format("2006-01-02"))
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "DELETE FROM node_probe_traffic_hourly WHERE node_id=$1 AND bucket_at<$2", node, now.Truncate(time.Hour).Add(-47*time.Hour))
	return err
}

type probeHistoryPoint struct {
	At        int64    `json:"at"`
	CPU       *float64 `json:"cpu"`
	Memory    *float64 `json:"memory"`
	Disk      *float64 `json:"disk"`
	DiskRead  *float64 `json:"disk_read"`
	DiskWrite *float64 `json:"disk_write"`
}

func (s *Server) nodeProbeHistory(w http.ResponseWriter, r *http.Request) {
	id, ok := resourceID(w, r)
	if !ok {
		return
	}
	var allowed bool
	err := s.Pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM user_entitlements u JOIN plans p ON p.id=u.plan_id AND p.enabled
 JOIN user_node_groups ug ON ug.user_id=u.id JOIN node_groups g ON g.id=ug.group_id AND g.enabled JOIN node_group_members m ON m.group_id=g.id
 WHERE u.id=$1 AND u.enabled AND (u.expires_at IS NULL OR u.expires_at>now()) AND m.node_id=$2)`, current(r).ID, id).Scan(&allowed)
	if err != nil {
		s.dbError(w, err)
		return
	}
	if !allowed {
		fail(w, 404, "节点不存在或无权查看")
		return
	}
	var machine int64
	if raw := r.URL.Query().Get("machine"); raw != "" {
		machine, err = strconv.ParseInt(raw, 10, 64)
		if err != nil || machine <= 0 {
			fail(w, 400, "机器编号无效")
			return
		}
	}
	rows, err := s.Pool.Query(r.Context(), `SELECT reported_at,cpu_percent,memory_percent,disk_percent,disk_read_bytes_per_second,disk_write_bytes_per_second
 FROM (SELECT * FROM node_probe_history WHERE node_id=$1
 AND machine_id=COALESCE(NULLIF($2::bigint,0),(SELECT machine_id FROM node_probe_counters WHERE node_id=$1 ORDER BY updated_at DESC LIMIT 1))
 AND reported_at>now()-interval '10 minutes' ORDER BY reported_at DESC LIMIT 120) h ORDER BY reported_at`, id, machine)
	if err != nil {
		s.dbError(w, err)
		return
	}
	defer rows.Close()
	points := []probeHistoryPoint{}
	for rows.Next() {
		var at time.Time
		var p probeHistoryPoint
		if err = rows.Scan(&at, &p.CPU, &p.Memory, &p.Disk, &p.DiskRead, &p.DiskWrite); err != nil {
			s.dbError(w, err)
			return
		}
		p.At = at.Unix()
		points = append(points, p)
	}
	if err = rows.Err(); err != nil {
		s.dbError(w, err)
		return
	}
	writeJSON(w, 200, points)
}
