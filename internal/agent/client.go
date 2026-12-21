package agent

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/nekopass/nekopass/internal/handshakereplay"
	pb "github.com/nekopass/nekopass/internal/protocol"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func Run(ctx context.Context, e *Engine, server, token string) error {
	if token == "" || server == "" {
		return errors.New("server and node token required")
	}
	target, transport, err := controlEndpoint(server)
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(transport), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16<<20), grpc.MaxCallSendMsgSize(16<<20)))
	if err != nil {
		return err
	}
	defer conn.Close()
	client := pb.NewControlClient(conn)
	ctx, cancel := context.WithCancel(metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token))
	defer cancel()
	e.mu.Lock()
	e.replay = &sharedHandshakeClaims{ctx: ctx, client: client, local: handshakereplay.NewMemory()}
	e.mu.Unlock()
	usageErrors := make(chan error, 1)
	go func() {
		if err := e.sendTraffic(ctx, client); err != nil {
			usageErrors <- err
			cancel()
		}
	}()
	go e.collectProbe(ctx)
	for ctx.Err() == nil {
		err = runSession(ctx, e, client, server)
		if status.Code(err) == codes.Unauthenticated {
			e.Close()
			return errors.New("node token rejected by the panel; forwarding stopped")
		}
		if ctx.Err() != nil {
			break
		}
		slog.Warn("control connection interrupted; keeping last received forwarding configuration", "error", err)
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
		}
	}
	select {
	case err := <-usageErrors:
		e.Close()
		return err
	default:
	}
	return nil
}
func runSession(parent context.Context, e *Engine, client pb.ControlClient, server string) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	stream, err := client.Connect(ctx)
	if err != nil {
		return err
	}
	// Each stream exchange acknowledges the previous observations. On reconnect
	// the first report includes all current samples, including any missed reply.
	var sent map[int64]*pb.DDNSStatus
	previews := make(chan *pb.DDNSPreviewResult, 1)
	diagnostics := make(chan *pb.RuleDiagnosticResult, 1)
	for {
		report, err := e.Report()
		if err != nil {
			return err
		}
		select {
		case report.RuleDiagnostic = <-diagnostics:
		default:
		}
		select {
		case report.DdnsPreview = <-previews:
		default:
		}
		if len(report.DdnsReports) > 0 || len(sent) > 0 {
			next := make(map[int64]*pb.DDNSStatus, len(report.DdnsReports))
			changed := report.DdnsReports[:0]
			for _, s := range report.DdnsReports {
				next[s.TaskId] = s
				if sent[s.TaskId] != s {
					changed = append(changed, s)
				}
			}
			report.DdnsReports = changed
			sent = next
		}
		// Cancel an unresponsive stream rather than trusting TCP keepalive indefinitely.
		watchdog := time.AfterFunc(8*time.Second, cancel)
		if err = stream.Send(report); err != nil {
			watchdog.Stop()
			return err
		}
		config, err := stream.Recv()
		watchdog.Stop()
		if err != nil {
			return err
		}
		if err = e.Apply(config); err != nil {
			return err
		}
		if task := config.DdnsPreview; task != nil {
			e.previewDDNS(ctx, task, previews)
		}
		if task := config.RuleDiagnostic; task != nil {
			e.startRuleDiagnostic(ctx, task, server, diagnostics)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (e *Engine) sendTraffic(ctx context.Context, client pb.ControlClient) error {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var lastWarning time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		for range e.usage.batchCount() {
			batch := e.usage.next()
			if batch == nil || ctx.Err() != nil {
				break
			}
			request, cancel := context.WithTimeout(ctx, 8*time.Second)
			receipt, err := client.ReportTraffic(request, batch)
			cancel()
			if status.Code(err) == codes.Unauthenticated {
				return errors.New("node token rejected by the panel; forwarding stopped")
			}
			if err != nil || !e.usage.acknowledge(receipt) {
				if ctx.Err() == nil && time.Since(lastWarning) >= 30*time.Second {
					slog.Warn("traffic batch not acknowledged; will retry", "error", err)
					lastWarning = time.Now()
				}
				break
			}
		}
	}
}

type sharedHandshakeClaims struct {
	ctx        context.Context
	client     pb.ControlClient
	local      *handshakereplay.Memory
	retryAfter atomic.Int64
}

func (s *sharedHandshakeClaims) Claim(digest [32]byte, expires int64) (bool, error) {
	if err := s.ctx.Err(); err != nil {
		return false, err
	}
	claimed, err := s.local.Claim(digest, expires)
	if err != nil || !claimed {
		return claimed, err
	}
	if time.Now().UnixNano() < s.retryAfter.Load() {
		return true, nil
	}
	ctx, cancel := context.WithTimeout(s.ctx, time.Second)
	defer cancel()
	reply, err := s.client.ClaimHandshake(ctx, &pb.HandshakeClaim{Digest: digest[:], ExpiresUnix: expires})
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded, codes.Unknown:
		// A running node continues using its replay window while the panel is unreachable.
		s.retryAfter.Store(time.Now().Add(time.Second).UnixNano())
		return true, nil
	}
	return reply.GetClaimed(), err
}
