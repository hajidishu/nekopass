package control

import (
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/nekopass/nekopass/internal/ddns"
	pb "github.com/nekopass/nekopass/internal/protocol"
)

type ddnsPreviews struct {
	pending sync.Map
}
type previewRequest struct {
	task   *pb.DDNSPreview
	sent   sync.Once
	result chan *pb.DDNSPreviewResult
}

func (p *ddnsPreviews) exchange(node int64, result *pb.DDNSPreviewResult) *pb.DDNSPreview {
	v, ok := p.pending.Load(node)
	if !ok {
		return nil
	}
	req := v.(*previewRequest)
	if result != nil && result.Id == req.task.Id {
		select {
		case req.result <- result:
		default:
		}
		return nil
	}
	var task *pb.DDNSPreview
	req.sent.Do(func() { task = req.task })
	return task
}

func (s *Server) previewDDNS(w http.ResponseWriter, r *http.Request) {
	if !admin(w, r) {
		return
	}
	node, ok := resourceID(w, r)
	if !ok {
		return
	}
	var input struct {
		Config *ddns.Config `json:"config"`
	}
	if !decode(w, r, &input) {
		return
	}
	task := &pb.DDNSPreview{Id: Secret()}
	if cfg := input.Config; cfg != nil {
		if cfg.IPSource == ddns.IPSourceRecovery {
			if cfg.IPv4 == cfg.IPv6 {
				fail(w, 400, "请选择一种记录类型")
				return
			}
			ip, err := s.recoveryAddress(r.Context(), node, cfg.IPv6, max(1, cfg.Ordinal))
			if err != nil {
				fail(w, 409, err.Error())
				return
			}
			writeJSON(w, 200, map[string]string{"ip": ip, "local_ip": ip})
			return
		}
		if cfg.IPv4 == cfg.IPv6 {
			fail(w, 400, "测试时请选择一种 IP 类型")
			return
		}
		if err := cfg.NormalizeDiscovery(); err != nil {
			fail(w, 400, err.Error())
			return
		}
		if err := cfg.ValidateSelection(); err != nil {
			fail(w, 400, err.Error())
			return
		}
		task.Config = discoveryConfig(*cfg)
	}
	var ready bool
	if err := s.Pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM nodes WHERE id=$1 AND protocol_version>=$2 AND last_seen>now()-interval '12 seconds')`, node, pb.MultiDDNSVersion).Scan(&ready); err != nil {
		s.dbError(w, err)
		return
	}
	if !ready {
		fail(w, 409, "请确保节点在线并升级至支持多 IP 的版本")
		return
	}
	req := &previewRequest{task: task, result: make(chan *pb.DDNSPreviewResult, 1)}
	if _, exists := s.ddnsPreviews.pending.LoadOrStore(node, req); exists {
		fail(w, 409, "该节点正在获取地址，请稍后再试")
		return
	}
	defer s.ddnsPreviews.pending.CompareAndDelete(node, req)
	select {
	case <-r.Context().Done():
		return
	case <-time.After(20 * time.Second):
		fail(w, 504, "节点获取地址超时")
	case result := <-req.result:
		if task.Config == nil {
			list := make([]ddns.Address, 0, len(result.Addresses))
			for _, a := range result.Addresses {
				ip, err := netip.ParseAddr(a.Ip)
				if err != nil {
					continue
				}
				list = append(list, ddns.Address{Device: a.Device, IP: ip, Temporary: a.Temporary})
			}
			ddns.SortAddresses(list, false)
			addresses := make([]map[string]any, 0, len(list))
			for _, a := range list {
				addresses = append(addresses, map[string]any{"ip": a.IP.String(), "device": a.Device, "temporary": a.Temporary, "local": !ddns.DefaultConfig().AllowsAddress(a.IP, a.IP.Is6()), "loopback": a.IP.IsLoopback()})
			}
			writeJSON(w, 200, map[string]any{"addresses": addresses, "error": result.Error})
			return
		}
		result.Id = ""
		writeJSON(w, 200, result)
	}
}
