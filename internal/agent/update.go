package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	pb "github.com/nekopass/nekopass/internal/protocol"
	"github.com/nekopass/nekopass/internal/release"
)

func (e *Engine) SetUpdateDirectory(directory string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.updateDirectory = directory
	return nil
}
func (e *Engine) configureUpdate(request *pb.UpdateRequest) error {
	if request == nil {
		return nil
	}
	if request.Generation < 1 || !release.ValidVersion(request.Version) {
		return errors.New("invalid update request")
	}
	if e.updateStatus != nil && request.Generation <= e.updateStatus.Generation {
		return nil
	}
	if e.updateDirectory != "" {
		if request.Version == release.Version {
			e.updateStatus = &pb.UpdateStatus{Generation: request.Generation, Version: request.Version, State: "completed"}
			return nil
		}
		// The updater's request and result files survive a service restart.
		var previous pb.UpdateRequest
		if data, err := os.ReadFile(filepath.Join(e.updateDirectory, "update-request.json")); err == nil &&
			json.Unmarshal(data, &previous) == nil && previous.Generation == request.Generation && previous.Version == request.Version {
			e.updateStatus = &pb.UpdateStatus{Generation: request.Generation, Version: request.Version, State: "queued"}
			return nil
		}
		e.updateStatus = &pb.UpdateStatus{Generation: request.Generation, Version: request.Version, State: "queued"}
		if result := e.readUpdateStatus(); result.State != "queued" {
			e.updateStatus = result
			return nil
		}
	}
	e.updateStatus = &pb.UpdateStatus{Generation: request.Generation, Version: request.Version, State: "queued"}
	if e.updateDirectory == "" {
		e.updateStatus.State = "failed"
		e.updateStatus.Error = "请先用新版安装脚本接入节点更新服务"
		return nil
	}
	data, _ := json.Marshal(map[string]any{"generation": request.Generation, "version": request.Version})
	tmp, err := os.CreateTemp(e.updateDirectory, ".update-request-*")
	if err == nil {
		name := tmp.Name()
		defer os.Remove(name)
		if _, err = tmp.Write(data); err == nil {
			err = tmp.Sync()
		}
		closeErr := tmp.Close()
		if err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(name, filepath.Join(e.updateDirectory, "update-request.json"))
		}
	}
	if err != nil {
		e.updateStatus.State = "failed"
		e.updateStatus.Error = "无法写入节点更新任务"
		return nil
	}
	return nil
}
func (e *Engine) readUpdateStatus() *pb.UpdateStatus {
	if e.updateStatus == nil || e.updateDirectory == "" {
		return e.updateStatus
	}
	name := filepath.Join(e.updateDirectory, "update-result.json")
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return e.updateStatus
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return e.updateStatus
	}
	var result struct {
		Generation int64  `json:"generation"`
		Version    string `json:"version"`
		State      string `json:"state"`
		Error      string `json:"error"`
	}
	if json.Unmarshal(data, &result) != nil || result.Generation != e.updateStatus.Generation || result.Version != e.updateStatus.Version || len(result.Error) > 500 {
		return e.updateStatus
	}
	if result.State != "running" && result.State != "completed" && result.State != "failed" {
		return e.updateStatus
	}
	if result.State == "completed" && release.Version != result.Version {
		result.State = "failed"
		result.Error = "更新后的节点版本不匹配，请查看更新服务日志"
	}
	return &pb.UpdateStatus{Generation: result.Generation, Version: result.Version, State: result.State, Error: result.Error}
}
