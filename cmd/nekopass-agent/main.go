package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/nekopass/nekopass/internal/agent"
	"github.com/nekopass/nekopass/internal/release"
)

var version = "dev"

func main() {
	if err := run(); err != nil {
		slog.Error("agent stopped", "error", err)
		os.Exit(1)
	}
}
func run() error {
	server := flag.String("server", os.Getenv("NEKOPASS_SERVER"), "control endpoint: https://host:port (verified TLS) or http://host:port (h2c)")
	runtimeDir := flag.String("runtime-dir", "", "directory used by the local updater")
	statePath := flag.String("state", "/var/lib/nekopass-agent/state.db", "legacy command-line option for locating the updater")
	showVersion := flag.Bool("version", false, "show build version")
	flag.Parse()
	if version != "dev" {
		release.Version = version
	}
	if *showVersion {
		fmt.Printf("nekopass-agent %s %s/%s\n", release.Version, runtime.GOOS, runtime.GOARCH)
		return nil
	}
	if *runtimeDir == "" {
		*runtimeDir = filepath.Dir(*statePath)
	}
	engine := agent.NewEngine(0)
	defer engine.Close()
	// The privileged updater is installed separately; Agent retains its normal user.
	if _, err := os.Stat("/etc/systemd/system/" + filepath.Base(*runtimeDir) + "-update.path"); err == nil {
		if err := engine.SetUpdateDirectory(*runtimeDir); err != nil {
			return err
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	slog.Info("agent starting", "server", *server)
	return agent.Run(ctx, engine, *server, os.Getenv("NEKOPASS_NODE_TOKEN"))
}
