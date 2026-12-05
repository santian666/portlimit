package daemon

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"portlimit/internal/config"
	"portlimit/internal/engine"
	"portlimit/internal/ipc"
)

func TestDaemonEndToEndIPC(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	sockPath := filepath.Join(dir, "portlimit.sock")

	eng, err := engine.NewDefaultEngine()
	if err != nil {
		t.Fatalf("NewDefaultEngine failed: %v", err)
	}
	d, err := New(cfgPath, sockPath, eng)
	if err != nil {
		t.Fatalf("daemon.New failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- d.Run(ctx)
	}()

	cli := ipc.NewClient(sockPath)
	// Wait for socket readiness.
	var statusResp *ipc.Response
	for i := 0; i < 30; i++ {
		resp, err := cli.Call(&ipc.Request{Action: ipc.ActionStatus})
		if err == nil && resp.OK {
			statusResp = resp
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if statusResp == nil {
		cancel()
		t.Fatal("daemon IPC did not become ready")
	}
	if statusResp.Status.Config.DefaultRateBps != config.DefaultRateBytesPerSec {
		t.Fatalf("default rate = %d, want %d", statusResp.Status.Config.DefaultRateBps, config.DefaultRateBytesPerSec)
	}

	// Set custom port 20001 -> 50 MB/s.
	resp, err := cli.Call(&ipc.Request{Action: ipc.ActionSetPort, Port: 20001, RateBps: 50_000_000})
	if err != nil || !resp.OK {
		t.Fatalf("SetPort failed: err=%v resp=%+v", err, resp)
	}

	// Pause & Resume.
	if resp, err := cli.Call(&ipc.Request{Action: ipc.ActionPause}); err != nil || !resp.OK {
		t.Fatalf("Pause failed: err=%v resp=%+v", err, resp)
	}
	st, err := cli.Call(&ipc.Request{Action: ipc.ActionStatus})
	if err != nil || st.Status.Config.Enabled {
		t.Fatalf("expected paused state, got err=%v enabled=%v", err, st.Status.Config.Enabled)
	}
	if resp, err := cli.Call(&ipc.Request{Action: ipc.ActionResume}); err != nil || !resp.OK {
		t.Fatalf("Resume failed: err=%v resp=%+v", err, resp)
	}

	// Verify config persisted to disk cleanly.
	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}
	if reloaded.PortOverrides[20001] != 50_000_000 || !reloaded.Enabled {
		t.Fatalf("persisted config mismatch: %+v", reloaded)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("daemon exited with error: %v", err)
	}
}
