package ipc

import (
	"path/filepath"
	"testing"
)

func TestIPCRoundTrip(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "test.sock")
	srv, err := NewServer(sock, func(req *Request) *Response {
		if req.Action == ActionPause {
			return &Response{OK: true, Message: "paused"}
		}
		return &Response{OK: false, Error: "unknown action"}
	})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	go srv.Serve()
	defer srv.Close()

	cli := NewClient(sock)
	resp, err := cli.Call(&Request{Action: ActionPause})
	if err != nil {
		t.Fatalf("Call failed: %v", err)
	}
	if !resp.OK || resp.Message != "paused" {
		t.Fatalf("unexpected response: %+v", resp)
	}
}
