package ipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Handler processes a single IPC Request and returns a Response.
type Handler func(req *Request) *Response

// Server listens on a root-only Unix domain socket (never opens a TCP port).
type Server struct {
	socketPath string
	handler    Handler
	ln         net.Listener
	wg         sync.WaitGroup
	stopOnce   sync.Once
}

// NewServer creates and binds the Unix socket listener at socketPath.
func NewServer(socketPath string, handler Handler) (*Server, error) {
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", dir, err)
	}
	_ = os.Remove(socketPath)

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", socketPath, err)
	}
	// Restrict socket access to owner (root) only.
	_ = os.Chmod(socketPath, 0o600)

	return &Server{
		socketPath: socketPath,
		handler:    handler,
		ln:         ln,
	}, nil
}

// Serve accepts connections until Close is called.
func (s *Server) Serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

func (s *Server) handleConn(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	if !sc.Scan() {
		return
	}

	var req Request
	var resp *Response
	if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
		resp = &Response{OK: false, Error: "invalid request json: " + err.Error()}
	} else {
		resp = s.handler(&req)
		if resp == nil {
			resp = &Response{OK: false, Error: "empty handler response"}
		}
	}

	data, err := json.Marshal(resp)
	if err != nil {
		data = []byte(`{"ok":false,"error":"marshal response failed"}`)
	}
	data = append(data, '\n')
	_, _ = c.Write(data)
}

// Close shuts down the listener and removes the socket file.
func (s *Server) Close() error {
	var err error
	s.stopOnce.Do(func() {
		err = s.ln.Close()
		s.wg.Wait()
		_ = os.Remove(s.socketPath)
	})
	return err
}
