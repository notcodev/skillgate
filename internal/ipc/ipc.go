// Package ipc provides a private Unix domain socket JSON-line RPC server and client
// for communication between skillgate CLI/hook invocations and the background daemon.
package ipc

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	// OpSuppress tells the daemon watcher to temporarily ignore mutations on Path.
	OpSuppress = "suppress"
	// OpWaitAudit waits for any active or pending audit covering Path.
	OpWaitAudit = "wait_audit"
	// OpStatus queries daemon health and summary counts.
	OpStatus = "status"

	maxMessageBytes = 1 << 20 // 1 MiB
	serverReadLimit = 5 * time.Second
	serverSendLimit = 5 * time.Second
	defaultTimeout  = 5 * time.Second
	staleProbeWait  = 200 * time.Millisecond
)

// Request represents a single JSON-line IPC command sent to the daemon.
type Request struct {
	Op        string `json:"op"`
	Path      string `json:"path,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
}

// Response represents a single JSON-line IPC reply returned by the daemon.
type Response struct {
	OK           bool   `json:"ok"`
	Verdict      string `json:"verdict,omitempty"`
	QuarantineID string `json:"quarantine_id,omitempty"`
	Error        string `json:"error,omitempty"`
	Pending      int    `json:"pending,omitempty"`
	Trusted      int    `json:"trusted,omitempty"`
}

// Server listens on a mode-0600 Unix domain socket and dispatches JSON-line requests.
type Server struct {
	sockPath string
	ln       net.Listener
	handler  func(Request) Response

	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

// StartServer binds a Unix domain socket at sockPath (with a 0700 parent directory
// and mode 0600 socket file), removing any stale socket left by a crashed process.
func StartServer(sockPath string, handler func(Request) Response) (*Server, error) {
	if sockPath == "" {
		return nil, errors.New("ipc socket path cannot be empty")
	}
	if handler == nil {
		return nil, errors.New("ipc handler cannot be nil")
	}

	parent := filepath.Clean(filepath.Dir(sockPath))
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, fmt.Errorf("create ipc socket dir %s: %w", parent, err)
	}
	if !isSharedTempDir(parent) {
		if err := os.Chmod(parent, 0o700); err != nil {
			return nil, fmt.Errorf("chmod ipc socket dir %s: %w", parent, err)
		}
	}

	if err := removeStaleSocket(sockPath); err != nil {
		return nil, err
	}

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", sockPath, err)
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(sockPath)
		return nil, fmt.Errorf("chmod ipc socket %s: %w", sockPath, err)
	}

	srv := &Server{
		sockPath: sockPath,
		ln:       ln,
		handler:  handler,
	}
	srv.wg.Add(1)
	go srv.serve()
	return srv, nil
}

// Close shuts down the listener, removes the socket file, and waits for active handlers.
func (s *Server) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	err := s.ln.Close()
	if info, lerr := os.Lstat(s.sockPath); lerr == nil && info.Mode()&os.ModeSocket != 0 {
		_ = os.Remove(s.sockPath)
	}
	s.wg.Wait()
	return err
}

func (s *Server) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(10 * time.Millisecond)
			continue
		}
		s.wg.Add(1)
		go s.handleConn(conn)
	}
}

func (s *Server) handleConn(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(serverReadLimit))
	line, err := readJSONLine(conn)
	if err != nil {
		_ = writeJSONLine(conn, Response{OK: false, Error: "invalid request: " + err.Error()}, serverSendLimit)
		return
	}

	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		_ = writeJSONLine(conn, Response{OK: false, Error: "invalid request JSON: " + err.Error()}, serverSendLimit)
		return
	}

	// Clear read deadline while handler executes (wait_audit may block longer than serverReadLimit).
	_ = conn.SetReadDeadline(time.Time{})
	resp := s.handler(req)
	_ = writeJSONLine(conn, resp, serverSendLimit)
}

// Call sends req to the Unix socket at sockPath and waits up to timeout for a response.
func Call(sockPath string, req Request, timeout time.Duration) (Response, error) {
	if sockPath == "" {
		return Response{}, errors.New("ipc socket path cannot be empty")
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	deadline := time.Now().Add(timeout)
	conn, err := net.DialTimeout("unix", sockPath, timeout)
	if err != nil {
		return Response{}, fmt.Errorf("dial ipc %s: %w", sockPath, err)
	}
	defer conn.Close()

	if err := conn.SetDeadline(deadline); err != nil {
		return Response{}, fmt.Errorf("set ipc deadline: %w", err)
	}

	data, err := json.Marshal(req)
	if err != nil {
		return Response{}, fmt.Errorf("marshal ipc request: %w", err)
	}
	data = append(data, '\n')
	if _, err := conn.Write(data); err != nil {
		return Response{}, fmt.Errorf("write ipc request: %w", err)
	}

	line, err := readJSONLine(conn)
	if err != nil {
		return Response{}, fmt.Errorf("read ipc response: %w", err)
	}

	var resp Response
	if err := json.Unmarshal(line, &resp); err != nil {
		return Response{}, fmt.Errorf("decode ipc response: %w", err)
	}
	return resp, nil
}

func readJSONLine(r io.Reader) ([]byte, error) {
	br := bufio.NewReader(io.LimitReader(r, maxMessageBytes))
	line, err := br.ReadBytes('\n')
	if err != nil && (!errors.Is(err, io.EOF) || len(line) == 0) {
		return nil, err
	}
	return line, nil
}

func writeJSONLine(conn net.Conn, resp Response, timeout time.Duration) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_ = conn.SetWriteDeadline(time.Now().Add(timeout))
	_, err = conn.Write(data)
	return err
}

func removeStaleSocket(sockPath string) error {
	info, err := os.Lstat(sockPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat ipc socket %s: %w", sockPath, err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to replace non-socket path %s", sockPath)
	}

	conn, err := net.DialTimeout("unix", sockPath, staleProbeWait)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf("ipc socket %s is already in use", sockPath)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("probe existing ipc socket %s: %w", sockPath, err)
	}
	if err := os.Remove(sockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove stale ipc socket %s: %w", sockPath, err)
	}
	return nil
}

func isSharedTempDir(dir string) bool {
	switch dir {
	case "/", "/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp":
		return true
	default:
		return false
	}
}
