package ipc

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "sg-ipc-*")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestServerSocketPermissionsAndRoundTrips(t *testing.T) {
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "d.sock")

	var mu sync.Mutex
	var suppressed []string

	srv, err := StartServer(sockPath, func(req Request) Response {
		switch req.Op {
		case "status":
			return Response{OK: true, Pending: 3, Trusted: 42}
		case "suppress":
			mu.Lock()
			suppressed = append(suppressed, req.Path)
			mu.Unlock()
			return Response{OK: true}
		case "wait_audit":
			return Response{OK: true, Verdict: "REVIEW", QuarantineID: "qid-123"}
		default:
			return Response{OK: false, Error: "unknown op"}
		}
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer func() {
		if err := srv.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != 0o700 {
		t.Fatalf("socket parent dir perm = %#o, want 0700", perm)
	}

	sockInfo, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatalf("lstat socket: %v", err)
	}
	if sockInfo.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected unix socket at %s", sockPath)
	}
	if perm := sockInfo.Mode().Perm(); perm != 0o600 {
		t.Fatalf("socket perm = %#o, want 0600", perm)
	}

	statusResp, err := Call(sockPath, Request{Op: "status"}, 2*time.Second)
	if err != nil {
		t.Fatalf("Call(status): %v", err)
	}
	if !statusResp.OK || statusResp.Pending != 3 || statusResp.Trusted != 42 {
		t.Fatalf("unexpected status response: %+v", statusResp)
	}

	supResp, err := Call(sockPath, Request{Op: "suppress", Path: "/tmp/skill-a"}, 2*time.Second)
	if err != nil {
		t.Fatalf("Call(suppress): %v", err)
	}
	if !supResp.OK {
		t.Fatalf("unexpected suppress response: %+v", supResp)
	}
	mu.Lock()
	if len(suppressed) != 1 || suppressed[0] != "/tmp/skill-a" {
		mu.Unlock()
		t.Fatalf("suppressed = %v, want [/tmp/skill-a]", suppressed)
	}
	mu.Unlock()

	waitResp, err := Call(sockPath, Request{Op: "wait_audit", Path: "/tmp/skill-a", TimeoutMS: 1000}, 2*time.Second)
	if err != nil {
		t.Fatalf("Call(wait_audit): %v", err)
	}
	if !waitResp.OK || waitResp.Verdict != "REVIEW" || waitResp.QuarantineID != "qid-123" {
		t.Fatalf("unexpected wait_audit response: %+v", waitResp)
	}
}

func TestServerRemovesStaleSocket(t *testing.T) {
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "stale.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen stale: %v", err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		t.Fatalf("close stale: %v", err)
	}

	srv, err := StartServer(sockPath, func(req Request) Response {
		return Response{OK: true, Trusted: 1}
	})
	if err != nil {
		t.Fatalf("StartServer over stale socket: %v", err)
	}
	defer srv.Close()

	resp, err := Call(sockPath, Request{Op: "status"}, 2*time.Second)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !resp.OK || resp.Trusted != 1 {
		t.Fatalf("unexpected response: %+v", resp)
	}
}

func TestServerRefusesNonSocketAndActiveSocket(t *testing.T) {
	dir := shortTempDir(t)
	regularPath := filepath.Join(dir, "regular")
	if err := os.WriteFile(regularPath, []byte("keep"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if _, err := StartServer(regularPath, func(Request) Response { return Response{OK: true} }); err == nil {
		t.Fatal("expected error starting server on non-socket file")
	}
	if data, err := os.ReadFile(regularPath); err != nil || string(data) != "keep" {
		t.Fatalf("regular file disturbed: data=%q err=%v", string(data), err)
	}

	sockPath := filepath.Join(dir, "active.sock")
	srv, err := StartServer(sockPath, func(Request) Response { return Response{OK: true, Pending: 7} })
	if err != nil {
		t.Fatalf("StartServer active: %v", err)
	}
	defer srv.Close()

	if _, err := StartServer(sockPath, func(Request) Response { return Response{OK: true} }); err == nil {
		t.Fatal("expected error starting second server on active socket")
	}
	resp, err := Call(sockPath, Request{Op: "status"}, 2*time.Second)
	if err != nil || !resp.OK || resp.Pending != 7 {
		t.Fatalf("original server should remain healthy: resp=%+v err=%v", resp, err)
	}
}

func TestServerInvalidJSONAndCallTimeout(t *testing.T) {
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "err.sock")
	release := make(chan struct{})

	srv, err := StartServer(sockPath, func(req Request) Response {
		if req.Op == "wait_audit" {
			<-release
		}
		return Response{OK: true}
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	// Release any blocked handler before srv.Close() waits for active connections.
	defer srv.Close()
	defer close(release)

	conn, err := net.DialTimeout("unix", sockPath, time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("{not-json\n")); err != nil {
		t.Fatalf("write bad json: %v", err)
	}
	buf := make([]byte, 512)
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatalf("deadline: %v", err)
	}
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		t.Fatalf("expected error response for invalid json: n=%d err=%v", n, err)
	}

	if _, err := Call(sockPath, Request{Op: "wait_audit"}, 100*time.Millisecond); err == nil {
		t.Fatal("expected timeout error from Call")
	}
}

func TestServerConcurrentCalls(t *testing.T) {
	dir := shortTempDir(t)
	sockPath := filepath.Join(dir, "conc.sock")
	srv, err := StartServer(sockPath, func(req Request) Response {
		return Response{OK: true, Verdict: req.Path}
	})
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer srv.Close()

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			resp, err := Call(sockPath, Request{Op: "suppress", Path: "p"}, 2*time.Second)
			if err != nil || !resp.OK || resp.Verdict != "p" {
				t.Errorf("call %d failed: resp=%+v err=%v", id, resp, err)
			}
		}(i)
	}
	wg.Wait()
}
