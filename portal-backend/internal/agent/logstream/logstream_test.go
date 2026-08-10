package logstream

import (
	"bufio"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestServe_StreamsAppendedLinesToClient(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "output.log")
	if err := os.WriteFile(logPath, []byte("line one\n"), 0o644); err != nil {
		t.Fatalf("failed to seed log file: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve a port: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	errCh := make(chan error, 1)
	go func() { errCh <- Serve(ctx, Config{Addr: addr, LogPath: logPath}) }()
	waitForListener(t, addr)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("failed to dial listener: %v", err)
	}
	defer conn.Close()

	reader := bufio.NewReader(conn)
	assertLine(t, reader, "line one\n")

	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("failed to append to log file: %v", err)
	}
	if _, err := f.WriteString("line two\n"); err != nil {
		t.Fatalf("failed to write appended line: %v", err)
	}
	f.Close()

	assertLine(t, reader, "line two\n")

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Errorf("expected Serve to return nil on ctx cancellation, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Error("Serve did not return after context cancellation")
	}
}

func TestServe_MissingLogFileClosesConnectionWithoutPanicking(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to reserve a port: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	go func() { _ = Serve(ctx, Config{Addr: addr, LogPath: filepath.Join(t.TempDir(), "does-not-exist.log")}) }()
	waitForListener(t, addr)

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatalf("failed to dial listener: %v", err)
	}
	defer conn.Close()

	buf := make([]byte, 1)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(buf); err == nil {
		t.Error("expected connection to be closed for a missing log file")
	}
}

func waitForListener(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.Dial("tcp", addr)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("listener at %s never became ready", addr)
}

func assertLine(t *testing.T, reader *bufio.Reader, want string) {
	t.Helper()
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := reader.ReadString('\n')
		ch <- result{line, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("failed to read line: %v", r.err)
		}
		if r.line != want {
			t.Errorf("expected line %q, got %q", want, r.line)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for line %q", want)
	}
}
