// Package logstream implements the kube-vdi-agent's second, independent leg
// (Story 9.2): a passive TCP listener that streams a headless batch VMI's
// stdout/stderr to the backend. Unlike heartbeat.Run, it never dials out —
// the backend reaches it by dialing in through the DIAL_REQ tunnel (AD-2).
// It must run on a dedicated port, never multiplexed with the heartbeat leg.
package logstream

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"os"
	"time"
)

const (
	// DefaultPort is the log leg's dedicated port — distinct from VNC's
	// 6901/8443 and from the heartbeat leg (which holds no port at all).
	DefaultPort = 9999

	pollInterval = 200 * time.Millisecond
)

// Config identifies the listener address and the file the batch process's
// combined stdout/stderr is written to. Story 4.1's headless entrypoint is
// expected to redirect the batch command's output to LogPath; until then
// this listener simply has nothing to tail.
type Config struct {
	Addr    string
	LogPath string
}

// Serve opens the passive listener and blocks until ctx is cancelled or the
// listener fails. Each accepted connection gets its own tail of LogPath,
// streamed line by line as it grows.
func Serve(ctx context.Context, cfg Config) error {
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-done:
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go streamToConn(ctx, conn, cfg.LogPath)
	}
}

func streamToConn(ctx context.Context, conn net.Conn, logPath string) {
	connCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	defer conn.Close()

	go func() {
		// Detect client disconnect by reading from connection.
		// Since the client only reads, conn.Read returns immediately (EOF or err) when the client disconnects.
		buf := make([]byte, 1)
		_, _ = conn.Read(buf)
		cancel()
	}()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	var f *os.File
	var err error
	for {
		f, err = os.Open(logPath)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) {
			slog.Error("logstream: failed to open batch log", "path", logPath, "error", err)
			return
		}
		// File does not exist yet. Wait and retry to avoid tight client reconnect loops.
		select {
		case <-connCtx.Done():
			return
		case <-ticker.C:
		}
	}
	defer f.Close()

	reader := bufio.NewReader(f)

	for {
		select {
		case <-connCtx.Done():
			return
		default:
		}

		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			// Prevent stalled connection hangs by setting a write deadline.
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, werr := conn.Write(line); werr != nil {
				return
			}
		}
		if readErr != nil {
			if readErr != io.EOF {
				slog.Error("logstream: error reading log file", "path", logPath, "error", readErr)
				return
			}
			// Only wait and retry on EOF. Real errors exit the loop.
			select {
			case <-connCtx.Done():
				return
			case <-ticker.C:
			}
		}
	}
}
