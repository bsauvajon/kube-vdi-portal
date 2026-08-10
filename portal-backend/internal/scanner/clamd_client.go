// Package scanner talks to an in-cluster ClamAV daemon (clamd) over its
// TCP INSTREAM protocol to scan file contents for malware (Story 5.3, ADR-03).
package scanner

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"
)

// Verdict is the result of a single scan.
type Verdict struct {
	Clean     bool
	Signature string
}

// Client scans a stream of bytes against an antivirus engine.
type Client interface {
	Scan(ctx context.Context, r io.Reader) (Verdict, error)
}

const (
	dialTimeout = 5 * time.Second
	chunkSize   = 64 * 1024
)

// TCPClient speaks clamd's INSTREAM protocol over a plain TCP socket.
//
// This is hand-rolled rather than built on a third-party client: the wire
// protocol is a handful of well-documented frames (docs.clamav.net, checked
// 2026-07-06), and the maintained Go client surveyed for this story
// (github.com/lyimmi/go-clamd v1.0.4) discards the signature name on a FOUND
// verdict, which AC #6 requires be logged server-side.
type TCPClient struct {
	addr string
}

// NewTCPClientFromEnv builds a Client from CLAMAV_HOST/CLAMAV_PORT. It
// returns nil if CLAMAV_HOST is unset, mirroring the TokenVerifier
// optional-wiring convention (OIDC_JWKS_URL empty -> bypass) so mock/local
// dev without a running clamd doesn't hard-fail.
func NewTCPClientFromEnv() Client {
	host := os.Getenv("CLAMAV_HOST")
	if host == "" {
		return nil
	}
	port := os.Getenv("CLAMAV_PORT")
	if port == "" {
		port = "3310"
	}
	return &TCPClient{addr: net.JoinHostPort(host, port)}
}

// Scan streams r to clamd via INSTREAM and returns its verdict. It never
// buffers the full stream in process memory — each read from r is forwarded
// as one length-prefixed chunk.
func (c *TCPClient) Scan(ctx context.Context, r io.Reader) (Verdict, error) {
	dialer := net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return Verdict{}, fmt.Errorf("clamd: dial %s: %w", c.addr, err)
	}
	defer conn.Close()

	var originalDeadline time.Time
	if deadline, ok := ctx.Deadline(); ok {
		originalDeadline = deadline
		_ = conn.SetDeadline(deadline)
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	if _, err := conn.Write([]byte("zINSTREAM\x00")); err != nil {
		return Verdict{}, fmt.Errorf("clamd: send command: %w", err)
	}

	buf := make([]byte, chunkSize)
	lenPrefix := make([]byte, 4)
	for {
		n, readErr := r.Read(buf)
		if n > 0 {
			if n < 0 || int64(n) > 0xFFFFFFFF {
				return Verdict{}, fmt.Errorf("clamd: read length out of uint32 bounds: %d", n)
			}
			binary.BigEndian.PutUint32(lenPrefix, uint32(n))
			if _, err := conn.Write(lenPrefix); err != nil {
				return c.tryReadVerdict(conn, fmt.Errorf("clamd: write chunk length: %w", err))
			}
			if _, err := conn.Write(buf[:n]); err != nil {
				return c.tryReadVerdict(conn, fmt.Errorf("clamd: write chunk: %w", err))
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return Verdict{}, fmt.Errorf("clamd: read source: %w", readErr)
		}
	}
	// A zero-length chunk terminates the stream per the INSTREAM protocol.
	binary.BigEndian.PutUint32(lenPrefix, 0)
	if _, err := conn.Write(lenPrefix); err != nil {
		return c.tryReadVerdict(conn, fmt.Errorf("clamd: write terminator: %w", err))
	}

	// Restore original deadline before final read
	if !originalDeadline.IsZero() {
		_ = conn.SetReadDeadline(originalDeadline)
	} else {
		_ = conn.SetReadDeadline(time.Time{})
	}

	return readVerdict(conn)
}

func readVerdict(conn net.Conn) (Verdict, error) {
	reply, err := bufio.NewReader(conn).ReadString('\x00')
	if err != nil && err != io.EOF {
		return Verdict{}, err
	}
	reply = strings.TrimRight(reply, "\x00\n")
	return parseVerdict(reply)
}

func (c *TCPClient) tryReadVerdict(conn net.Conn, writeErr error) (Verdict, error) {
	_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	verdict, err := readVerdict(conn)
	if err == nil {
		return verdict, nil
	}
	return Verdict{}, writeErr
}

// parseVerdict interprets clamd's INSTREAM reply. Documented shapes:
//
//	"stream: OK"                -> clean
//	"stream: <signature> FOUND" -> infected
//	"stream: <message> ERROR"   -> protocol/scanner error (e.g. size limit)
func parseVerdict(reply string) (Verdict, error) {
	switch {
	case strings.HasSuffix(reply, "OK"):
		return Verdict{Clean: true}, nil
	case strings.HasSuffix(reply, "FOUND"):
		body := strings.TrimSuffix(reply, "FOUND")
		body = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(body), "stream:"))
		return Verdict{Clean: false, Signature: body}, nil
	case strings.HasSuffix(reply, "ERROR"):
		return Verdict{}, fmt.Errorf("clamd: scan error: %s", reply)
	default:
		return Verdict{}, fmt.Errorf("clamd: malformed response: %q", reply)
	}
}
