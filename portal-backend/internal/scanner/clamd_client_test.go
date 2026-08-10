package scanner

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// fakeClamd starts an in-process TCP listener that reads one INSTREAM
// session (command + length-prefixed chunks + zero-length terminator) and
// replies with the given canned response.
func fakeClamd(t *testing.T, reply string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()

		cmd := make([]byte, len("zINSTREAM\x00"))
		if _, err := io.ReadFull(conn, cmd); err != nil {
			return
		}

		lenBuf := make([]byte, 4)
		for {
			if _, err := io.ReadFull(conn, lenBuf); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(lenBuf)
			if n == 0 {
				break
			}
			chunk := make([]byte, n)
			if _, err := io.ReadFull(conn, chunk); err != nil {
				return
			}
		}

		conn.Write([]byte(reply))
	}()

	return ln.Addr().String()
}

func scanWith(t *testing.T, addr string, data string) (Verdict, error) {
	t.Helper()
	client := &TCPClient{addr: addr}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return client.Scan(ctx, strings.NewReader(data))
}

func TestTCPClientScan_Clean(t *testing.T) {
	addr := fakeClamd(t, "stream: OK\x00")
	v, err := scanWith(t, addr, "hello world")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !v.Clean {
		t.Fatalf("expected clean verdict, got %+v", v)
	}
	if v.Signature != "" {
		t.Fatalf("expected no signature on clean verdict, got %q", v.Signature)
	}
}

func TestTCPClientScan_Infected(t *testing.T) {
	addr := fakeClamd(t, "stream: Eicar-Test-Signature FOUND\x00")
	v, err := scanWith(t, addr, "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if v.Clean {
		t.Fatalf("expected infected verdict, got %+v", v)
	}
	if v.Signature != "Eicar-Test-Signature" {
		t.Fatalf("expected signature to be extracted, got %q", v.Signature)
	}
}

func TestTCPClientScan_ProtocolError(t *testing.T) {
	addr := fakeClamd(t, "INSTREAM size limit exceeded. ERROR\x00")
	_, err := scanWith(t, addr, "payload")
	if err == nil {
		t.Fatal("expected error for ERROR-suffixed reply, got nil")
	}
}

func TestTCPClientScan_MalformedResponse(t *testing.T) {
	addr := fakeClamd(t, "garbage nonsense\x00")
	_, err := scanWith(t, addr, "payload")
	if err == nil {
		t.Fatal("expected error for malformed reply, got nil")
	}
}

func TestTCPClientScan_Unreachable(t *testing.T) {
	// Bind and immediately close to get a port nothing is listening on.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	ln.Close()

	_, err = scanWith(t, addr, "payload")
	if err == nil {
		t.Fatal("expected dial error for unreachable clamd, got nil")
	}
}

func TestNewTCPClientFromEnv(t *testing.T) {
	t.Setenv("CLAMAV_HOST", "")
	if c := NewTCPClientFromEnv(); c != nil {
		t.Fatalf("expected nil client when CLAMAV_HOST unset, got %v", c)
	}

	t.Setenv("CLAMAV_HOST", "clamav.kube-vdi.svc.cluster.local")
	t.Setenv("CLAMAV_PORT", "")
	c := NewTCPClientFromEnv()
	if c == nil {
		t.Fatal("expected non-nil client when CLAMAV_HOST set")
	}
	tc, ok := c.(*TCPClient)
	if !ok {
		t.Fatalf("expected *TCPClient, got %T", c)
	}
	if tc.addr != "clamav.kube-vdi.svc.cluster.local:3310" {
		t.Fatalf("expected default port 3310, got %q", tc.addr)
	}
}
