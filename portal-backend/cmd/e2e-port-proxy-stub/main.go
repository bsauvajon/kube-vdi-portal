// Command e2e-port-proxy-stub is a self-contained HTTP+WebSocket stub that
// plays the role of the "application inside the VM" for the CAP-14
// application-port proxy e2e (scripts/e2e-port-proxy.sh, issue #13). The
// mock backend places ip=127.0.0.1 on running sessions, so this stub bound
// to 127.0.0.1:<port> is exactly what the proxy dials in mock mode.
//
// Subcommands:
//
//	serve  --addr 127.0.0.1:8888              HTTP server + WebSocket echo
//	wscheck --url ws://host:port/ws --cookie "vdi_port_session=..." --dial addr
//
// The requests counter (GET /hits, excluding /hits itself) lets the e2e
// assert that a refused request never reaches the "VM": the counter must be
// unchanged after a 401/403 attempt.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

type hitCounter struct {
	n atomic.Int64
}

func (c *hitCounter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	log.Printf("stub: request %s %s (host=%s)", r.Method, r.URL.Path, r.Host)
	switch r.URL.Path {
	case "/":
		c.n.Add(1)
		_, _ = w.Write([]byte("hello-from-vm"))
	case "/hits":
		_, _ = fmt.Fprintf(w, "%d", c.n.Load())
	case "/ws":
		c.n.Add(1)
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			log.Printf("stub: websocket upgrade failed: %v", err)
			return
		}
		defer conn.Close()
		for {
			mt, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			if err := conn.WriteMessage(mt, msg); err != nil {
				return
			}
		}
	default:
		http.NotFound(w, r)
	}
}

func serve(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8888", "listen address")
	_ = fs.Parse(args)

	var counter hitCounter
	srv := &http.Server{
		Addr:              *addr,
		Handler:           &counter,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("stub: listening on %s", *addr)
	log.Fatal(srv.ListenAndServe())
}

func wscheck(args []string) {
	fs := flag.NewFlagSet("wscheck", flag.ExitOnError)
	wsURL := fs.String("url", "", "ws:// URL to connect to")
	cookie := fs.String("cookie", "", "Cookie header value (vdi_port_session=...)")
	dialAddr := fs.String("dial", "127.0.0.1:8080", "TCP address to dial instead of the URL host")
	_ = fs.Parse(args)

	if *wsURL == "" {
		log.Fatal("wscheck: --url is required")
	}

	dialer := websocket.Dialer{
		HandshakeTimeout: 5 * time.Second,
		// The backend's Host parsing (parsePortHost) keys off the URL's host,
		// but DNS for vdi.localtest.me may be unavailable: always dial the
		// explicit loopback address while keeping the URL's Host header.
		NetDialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", *dialAddr)
		},
	}

	hdr := http.Header{}
	if *cookie != "" {
		hdr.Set("Cookie", *cookie)
	}

	conn, resp, err := dialer.Dial(*wsURL, hdr)
	if err != nil {
		log.Fatalf("wscheck: dial failed: %v (http status %v)", err, respStatus(resp))
	}
	defer conn.Close()

	payload := "ping-proxy"
	if err := conn.WriteMessage(websocket.TextMessage, []byte(payload)); err != nil {
		log.Fatalf("wscheck: write failed: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		log.Fatalf("wscheck: set read deadline failed: %v", err)
	}
	_, msg, err := conn.ReadMessage()
	if err != nil {
		log.Fatalf("wscheck: read failed: %v", err)
	}
	if string(msg) != payload {
		log.Fatalf("wscheck: echo mismatch: got %q want %q", string(msg), payload)
	}
	fmt.Println("wscheck: OK, echo received")
}

func respStatus(resp *http.Response) string {
	if resp == nil {
		return "no response"
	}
	return resp.Status
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("usage: e2e-port-proxy-stub <serve|wscheck> [flags]")
	}
	switch os.Args[1] {
	case "serve":
		serve(os.Args[2:])
	case "wscheck":
		wscheck(os.Args[2:])
	default:
		log.Fatalf("unknown subcommand %q", os.Args[1])
	}
}