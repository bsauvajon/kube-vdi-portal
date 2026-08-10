// Package proxy: tunnel_protocol.go implements the application-level Packet
// wire format for the cross-cluster VNC tunnel (ARCHITECTURE-SPINE.md AD-2).
//
// Serialization choice (recorded per Task 1 / story Completion Notes):
// length-prefixed JSON — a 4-byte big-endian length prefix followed by that
// many bytes of JSON — chosen over a custom binary format because it matches
// the rest of the codebase's plain encoding/json usage (see jwt_verifier.go's
// JWKS types, api handlers, etc.) and the spine leaves the exact format an
// open, story-level pick. The length prefix is required because Encode/Decode
// operate on a plain io.Writer/io.Reader with no inherent message boundaries
// of their own (unlike a single gorilla/websocket message, over which a
// Packet is typically sent one-per-message in tunnel_server.go).
package proxy

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
)

// PacketType identifies the kind of tunnel Packet.
type PacketType string

const (
	// PacketDialReq is sent backend -> agent to request a new dial to a
	// target ip:port within the workload cluster, tagged with SessionId.
	PacketDialReq PacketType = "DIAL_REQ"
	// PacketDialResp is sent agent -> backend in response to a DIAL_REQ.
	// Payload is empty on success; a non-empty Payload is a UTF-8 error
	// message describing why the agent's local dial failed.
	PacketDialResp PacketType = "DIAL_RESP"
	// PacketData carries a chunk of proxied bytes for an existing SessionId,
	// in either direction.
	PacketData PacketType = "DATA"
	// PacketClose tears down both legs of a SessionId's stream; may be sent
	// by either side (AD-7: symmetric close, no resume).
	PacketClose PacketType = "CLOSE"
)

func (t PacketType) valid() bool {
	switch t {
	case PacketDialReq, PacketDialResp, PacketData, PacketClose:
		return true
	default:
		return false
	}
}

// maxPacketSize bounds a single encoded Packet (length prefix + JSON body) to
// guard against a misbehaving peer's length prefix causing an unbounded
// allocation.
const maxPacketSize = 4 * 1024 * 1024

var (
	ErrPacketTooLarge    = errors.New("tunnel: packet exceeds maximum size")
	ErrInvalidPacketType = errors.New("tunnel: invalid packet type")
)

// Packet is the application-level tunnel message (AD-2).
type Packet struct {
	Type      PacketType `json:"type"`
	SessionId string     `json:"sessionId"`
	Payload   []byte     `json:"payload,omitempty"`
}

// Encode writes a length-prefixed JSON-encoded Packet to w.
func Encode(w io.Writer, p Packet) error {
	if !p.Type.valid() {
		return ErrInvalidPacketType
	}

	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	if len(body) > maxPacketSize {
		return ErrPacketTooLarge
	}

	var lenBuf [4]byte
	// len(body) is bounded above by the maxPacketSize check, so the conversion cannot overflow.
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(body))) //nolint:gosec // G115: len bounded by maxPacketSize above
	if _, err := w.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err = w.Write(body)
	return err
}

// Decode reads one length-prefixed JSON-encoded Packet from r.
func Decode(r io.Reader) (Packet, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return Packet{}, err
	}

	size := binary.BigEndian.Uint32(lenBuf[:])
	if size > maxPacketSize {
		return Packet{}, ErrPacketTooLarge
	}

	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return Packet{}, err
	}

	var p Packet
	if err := json.Unmarshal(body, &p); err != nil {
		return Packet{}, err
	}
	if !p.Type.valid() {
		return Packet{}, ErrInvalidPacketType
	}
	return p, nil
}
