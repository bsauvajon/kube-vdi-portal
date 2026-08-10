package proxy

import (
	"bytes"
	"testing"
)

func TestEncodeDecode_RoundTrip(t *testing.T) {
	cases := []struct {
		name string
		p    Packet
	}{
		{
			name: "DIAL_REQ",
			p: Packet{
				Type:      PacketDialReq,
				SessionId: "session-abc",
				Payload:   []byte("10.42.1.7:8443"),
			},
		},
		{
			name: "DIAL_RESP_success",
			p: Packet{
				Type:      PacketDialResp,
				SessionId: "session-abc",
			},
		},
		{
			name: "DIAL_RESP_failure",
			p: Packet{
				Type:      PacketDialResp,
				SessionId: "session-abc",
				Payload:   []byte("connection refused"),
			},
		},
		{
			name: "DATA",
			p: Packet{
				Type:      PacketData,
				SessionId: "session-abc",
				Payload:   []byte("some binary VNC bytes\x00\x01\x02"),
			},
		},
		{
			name: "CLOSE",
			p: Packet{
				Type:      PacketClose,
				SessionId: "session-abc",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := Encode(&buf, tc.p); err != nil {
				t.Fatalf("Encode() error = %v", err)
			}

			decoded, err := Decode(&buf)
			if err != nil {
				t.Fatalf("Decode() error = %v", err)
			}

			if decoded.Type != tc.p.Type {
				t.Errorf("Type = %v, want %v", decoded.Type, tc.p.Type)
			}
			if decoded.SessionId != tc.p.SessionId {
				t.Errorf("SessionId = %q, want %q", decoded.SessionId, tc.p.SessionId)
			}
			if !bytes.Equal(decoded.Payload, tc.p.Payload) {
				t.Errorf("Payload = %v, want %v", decoded.Payload, tc.p.Payload)
			}
		})
	}
}

func TestEncodeDecode_MultiplePacketsOnOneStream(t *testing.T) {
	var buf bytes.Buffer
	want := []Packet{
		{Type: PacketDialReq, SessionId: "s1", Payload: []byte("10.0.0.1:5900")},
		{Type: PacketData, SessionId: "s1", Payload: []byte("hello")},
		{Type: PacketClose, SessionId: "s1"},
	}
	for _, p := range want {
		if err := Encode(&buf, p); err != nil {
			t.Fatalf("Encode() error = %v", err)
		}
	}

	for i, wantP := range want {
		got, err := Decode(&buf)
		if err != nil {
			t.Fatalf("Decode() #%d error = %v", i, err)
		}
		if got.Type != wantP.Type || got.SessionId != wantP.SessionId || !bytes.Equal(got.Payload, wantP.Payload) {
			t.Errorf("packet #%d = %+v, want %+v", i, got, wantP)
		}
	}
}

func TestEncode_InvalidPacketTypeRejected(t *testing.T) {
	var buf bytes.Buffer
	err := Encode(&buf, Packet{Type: PacketType("BOGUS"), SessionId: "s"})
	if err != ErrInvalidPacketType {
		t.Fatalf("Encode() error = %v, want ErrInvalidPacketType", err)
	}
}

func TestEncode_OversizedPayloadRejected(t *testing.T) {
	var buf bytes.Buffer
	p := Packet{
		Type:      PacketData,
		SessionId: "session-abc",
		Payload:   make([]byte, maxPacketSize+1),
	}

	err := Encode(&buf, p)
	if err != ErrPacketTooLarge {
		t.Fatalf("Encode() error = %v, want ErrPacketTooLarge", err)
	}
}

func TestDecode_OversizedLengthPrefixRejectedWithoutReadingBody(t *testing.T) {
	// A malicious/corrupt 4-byte length prefix claiming a huge body, with no
	// actual body bytes following. Decode must reject based on the declared
	// size before attempting to allocate/read it.
	var buf bytes.Buffer
	buf.Write([]byte{0x7F, 0xFF, 0xFF, 0xFF})

	_, err := Decode(&buf)
	if err != ErrPacketTooLarge {
		t.Fatalf("Decode() error = %v, want ErrPacketTooLarge", err)
	}
}

func TestDecode_TruncatedRejected(t *testing.T) {
	_, err := Decode(bytes.NewReader([]byte{0x00, 0x01}))
	if err == nil {
		t.Fatal("Decode() error = nil, want an error for truncated input")
	}
}

func TestDecode_MalformedJSONRejected(t *testing.T) {
	var buf bytes.Buffer
	body := []byte("not json")
	var lenBuf [4]byte
	lenBuf[3] = byte(len(body))
	buf.Write(lenBuf[:])
	buf.Write(body)

	_, err := Decode(&buf)
	if err == nil {
		t.Fatal("Decode() error = nil, want a JSON unmarshal error")
	}
}
