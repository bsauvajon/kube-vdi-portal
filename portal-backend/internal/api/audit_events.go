package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"kube-vdi/backend/pkg/gvr"
)

// In-VM trace validation (SNDS §7 phase 2, issue #23).
//
// The guest VM is not a trusted principal: anything it sends can be forged
// by a compromised session, so every field is re-checked here. Identity
// (namespace/session/userId) is always injected server-side, never taken
// from the guest payload. Validation never fails the heartbeat — invalid
// events are dropped and counted, and the heartbeat itself always succeeds.

const (
	inVmEventClipboard     = "clipboard"
	inVmEventExec          = "exec"
	inVmEventShellFallback = "shell_fallback"
	inVmEventRecording     = "recording"

	// maxInVmEventsPerHeartbeat caps how many guest events one heartbeat
	// may carry; the rest are dropped (never queued server-side).
	maxInVmEventsPerHeartbeat = 100
	// maxInVmFieldLen truncates every guest text field.
	maxInVmFieldLen = 512
	// maxInVmMimeLen bounds the clipboard MIME type string.
	maxInVmMimeLen = 128
	// maxInVmDurationS bounds a recording's reported duration (7 days).
	maxInVmDurationS = 7 * 24 * 3600
	// maxInVmClockSkew bounds acceptable event timestamps around now;
	// anything older/newer is dropped as forged or garbage.
	maxInVmClockSkew = 24 * time.Hour
)

// ValidatedInVmEvent is one guest event that survived validation, with
// server-injected identity attached.
type ValidatedInVmEvent struct {
	Type      string
	Ts        time.Time
	Direction string
	Bytes     int64
	Mimes     int
	MimeType  string
	Action    string
	Filename  string
	DurationS float64
	Binary    string
	Argv      string
	UID       int64
	CWD       string
	Command   string
	Source    string

	Namespace string
	Name      string
	UserID    string
}

// rawInVmEvent mirrors the guest wire shape (internal/agent/audit.InVmEvent)
// without importing guest code: the backend must stay decoupled from it.
type rawInVmEvent struct {
	Type      string    `json:"type"`
	Ts        time.Time `json:"ts"`
	Direction string    `json:"direction"`
	Bytes     int64     `json:"bytes"`
	Mimes     int       `json:"mimes"`
	MimeType  string    `json:"mimeType"`
	Action    string    `json:"action"`
	Filename  string    `json:"filename"`
	DurationS float64   `json:"durationSeconds"`
	Binary    string    `json:"binary"`
	Argv      string    `json:"argv"`
	UID       int64     `json:"uid"`
	CWD       string    `json:"cwd"`
	Command   string    `json:"command"`
	Source    string    `json:"source"`
}

// hasCandidateInVmEvents reports whether the raw guest payload is worth
// validating (and worth resolving the owning userId for — a VdiSession GET).
// Empty, "null" and "[]" payloads validate to (nil, 0) anyway, so skipping
// them is behavior-preserving while saving one API read per idle heartbeat.
func hasCandidateInVmEvents(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "[]"
}

// ValidateInVmEvents parses and sanitizes the guest-supplied events array.
// It never returns an error: malformed input yields drops, and identity
// always comes from the server arguments.
func ValidateInVmEvents(raw json.RawMessage, namespace, name, userID string, now time.Time) (valid []ValidatedInVmEvent, dropped int) {
	if len(raw) == 0 {
		return nil, 0
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, 1
	}
	for _, item := range items {
		if len(valid) >= maxInVmEventsPerHeartbeat {
			dropped += len(items) - len(valid) - dropped
			break
		}
		var r rawInVmEvent
		if err := json.Unmarshal(item, &r); err != nil {
			dropped++
			continue
		}
		v, ok := sanitizeInVmEvent(r, namespace, name, userID, now)
		if !ok {
			dropped++
			continue
		}
		valid = append(valid, v)
	}
	return valid, dropped
}

func sanitizeInVmEvent(r rawInVmEvent, namespace, name, userID string, now time.Time) (ValidatedInVmEvent, bool) {
	switch r.Type {
	case inVmEventClipboard:
		if r.Direction != "in" && r.Direction != "out" {
			return ValidatedInVmEvent{}, false
		}
		if len(r.MimeType) > maxInVmMimeLen {
			return ValidatedInVmEvent{}, false
		}
	case inVmEventRecording:
		if r.Action != "start" && r.Action != "stop" {
			return ValidatedInVmEvent{}, false
		}
		base := filepath.Base(strings.TrimSpace(r.Filename))
		if base == "" || base == "." || base == "/" || len(base) > maxInVmFieldLen {
			return ValidatedInVmEvent{}, false
		}
		r.Filename = base
		if r.DurationS < 0 || r.DurationS > maxInVmDurationS {
			return ValidatedInVmEvent{}, false
		}
		if r.Bytes < 0 {
			return ValidatedInVmEvent{}, false
		}
	case inVmEventExec:
		if strings.TrimSpace(r.Binary) == "" {
			return ValidatedInVmEvent{}, false
		}
	case inVmEventShellFallback:
		if strings.TrimSpace(r.Command) == "" {
			return ValidatedInVmEvent{}, false
		}
	default:
		return ValidatedInVmEvent{}, false
	}
	ts := r.Ts
	if ts.IsZero() {
		ts = now
	} else if d := now.Sub(ts); d > maxInVmClockSkew || d < -maxInVmClockSkew {
		return ValidatedInVmEvent{}, false
	}
	if r.Bytes < 0 {
		r.Bytes = 0
	}
	if r.UID < 0 {
		r.UID = 0
	}
	if r.Mimes < 0 {
		r.Mimes = 0
	}
	return ValidatedInVmEvent{
		Type:      r.Type,
		Ts:        ts,
		Direction: truncInVm(r.Direction),
		Bytes:     r.Bytes,
		Mimes:     r.Mimes,
		MimeType:  truncInVm(r.MimeType),
		Action:    truncInVm(r.Action),
		Filename:  truncInVm(r.Filename),
		DurationS: r.DurationS,
		Binary:    truncInVm(r.Binary),
		Argv:      truncInVm(r.Argv),
		UID:       r.UID,
		CWD:       truncInVm(r.CWD),
		Command:   truncInVm(r.Command),
		Source:    truncInVm(r.Source),
		Namespace: namespace,
		Name:      name,
		UserID:    userID,
	}, true
}

func truncInVm(s string) string {
	if len(s) <= maxInVmFieldLen {
		return s
	}
	// Byte-cut can split a multi-byte rune mid-sequence and emit invalid
	// UTF-8 into the SIEM line — drop the incomplete tail instead.
	return strings.ToValidUTF8(s[:maxInVmFieldLen], "")
}

// resolveAgentUserID returns the owning user's id for the session, best
// effort: VdiSession.spec.user in live mode, the mock store's "user" key
// otherwise. Empty when unknown — the event is still logged with
// namespace/session, which the SIEM can join.
func resolveAgentUserID(ctx context.Context, namespace, name string) string {
	if DynamicClient != nil {
		session, err := DynamicClient.Resource(gvr.Session).Namespace(namespace).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			if !apierrors.IsNotFound(err) {
				slog.Warn("in_vm_event: user lookup failed", "namespace", namespace, "name", name, "error", err)
			}
			return ""
		}
		user, _, _ := unstructured.NestedString(session.Object, "spec", "user")
		return user
	}
	store.mu.RLock()
	defer store.mu.RUnlock()
	sess, ok := store.sessions[namespace+"/"+name]
	if !ok {
		return ""
	}
	user, _ := sess["user"].(string)
	return user
}

// logInVmEvent emits one JSONL-ready structured line per validated event
// (stdout, scraped by the SIEM). Only validated fields are logged — never
// raw guest input, never secrets.
func logInVmEvent(v ValidatedInVmEvent) {
	slog.Info("in_vm_event",
		"namespace", v.Namespace,
		"session", v.Name,
		"userId", v.UserID,
		"type", v.Type,
		"ts", v.Ts.UTC().Format(time.RFC3339),
		"direction", v.Direction,
		"bytes", v.Bytes,
		"mimes", v.Mimes,
		"mimeType", v.MimeType,
		"action", v.Action,
		"filename", v.Filename,
		"durationSeconds", v.DurationS,
		"binary", v.Binary,
		"argv", v.Argv,
		"uid", v.UID,
		"cwd", v.CWD,
		"command", v.Command,
		"source", v.Source,
	)
}
