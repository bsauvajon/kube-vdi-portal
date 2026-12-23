// Package audit collects in-VM trace events (SNDS §7 phase 2) for
// forwarding to the backend over the existing outbound heartbeat leg.
// It is metadata-only by design: the event type deliberately has NO
// content/text/data field, so clipboard payloads or file bytes can never
// reach the SIEM through this channel (D1 — no DPO blocking point).
//
// Events are best-effort evidence ("indices"), not proof: anything the
// guest collects can be tampered with by a compromised VM. The backend
// journal remains the authoritative record. See docs/audit-in-vm.md.
package audit

import (
	"strings"
	"time"
)

const (
	// EventClipboard is a clipboard operation observed via KasmVNC's DLP
	// log. Carries direction + size only, never the pasted content.
	EventClipboard = "clipboard"
	// EventExec is an execve observed via auditd. Only collected when
	// auditd is active; trustworthy against a non-root desktop user.
	EventExec = "exec"
	// EventShellFallback is a command read from the desktop user's shell
	// history when auditd is unavailable. Circumventable (HISTFILE,
	// alternate shells) — always marked Source accordingly.
	EventShellFallback = "shell_fallback"
	// EventRecording is a Selkies session recording start/stop observation.
	// Carries action, basename, size and duration only, never recording data.
	EventRecording = "recording"
)

// Wire limits shared by the guest buffer and the heartbeat sender: at most
// MaxEventsPerHeartbeat events piggyback on one heartbeat POST, and no
// single text field exceeds MaxFieldLen (longer values are truncated).
const (
	MaxEventsPerHeartbeat = 100
	MaxFieldLen           = 512
)

// BufferCapacity bounds the in-memory queue between collections: the
// oldest events are dropped (and counted) rather than growing without
// bound or blocking the agent.
const BufferCapacity = 500

// InVmEvent is one trace observation. Fields not relevant to the Type are
// left zero. There is intentionally no free-form content field.
type InVmEvent struct {
	Type string    `json:"type"`
	Ts   time.Time `json:"ts"`

	// Clipboard (Type == EventClipboard).
	// Direction "out" = server→client (copy out of the guest),
	// "in" = client→server (paste into the guest). Bytes is the byte
	// size for "out"; Mimes is the announced mimetype count for "in"
	// (KasmVNC only logs sizes server→client).
	Direction string `json:"direction,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"`
	Mimes     int    `json:"mimes,omitempty"`
	MimeType  string `json:"mimeType,omitempty"` // Selkies webhook mime_type (metadata, never content)

	// Recording (Type == EventRecording, Selkies).
	Action    string  `json:"action,omitempty"`          // "start" | "stop"
	Filename  string  `json:"filename,omitempty"`        // basename
	DurationS float64 `json:"durationSeconds,omitempty"`

	// Exec (Type == EventExec).
	Binary string `json:"binary,omitempty"` // basename of the executed image
	Argv   string `json:"argv,omitempty"`   // full argv, truncated to MaxFieldLen
	UID    int64  `json:"uid,omitempty"`
	CWD    string `json:"cwd,omitempty"`

	// Shell fallback (Type == EventShellFallback).
	Command string `json:"command,omitempty"` // one history line, truncated
	Source  string `json:"source,omitempty"`  // e.g. "bash_history"
}

// TruncateFields caps every text field at MaxFieldLen so a hostile or
// runaway producer cannot inflate the heartbeat body.
func (e InVmEvent) TruncateFields() InVmEvent {
	e.Direction = truncate(e.Direction)
	e.MimeType = truncate(e.MimeType)
	e.Action = truncate(e.Action)
	e.Filename = truncate(e.Filename)
	e.Binary = truncate(e.Binary)
	e.Argv = truncate(e.Argv)
	e.CWD = truncate(e.CWD)
	e.Command = truncate(e.Command)
	e.Source = truncate(e.Source)
	e.Type = truncate(e.Type)
	return e
}

func truncate(s string) string {
	if len(s) <= MaxFieldLen {
		return s
	}
	// Byte-cut can split a multi-byte rune mid-sequence — drop the
	// incomplete tail so guest argv/cwd/command never produce invalid
	// UTF-8 in the SIEM line.
	return strings.ToValidUTF8(s[:MaxFieldLen], "")
}
