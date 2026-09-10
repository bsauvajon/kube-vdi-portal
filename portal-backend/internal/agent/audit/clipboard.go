package audit

import (
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// KasmVNC emits DLP clipboard lines to the instance log file (~/.vnc,
// logging.log_dest=logfile) when data_loss_prevention.logging.level is
// "info" (set by internal/agent/kasmconfig — "info" logs metadata only;
// "verbose" would append URL-encoded content and keystrokes and must never
// be enabled). Shapes below are taken from KasmVNC v1.4.0 sources
// (common/rfb/VNCSConnectionST.cxx, cliplog + handleClipboardAnnounceBinary),
// the version pinned by packer/variables.pkr.hcl:
//
//	DLP: client <peer>: sent <len> (<orig> requested) clipboard bytes, id <id>
//	DLP: client <peer>: received <num> clipboard mimes, id <id>
//
// "sent" = server→client = copy OUT of the guest (byte size known).
// "received" = client→server announce = paste INTO the guest (only the
// mimetype count is logged, no size). Refusal/keyboard lines are ignored.
var (
	dlpSent     = regexp.MustCompile(`DLP: client \S+: sent (\d+) \(\d+ requested\) clipboard bytes, id \d+`)
	dlpReceived = regexp.MustCompile(`DLP: client \S+: received (\d+) clipboard mimes, id \d+`)
)

// ParseDLPLog converts KasmVNC DLP log lines into clipboard metadata
// events. Every other line — including verbose content suffixes
// (": '<urlencoded>'"), refusal lines and keyboard lines — is ignored, so
// no clipboard content can ever become an event even if the server ran at
// verbose level. Timestamps are the collection time: Xvnc log prefixes are
// version-dependent and carry no reliable clock for the SIEM.
func ParseDLPLog(r io.Reader, now time.Time) []InVmEvent {
	var out []InVmEvent
	for _, line := range readLines(r) {
		if !strings.Contains(line, "DLP:") {
			continue
		}
		if m := dlpSent.FindStringSubmatch(line); m != nil {
			n, err := strconv.ParseInt(m[1], 10, 64)
			if err != nil || n < 0 {
				continue
			}
			out = append(out, InVmEvent{Type: EventClipboard, Ts: now, Direction: "out", Bytes: n})
			continue
		}
		if m := dlpReceived.FindStringSubmatch(line); m != nil {
			n, err := strconv.Atoi(m[1])
			if err != nil || n < 0 {
				continue
			}
			out = append(out, InVmEvent{Type: EventClipboard, Ts: now, Direction: "in", Mimes: n})
		}
	}
	return out
}
