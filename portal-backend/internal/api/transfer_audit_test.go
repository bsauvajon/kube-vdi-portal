package api

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func auditArg(args []any, key string) (any, bool) {
	for i := 0; i+1 < len(args); i += 2 {
		if k, ok := args[i].(string); ok && k == key {
			return args[i+1], true
		}
	}
	return nil, false
}

func TestTransferAuditArgs_Fields(t *testing.T) {
	args := transferAuditArgs("user1", "vdi-abc", transferActionUpload, "case-1", "report.pdf", 1234, transferResultApproved, "", "")
	for key, want := range map[string]any{
		"userId": "user1", "namespace": "vdi-abc",
		"transfer_action": "upload", "caseId": "case-1",
		"filename": "report.pdf", "sizeBytes": int64(1234),
		"result": "approved", "reviewer": "", "detail": "",
	} {
		got, ok := auditArg(args, key)
		if !ok || got != want {
			t.Fatalf("arg %q = (%v,%v), want %v", key, got, ok, want)
		}
	}
}

func TestTransferAuditArgs_BasenameAndCaps(t *testing.T) {
	long := make([]byte, maxTransferDetailLen+100)
	for i := range long {
		long[i] = 'a'
	}
	args := transferAuditArgs("u", "ns", "download", "c", "/etc/passwd", -5, "streamed", "", string(long)+"/../evil")
	name, _ := auditArg(args, "filename")
	if name != "passwd" {
		t.Fatalf("filename = %v, want basename passwd", name)
	}
	size, _ := auditArg(args, "sizeBytes")
	if size != int64(0) {
		t.Fatalf("sizeBytes = %v, want 0 (negative clamped)", size)
	}
	detail, _ := auditArg(args, "detail")
	if s, ok := detail.(string); !ok || len(s) != maxTransferDetailLen {
		t.Fatalf("detail len = %d, want %d", len(s), maxTransferDetailLen)
	}
}

func TestTransferAuditArgs_RuneSafeTruncation(t *testing.T) {
	// Multi-byte runes split by the byte-cut must not leak invalid UTF-8
	// into the trail (review PR #28).
	fileName := "™" + "document-résumé-final-v2.pdf"
	for i := 0; i < 20; i++ {
		fileName += "-annexe"
	}
	// "€" is 3 bytes in UTF-8: the cut lands mid-rune by construction
	// ((512-7) mod 3 != 0), so the old byte-cut emitted invalid UTF-8.
	detail := "détail-" + strings.Repeat("€", 200)
	args := transferAuditArgs("u", "ns", "download", "c", fileName, 10, "streamed", "", detail)
	name, _ := auditArg(args, "filename")
	ns, ok := name.(string)
	if !ok || !utf8.ValidString(ns) {
		t.Fatalf("filename invalid UTF-8: %q", name)
	}
	d, _ := auditArg(args, "detail")
	ds, ok := d.(string)
	if !ok || !utf8.ValidString(ds) {
		t.Fatalf("detail invalid UTF-8: %q", d)
	}
	if len(ds) > maxTransferDetailLen {
		t.Fatalf("detail len = %d, want <= %d", len(ds), maxTransferDetailLen)
	}
}
