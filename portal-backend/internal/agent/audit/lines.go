package audit

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"sort"
)

// readLines splits r into lines (test seam for the parsers).
func readLines(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// FindKasmLog returns the newest *.log under the user's .vnc dir — the
// KasmVNC instance log (logging.log_dest=logfile) carrying the DLP lines.
// Empty string when there is nothing to tail yet.
func FindKasmLog(homeDir string) string {
	matches, err := filepath.Glob(filepath.Join(homeDir, ".vnc", "*.log"))
	if err != nil || len(matches) == 0 {
		return ""
	}
	sort.Strings(matches)
	byTime := matches
	sort.SliceStable(byTime, func(i, j int) bool {
		fi, err := os.Stat(byTime[i])
		if err != nil {
			return false
		}
		fj, err := os.Stat(byTime[j])
		if err != nil {
			return true
		}
		return fi.ModTime().Before(fj.ModTime())
	})
	return byTime[len(byTime)-1]
}
