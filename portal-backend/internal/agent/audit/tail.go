package audit

import (
	"bufio"
	"errors"
	"io"
	"os"
)

// TailFile reads the lines appended to path since offset and returns them
// with the new offset. A missing file is not an error: collectors treat it
// as "nothing new" (auditd absent, DLP log not yet written, ...). Callers
// persist the offset between heartbeat ticks so each line is collected
// exactly once.
func TailFile(path string, offset int64) (lines []string, newOffset int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, offset, nil
		}
		return nil, offset, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, offset, err
	}
	if st.Size() < offset {
		// Rotated or truncated since the last tick: start over.
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, offset, err
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, offset, err
	}
	pos, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return nil, offset, err
	}
	return lines, pos, nil
}
