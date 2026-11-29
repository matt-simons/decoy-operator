// Package auditfwd follows API server audit log files and forwards their
// events to Falco's k8saudit plugin over HTTP.
//
// It exists because the k8saudit plugin can't do this itself: given a
// file path it reads the file once and stops, and its newer file-watching
// mode follows only one file. A control-plane node has several audit logs
// (on OpenShift: kube-apiserver, openshift-apiserver and oauth-apiserver),
// and a decoy credential used against any of those APIs must be seen.
package auditfwd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// Position is where reading stopped in a file, so a restarted forwarder
// carries on instead of skipping or repeating events.
type Position struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

// Tail reads whole lines appended to a file, across rotation (the file
// renamed and a new one created) and truncation (copytruncate).
type Tail struct {
	Path string
	// MaxLine is the longest line kept; longer lines are skipped. Only
	// logged request bodies make audit events that large.
	MaxLine int
	// MaxBatch bounds the bytes Poll returns at once, so a request stays
	// within the plugin's limit (webhookMaxBatchSize, 12 MiB): at most
	// MaxBatch plus one line, so MaxLine must stay under 5 MiB.
	MaxBatch int
	// Skipped counts lines over MaxLine.
	Skipped int

	f       *os.File
	r       *bufio.Reader
	inode   uint64
	offset  int64
	partial []byte
	// pending counts bytes read since the last whole line.
	pending int64
	// batchStart is where the lines last returned begin, in the open file.
	batchStart int64
	// skipping is set while discarding an over-long line.
	skipping bool
}

func inodeOf(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return st.Ino
	}
	return 0
}

// Open starts from pos if it still describes the file, or else from the
// end (a new forwarder, or the file was replaced while it was stopped: the
// old file's unread lines are gone either way). A missing file is not an
// error: Poll opens it when it appears.
func (t *Tail) Open(pos *Position) error {
	f, err := os.Open(t.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	start := fi.Size()
	if pos != nil && pos.Inode == inodeOf(fi) && pos.Offset <= fi.Size() {
		start = pos.Offset
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	t.use(f, inodeOf(fi), start)
	return nil
}

func (t *Tail) use(f *os.File, inode uint64, offset int64) {
	if t.MaxBatch <= 0 {
		t.MaxBatch = 7 << 20
	}
	if t.MaxLine <= 0 {
		t.MaxLine = 256 << 10
	}
	t.f, t.inode, t.offset = f, inode, offset
	t.r = bufio.NewReaderSize(f, 64<<10)
	t.partial, t.pending, t.skipping = nil, 0, false
}

// Position is the offset after the last whole line returned.
func (t *Tail) Position() Position { return Position{Inode: t.inode, Offset: t.offset} }

// Poll returns the whole lines appended since the last call, at most max.
// It follows rotation: the old file is read to its end before switching to
// the new one, so nothing written before a rotation is lost.
func (t *Tail) Poll(max int) ([][]byte, error) {
	if t.f == nil {
		f, err := os.Open(t.Path)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		// A file that appeared after we started: read it from the start.
		t.use(f, inodeOf(fi), 0)
	}
	lines, err := t.read(max)
	if err != nil || len(lines) > 0 {
		// Rotation and truncation are only checked at the end of the open
		// file, so one batch never spans two files: a failed send can
		// always rewind within the file it came from.
		return lines, err
	}

	cur, err := os.Stat(t.Path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if cur != nil && inodeOf(cur) != t.inode {
		// Rotated, and the old file has been read to its end.
		t.f.Close()
		t.f = nil
		return t.Poll(max)
	}
	if cur != nil && cur.Size() < t.offset {
		// Truncated in place: start again from the beginning.
		if _, err := t.f.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		t.use(t.f, t.inode, 0)
		return t.read(max)
	}
	return nil, nil
}

// read returns whole lines from the open file, up to max. The position
// only moves past whole lines: a line still being written is read again
// in full later.
func (t *Tail) read(max int) ([][]byte, error) {
	t.batchStart = t.offset
	var lines [][]byte
	size := 0
	for len(lines) < max && size < t.MaxBatch {
		chunk, err := t.r.ReadSlice('\n')
		t.pending += int64(len(chunk))
		if !t.skipping {
			t.partial = append(t.partial, chunk...)
			if len(t.partial) > t.MaxLine {
				t.partial, t.skipping = nil, true
				t.Skipped++
			}
		}
		switch {
		case err == nil: // a whole line
			if !t.skipping && len(t.partial) > 1 {
				lines = append(lines, append([]byte(nil), t.partial[:len(t.partial)-1]...))
				size += len(t.partial)
			}
			t.offset += t.pending
			t.pending, t.partial, t.skipping = 0, nil, false
		case errors.Is(err, bufio.ErrBufferFull):
			// More of the same line follows.
		case errors.Is(err, io.EOF):
			return lines, nil
		default:
			return lines, fmt.Errorf("read %s: %w", t.Path, err)
		}
	}
	return lines, nil
}
