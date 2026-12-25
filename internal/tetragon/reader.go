// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
package tetragon

import (
	"bytes"
	"errors"
	"io"
	"os"

	"github.com/zyvorai/netra/internal/models"
)

// Bounds on memory and on the work one Poll does.
const (
	maxLine     = 64 << 10
	maxPollRead = 4 << 20
	maxEvents   = 200
)

// Reader follows one export file. Not safe for concurrent use.
type Reader struct {
	path    string
	file    os.FileInfo // the file the offset belongs to
	offset  int64
	partial []byte // an unterminated line, at most maxLine
	discard bool   // inside an over-long line
	started bool

	events []models.TetragonEvent // the most recent, at most maxEvents
	counts map[string]uint64
	stats  models.TetragonSummary
}

// NewReader returns a Reader of path. Nothing is opened until Poll.
func NewReader(path string) *Reader {
	return &Reader{path: path, counts: map[string]uint64{}}
}

// Poll reads what was appended since the last call. The first call starts at the
// end of the file: history is not replayed. A rotated or truncated file is read
// from its start. When more than maxPollRead accumulated, the oldest is skipped
// and counted.
func (r *Reader) Poll() error {
	// Stat first: opening a FIFO would block.
	info, err := os.Stat(r.path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("tetragon export is not a regular file")
	}
	f, err := os.Open(r.path)
	if err != nil {
		return err
	}
	defer f.Close()
	if info, err = f.Stat(); err != nil {
		return err
	}
	switch {
	case !r.started:
		r.started, r.offset = true, info.Size()
		r.discard = r.offset > 0 && !endsLine(f, r.offset)
	case !os.SameFile(r.file, info) || info.Size() < r.offset:
		r.offset, r.partial, r.discard = 0, nil, false
	}
	r.file = info
	n := info.Size() - r.offset
	if n <= 0 {
		return nil
	}
	if n > maxPollRead {
		r.stats.SkippedBytes += uint64(n - maxPollRead)
		r.offset = info.Size() - maxPollRead
		r.partial, r.discard = nil, !endsLine(f, r.offset)
		n = maxPollRead
	}
	buf := make([]byte, n)
	read, err := f.ReadAt(buf, r.offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	r.offset += int64(read)
	r.consume(buf[:read])
	return nil
}

func endsLine(f *os.File, offset int64) bool {
	b := []byte{0}
	if offset == 0 {
		return true
	}
	_, err := f.ReadAt(b, offset-1)
	return err == nil && b[0] == '\n'
}

func (r *Reader) consume(b []byte) {
	for len(b) > 0 {
		nl := bytes.IndexByte(b, '\n')
		chunk := b
		if nl >= 0 {
			chunk = b[:nl]
		}
		if !r.discard {
			if len(r.partial)+len(chunk) > maxLine {
				r.partial, r.discard = nil, true
				r.stats.Oversize++
			} else {
				r.partial = append(r.partial, chunk...)
			}
		}
		if nl < 0 {
			return
		}
		if !r.discard {
			r.line(r.partial)
		}
		r.partial, r.discard = r.partial[:0], false
		b = b[nl+1:]
	}
}

func (r *Reader) line(line []byte) {
	if len(line) == 0 {
		return
	}
	ev, res := parseLine(line)
	switch res {
	case malformed:
		r.stats.Malformed++
	case ignored:
		r.stats.Ignored++
	default:
		r.counts[ev.Type]++
		r.events = append(r.events, ev)
		if len(r.events) > maxEvents {
			r.events = append(r.events[:0], r.events[len(r.events)-maxEvents:]...)
		}
	}
}

// Summary is a copy of the recent events and the running counts. enrich, when
// non-nil, may fill in workload identity for each event.
func (r *Reader) Summary(enrich func(*models.TetragonEvent)) models.TetragonSummary {
	out := r.stats
	out.Attached = true
	out.Exec, out.Exit, out.File = r.counts[TypeExec], r.counts[TypeExit], r.counts[TypeFile]
	out.Events = append([]models.TetragonEvent(nil), r.events...)
	if enrich != nil {
		for i := range out.Events {
			enrich(&out.Events[i])
		}
	}
	return out
}
