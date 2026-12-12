package state

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// MaxLogSize is the largest size of each log file. A log has two files:
// the current one and the one before it. So a log takes at most
// 2 * MaxLogSize bytes (playbook: "a log file with a size limit"). That
// is the log of the server, and each log of a CX instance.
const MaxLogSize = 1 << 20

// MaxLogLine is how much of one line of a log "cx logs" shows. A program
// can print a line as long as its log file.
//
// It is also the longest line that the log of the server takes
// (Store.OpenLog): a longer one is cut there, and says so. A line of the
// server is short by itself; one that is not has text in it that came from
// outside, and eight lines of 256 KiB would push everything else out of
// both files of the log (SSH-05 of the security review of 2026-12-13).
const MaxLogLine = 4096

// fileAppender opens a file at its end for writing and makes it when
// there is none, with the protection of fileMaker. It returns the size of
// the file. The platform says how (dir_*.go).
type fileAppender func(path string) (*os.File, int64, error)

// Log is a log file with a size limit. When the log file is full it
// becomes the one before it, with ".1" at the end of its name, the old
// one before it is dropped, and a new log file starts.
//
// Write is safe for use from more than one goroutine. A line that is longer
// than MaxLogSize is cut.
type Log struct {
	path       string
	max        int64
	openAppend fileAppender
	// lineMost is the longest line that is written, or 0 for no limit of
	// its own. What is written at once is one line (log.Logger writes
	// so).
	lineMost int

	mu     sync.Mutex
	f      *os.File
	size   int64
	closed bool
}

// openLog opens the log file of dir.
func openLog(dir string, openAppend fileAppender) (*Log, error) {
	return openLogFile(filepath.Join(dir, LogFile), openAppend)
}

// OpenLogFile opens the log file path with the size limit of the log of
// the server, and makes it when there is none. The file has the
// protection of its folder, and of nothing else. A log in the state
// folder comes from a Store, which gives the file the protection of the
// folder when it makes it (Store.OpenLog, Store.OpenCXLog). A test uses
// this one anywhere.
func OpenLogFile(path string) (*Log, error) {
	return openLogFile(path, appendFile)
}

// openLogFile opens the log file path.
func openLogFile(path string, openAppend fileAppender) (*Log, error) {
	l := &Log{path: path, max: MaxLogSize, openAppend: openAppend}
	f, size, err := openAppend(path)
	if err != nil {
		return nil, err
	}
	l.f, l.size = f, size
	if size >= l.max {
		// The last run ended when the file was already full.
		if err := l.rotate(); err != nil {
			if cerr := l.Close(); cerr != nil {
				err = errors.Join(err, cerr)
			}
			return nil, err
		}
	}
	return l, nil
}

// Write appends p to the log.
func (l *Log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return 0, os.ErrClosed
	}
	whole := len(p)
	if l.lineMost > 0 && len(p) > l.lineMost {
		p = shortLine(p, l.lineMost)
	}
	if int64(len(p)) > l.max {
		p = p[:l.max]
	}
	// A rotation that failed left no file. Without one every line would
	// be lost, so it is tried again at every line.
	if l.f == nil {
		if err := l.rotate(); err != nil {
			return 0, err
		}
	}
	if l.size > 0 && l.size+int64(len(p)) > l.max {
		if err := l.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	if err == nil && n == len(p) && l.lineMost > 0 {
		n = whole // all of it was taken: what was cut is not asked for again
	}
	return n, err
}

// shortLine is a line that is longer than most as the log takes it: its
// beginning, and how long it was.
func shortLine(line []byte, most int) []byte {
	said := fmt.Sprintf(" ... (this line was %d bytes long, and is cut)\n", len(line))
	keep := max(most-len(said), 0)
	cut := make([]byte, 0, keep+len(said))
	cut = append(cut, bytes.ToValidUTF8(line[:keep], nil)...)
	return append(cut, said...)
}

// rotate makes the file before it of the current log file, and starts a
// new one. The mutex of the log is held. When it fails, there is no file
// open (l.f is nil): nothing is written to a file that may be closed or
// broken.
func (l *Log) rotate() error {
	if l.f != nil {
		err := l.f.Close()
		// The handle is dropped in any case: after an error the file
		// may be closed, and writing to it again would only fail.
		l.f, l.size = nil, 0
		if err != nil {
			return err
		}
	}
	log, old := l.path, beforeLog(l.path)
	// A try that failed may have renamed the log file already, and then
	// could not open the new one. Then there is nothing to rename, and
	// the file before it must stay: it is the log of before.
	if _, err := os.Stat(log); err == nil {
		// The old file before it is dropped first: a rename does not
		// replace a file that another program has open.
		if err := os.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.Rename(log, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, size, err := l.openAppend(log)
	if err != nil {
		return err
	}
	l.f, l.size = f, size
	return nil
}

// Close closes the log file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f, l.size = nil, 0
	return err
}

// beforeLog is the name of the file before the log file path.
func beforeLog(path string) string { return path + ".1" }

// appendFile is the file appender of OpenLogFile. It opens the file at
// its end for writing and makes it when there is none, for its owner
// only. Other programs may read and rename the file while it is open, as
// the log needs when it rotates. It returns the size of the file.
func appendFile(path string) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, 0, err
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		if cerr := f.Close(); cerr != nil {
			err = errors.Join(err, cerr)
		}
		return nil, 0, err
	}
	return f, size, nil
}

// TailLog returns the last lines of the log file path, the last line
// last: at most lines, from the log file, and before those from the file
// before it when the log file has fewer. The log file is written while it
// is read, so its last line may be the beginning of one.
//
// A line is cut to MaxLogLine bytes, and ends with "..." then. When there
// is no log file, the answer is no line, and no error.
func TailLog(path string, lines int) ([]string, error) {
	if lines < 1 {
		return nil, errors.New("the number of lines is less than 1")
	}
	current, err := readLog(path)
	if err != nil {
		return nil, err
	}
	tail := lastLines(current, lines)
	if len(tail) < lines {
		before, err := readLog(beforeLog(path))
		if err != nil {
			return nil, err
		}
		tail = append(lastLines(before, lines-len(tail)), tail...)
	}
	return tail, nil
}

// readLog reads the log file path. A file that is not there holds
// nothing.
func readLog(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the log file %s: %w", path, err)
	}
	return data, nil
}

// lastLines is the last lines of a log, the last line last, each cut to
// MaxLogLine bytes.
func lastLines(log []byte, lines int) []string {
	log = bytes.TrimRight(log, "\n")
	if len(log) == 0 {
		return nil
	}
	var out []string
	for len(out) < lines {
		// The last line starts after the last line end, or at the
		// start of what is left when there is none.
		end := bytes.LastIndexByte(log, '\n')
		out = append(out, cutLine(log[end+1:]))
		if end < 0 {
			break
		}
		log = log[:end]
	}
	slices.Reverse(out) // they came last first
	return out
}

// cutLine is one line of a log, without the carriage return of Windows
// at its end, and cut to MaxLogLine bytes.
func cutLine(line []byte) string {
	line = bytes.TrimSuffix(line, []byte("\r"))
	if len(line) <= MaxLogLine {
		return string(line)
	}
	return string(line[:MaxLogLine-3]) + "..."
}
