package state

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// MaxLogSize is the largest size of each log file. The log has two files:
// the current one and the one before it. So the log takes at most
// 2 * MaxLogSize bytes (playbook: "a log file with a size limit").
const MaxLogSize = 1 << 20

// fileAppender opens a file at its end for writing and makes it when there
// is none, with the protection of fileMaker. It returns the size of the
// file. The platform says how (dir_*.go).
type fileAppender func(path string) (*os.File, int64, error)

// Log is the log file of the state folder, with a size limit. When
// tuntap.log is full it becomes tuntap.log.1, the old tuntap.log.1 is
// dropped, and a new tuntap.log starts.
//
// Write is safe for use from more than one goroutine. A line that is longer
// than MaxLogSize is cut.
type Log struct {
	dir        string
	max        int64
	openAppend fileAppender

	mu     sync.Mutex
	f      *os.File
	size   int64
	closed bool
}

// openLog opens the log file of dir.
func openLog(dir string, openAppend fileAppender) (*Log, error) {
	l := &Log{dir: dir, max: MaxLogSize, openAppend: openAppend}
	f, size, err := openAppend(filepath.Join(dir, LogFile))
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
	return n, err
}

// rotate makes tuntap.log.1 of the current log file and starts a new one.
// The mutex of the log is held. When it fails, there is no file open
// (l.f is nil): nothing is written to a file that may be closed or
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
	log := filepath.Join(l.dir, LogFile)
	old := filepath.Join(l.dir, OldLogFile)
	// A try that failed may have renamed the log file already, and then
	// could not open the new one. Then there is nothing to rename, and
	// tuntap.log.1 must stay: it is the log of before.
	if _, err := os.Stat(log); err == nil {
		// The old tuntap.log.1 is dropped first: a rename does not
		// replace a file that another program has open.
		if err := os.Remove(old); err != nil &&
			!errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := os.Rename(log, old); err != nil &&
			!errors.Is(err, fs.ErrNotExist) {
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
