package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The files of the state folder. A temporary file ends with tempSuffix; a
// crash can leave one behind, and Open removes it.
const (
	ConfigFile = "config.json"
	LogFile    = "tuntap.log"
	OldLogFile = "tuntap.log.1"
	tempSuffix = ".tmp"
	// CXFolder is the folder of the CX instances in the state folder
	// (package cxmgr): the folder each of them works in, and its log.
	CXFolder = "cx"
	// CXLogSuffix ends the name of the log of a CX instance: <name>.log,
	// and <name>.log.1 is the one before it.
	CXLogSuffix = ".log"
)

// ErrUnsupported says that this system has no state folder yet: it comes
// with M7 for macOS and M9 for Linux.
var ErrUnsupported = errors.New("not supported on this system yet")

// ErrNotAdmin says that this process does not have administrator rights.
var ErrNotAdmin = errors.New(
	`this needs administrator rights: start the program from a command ` +
		`prompt that was started with "Run as administrator"`)

// fileMaker makes a new file that only administrators or root can read and
// write. The file must not exist yet. The platform says how (dir_*.go).
type fileMaker func(path string) (*os.File, error)

// Store keeps the files of the state folder (playbook, section 5.5).
//
// Open makes sure that the folder exists and that only administrators or
// root can read it. A Store can be used from more than one goroutine.
type Store struct {
	dir string

	mu         sync.Mutex
	create     fileMaker
	openAppend fileAppender
}

// Open makes the state folder dir, checks its protection, and returns its
// store.
func Open(dir string) (*Store, error) {
	if err := ensurePrivateDir(dir); err != nil {
		return nil, err
	}
	if err := removeTemps(dir); err != nil {
		return nil, fmt.Errorf("removing temporary files in %s: %w", dir, err)
	}
	return &Store{
		dir: dir, create: createPrivateFile, openAppend: appendPrivateFile,
	}, nil
}

// Dir is the state folder.
func (s *Store) Dir() string {
	return s.dir
}

// Load reads config.json. When there is none, it returns the default config
// and writes nothing.
func (s *Store) Load() (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

func (s *Store) load() (Config, error) {
	data, err := os.ReadFile(filepath.Join(s.dir, ConfigFile))
	if errors.Is(err, fs.ErrNotExist) {
		return DefaultConfig(), nil
	}
	if err != nil {
		return Config{}, fmt.Errorf("reading %s: %w", ConfigFile, err)
	}
	c, err := ParseConfig(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", ConfigFile, err)
	}
	return c, nil
}

// Save writes config.json. The file is never half written: the new content
// goes to a temporary file that then replaces config.json (playbook,
// section 5.5).
func (s *Store) Save(c Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.save(c)
}

func (s *Store) save(c Config) error {
	if err := c.Validate(); err != nil {
		return fmt.Errorf("%s: %w", ConfigFile, err)
	}
	c.normalize()
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("%s: %w", ConfigFile, err)
	}
	data = append(data, '\n')
	if err := s.writeFile(ConfigFile, data); err != nil {
		return fmt.Errorf("writing %s: %w", ConfigFile, err)
	}
	return nil
}

// SetUp saves whether the adapter should be up. It is the one change that
// the server makes to a config that exists: every other field keeps the
// value that config.json has, so an edit by an administrator is not lost.
func (s *Store) SetUp(up bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.load()
	if err != nil {
		return err
	}
	if c.Up == up {
		return nil
	}
	c.Up = up
	return s.save(c)
}

// SetKillSwitch saves the kill switch. Like SetUp, it is the one change
// that the server makes to a config that exists: every other field keeps
// the value that config.json has.
func (s *Store) SetKillSwitch(on bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.load()
	if err != nil {
		return err
	}
	if c.KillSwitch == on {
		return nil
	}
	c.KillSwitch = on
	return s.save(c)
}

// SetFilter saves the lists: the default and both of them. Like SetUp, it
// is the one change that the server makes to a config that exists: every
// other field keeps the value that config.json has.
func (s *Store) SetFilter(f Filter) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.load()
	if err != nil {
		return err
	}
	c.Filter = f
	return s.save(c) // which checks the rules as it checks every field
}

// SetRoutes saves the routes. Like SetUp, it is the one change that the
// server makes to a config that exists: every other field keeps the value
// that config.json has. The capture of the traffic of the machine goes by
// it (M-Fixing, part 5): "capture on" and "capture off" write the routes
// to everything, and leave what else the file has.
func (s *Store) SetRoutes(routes []netip.Prefix) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.load()
	if err != nil {
		return err
	}
	c.Routes = routes
	return s.save(c) // which checks the routes as it checks every field
}

// SetCX saves the CX instances. Like SetUp, it is the one change that the
// server makes to a config that exists: every other field keeps the value
// that config.json has.
func (s *Store) SetCX(instances []CXInstance) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.load()
	if err != nil {
		return err
	}
	c.CX.Instances = instances
	return s.save(c) // which checks each instance as it checks every field
}

// CXDir is the folder of the CX instances, in the state folder: each of
// them works in a folder of its own in it, and its log is in it.
func (s *Store) CXDir() string {
	return filepath.Join(s.dir, CXFolder)
}

// OpenCXLog opens the log of the CX instance name, with the size limit
// of the log of the server. What the process of the instance prints is
// written to the file by the server, and by nothing else: the file keeps
// the protection of the state folder. The folder of the instances is made
// when there is none.
func (s *Store) OpenCXLog(name string) (*Log, error) {
	if !ValidCXName(name) {
		return nil, fmt.Errorf("%q is not the name of an instance", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := s.CXDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("making the folder %s: %w", dir, err)
	}
	return openLogFile(cxLogPath(dir, name), s.openAppend)
}

// TailCXLog returns the last lines of the log of the CX instance name,
// the last line last, as "cx logs" shows them (TailLog).
func (s *Store) TailCXLog(name string, lines int) ([]string, error) {
	if !ValidCXName(name) {
		return nil, fmt.Errorf("%q is not the name of an instance", name)
	}
	return TailLog(cxLogPath(s.CXDir(), name), lines)
}

// RemoveCXLog takes the log of the CX instance name away, with the file
// before it. A log that is not there is no error.
func (s *Store) RemoveCXLog(name string) error {
	if !ValidCXName(name) {
		return fmt.Errorf("%q is not the name of an instance", name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	log := cxLogPath(s.CXDir(), name)
	for _, path := range []string{log, beforeLog(log)} {
		if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("removing the log file %s: %w", path, err)
		}
	}
	return nil
}

// cxLogPath is the log file of the instance name in the folder of the
// instances.
func cxLogPath(dir, name string) string {
	return filepath.Join(dir, name+CXLogSuffix)
}

func (s *Store) OpenLog() (*Log, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := openLog(s.dir, s.openAppend)
	if err != nil {
		return nil, err
	}
	// No line of the server is longer than this. The log of a CX instance
	// has what its program prints, as it prints it.
	l.lineMost = MaxLogLine
	return l, nil
}

// writeFile writes data to the file name of the folder, under a temporary
// name first and then renamed, so that a crash leaves either the old file
// or the new one.
func (s *Store) writeFile(name string, data []byte) error {
	tmp := filepath.Join(s.dir, name+tempSuffix)
	dst := filepath.Join(s.dir, name)

	// A temporary file of a crash is removed. One that another program
	// has open may refuse to go on Windows: then Remove fails here, or
	// making the file again fails below. Either way nothing is written
	// and the old file stays.
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := s.create(tmp)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr != nil || cerr != nil {
		if err := os.Remove(tmp); err != nil {
			werr = errors.Join(werr, err)
		}
		return errors.Join(werr, cerr)
	}
	if err := replace(tmp, dst); err != nil {
		if rerr := os.Remove(tmp); rerr != nil {
			err = errors.Join(err, rerr)
		}
		return err
	}
	return nil
}

// rename is os.Rename; a test stands in for it.
var rename = os.Rename

// renameWaits are how long the store waits before it tries again to put a
// file in the place of the old one, when another program holds the old
// one: 770 ms in all.
var renameWaits = []time.Duration{20 * time.Millisecond, 50 * time.Millisecond,
	100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}

// replace puts the file tmp in the place of dst.
//
// On Windows a file that another program has open without the right to
// delete it cannot be replaced: the rename is refused ("Access is
// denied"), and with it the change that was to be saved. A program that
// reads config.json, as one that makes a copy of it, holds it for a
// moment. So a rename that is refused for that is tried again a few times;
// after that it is an error as before, and the old file stays whole
// (CXT-07 of the security review of 2026-12-13).
func replace(tmp, dst string) error {
	err := rename(tmp, dst)
	for _, wait := range renameWaits {
		if err == nil || !heldOpen(err) {
			break
		}
		time.Sleep(wait)
		err = rename(tmp, dst)
	}
	return err
}

// heldOpen says whether a rename failed as it does when another program
// has the file open: on Windows "Access is denied", or a sharing
// violation.
func heldOpen(err error) bool {
	if errors.Is(err, fs.ErrPermission) {
		return true
	}
	const sharingViolation = syscall.Errno(32) // ERROR_SHARING_VIOLATION
	var errno syscall.Errno
	return runtime.GOOS == "windows" && errors.As(err, &errno) && errno == sharingViolation
}

// removeTemps removes the temporary files that a crash left in dir.
func removeTemps(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), tempSuffix) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil &&
			!errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}
