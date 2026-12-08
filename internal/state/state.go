package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// The files of the state folder. A temporary file ends with tempSuffix; a
// crash can leave one behind, and Open removes it.
const (
	ConfigFile     = "config.json"
	PrivateKeyFile = "private.key"
	LogFile        = "tuntap.log"
	OldLogFile     = "tuntap.log.1"
	tempSuffix     = ".tmp"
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

// SetPeers saves the peers. Like SetUp, it is the one change that the
// server makes to a config that exists: every other field keeps the value
// that config.json has.
func (s *Store) SetPeers(peers []Peer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.load()
	if err != nil {
		return err
	}
	c.Peers = peers
	return s.save(c) // which checks them as it checks every field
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

func (s *Store) OpenLog() (*Log, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return openLog(s.dir, s.openAppend)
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
	if err := os.Rename(tmp, dst); err != nil {
		if rerr := os.Remove(tmp); rerr != nil {
			err = errors.Join(err, rerr)
		}
		return err
	}
	return nil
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
