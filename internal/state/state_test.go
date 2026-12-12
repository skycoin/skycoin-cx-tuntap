package state

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testStore returns a store in a new temporary folder. Its files are made
// with the functions of this system, because the real ones need
// administrator rights on Windows; they have their own test there.
func testStore(t *testing.T) *Store {
	t.Helper()
	s := &Store{dir: t.TempDir()}
	s.create = func(path string) (*os.File, error) {
		return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	s.openAppend = func(path string) (*os.File, int64, error) {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
		if err != nil {
			return nil, 0, err
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, 0, err
		}
		return f, info.Size(), nil
	}
	return s
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestLoadWithoutFileGivesDefaultAndWritesNothing(t *testing.T) {
	s := testStore(t)
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if want := DefaultConfig(); !sameConfig(got, want) {
		t.Fatalf(" got %+v\nwant %+v", got, want)
	}
	if _, err := os.Stat(filepath.Join(s.Dir(), ConfigFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Load wrote %s (error: %v)", ConfigFile, err)
	}
}

func TestSaveThenLoad(t *testing.T) {
	s := testStore(t)
	want := DefaultConfig()
	want.Address = netip.MustParseAddr("10.10.0.30")
	want.MTU = 1280
	want.Up = false
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !sameConfig(got, want) {
		t.Fatalf(" got %+v\nwant %+v", got, want)
	}
}

func TestSaveWritesWhatAnAdministratorCanReadAndEdit(t *testing.T) {
	s := testStore(t)
	if err := s.Save(DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	text := readFile(t, filepath.Join(s.Dir(), ConfigFile))
	want := `{
  "version": ` + strconv.Itoa(ConfigVersion) + `,
  "address": "10.10.0.2",
  "routes": [
    "10.10.0.0/24"
  ],
  "mtu": 1420,
  "up": true,
  "role": "client",
  "port": 51820,
  "transport": "wireguard",
  "peers": [],
  "filter": {
    "default": "deny",
    "allow": [],
    "deny": []
  },
  "cx": {
    "instances": []
  }
}
`
	if text != want {
		t.Fatalf("config.json is:\n%s\nwant:\n%s", text, want)
	}
}

func TestSaveRefusesWhatCannotBeUsed(t *testing.T) {
	s := testStore(t)
	bad := DefaultConfig()
	bad.Address = netip.Addr{}
	if err := s.Save(bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an invalid config was saved (error: %v)", err)
	}
	if names := listDir(t, s.Dir()); len(names) != 0 {
		t.Fatalf("Save left files behind: %v", names)
	}
}

func TestSetUpChangesOnlyUp(t *testing.T) {
	s := testStore(t)
	c := DefaultConfig()
	c.Address = netip.MustParseAddr("10.10.0.44")
	c.MTU = 1300
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	for _, up := range []bool{false, true, true} {
		if err := s.SetUp(up); err != nil {
			t.Fatalf("SetUp(%v): %v", up, err)
		}
		got, err := s.Load()
		if err != nil {
			t.Fatal(err)
		}
		want := c
		want.Up = up
		if !sameConfig(got, want) {
			t.Fatalf("after SetUp(%v):\n got %+v\nwant %+v", up, got, want)
		}
	}
}

func TestSetUpWritesTheFileWhenThereIsNone(t *testing.T) {
	s := testStore(t)
	if err := s.SetUp(false); err != nil {
		t.Fatal(err)
	}
	want := DefaultConfig()
	want.Up = false
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !sameConfig(got, want) {
		t.Fatalf(" got %+v\nwant %+v", got, want)
	}
}

func TestSetUpKeepsAnEditOfTheFile(t *testing.T) {
	// An administrator changes the address while the server is down.
	// "up" then stores the setting and keeps the address.
	s := testStore(t)
	c := DefaultConfig()
	c.Up = false
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	edited := `{"version": 1, "address": "10.10.0.99", "routes": ["10.10.0.0/24"], "mtu": 1420, "up": false}`
	if err := os.WriteFile(filepath.Join(s.Dir(), ConfigFile), []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUp(true); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Address.String() != "10.10.0.99" || !got.Up {
		t.Fatalf("after SetUp(true): %+v", got)
	}
}

// TestSetUpReadsAFileWithAByteOrderMark proves that "down" and "up" work on
// a config.json that Windows PowerShell 5.1 saved, as on one without the
// mark. On a machine with Windows the hub stayed down for it (R2-01).
func TestSetUpReadsAFileWithAByteOrderMark(t *testing.T) {
	s := testStore(t)
	edited := "\xef\xbb\xbf" +
		`{"version": 1, "address": "10.10.0.1", "routes": ["10.10.0.0/24"], "mtu": 1420, "role": "hub", "up": true}`
	path := filepath.Join(s.Dir(), ConfigFile)
	if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUp(false); err != nil {
		t.Fatalf("SetUp on a file with the byte order mark gave %v", err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Address.String() != "10.10.0.1" || got.Role != RoleHub || got.Up {
		t.Fatalf("after SetUp(false): %+v", got)
	}
	// The server wrote the file again, without the mark.
	if strings.HasPrefix(readFile(t, path), "\xef\xbb\xbf") {
		t.Errorf("the file still has the byte order mark:\n%s", readFile(t, path))
	}
}

func TestSetUpDoesNotTouchAnInvalidFile(t *testing.T) {
	s := testStore(t)
	path := filepath.Join(s.Dir(), ConfigFile)
	bad := `{"version": 1, "address": "10.10.0.300"}`
	if err := os.WriteFile(path, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUp(true); !errors.Is(err, ErrInvalid) {
		t.Fatalf("SetUp on an invalid file gave %v", err)
	}
	if got := readFile(t, path); got != bad {
		t.Fatalf("SetUp changed the file:\n%s", got)
	}
}

func TestSaveWritesUnderATemporaryName(t *testing.T) {
	s := testStore(t)
	var made []string
	create := s.create
	s.create = func(path string) (*os.File, error) {
		made = append(made, filepath.Base(path))
		return create(path)
	}
	if err := s.Save(DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	if len(made) != 1 || made[0] != ConfigFile+tempSuffix {
		t.Fatalf("Save made these files: %v", made)
	}
	if names := listDir(t, s.Dir()); len(names) != 1 || names[0] != ConfigFile {
		t.Fatalf("after Save the folder has %v", names)
	}
}

func TestFailedSaveKeepsTheOldFile(t *testing.T) {
	s := testStore(t)
	old := DefaultConfig()
	if err := s.Save(old); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir(), ConfigFile)
	before := readFile(t, path)

	failure := errors.New("the disk is full")
	s.create = func(string) (*os.File, error) { return nil, failure }
	changed := old
	changed.MTU = 1300
	err := s.Save(changed)
	if !errors.Is(err, failure) {
		t.Fatalf("Save gave %v", err)
	}
	if got := readFile(t, path); got != before {
		t.Fatalf("the failed Save changed the file:\n%s", got)
	}
	if names := listDir(t, s.Dir()); len(names) != 1 || names[0] != ConfigFile {
		t.Fatalf("the failed Save left files behind: %v", names)
	}

	// A temporary file that a crash left behind does not stop the next
	// Save, and is gone afterwards.
	tmp := path + tempSuffix
	if err := os.WriteFile(tmp, []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.create = func(p string) (*os.File, error) {
		return os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	}
	if err := s.Save(changed); err != nil {
		t.Fatalf("Save after a crash: %v", err)
	}
	if names := listDir(t, s.Dir()); len(names) != 1 || names[0] != ConfigFile {
		t.Fatalf("after the next Save the folder has %v", names)
	}
}

func TestRemoveTemps(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		ConfigFile:          "config",
		ConfigFile + ".tmp": "left by a crash",
		"other.tmp":         "left by a crash",
		"notes.txt":         "keep",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(dir, "other.tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "folder.tmp"), 0o700); err != nil {
		t.Fatal(err)
	}

	if err := removeTemps(dir); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{
		ConfigFile:        true,
		"notes.txt":       true,
		"folder.tmp":      true, // only files
		"config.json.tmp": false,
		"other.tmp":       false,
	} {
		_, err := os.Stat(filepath.Join(dir, name))
		if exists := !errors.Is(err, fs.ErrNotExist); exists != want {
			t.Errorf("%s exists: %v, want %v", name, exists, want)
		}
	}
}

// sameConfig reports whether a and b have the same fields. No routes and
// an empty list of routes are the same, and so for the rules.
func sameConfig(a, b Config) bool {
	if a.Version != b.Version || a.Address != b.Address ||
		a.SecondAddress != b.SecondAddress || a.MTU != b.MTU || a.Up != b.Up {
		return false
	}
	if a.Role != b.Role || a.Port != b.Port || a.Filter.Default != b.Filter.Default {
		return false
	}
	if !sameRules(a.Filter.Allow, b.Filter.Allow) ||
		!sameRules(a.Filter.Deny, b.Filter.Deny) {
		return false
	}
	if len(a.Routes) != len(b.Routes) || len(a.Peers) != len(b.Peers) {
		return false
	}
	for i := range a.Routes {
		if a.Routes[i] != b.Routes[i] {
			return false
		}
	}
	for i := range a.Peers {
		if a.Peers[i] != b.Peers[i] {
			return false
		}
	}
	return sameInstances(a.CX.Instances, b.CX.Instances)
}

// sameInstances says whether two lists of CX instances say the same, in
// the same order.
func sameInstances(a, b []CXInstance) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := a[i], b[i]
		if x.Name != y.Name || x.File != y.File || x.Autostart != y.Autostart ||
			x.Restart != y.Restart || x.Memory != y.Memory ||
			!slices.Equal(x.Args, y.Args) || !slices.Equal(x.Enable, y.Enable) ||
			!slices.Equal(x.Events, y.Events) || !slices.Equal(x.Control, y.Control) ||
			!slices.Equal(x.Remote, y.Remote) {
			return false
		}
	}
	return true
}

// sameRules says whether two lists of rules are the same. None and an
// empty list are the same.
func sameRules(a, b []Rule) bool {
	if len(a) != len(b) {
		return false
	}
	return slices.Equal(a, b)
}

// TestSetFilterChangesOnlyTheLists: the rest of config.json keeps what it
// says, also what an administrator edited in the file. What cannot be used
// is refused, and the file stays as it was.
func TestSetFilterChangesOnlyTheLists(t *testing.T) {
	s := testStore(t)
	edited := `{"version": 1, "address": "10.10.0.99", "routes": ["10.10.0.0/24"], "mtu": 1420, "up": false}`
	if err := os.WriteFile(filepath.Join(s.Dir(), ConfigFile), []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	f := Filter{Default: DefaultDeny, Allow: []Rule{mustRule("10.10.0.1/32")}}
	if err := s.SetFilter(f); err != nil {
		t.Fatalf("SetFilter gave %v", err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Address.String() != "10.10.0.99" || got.Up || !sameConfig(got, Config{
		Version: ConfigVersion, Address: got.Address, Routes: got.Routes,
		MTU: got.MTU, Role: got.Role, Port: got.Port, Filter: f}) {
		t.Errorf("after SetFilter the config is %+v", got)
	}
	// The file is now of the version of this program, and it keeps the lists.
	text := readFile(t, filepath.Join(s.Dir(), ConfigFile))
	for _, want := range []string{`"version": ` + strconv.Itoa(ConfigVersion) + `,`, `"address": "10.10.0.99"`,
		`"filter": {`, `"default": "deny",`, `"allow": [`, `"10.10.0.1/32"`, `"deny": []`} {
		if !strings.Contains(text, want) {
			t.Errorf("config.json has no %s:\n%s", want, text)
		}
	}

	// What cannot be used is refused, and the file stays as it was.
	before := readFile(t, filepath.Join(s.Dir(), ConfigFile))
	bad := Filter{Default: DefaultDeny,
		Deny: []Rule{Rule(netip.MustParsePrefix("10.0.0.9/24"))}}
	if err := s.SetFilter(bad); !errors.Is(err, ErrInvalid) {
		t.Errorf("SetFilter gave %v for a rule with bits after the network", err)
	}
	if err := s.SetFilter(Filter{Default: "block"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("SetFilter gave %v for a default that is not known", err)
	}
	if after := readFile(t, filepath.Join(s.Dir(), ConfigFile)); after != before {
		t.Errorf("a refused SetFilter changed config.json:\n%s", after)
	}
	// A file that cannot be read is not written over.
	if err := os.WriteFile(filepath.Join(s.Dir(), ConfigFile), []byte(`{"version": 1, "address": "no"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.SetFilter(f); !errors.Is(err, ErrInvalid) {
		t.Errorf("SetFilter gave %v on a file that cannot be read", err)
	}
}

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

func TestErrorTexts(t *testing.T) {
	// The text is what an administrator reads in the log and in "status".
	_, err := ParseConfig([]byte(`{"version": 1, "address": "10.10.0.1", "role": "hub", "routes": ["0.0.0.0/0"]}`))
	want := `invalid config: route 0.0.0.0/0 is a default route, which makes every other machine send all its traffic through the tunnel. A hub is where that traffic ends: it would send its own into the tunnel, where no machine waits for it`
	if err == nil || err.Error() != want {
		t.Fatalf("got %v\nwant %s", err, want)
	}
	if !strings.Contains(ErrNotAdmin.Error(), "administrator") {
		t.Fatalf("ErrNotAdmin does not say what to do: %v", ErrNotAdmin)
	}
}

// TestAChangeIsSavedWhenAReaderIsThereForAMoment (CXT-07 of the security
// review of 2026-12-13): on Windows a program that has config.json open
// makes the rename of a save fail with "Access is denied". Such a reader
// is usually gone in a moment, so the rename is tried again a few times.
// The rename of the test is refused twice, as Windows refuses it.
func TestAChangeIsSavedWhenAReaderIsThereForAMoment(t *testing.T) {
	s := testStore(t)
	if err := s.Save(DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	asked := 0
	setRename(t, func(from, to string) error {
		if asked++; asked <= 2 {
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: fs.ErrPermission}
		}
		return os.Rename(from, to)
	})
	want := !DefaultConfig().Up
	if err := s.SetUp(want); err != nil {
		t.Fatalf("a change with a reader that is gone after a moment: %v", err)
	}
	if asked != 3 {
		t.Errorf("the rename was asked for %d times, want 3", asked)
	}
	if c, err := s.Load(); err != nil || c.Up != want {
		t.Errorf("after the change config.json says up %v (%v)", c.Up, err)
	}
	if names := listDir(t, s.Dir()); len(names) != 1 || names[0] != ConfigFile {
		t.Errorf("the folder has %v", names)
	}
}

// TestAReaderThatStaysFailsTheChangeAndLeavesTheFileWhole: a reader that
// does not go makes the change fail, as before, after a few tries. The old
// file is whole, and nothing is left next to it. An error of another kind
// is not tried again.
func TestAReaderThatStaysFailsTheChangeAndLeavesTheFileWhole(t *testing.T) {
	s := testStore(t)
	if err := s.Save(DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir(), ConfigFile)
	before := readFile(t, path)
	asked := 0
	setRename(t, func(from, to string) error {
		asked++
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: fs.ErrPermission}
	})
	want := !DefaultConfig().Up
	if err := s.SetUp(want); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("a change with a reader that stays gave %v", err)
	}
	if asked != 1+len(renameWaits) {
		t.Errorf("the rename was asked for %d times, want %d", asked, 1+len(renameWaits))
	}
	if got := readFile(t, path); got != before {
		t.Errorf("the change that failed changed the file:\n%s", got)
	}
	if names := listDir(t, s.Dir()); len(names) != 1 || names[0] != ConfigFile {
		t.Errorf("the change that failed left files behind: %v", names)
	}

	full := errors.New("the disk is full")
	asked = 0
	setRename(t, func(string, string) error {
		asked++
		return full
	})
	if err := s.SetUp(want); !errors.Is(err, full) || asked != 1 {
		t.Errorf("an error of another kind gave %v after %d tries, want it after one", err, asked)
	}
}

// TestAChangeIsSavedWhileAProgramReadsTheFile is the same with a real
// reader: a program opens config.json as Go opens a file to read, and
// closes it a moment later. On Windows that reader refuses the rename
// while it is there; elsewhere a rename never waits for a reader.
func TestAChangeIsSavedWhileAProgramReadsTheFile(t *testing.T) {
	s := testStore(t)
	if err := s.Save(DefaultConfig()); err != nil {
		t.Fatal(err)
	}
	reader, err := os.Open(filepath.Join(s.Dir(), ConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	gone := make(chan error, 1)
	go func() {
		time.Sleep(150 * time.Millisecond)
		gone <- reader.Close()
	}()
	want := !DefaultConfig().Up
	if err := s.SetUp(want); err != nil {
		t.Errorf("a change while a program read the file for a moment: %v", err)
	}
	if err := <-gone; err != nil {
		t.Error(err)
	}
	if c, err := s.Load(); err != nil || c.Up != want {
		t.Errorf("after the change config.json says up %v (%v)", c.Up, err)
	}
}

// setRename makes the store rename with f until the test ends, without
// the waits between two tries.
func setRename(t *testing.T, f func(from, to string) error) {
	t.Helper()
	was, waits := rename, renameWaits
	rename = f
	renameWaits = make([]time.Duration, len(waits))
	t.Cleanup(func() { rename, renameWaits = was, waits })
}
