package cxmgr

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The listing of the .cx files that an instance can run (ProgramFiles),
// as "cx files" and the GUI ask for it.

// writePrograms makes each of the names an empty file in the folder of the
// CX programs, with the folders that it needs.
func writePrograms(t testing.TB, programs string, names ...string) {
	t.Helper()
	for _, name := range names {
		path := filepath.Join(programs, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// TestProgramFilesListsWhatAnInstanceCanRun: the files that end in ".cx",
// in the folder and in the folders under it, in order and named from the
// folder. Everything else is left out, and a file that is put there later
// is listed without a new manager.
func TestProgramFilesListsWhatAnInstanceCanRun(t *testing.T) {
	tm := newTestManager(t)
	if got, err := tm.m.ProgramFiles(); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("an empty folder gave %v, %v; want an empty list", got, err)
	}

	writePrograms(t, tm.programs,
		"ticker.cx", "worker.cx", "net/server.cx", "net/old/v1.cx",
		"readme.txt", "notes.md", "net/data.json", "notcx", "cx", "run.cx.bak",
		"UPPER.CX")
	got, err := tm.m.ProgramFiles()
	want := []string{"net/old/v1.cx", "net/server.cx", "ticker.cx", "worker.cx"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("the files are %v, %v; want %v", got, err, want)
	}

	// A file that an administrator puts there is listed at once.
	writePrograms(t, tm.programs, "later.cx")
	if got, err := tm.m.ProgramFiles(); err != nil || !slices.Equal(got, []string{
		"later.cx", "net/old/v1.cx", "net/server.cx", "ticker.cx", "worker.cx"}) {
		t.Errorf("with a file that came later the files are %v, %v", got, err)
	}
}

// TestProgramFilesLeavesALinkOut: a link is not a file of the folder,
// where it leads or not, and the folders behind a link are not read.
func TestProgramFilesLeavesALinkOut(t *testing.T) {
	tm := newTestManager(t)
	writePrograms(t, tm.programs, "real.cx", "net/server.cx")
	if err := os.Symlink(filepath.Join(tm.programs, "real.cx"),
		filepath.Join(tm.programs, "link.cx")); err != nil {
		t.Skipf("a link cannot be made here: %v", err)
	}
	if err := os.Symlink(filepath.Join(tm.programs, "net"),
		filepath.Join(tm.programs, "alias")); err != nil {
		t.Skipf("a link cannot be made here: %v", err)
	}
	got, err := tm.m.ProgramFiles()
	if err != nil || !slices.Equal(got, []string{"net/server.cx", "real.cx"}) {
		t.Errorf("the files are %v, %v; want the two files that are not a link", got, err)
	}
}

// TestProgramFilesLeavesOutWhatConfigJSONRefuses: a name that checkFile
// refuses cannot be given to an instance, so it is not offered.
func TestProgramFilesLeavesOutWhatConfigJSONRefuses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a folder named con cannot be made on Windows")
	}
	tm := newTestManager(t)
	writePrograms(t, tm.programs, "good.cx", "con/x.cx")
	got, err := tm.m.ProgramFiles()
	if err != nil || !slices.Equal(got, []string{"good.cx"}) {
		t.Errorf("the files are %v, %v; want good.cx", got, err)
	}
}

// TestProgramFilesAreBounded: MaxFiles are listed, and one more is an
// error that says so, and not a list that is not the whole of it.
func TestProgramFilesAreBounded(t *testing.T) {
	tm := newTestManager(t)
	names := make([]string, MaxFiles)
	for n := range names {
		names[n] = fmt.Sprintf("p%04d.cx", n)
	}
	writePrograms(t, tm.programs, names...)
	got, err := tm.m.ProgramFiles()
	if err != nil || len(got) != MaxFiles {
		t.Fatalf("%d files gave %d files and %v", MaxFiles, len(got), err)
	}

	writePrograms(t, tm.programs, "more.cx")
	_, err = tm.m.ProgramFiles()
	if !errors.Is(err, ErrTooManyFiles) {
		t.Errorf("one file more gave %v, want ErrTooManyFiles", err)
	}
}

// TestProgramFilesSaysWhatCouldNotBeRead: a folder that is not there, and
// one that cannot be read, are an error that says which.
func TestProgramFilesSaysWhatCouldNotBeRead(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing")
	m, err := New(Options{Files: &testFiles{dir: t.TempDir()}, Programs: missing})
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	if _, err := m.ProgramFiles(); err == nil ||
		!strings.Contains(err.Error(), "opening the folder of the CX programs") {
		t.Errorf("a folder that is not there gave %v, want an error that says so", err)
	}

	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("a folder cannot be made unreadable here")
	}
	tm := newTestManager(t)
	writePrograms(t, tm.programs, "good.cx", "hidden/one.cx")
	hidden := filepath.Join(tm.programs, "hidden")
	t.Cleanup(func() { os.Chmod(hidden, 0o700) }) // the folder goes with the test
	if err := os.Chmod(hidden, 0); err != nil {
		t.Fatal(err)
	}
	_, err = tm.m.ProgramFiles()
	if err == nil ||
		!strings.Contains(err.Error(), "reading the folder of the CX programs") {
		t.Errorf("a folder that cannot be read gave %v, want an error that says so", err)
	}
}
