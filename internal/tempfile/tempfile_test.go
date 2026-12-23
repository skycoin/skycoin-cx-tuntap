package tempfile

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestOnlyFilesOfAMomentAreTakenAway: the name has a number where
// os.CreateTemp puts one; a copy that somebody made by hand stays.
func TestOnlyFilesOfAMomentAreTakenAway(t *testing.T) {
	dir := t.TempDir()
	made, err := os.CreateTemp(dir, ".pf-*.conf")
	if err != nil {
		t.Fatal(err)
	}
	if err := made.Close(); err != nil {
		t.Fatal(err)
	}
	keep := []string{".pf-.conf", ".pf-1", ".pf-old.conf", "pf.conf"}
	for _, name := range keep {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Clean(dir, ".pf-", ".conf"); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, entry := range entries {
		left = append(left, entry.Name())
	}
	if !slices.Equal(left, keep) {
		t.Errorf("left are %q; want %q", left, keep)
	}
	if err := Clean(filepath.Join(dir, "none"), ".pf-", ".conf"); err != nil {
		t.Errorf("a folder that is not there: %v; want no error", err)
	}
}
