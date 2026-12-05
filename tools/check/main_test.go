package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGoFilesFindsOnlyOurGoFiles(t *testing.T) {
	root := t.TempDir()
	// In the order of goFiles: sorted.
	ours := []string{
		"cmd/tuntap-cli/main.go",
		"cmd/tuntap-server/main.go",
		"tools/build/manifest_test.go",
	}
	theirs := []string{
		"vendor/golang.org/x/sys/windows/service.go",
		"vendor/nested/vendor/x.go",
		"out/windows_amd64/x.go",
		"testdata/bad_format.go",
		"pkg/testdata/ignored.go",
		".git/hooks/x.go",
		"third_party/x.go",
	}
	write := func(rel string) {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte("package x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, rel := range append(append([]string{}, ours...), theirs...) {
		write(rel)
	}
	// Files that are not Go files are not listed, not even outside the
	// skipped folders.
	write("docs/BUILD.md")
	write("tools/build/notes.txt")

	got, err := goFiles(root)
	if err != nil {
		t.Fatalf("goFiles: %v", err)
	}
	if strings.Join(got, " ") != strings.Join(ours, " ") {
		t.Errorf("goFiles gave\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(ours, "\n"))
	}
}

func TestOtherSystems(t *testing.T) {
	// The systems whose files (*_windows.go and so on) this system does
	// not compile must be reached by a cross check.
	tests := []struct {
		hostOS, hostArch string
		want             string
	}{
		{"darwin", "amd64", "windows linux"},
		{"darwin", "arm64", "windows darwin linux"},
		{"linux", "amd64", "windows darwin"},
		{"windows", "amd64", "darwin linux"},
		{"windows", "arm64", "windows darwin linux"},
	}
	for _, tt := range tests {
		if got := strings.Join(otherSystems(tt.hostOS, tt.hostArch), " "); got != tt.want {
			t.Errorf("on %s/%s got %q, want %q", tt.hostOS, tt.hostArch, got, tt.want)
		}
	}
	// Windows is always among them when it is not this system: most of
	// the code for a system is in its files.
	for _, tt := range tests {
		if tt.hostOS != "windows" && !strings.Contains(strings.Join(otherSystems(tt.hostOS, tt.hostArch), " "), "windows") {
			t.Errorf("on %s the Windows files are not checked", tt.hostOS)
		}
	}
}
