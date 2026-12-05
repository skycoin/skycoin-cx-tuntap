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
