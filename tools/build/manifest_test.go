package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// manifestLine returns the MANIFEST.txt line for a file with the data.
func manifestLine(t *testing.T, rel, data string) string {
	t.Helper()
	return rel + " | 1.0 | a package downloaded by hand | " + sha256Of(t, data) + " | its licence"
}

// sha256Of returns the SHA-256 of data, as sha256File gives it for a
// file.
func sha256Of(t *testing.T, data string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := sha256File(name)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

// makeRepo returns a repository root whose third_party/ holds the files
// (paths with slashes, under third_party/). MANIFEST.txt lists them all.
func makeRepo(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	var manifest strings.Builder
	manifest.WriteString("# path | version | origin | sha256 | licence\n")
	for rel, data := range files {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		manifest.WriteString(manifestLine(t, rel, data) + "\n")
	}
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(manifestPath)), []byte(manifest.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

// readAndCheck reads MANIFEST.txt of root and compares it with the
// files in third_party/.
func readAndCheck(root string) error {
	entries, err := readManifest(root)
	if err != nil {
		return err
	}
	return checkManifest(root, entries)
}

// writeFile writes data to the file rel of root, with slashes in rel.
func writeFile(t *testing.T, root, rel, data string) {
	t.Helper()
	name := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestParseManifest(t *testing.T) {
	rel := thirdPartyDir + "/w/1/LICENSE.txt"
	text := "# a comment\n\n\t" + manifestLine(t, rel, "its licence") + "\n   # an indented comment\n"

	entries, err := parseManifest(strings.NewReader(text))
	if err != nil {
		t.Fatalf("parseManifest: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("parseManifest gave %d entries, want 1", len(entries))
	}
	want := manifestEntry{Path: rel, Version: "1.0", Origin: "a package downloaded by hand", SHA256: sha256Of(t, "its licence"), Licence: "its licence"}
	if entries[0] != want {
		t.Errorf("parseManifest gave\n%+v\nwant\n%+v", entries[0], want)
	}
}

func TestParseManifestRejectsBadLines(t *testing.T) {
	sum := sha256Of(t, "x")
	tests := []struct {
		name      string
		line      string
		wantError string
	}{
		{"four fields", "a | b | c | d", "found 4"},
		{"empty field", thirdPartyDir + "/x | 1 |   | " + sum + " | licence", "field 3 is empty"},
		{"outside third_party", "cmd/x | 1 | o | " + sum + " | licence", "is not under third_party/"},
		{"the parent directory", thirdPartyDir + "/../go.mod | 1 | o | " + sum + " | licence", "not a clean path"},
		{"a backslash", thirdPartyDir + `/\x | 1 | o | ` + sum + " | licence", "not a clean path"},
		{"a short SHA-256", thirdPartyDir + "/x | 1 | o | abc | licence", "not 64 hex digits"},
		{"a SHA-256 that is not hex", thirdPartyDir + "/x | 1 | o | " + strings.Repeat("z", 64) + " | licence", "not 64 hex digits"},
		{"the manifest itself", manifestPath + " | 1 | o | " + sum + " | licence", "is not listed itself"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseManifest(strings.NewReader(tt.line + "\n"))
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("parseManifest gave error %v, want one that contains %q", err, tt.wantError)
			}
		})
	}
}

func TestParseManifestRejectsAPathListedTwice(t *testing.T) {
	line := manifestLine(t, thirdPartyDir+"/x", "x")
	_, err := parseManifest(strings.NewReader(line + "\n" + line + "\n"))
	if err == nil || !strings.Contains(err.Error(), "listed twice") {
		t.Errorf("parseManifest gave error %v, want one that says that the path is listed twice", err)
	}
}

func TestReadManifestSortsByPath(t *testing.T) {
	root := makeRepo(t, map[string]string{
		thirdPartyDir + "/b": "b",
		thirdPartyDir + "/a": "a",
		thirdPartyDir + "/c": "c",
	})
	entries, err := readManifest(root)
	if err != nil {
		t.Fatalf("readManifest: %v", err)
	}
	var paths []string
	for _, entry := range entries {
		paths = append(paths, entry.Path)
	}
	want := []string{thirdPartyDir + "/a", thirdPartyDir + "/b", thirdPartyDir + "/c"}
	if strings.Join(paths, " ") != strings.Join(want, " ") {
		t.Errorf("readManifest gave the paths\n%s\nwant\n%s", strings.Join(paths, "\n"), strings.Join(want, "\n"))
	}
}

func TestCheckManifestPassesWhenEverythingMatches(t *testing.T) {
	root := makeRepo(t, map[string]string{
		thirdPartyDir + "/w/1/amd64/w.dll": "an amd64 driver",
		thirdPartyDir + "/w/1/LICENSE.txt": "its licence",
		thirdPartyDir + "/w/1/deep/nested": "a file in a deep folder",
	})
	if err := readAndCheck(root); err != nil {
		t.Fatalf("checkManifest gave %v, want no error", err)
	}
}

func TestCheckManifestFindsAChangedByte(t *testing.T) {
	// This is the "done when" test of M0, on a small scale: the build
	// must fail when one byte of a file is changed.
	rel := thirdPartyDir + "/w/1/amd64/w.dll"
	root := makeRepo(t, map[string]string{rel: "driver v1"})
	entries, err := readManifest(root)
	if err != nil {
		t.Fatal(err)
	}

	if err := checkManifest(root, entries); err != nil {
		t.Fatalf("checkManifest gave %v before the change, want no error", err)
	}
	writeFile(t, root, rel, "driver v2")
	err = checkManifest(root, entries)
	if err == nil || !strings.Contains(err.Error(), rel+" does not match MANIFEST.txt") {
		t.Errorf("checkManifest gave error %v, want one that says that %s does not match MANIFEST.txt", err, rel)
	}
}

func TestCheckManifestFindsAMissingFile(t *testing.T) {
	rel := thirdPartyDir + "/w/1/w.dll"
	root := makeRepo(t, map[string]string{rel: "a driver"})
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
		t.Fatal(err)
	}
	err := readAndCheck(root)
	if err == nil || !strings.Contains(err.Error(), rel+" is listed in MANIFEST.txt, but does not exist") {
		t.Errorf("checkManifest gave error %v, want one that says that %s does not exist", err, rel)
	}
}

func TestCheckManifestFindsAFileThatIsNotListed(t *testing.T) {
	root := makeRepo(t, map[string]string{thirdPartyDir + "/w/1/w.dll": "a driver"})
	writeFile(t, root, thirdPartyDir+"/w/1/extra.dll", "a file that nobody listed")
	err := readAndCheck(root)
	if err == nil || !strings.Contains(err.Error(), thirdPartyDir+"/w/1/extra.dll is in third_party/, but not in MANIFEST.txt") {
		t.Errorf("checkManifest gave error %v, want one that says that extra.dll is not in MANIFEST.txt", err)
	}
}

func TestCheckManifestReportsAllProblemsAtOnce(t *testing.T) {
	rel := thirdPartyDir + "/w/1/w.dll"
	root := makeRepo(t, map[string]string{rel: "a driver"})
	writeFile(t, root, rel, "a changed driver")
	writeFile(t, root, thirdPartyDir+"/extra.dll", "not listed")

	err := readAndCheck(root)
	if err == nil {
		t.Fatal("checkManifest gave no error, want two problems")
	}
	for _, want := range []string{rel + " does not match MANIFEST.txt", thirdPartyDir + "/extra.dll is in third_party/, but not in MANIFEST.txt"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error of checkManifest does not contain %q:\n%v", want, err)
		}
	}
}

func TestCheckManifestRejectsASymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("making a symlink needs rights that a normal user does not have on Windows")
	}
	root := makeRepo(t, map[string]string{thirdPartyDir + "/w/1/w.dll": "a driver"})
	// A link in third_party/ that points to a file outside of it.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, filepath.FromSlash(thirdPartyDir+"/w/1/link.txt"))
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}

	err := readAndCheck(root)
	if err == nil || !strings.Contains(err.Error(), thirdPartyDir+"/w/1/link.txt is in third_party/ and is not a regular file") {
		t.Errorf("checkManifest gave error %v, want one that says that link.txt is not a regular file", err)
	}
}

func TestCheckManifestWithoutThirdPartyFolder(t *testing.T) {
	err := checkManifest(t.TempDir(), nil)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("checkManifest gave error %v, want one about the missing third_party folder", err)
	}
}
