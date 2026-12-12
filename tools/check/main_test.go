package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestGoFilesFindsOnlyOurGoFiles(t *testing.T) {
	root := t.TempDir()
	// In the order of goFiles: sorted.
	ours := []string{
		"cmd/tuntap/main.go",
		"internal/program/output_windows.go",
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

// TestRunStaticcheckRefusesARunThatAnalyzedNothing: Staticcheck says
// "matched no packages" when it found nothing to analyze, and still ends
// with exit code 0. That is no pass (R1-05): the error says so. The
// command is this test binary, which stands in for Staticcheck.
func TestRunStaticcheckRefusesARunThatAnalyzedNothing(t *testing.T) {
	for _, tt := range []struct {
		name string
		says string // what the stand-in writes
		code int    // and how it ends
		// what the error must say; "" when there is no error
		wantErr string
	}{
		{name: "a clean run", code: 0},
		{name: "a finding", says: "main.go:10:2: something is wrong", code: 1,
			wantErr: "exit status"},
		{name: "nothing was analyzed, and it ended well",
			says: "matched no packages\n", code: 0,
			wantErr: "staticcheck did not analyze any packages"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TUNTAP_CHECK_STAND_IN", "1")
			t.Setenv("TUNTAP_CHECK_STAND_IN_SAYS", tt.says)
			t.Setenv("TUNTAP_CHECK_STAND_IN_EXITS", strconv.Itoa(tt.code))
			cmd := exec.Command(os.Args[0], "-test.run=^TestStaticcheckStandIn$")
			err := runStaticcheck(cmd, t.TempDir(), "GOOS=linux")
			got := ""
			if err != nil {
				got = err.Error()
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("runStaticcheck gives %v, want no error", err)
				}
			} else if !strings.Contains(got, tt.wantErr) {
				t.Fatalf("runStaticcheck gives %q, want an error that says %q", got, tt.wantErr)
			}
		})
	}
}

// TestStaticcheckStandIn is no test. It is the stand-in for Staticcheck of
// TestRunStaticcheckRefusesARunThatAnalyzedNothing, in a process of its
// own: when TUNTAP_CHECK_STAND_IN is set, it writes what
// TUNTAP_CHECK_STAND_IN_SAYS says and ends with the exit code of
// TUNTAP_CHECK_STAND_IN_EXITS.
func TestStaticcheckStandIn(t *testing.T) {
	if os.Getenv("TUNTAP_CHECK_STAND_IN") == "" {
		return
	}
	fmt.Print(os.Getenv("TUNTAP_CHECK_STAND_IN_SAYS"))
	code, err := strconv.Atoi(os.Getenv("TUNTAP_CHECK_STAND_IN_EXITS"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "TUNTAP_CHECK_STAND_IN_EXITS:", err)
		code = 2
	}
	os.Exit(code)
}
