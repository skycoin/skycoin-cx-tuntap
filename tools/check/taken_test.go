package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
)

// TestPassOverTakesOutOnlyWhatIsKnown: a complaint of the code that was taken
// over is passed over by its file, its line and its words, and no other is.
func TestPassOverTakesOutOnlyWhatIsKnown(t *testing.T) {
	known := takenOver[0]
	for _, tt := range []struct {
		name, output, left string
		passed             int
	}{
		{"nothing", "", "", 0},
		{"a known one", known + "\n", "", 1},
		{"with the line of its package", "# github.com/skycoin/skycoin-cx-tuntap/internal/ipc/namedpipe\n" + known + "\n", "", 1},
		{"as Windows writes it", strings.ReplaceAll(known[:strings.Index(known, ":")], "/", `\`) +
			known[strings.Index(known, ":"):] + "\r\n", "", 1},
		{"with ./ in front", "./" + known + "\n", "", 1},
		{"on another line", strings.Replace(known, ":154:", ":155:", 1), strings.Replace(known, ":154:", ":155:", 1), 0},
		{"in another file", "internal/ipc/ipc_windows.go" + known[strings.Index(known, ":"):],
			"internal/ipc/ipc_windows.go" + known[strings.Index(known, ":"):], 0},
		{"next to one of ours", known + "\ninternal/ipc/ipc.go:1:1: something is wrong\n",
			"internal/ipc/ipc.go:1:1: something is wrong", 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			left, passed := passOver(tt.output)
			if left != tt.left || passed != tt.passed {
				t.Errorf("passOver gave %q and %d; want %q and %d", left, passed, tt.left, tt.passed)
			}
		})
	}
}

// TestComplaintsFailsForWhatIsNotKnown: a check that ended badly is a pass
// only when everything that it said is known. The command is this test binary
// (TestStaticcheckStandIn).
func TestComplaintsFailsForWhatIsNotKnown(t *testing.T) {
	for _, tt := range []struct {
		name, says string
		code       int
		fails      bool
	}{
		{"only what is known", takenOver[0] + "\n" + takenOver[1] + "\n", 1, false},
		{"one that is not", takenOver[0] + "\nmain.go:1:1: something is wrong\n", 1, true},
		{"it ended badly and said nothing", "", 1, true},
		{"it could not check at all", takenOver[0] + "\n", 2, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TUNTAP_CHECK_STAND_IN", "1")
			t.Setenv("TUNTAP_CHECK_STAND_IN_SAYS", tt.says)
			t.Setenv("TUNTAP_CHECK_STAND_IN_EXITS", strconv.Itoa(tt.code))
			_, err := complaints(exec.Command(os.Args[0], "-test.run=^TestStaticcheckStandIn$"))
			if (err != nil) != tt.fails {
				t.Errorf("complaints gave %v; want an error %v", err, tt.fails)
			}
		})
	}
}

// TestWhatIsKnownIsThere: every complaint that is passed over names a file of
// the repository that the list of the files from others has.
func TestWhatIsKnownIsThere(t *testing.T) {
	root, err := gobuild.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(root, "third_party", "MANIFEST.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, known := range takenOver {
		file, _, _ := strings.Cut(known, ":")
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(file))); err != nil {
			t.Errorf("%v: take its complaints out of takenOver", err)
		}
		if !strings.Contains(string(manifest), file) {
			t.Errorf("%s is not in third_party/MANIFEST.txt: only code that was taken over is passed over", file)
		}
	}
}

// TestNamedFindsWhatIsNotOurs: the paths that the program may not be made
// with, and the ones that look like them and are no such thing.
func TestNamedFindsWhatIsNotOurs(t *testing.T) {
	packages := []string{
		"crypto/tls",
		"github.com/skycoin/skycoin-cx-tuntap/internal/tun",
		"golang.org/x/crypto/ssh",
		"golang.org/x/crypto/ssh/agent",
		"golang.zx2c4.com/wintun",
		"golang.zx2c4.com/wireguard/conn",
		"github.com/WireGuard/wireguard-go/device",
		"vendor/golang.org/x/crypto/chacha20poly1305",
	}
	want := "golang.org/x/crypto/ssh golang.org/x/crypto/ssh/agent " +
		"golang.zx2c4.com/wireguard/conn github.com/WireGuard/wireguard-go/device"
	if got := strings.Join(named(packages, notOurs), " "); got != want {
		t.Errorf("named gave %q; want %q", got, want)
	}
}
