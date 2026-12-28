package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
)

// The code that was taken over from others, and is kept as it was written
// (third_party/MANIFEST.txt says where each file comes from): vet and
// staticcheck complain of some lines of it. These are the complaints, word
// for word and by the line. A check passes over them and over nothing else:
// another complaint in the same file stops it, and so does one of these in
// another place.
var takenOver = []string{
	// go vet
	"internal/ipc/namedpipe/namedpipe_windows.go:154:7: the cancel function returned by context.WithDeadline should be called, not discarded, to avoid a context leak",

	// staticcheck
	"internal/ipc/namedpipe/file_windows.go:91:5: should omit comparison to bool constant, can be simplified to !f.closing.Swap(true) (S1002)",
	"internal/netcfg/winipcfg/types_windows.go:64:2: only the first constant in this group has an explicit type (SA9004)",
	"internal/netcfg/winipcfg/types_windows.go:272:2: only the first constant in this group has an explicit type (SA9004)",
	"internal/netcfg/winipcfg/types_windows.go:524:2: only the first constant in this group has an explicit type (SA9004)",
	"internal/netcfg/winipcfg/types_windows.go:576:2: only the first constant in this group has an explicit type (SA9004)",
	"internal/netcfg/winipcfg/types_windows.go:863:36: func (*MibAnycastIPAddressRow).get is unused (U1000)",
	"internal/tun/checksum.go:9:6: func checksumNoFold is unused (U1000)",
	"internal/tun/checksum.go:86:6: func checksum is unused (U1000)",
	"internal/tun/checksum.go:95:6: func pseudoHeaderChecksumNoFold is unused (U1000)",
	"internal/tun/tun_darwin.go:90:16: error strings should not be capitalized (ST1005)",
	"internal/tun/tun_windows.go:46:2: field outSizes is unused (U1000)",
	"internal/tun/tun_windows.go:71:15: error strings should not be capitalized (ST1005)",
	"internal/tun/tun_windows.go:91:15: error strings should not be capitalized (ST1005)",
	"internal/tun/tun_windows.go:178:14: error strings should not be capitalized (ST1005)",
}

// complaints starts a check that writes what it complains of, one line for
// each, and gives an error when it complained of something that is not in
// takenOver. What it wrote goes to our stderr, without the lines that are.
func complaints(cmd *exec.Cmd) (output string, err error) {
	out, err := cmd.CombinedOutput()
	left, passed := passOver(string(out))
	if left != "" {
		if _, writeErr := fmt.Fprintln(os.Stderr, left); writeErr != nil {
			err = errors.Join(err, writeErr)
		}
	}
	// A check ends with an exit code when it has complained. When all that
	// it said is known, that is no failure; when it said nothing, it is.
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 1 && passed > 0 && left == "" {
		err = nil
	}
	return string(out), err
}

// passOver takes the lines of takenOver out of what a check wrote. It gives
// what is left, without the lines that only name a package ("# ..."), and
// how many lines it took out.
func passOver(output string) (left string, passed int) {
	var rest []string
	for line := range strings.Lines(output) {
		line = strings.TrimRight(line, "\r\n")
		if line == "" || strings.HasPrefix(line, "# ") {
			continue
		}
		// On Windows the path in front has backslashes. No complaint of the
		// list has one in its words.
		known := strings.TrimPrefix(strings.ReplaceAll(line, `\`, "/"), "./")
		found := false
		for _, taken := range takenOver {
			found = found || known == taken
		}
		if found {
			passed++
			continue
		}
		rest = append(rest, line)
	}
	return strings.Join(rest, "\n"), passed
}

// notOurs are the words that no package of the program has in its path, on
// any target (docs/tuntap-playbook.txt, "Done when" of M-Fixing): tuntap has
// nothing to do with WireGuard and with SSH.
var notOurs = []string{"wireguard", "crypto/ssh"}

// windowEngine is what no package of tuntap has in its path on Linux: a program with
// Wails in it loads GTK and WebKit when it starts, and there tuntap is the service
// and not the window (cmd/tuntap-window).
const windowEngine = "wailsapp"

// dependencies checks for every target, and for the program in the app of
// Android, that the program is made of no package that notOurs names.
func dependencies(goBin, root string) error {
	type program struct {
		gobuild.Target
		command, tags string
		not           []string
	}
	programs := []program{{gobuild.Target{OS: "android", Arch: "arm64"}, "./cmd/tuntap-android", "", notOurs}}
	for _, t := range gobuild.Targets {
		if t.OS != "linux" {
			programs = append(programs, program{t, "./cmd/tuntap", "", notOurs})
			continue
		}
		programs = append(programs, program{t, "./cmd/tuntap", "", append([]string{windowEngine}, notOurs...)},
			program{t, "./cmd/tuntap-window", "production,purego", notOurs})
	}
	var errs []error
	for _, t := range programs {
		out, err := gobuild.OutputFor(goBin, root, []string{"list", "-tags", t.tags, "-deps", t.command},
			"GOOS="+t.OS, "GOARCH="+t.Arch)
		if err != nil {
			return fmt.Errorf("for %s/%s: %w", t.OS, t.Arch, err)
		}
		packages := strings.Fields(string(out))
		if len(packages) == 0 {
			return fmt.Errorf("for %s/%s: go list named no package", t.OS, t.Arch)
		}
		if found := named(packages, t.not); len(found) != 0 {
			errs = append(errs, fmt.Errorf("%s for %s/%s is made with %s",
				t.command, t.OS, t.Arch, strings.Join(found, ", ")))
		}
	}
	return errors.Join(errs...)
}

// named gives the packages that have one of the words in their path.
func named(packages, words []string) []string {
	var found []string
	for _, p := range packages {
		for _, word := range words {
			if strings.Contains(strings.ToLower(p), word) {
				found = append(found, p)
				break
			}
		}
	}
	return found
}
