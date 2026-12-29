//go:build !android

package netcfg

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// dnsPlaces points the files of the DNS servers at a folder of the test, and
// catches what resolvectl is asked.
func dnsPlaces(t *testing.T) *[]string {
	t.Helper()
	root := t.TempDir()
	oldConf, oldFolder, oldTool := resolvConf, resolvedFolder, resolvectl
	resolvConf, resolvedFolder = filepath.Join(root, "resolv.conf"), filepath.Join(root, "resolve")
	var asked []string
	resolvectl = func(args ...string) error {
		asked = append(asked, strings.Join(args, " "))
		return nil
	}
	t.Cleanup(func() { resolvConf, resolvedFolder, resolvectl = oldConf, oldFolder, oldTool })
	return &asked
}

func write(t *testing.T, name, text string) {
	t.Helper()
	if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o755), os.WriteFile(name, []byte(text), 0o644)); err != nil {
		t.Fatal(err)
	}
}

// read is the text of the file, and "none" when there is none.
func read(t *testing.T, name string) string {
	t.Helper()
	text, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "none"
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

var twoServers = []netip.Addr{netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("2620:fe::fe")}

// TestWhoAnswersForNames: systemd-resolved is asked where the machine reads
// its names from it, and nowhere else.
func TestWhoAnswersForNames(t *testing.T) {
	const stub = "nameserver 127.0.0.53\n"
	for what, c := range map[string]struct {
		make func(t *testing.T)
		want bool
	}{
		"a link into its folder": {func(t *testing.T) {
			write(t, filepath.Join(resolvedFolder, "resolv.conf"), "nameserver 192.0.2.1\n")
			if err := os.Symlink(filepath.Join(resolvedFolder, "resolv.conf"), resolvConf); err != nil {
				t.Fatal(err)
			}
		}, true},
		"a file with its address": {func(t *testing.T) {
			write(t, filepath.Join(resolvedFolder, "stub-resolv.conf"), stub)
			write(t, resolvConf, "# a note\nsearch lan\n"+stub)
		}, true},
		"it runs, and a file names another": {func(t *testing.T) {
			write(t, filepath.Join(resolvedFolder, "stub-resolv.conf"), stub)
			write(t, resolvConf, "nameserver 192.0.2.1\n"+stub)
		}, false},
		"it does not run":  {func(t *testing.T) { write(t, resolvConf, stub) }, false},
		"no file, nothing": {func(*testing.T) {}, false},
	} {
		t.Run(what, func(t *testing.T) {
			dnsPlaces(t)
			c.make(t)
			if got := resolvedAnswers(); got != c.want {
				t.Errorf("resolved answers: %v; want %v", got, c.want)
			}
		})
	}
}

func TestResolvedGetsTheServers(t *testing.T) {
	asked := dnsPlaces(t)
	write(t, filepath.Join(resolvedFolder, "stub-resolv.conf"), "")
	const theirs = "nameserver 127.0.0.53\n"
	write(t, resolvConf, theirs)
	if err := errors.Join(setDNS("tuntap", twoServers), setDNS("tuntap", nil)); err != nil {
		t.Fatal(err)
	}
	want := []string{"dns tuntap 9.9.9.9 2620:fe::fe", "domain tuntap ~.", "default-route tuntap yes", "revert tuntap"}
	if !slices.Equal(*asked, want) {
		t.Errorf("resolvectl was asked %q; want %q", *asked, want)
	}
	if read(t, resolvConf) != theirs || read(t, resolvConf+asideSuffix) != "none" {
		t.Error("the file of the machine was touched")
	}
	resolvectl = func(...string) error { return errors.New("no") }
	if err := setDNS("tuntap", twoServers); err == nil {
		t.Error("resolvectl failed, and nobody was told")
	}
}

// TestTheFileOfTheMachineComesBack: without resolved the file is put aside,
// whatever it is, and comes back as it was.
func TestTheFileOfTheMachineComesBack(t *testing.T) {
	const theirs, later = "nameserver 192.0.2.1\n", "nameserver 192.0.2.2\n"
	ours := ourResolvConf + "nameserver 9.9.9.9\nnameserver 2620:fe::fe\n"
	set := func(t *testing.T, servers []netip.Addr, want, aside string) {
		t.Helper()
		if err := setDNS("tuntap", servers); err != nil {
			t.Fatal(err)
		}
		if got := read(t, resolvConf); got != want {
			t.Errorf("the file is %q; want %q", got, want)
		}
		if got := read(t, resolvConf+asideSuffix); got != aside {
			t.Errorf("the file put aside is %q; want %q", got, aside)
		}
	}
	t.Run("a file", func(t *testing.T) {
		dnsPlaces(t)
		write(t, resolvConf, theirs)
		set(t, twoServers, ours, theirs)
		set(t, twoServers[:1], ourResolvConf+"nameserver 9.9.9.9\n", theirs) // the one put aside stays
		set(t, nil, theirs, "none")
		set(t, nil, theirs, "none")
	})
	t.Run("a link", func(t *testing.T) {
		dnsPlaces(t)
		target := filepath.Join(filepath.Dir(resolvConf), "run", "resolv.conf")
		write(t, target, theirs)
		if err := os.Symlink("run/resolv.conf", resolvConf); err != nil {
			t.Fatal(err)
		}
		set(t, twoServers, ours, theirs)
		if read(t, target) != theirs {
			t.Error("the file that the link leads to was written")
		}
		set(t, nil, theirs, "none")
		if link, err := os.Readlink(resolvConf); err != nil || link != "run/resolv.conf" {
			t.Errorf("the link came back as %q, %v", link, err)
		}
	})
	t.Run("a link to a file that says it is of tuntap", func(t *testing.T) {
		dnsPlaces(t)
		target := filepath.Join(filepath.Dir(resolvConf), "home", "resolv.conf")
		write(t, target, ours)
		if err := os.Symlink("home/resolv.conf", resolvConf); err != nil {
			t.Fatal(err)
		}
		set(t, nil, ours, "none")
		set(t, twoServers, ours, ours)
		set(t, nil, ours, "none")
		if link, err := os.Readlink(resolvConf); err != nil || link != "home/resolv.conf" {
			t.Errorf("the link came back as %q, %v", link, err)
		}
	})
	t.Run("none", func(t *testing.T) {
		dnsPlaces(t)
		set(t, twoServers, ours, "none")
		set(t, nil, "none", "none")
	})
	t.Run("another program wrote one meanwhile", func(t *testing.T) {
		dnsPlaces(t)
		write(t, resolvConf, theirs)
		set(t, twoServers, ours, theirs)
		write(t, resolvConf, later)
		set(t, nil, later, "none")
	})
}
