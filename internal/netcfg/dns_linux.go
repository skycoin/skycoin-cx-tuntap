//go:build !android

package netcfg

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The DNS servers of the adapter on Linux. There are two ways, by who
// answers the machine for names:
//
//   - systemd-resolved, where /etc/resolv.conf leads to it. It keeps the
//     servers of each interface apart. The adapter gets its servers, and the
//     domain "~.", which says that they are asked for every name. They go
//     with the adapter.
//   - Any other machine: the programs read /etc/resolv.conf themselves. The
//     file is put aside, and one of tuntap takes its place until the capture
//     ends. That file does not go with the adapter: Reset and Gone put the
//     old one back.
//
// Whatever the machine asks, the question goes into the adapter while the
// traffic is captured, and the lists say of it.

// Where the files are. A test points them at a folder of its own.
var (
	resolvConf = "/etc/resolv.conf"
	// resolvedFolder is where systemd-resolved has its files. A
	// /etc/resolv.conf that is a link into it is one of resolved.
	resolvedFolder = "/run/systemd/resolve"
)

// asideSuffix ends the name of the /etc/resolv.conf that was put aside.
const asideSuffix = ".before-tuntap"

// ourResolvConf is the first line of the file of tuntap, by which it is
// known.
const ourResolvConf = "# Made by tuntap. \"tuntap down\" and \"tuntap capture off\" put the file of before back.\n"

// toolTimeout is how long a program of the system may take. It answers at
// once, and an "up" that waits for one must not hang.
const toolTimeout = 30 * time.Second

// resolvectl runs the program of systemd-resolved. A test stands in for it.
var resolvectl = func(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), toolTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/resolvectl", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C"}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("resolvectl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// resolvedAnswers says whether systemd-resolved answers the programs of this
// machine: /etc/resolv.conf is a link to one of its files, or names its
// address.
func resolvedAnswers() bool {
	if _, err := os.Stat(resolvedFolder); err != nil {
		return false
	}
	if real, err := filepath.EvalSymlinks(resolvConf); err == nil {
		folder, ferr := filepath.EvalSymlinks(resolvedFolder)
		if ferr == nil && filepath.Dir(real) == folder {
			return true
		}
	}
	data, err := os.ReadFile(resolvConf)
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(data)) {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "nameserver" {
			return f[1] == "127.0.0.53" || f[1] == "127.0.0.54"
		}
	}
	return false
}

// setDNS makes servers the DNS servers of the machine while the adapter name
// is up. With none, those of before are asked.
func setDNS(name string, servers []netip.Addr) error {
	if len(servers) == 0 {
		return errors.Join(takeDNSOff(name), putResolvConfBack())
	}
	if !resolvedAnswers() {
		return writeResolvConf(servers)
	}
	args := []string{"dns", name}
	for _, server := range servers {
		args = append(args, server.String())
	}
	for _, args := range [][]string{args, {"domain", name, "~."}, {"default-route", name, "yes"}} {
		if err := resolvectl(args...); err != nil {
			return err
		}
	}
	return nil
}

// takeDNSOff takes the servers off the adapter, where resolved has them.
func takeDNSOff(name string) error {
	if !resolvedAnswers() {
		return nil
	}
	return resolvectl("revert", name)
}

// isOurs says whether the file is the one of tuntap. A link never is: tuntap
// makes none, and what it leads to may be written by somebody else.
func isOurs(file string) (bool, error) {
	info, err := os.Lstat(file)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return false, err
	}
	data, err := os.ReadFile(file)
	return strings.HasPrefix(string(data), ourResolvConf), err
}

// writeResolvConf puts /etc/resolv.conf aside, whatever it is, and a file
// with servers in its place. One that was put aside before stays: it is the
// one of the machine.
func writeResolvConf(servers []netip.Addr) error {
	var b strings.Builder
	b.WriteString(ourResolvConf)
	for _, server := range servers {
		fmt.Fprintf(&b, "nameserver %s\n", server)
	}
	fresh := resolvConf + ".tuntap"
	if err := os.WriteFile(fresh, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("writing %s: %w", fresh, err)
	}
	if err := os.Chmod(fresh, 0o644); err != nil { // whatever the umask is
		return errors.Join(err, os.Remove(fresh))
	}
	ours, err := isOurs(resolvConf)
	if err != nil {
		return errors.Join(err, os.Remove(fresh))
	}
	if !ours {
		if err := os.Rename(resolvConf, resolvConf+asideSuffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return errors.Join(fmt.Errorf("putting %s aside: %w", resolvConf, err), os.Remove(fresh))
		}
	}
	if err := os.Rename(fresh, resolvConf); err != nil {
		return errors.Join(fmt.Errorf("putting the DNS servers in %s: %w", resolvConf, err),
			os.Remove(fresh), putResolvConfBack())
	}
	return nil
}

// putResolvConfBack puts the /etc/resolv.conf of the machine back. When
// another program wrote a new one meanwhile, that one stays, and what was
// put aside goes: it is older.
func putResolvConfBack() error {
	aside := resolvConf + asideSuffix
	_, err := os.Lstat(aside)
	wasThere := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	ours, err := isOurs(resolvConf)
	if err != nil {
		return err
	}
	_, err = os.Lstat(resolvConf)
	none := errors.Is(err, fs.ErrNotExist)
	switch {
	case wasThere && (ours || none):
		err = os.Rename(aside, resolvConf)
	case wasThere:
		err = os.Remove(aside)
	case ours:
		err = os.Remove(resolvConf) // the machine had none
	default:
		return nil
	}
	if err != nil {
		return fmt.Errorf("putting %s back: %w", resolvConf, err)
	}
	return nil
}
