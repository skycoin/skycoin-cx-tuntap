//go:build darwin || (linux && !android)

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/roottest"
)

// What only root can do, for real (roottest): the socket of the API.

// TestTheSocketIsForRootAloneAsRoot: the socket is root's with the rights
// 0600. Root speaks on it, nobody is refused, a second server does not
// come up, and what a server that died left is taken out of the way.
func TestTheSocketIsForRootAloneAsRoot(t *testing.T) {
	roottest.Asked(t)
	// The socket is in a folder that every account may pass through, as
	// the state folder is, and with a short path: macOS takes 104 bytes
	// for the path of a socket (socketPathMax), and a folder of the
	// temporary folders of the system is longer. (The first run of this
	// test, 21 December 2026, was refused with "invalid argument".)
	dir := roottest.OpenToAll(t)
	oldPath := socketPath
	socketPath = func() string { return filepath.Join(dir, socketFile) }
	t.Cleanup(func() { socketPath = oldPath })
	if len(socketPath()) > socketPathMax {
		t.Fatalf("the path of the socket %q is longer than %d bytes", socketPath(), socketPathMax)
	}

	ln, err := Listen()
	if err != nil {
		t.Fatalf("making the socket: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	info, err := os.Stat(socketPath())
	if err != nil {
		t.Fatal(err)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 || info.Mode().Perm() != 0o600 {
		t.Errorf("the socket has the rights %o of the account %d; want root's with the rights 0600",
			info.Mode().Perm(), st.Uid)
	}
	if conn, err := DialContext(context.Background()); err != nil {
		t.Errorf("root cannot speak on the socket: %v", err)
	} else if err := conn.Close(); err != nil {
		t.Error(err)
	}

	// Nobody is refused.
	said, err := nobodyTries(t, socketPath())
	if err != nil {
		t.Fatalf("a program of nobody cannot be started: %v: %s", err, said)
	}
	if !strings.HasPrefix(said, "refused") || !strings.Contains(said, "permission denied") {
		t.Errorf("a program of nobody that opened the socket got %q; want that it is refused", said)
	}

	// A second server does not come up.
	if _, err := Listen(); !errors.Is(err, ErrRunning) {
		t.Errorf("a second server: %v; want ErrRunning", err)
	}

	// What a server that died left is taken out of the way: nothing
	// answers on the file, and a new server listens.
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	ln, err = Listen()
	if err != nil {
		t.Fatalf("making the socket over the one a dead server left: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
}

// nobodyTries starts the test binary as nobody, which tries to speak on
// the socket path, and gives what it said.
func nobodyTries(t *testing.T, path string) (string, error) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	// A copy in a folder that nobody may come to: the test binary is where
	// only root comes.
	copy := filepath.Join(roottest.OpenToAll(t), "ipc.test")
	if err := os.WriteFile(copy, data, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, copy, "-test.run=^TestSocketHelperChild$")
	cmd.Env = []string{"TUNTAP_SOCKET_TRY=" + path}
	roottest.AsNobody(cmd)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestSocketHelperChild is invoked as a child process by nobodyTries; it
// does nothing when run normally.
func TestSocketHelperChild(t *testing.T) {
	path := os.Getenv("TUNTAP_SOCKET_TRY")
	if path == "" {
		return
	}
	var d net.Dialer
	conn, err := d.DialContext(context.Background(), "unix", path)
	if err != nil {
		fmt.Printf("refused: %v\n", err)
		return
	}
	_ = conn.Close()
	fmt.Printf("let\n")
}
