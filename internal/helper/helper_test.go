//go:build linux && !android

package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
)

// The helper as a process of its own, started by a stand-in for pkexec, with a
// socket of the test in the place of that of the service.

const childOf = "TUNTAP_HELPER_TEST_SOCKET"

func TestMain(m *testing.M) {
	socket := os.Getenv(childOf)
	if socket == "" {
		os.Exit(m.Run())
	}
	conn, err := Stdin()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	err = Serve(conn, func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "unix", socket)
		if err != nil {
			return nil, ipc.ErrNotRunning
		}
		return c, nil
	}, func() error { return errors.New("no such unit") })
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

// standIn puts a script in the place of pkexec.
func standIn(t *testing.T, script string) {
	t.Helper()
	old := pkexec
	pkexec = filepath.Join(t.TempDir(), "pkexec")
	t.Cleanup(func() { pkexec = old })
	if err := os.WriteFile(pkexec, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestTheWindowGetsItsConnections(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	t.Setenv(childOf, socket)
	standIn(t, "shift\nexec \"$@\"\n")
	h, err := Start(t.Context(), os.Args[0])
	if err != nil {
		t.Fatal(err)
	}
	// No other program of the user can take the socket out of this process.
	if open, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0); err != nil || open != 0 {
		t.Errorf("this process is open to other programs of the user: %d, %v", open, err)
	}
	if _, err := h.Dial(t.Context()); !errors.Is(err, ipc.ErrNotRunning) {
		t.Errorf("without a service: %v; want ErrNotRunning", err)
	}
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() { // an echo; ends with the listener
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	for i := range 3 {
		c, err := h.Dial(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		word, back := fmt.Sprintf("word %d", i), make([]byte, 6)
		if _, err := c.Write([]byte(word)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, back); err != nil || string(back) != word {
			t.Errorf("%q came back as %q, %v", word, back, err)
		}
		if err := c.Close(); err != nil {
			t.Error(err)
		}
	}
	if err := h.StartService(t.Context()); err == nil || err.Error() != "no such unit" {
		t.Errorf("starting the service: %v; want what the helper said", err)
	}
	if !h.Alive() {
		t.Error("the helper is gone while the window is there")
	}
	if err := h.Close(); err != nil {
		t.Error(err)
	}
	select {
	case <-h.gone:
	case <-time.After(10 * time.Second):
		t.Error("the helper outlives the window")
	}
	if _, err := h.Dial(t.Context()); err == nil {
		t.Error("a helper that is gone gave a connection")
	}
}

func TestTheUserSaysNo(t *testing.T) {
	standIn(t, "exit 126\n")
	if _, err := Start(t.Context(), "/bin/true"); !errors.Is(err, ErrRefused) {
		t.Errorf("%v; want ErrRefused", err)
	}
	standIn(t, "echo broken >&2; exit 3\n")
	if _, err := Start(t.Context(), "/bin/true"); err == nil || errors.Is(err, ErrRefused) {
		t.Errorf("another error: %v", err)
	}
	// Nobody answers the dialog: it does not stay when it is not waited for any more.
	number := filepath.Join(t.TempDir(), "pid")
	standIn(t, "echo $$ >'"+number+"'\nexec /bin/sleep 60\n")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var pid int
	go func() { // ends with the dialog, or with the test
		for ctx.Err() == nil {
			if text, err := os.ReadFile(number); err == nil && strings.HasSuffix(string(text), "\n") {
				pid, _ = strconv.Atoi(strings.TrimSpace(string(text)))
				cancel()
			}
			time.Sleep(time.Millisecond)
		}
	}()
	if _, err := Start(ctx, "/bin/true"); !errors.Is(err, context.Canceled) {
		t.Errorf("no answer: %v", err)
	}
	if err := unix.Kill(pid, 0); pid == 0 || !errors.Is(err, unix.ESRCH) {
		t.Errorf("the dialog, process %d, is still up: %v", pid, err)
	}
	pkexec = filepath.Join(t.TempDir(), "none")
	if _, err := Start(t.Context(), "/bin/true"); !errors.Is(err, ErrNoPkexec) {
		t.Errorf("without pkexec: %v", err)
	}
}
