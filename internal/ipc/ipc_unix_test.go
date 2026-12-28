//go:build darwin || (linux && !android)

package ipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The tests of this file need no rights: the socket is in a folder of the
// test, and the process says it is root (root). What only root can do is
// in root_test.go.

// socketForTest puts the socket of the tests in a new short temporary
// folder, and says that the process is root (root). It gives the folder.
// The folder is short, and not one of the temporary folders of the system:
// macOS takes 104 bytes for the path of a Unix socket and Linux 108, and a
// temporary folder of macOS has a longer name than that.
func socketForTest(t *testing.T) string {
	t.Helper()
	folder, err := os.MkdirTemp("/tmp", "tuntap-ipc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(folder) })
	oldPath, oldRoot := socketPath, root
	socketPath = func() string { return filepath.Join(folder, socketFile) }
	root = func() bool { return true }
	t.Cleanup(func() { socketPath, root = oldPath, oldRoot })
	return folder
}

// leftBehind makes a socket file at path that nobody listens on, as a
// server that died left one: it is bound and never listened on.
func leftBehind(t *testing.T, path string) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: path}); err != nil {
		syscall.Close(fd)
		t.Fatal(err)
	}
	syscall.Close(fd)
}

// serve takes one connection on ln, and ends when the listener is closed.
func serve(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			io.Copy(io.Discard, c)
		}(conn)
	}
}

func TestTheSocketIsMadeAndTheServerIsReached(t *testing.T) {
	socketForTest(t)
	ln, err := Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go serve(ln)
	info, err := os.Lstat(socketPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&fs.ModeSocket == 0 {
		t.Errorf("the socket is a %v, want a socket", info.Mode().Type())
	}
	if got := info.Mode().Perm(); got != privateSocketMode {
		t.Errorf("the socket has the rights %o, want %o: only root reads and "+
			"writes it", got, privateSocketMode)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialContext(ctx)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	conn.Close()
}

// TestTheSocketIsNeverOpenToOthers, not even before it gets its rights
// (S7-10); and the umask of the process is as it was.
func TestTheSocketIsNeverOpenToOthers(t *testing.T) {
	socketForTest(t)
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	ln, err := listenUnix(socketPath())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	info, err := os.Lstat(socketPath())
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Errorf("the socket is made with the rights %o; want none for others", info.Mode().Perm())
	}
	if mask := syscall.Umask(0o022); mask != 0o022 {
		t.Errorf("the umask is %o after it; want 022", mask)
	}
}

func TestASecondServerIsRefused(t *testing.T) {
	socketForTest(t)
	ln, err := Listen()
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()
	go serve(ln)
	if _, err := Listen(); !errors.Is(err, ErrRunning) {
		t.Errorf("a second Listen: %v, want ErrRunning", err)
	}
}

func TestASocketThatAServerLeftBehindIsTakenAway(t *testing.T) {
	socketForTest(t)
	leftBehind(t, socketPath())
	// Nobody answers on it, so no server runs: the file is in nobody's way.
	ln, err := Listen()
	if err != nil {
		t.Fatalf("Listen behind a socket that was left behind: %v", err)
	}
	defer ln.Close()
	go serve(ln)
	if _, err := DialContext(context.Background()); err != nil {
		t.Errorf("DialContext: %v", err)
	}
}

// TestAPathTooLongSaysSo: macOS takes 104 bytes for the path of a socket and
// Linux 108, and of a longer one the system says only "invalid argument" (the root
// test of 21 December 2026). The error says how long the path is, and how
// long it may be.
func TestAPathTooLongSaysSo(t *testing.T) {
	socketForTest(t)
	long := "/tmp/" + strings.Repeat("l", socketPathMax+1-len("/tmp/"))
	oldPath := socketPath
	socketPath = func() string { return long }
	t.Cleanup(func() { socketPath = oldPath })
	if len(long) != socketPathMax+1 {
		t.Fatalf("the path is %d bytes; the test wants one more than %d", len(long), socketPathMax)
	}
	asked := false
	oldListen := listenUnix
	listenUnix = func(string) (net.Listener, error) { asked = true; return nil, errors.New("asked") }
	t.Cleanup(func() { listenUnix = oldListen })
	_, err := Listen()
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("is %d bytes", socketPathMax+1)) ||
		!strings.Contains(err.Error(), fmt.Sprintf("at most %d", socketPathMax)) {
		t.Errorf("the error is %v, want that it says how long the path is and how long it may be", err)
	}
	if asked {
		t.Error("the system was asked for a socket with a path it cannot take")
	}
}

func TestNoSocketSaysThatNoServerRuns(t *testing.T) {
	socketForTest(t)
	// A socket that was left behind says the same: nothing answers on it.
	leftBehind(t, socketPath())
	for _, left := range []bool{false, true} {
		if !left {
			if err := os.Remove(socketPath()); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := DialContext(context.Background()); !errors.Is(err, ErrNotRunning) {
			t.Errorf("DialContext (a socket was left behind: %v): %v, want ErrNotRunning", left, err)
		}
	}
}

func TestAProcessThatIsNotRootDoesNotListen(t *testing.T) {
	socketForTest(t)
	root = func() bool { return false }
	if _, err := Listen(); !errors.Is(err, ErrDenied) {
		t.Errorf("Listen by a process that is not root: %v, want ErrDenied", err)
	}
	if _, err := os.Lstat(socketPath()); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the socket is there, and no server listens on it: %v", err)
	}
}

func TestASocketNoAccountMayOpenIsRefused(t *testing.T) {
	socketForTest(t)
	leftBehind(t, socketPath())
	// As root reads and writes it whatever its rights say, this is the
	// socket as a normal account sees the socket of the server: one that
	// it may not open.
	if err := os.Chmod(socketPath(), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := DialContext(context.Background()); !errors.Is(err, ErrDenied) {
		t.Errorf("DialContext to a socket the account may not open: %v, want ErrDenied", err)
	}
	// It is not taken away by a server that cannot ask whether another
	// one answers on it.
	if _, err := Listen(); err == nil || !strings.Contains(err.Error(), "asking whether a server answers") {
		t.Errorf("Listen behind a socket the account may not open: %v, want the error "+
			"that says it could not be asked", err)
	}
	if _, err := os.Lstat(socketPath()); err != nil {
		t.Errorf("the socket was taken away: %v", err)
	}
}

func TestALinkWhereTheSocketIsIsRefused(t *testing.T) {
	socketForTest(t)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("another account's"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, socketPath()); err != nil {
		t.Fatal(err)
	}
	_, err := Listen()
	if err == nil || !strings.Contains(err.Error(), "is a link") {
		t.Errorf("Listen where a link is: %v, want the error that refuses the link", err)
	}
	// What it points to is not touched.
	data, err := os.ReadFile(outside)
	if err != nil || string(data) != "another account's" {
		t.Errorf("what the link points to holds %q (%v): it was followed", data, err)
	}
}

func TestAFileThatIsNoSocketIsRefused(t *testing.T) {
	socketForTest(t)
	if err := os.WriteFile(socketPath(), []byte("not a socket"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Listen()
	if err == nil || !strings.Contains(err.Error(), "is not a socket") {
		t.Errorf("Listen where a file is that is no socket: %v, want the error that "+
			"refuses it", err)
	}
}

func TestTheSocketIsInTheStateFolder(t *testing.T) {
	// Where the program puts it, without making anything there.
	place := state.DefaultDir() + "/" + socketFile
	if got := socketPath(); got != place {
		t.Errorf("the socket is at %s, want %s", got, place)
	}
	above := map[string]string{"darwin": "/Library/", "linux": "/var/lib/"}[runtime.GOOS]
	if !strings.HasPrefix(state.DefaultDir(), above) {
		t.Errorf("the state folder is %s: it is below %s, where only root makes a folder",
			state.DefaultDir(), above)
	}
}
