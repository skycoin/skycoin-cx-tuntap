//go:build darwin || (linux && !android)

package ipc

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"syscall"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The local socket of macOS and of Linux: a Unix socket in the state folder
// (playbook, section 5.4, M7 and M9).
//
//	macOS   /Library/Application Support/tuntap/tuntap.sock
//	Linux   /var/lib/tuntap/tuntap.sock
//
// Only root can open it. The socket is in the state folder, where another
// account can do nothing but pass through (package state), and it has the
// rights 0600: only root may read and write it, and so only root may
// speak to the server. Nobody can take the name before the server does:
// only root can make a file in the state folder.
//
// The name is fixed, so no second server can come up (ErrRunning). A
// socket file that a server left when it died is removed when nothing
// answers on it: a Unix socket keeps its file after the process ends.

// socketFile is the name of the socket in the state folder.
const socketFile = "tuntap.sock"

// socketPath is where the socket is. A test stands in for it, so that
// nothing is made in the state folder of the machine.
var socketPath = func() string { return state.DefaultDir() + "/" + socketFile }

// privateSocketMode is the rights of the socket: only root reads and
// writes it.
const privateSocketMode fs.FileMode = 0o600

// socketPathMax is how many bytes the path of a socket may have: what the
// structure of the system holds, without the byte that ends the path. It
// holds 104 on macOS and 108 on Linux.
const socketPathMax = len(syscall.RawSockaddrUnix{}.Path) - 1

// root says whether this process is root. A test stands in for it, as no
// test runs as root.
var root = state.IsAdmin

// listenUnix makes the socket and listens on it. A test stands in for it,
// to answer as the system does one at a time.
var listenUnix = func(path string) (net.Listener, error) {
	// The socket is made with the rights that the umask leaves, and others
	// may pass through the folder: without this it is open to every account
	// until its rights are given (S7-10). The umask is that of the whole
	// process; what another goroutine makes in this moment is closed to
	// others too, and nothing more.
	defer syscall.Umask(syscall.Umask(0o077))
	return net.Listen("unix", path)
}

// reachSocket says whether a server answers on the socket path. A test
// stands in for it.
var reachSocket = func(path string) error {
	var d net.Dialer
	conn, err := d.Dial("unix", path)
	if err != nil {
		return err
	}
	// It is not ours to speak on: it says only that a server is there.
	// The server sees a client that went away, and nothing else.
	return conn.Close()
}

func listen() (net.Listener, error) {
	if !root() {
		return nil, fmt.Errorf("%w: only root can open the socket of the "+
			"server", ErrDenied)
	}
	path := socketPath()
	// The system gives the path of a socket so many bytes, the last of which
	// ends it. Of a longer one it says only "invalid argument" (the root
	// test of 21 December 2026, with a folder of the test).
	if len(path) > socketPathMax {
		return nil, fmt.Errorf("making the socket %s: its path is %d bytes, and the "+
			"system gives the path of a socket at most %d. The state folder is where it is; "+
			"it has to be moved to a shorter path", path, len(path), socketPathMax)
	}
	for tries := 0; ; tries++ {
		// A socket file that is there belongs to a server, or was left
		// by one that died. Which it is, is asked of it.
		if err := clearSocket(path); err != nil {
			return nil, err
		}
		ln, err := listenUnix(path)
		if err == nil {
			if err := os.Chmod(path, privateSocketMode); err != nil {
				// The socket is there and ours: it goes with the listener.
				return nil, errors.Join(fmt.Errorf("giving the socket %s the "+
					"rights %o: %w", path, privateSocketMode.Perm(), err), ln.Close())
			}
			return ln, nil
		}
		switch {
		case errors.Is(err, fs.ErrNotExist):
			// The state folder is not there: install makes it.
			return nil, fmt.Errorf("making the socket %s: the state folder is "+
				"not there. Run \"tuntap install\" as root: %w", path, err)
		case errors.Is(err, syscall.EADDRINUSE), errors.Is(err, syscall.EEXIST):
			// Another server made the socket between the look and the
			// listening. When nothing answers on it, it was taken away
			// in the same moment: look once more.
			if err := reachSocket(path); err == nil {
				return nil, fmt.Errorf("%w: %s answers", ErrRunning, path)
			}
			if tries == 0 {
				continue
			}
			return nil, fmt.Errorf("%w: the socket %s is there and answers "+
				"nothing, and cannot be taken away: %w", ErrRunning, path, err)
		}
		return nil, fmt.Errorf("making the socket %s: %w", path, err)
	}
}

// clearSocket takes a socket file that was left by a server that died out
// of the way, and refuses one that a link put there.
func clearSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%s is a link, and must be the socket itself: "+
			"remove it and run \"tuntap install\" as root", path)
	}
	if info.Mode()&fs.ModeSocket == 0 {
		return fmt.Errorf("%s is not a socket: remove it and run "+
			"\"tuntap install\" as root", path)
	}
	err = reachSocket(path)
	switch {
	case err == nil:
		return fmt.Errorf("%w: %s answers", ErrRunning, path)
	case errors.Is(err, syscall.ECONNREFUSED):
		// Nothing listens on it: a server left it when it died.
		return os.Remove(path)
	}
	return fmt.Errorf("asking whether a server answers on %s: %w", path, err)
}

func dialContext(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath())
	if err == nil {
		return conn, nil
	}
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		// There is no socket, or nobody listens on one that was left
		// behind: no server runs. A normal user gets this too when the
		// socket is not there, and "access denied" when it is.
		return nil, ErrNotRunning
	case errors.Is(err, fs.ErrPermission):
		return nil, fmt.Errorf("%w: %w", ErrDenied, err)
	}
	return nil, err
}
