//go:build windows

package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc/namedpipe"
)

// The named pipe of the server.
//
// The folder ProtectedPrefix\Administrators is reserved by Windows: only a
// process with administrator rights can make a pipe in it. So no program
// of a normal user can take the name before the server does, and answer
// in its place.
const pipeName = `\\.\pipe\ProtectedPrefix\Administrators\tuntap`

// protectedPrefix is the start of every pipe name that only an
// administrator can make.
const protectedPrefix = `\\.\pipe\ProtectedPrefix\Administrators\`

// pipeSDDL is who may open the pipe: SYSTEM and the Administrators group,
// with all access, and nobody else (playbook, section 5.4). The access
// list takes nothing from the default list of named pipes (P).
const pipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"

// What listen asks, as variables: a test stands in for them, to give the
// answers of Windows one by one.
var (
	// makePipe makes the first instance of the pipe of the server.
	makePipe = func(sd *windows.SECURITY_DESCRIPTOR) (net.Listener, error) {
		return (&namedpipe.ListenConfig{
			SecurityDescriptor: sd}).Listen(pipeName)
	}
	// probePipe says whether a pipe with the name of the server exists.
	probePipe = pipeExists
	// closeHandle closes a handle of Windows.
	closeHandle = windows.CloseHandle
)

func listen() (net.Listener, error) {
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		return nil, fmt.Errorf("%s is not a security descriptor: %w", pipeSDDL, err)
	}
	for tries := 0; ; tries++ {
		// The first pipe instance is made with FILE_CREATE: when the
		// pipe exists already, this fails and no second server can
		// come up.
		ln, err := makePipe(sd)
		if err == nil {
			return ln, nil
		}
		switch {
		case errors.Is(err, windows.ERROR_ALREADY_EXISTS),
			errors.Is(err, windows.ERROR_FILE_EXISTS),
			errors.Is(err, windows.ERROR_PIPE_BUSY):
			// "All pipe instances are busy" can only be said of a
			// pipe that exists.
			return nil, fmt.Errorf("%w: %w", ErrRunning, err)
		case errors.Is(err, windows.ERROR_ACCESS_DENIED):
			// Windows does not always say "already exists" for a pipe
			// that exists: on Windows Server it says "access denied"
			// to an administrator too (seen in CI). So look whether
			// there is a pipe. The errors of that look are kept: when
			// it fails, whether a pipe is there is not known.
			exists, lookupErr := probePipe()
			if exists {
				// A pipe is there. When the handle of the look could
				// not be closed, that is said with it.
				if lookupErr != nil {
					return nil, fmt.Errorf("%w: %w; %w", ErrRunning, err, lookupErr)
				}
				return nil, fmt.Errorf("%w: %w", ErrRunning, err)
			}
			if lookupErr != nil {
				// It was not found out whether a pipe is there. So
				// this is not tried again, and neither answer is
				// known to be right.
				return nil, fmt.Errorf(
					"%w: this process has no administrator rights, "+
						"or another program has the name: %w. "+
						"Whether a pipe of the name is there was not "+
						"found out: %w", ErrDenied, err, lookupErr)
			}
			if tries == 0 {
				// There is no pipe. Maybe the other server ended
				// just now: try once more.
				continue
			}
			// Only an administrator can make this pipe.
			return nil, fmt.Errorf(
				"%w: this process has no administrator rights, "+
					"or another program has the name: %w", ErrDenied, err)
		}
		return nil, fmt.Errorf("making the named pipe: %w", err)
	}
}

// pipeExists says whether a pipe with the name of the server exists. It
// asks for no access to it, and closes the handle at once, so it opens
// nothing of the pipe. When looking fails for another reason than that
// there is no pipe, it returns that error with what was done. The same
// goes for a close of the handle that fails: the pipe is there, and the
// error of the close comes with that.
func pipeExists() (bool, error) {
	path16, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		return false, fmt.Errorf("the name of the pipe: %w", err)
	}
	h, err := windows.CreateFile(path16, 0, 0, nil, windows.OPEN_EXISTING,
		windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
	if err == nil {
		if cerr := closeHandle(h); cerr != nil {
			return true, fmt.Errorf("closing the handle of the look at the pipe: %w", cerr)
		}
		return true, nil
	}
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND),
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return false, nil
	case errors.Is(err, windows.ERROR_PIPE_BUSY):
		// Every instance is busy, so there is one.
		return true, nil
	}
	return false, fmt.Errorf("looking whether the pipe is there: %w", err)
}

func dialContext(ctx context.Context) (net.Conn, error) {
	conn, err := namedpipe.DialContext(ctx, pipeName)
	if err == nil {
		return conn, nil
	}
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND),
		errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		// No pipe of this name exists, so no server runs. A normal
		// user gets this too when the pipe is not there, and
		// "access denied" when it is.
		return nil, ErrNotRunning
	case errors.Is(err, windows.ERROR_ACCESS_DENIED):
		return nil, fmt.Errorf("%w: %w", ErrDenied, err)
	}
	return nil, err
}
