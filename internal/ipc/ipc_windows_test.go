//go:build windows

package ipc

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The pipe lies in the folder that only an administrator can make pipes
// in. This needs no rights and runs everywhere.
func TestPipeNameIsInProtectedFolder(t *testing.T) {
	if pipeName != protectedPrefix+"tuntap" {
		t.Fatalf("the pipe is %q; it must lie in %q, where only an administrator can make a pipe", pipeName, protectedPrefix)
	}
}

// TestPipeSDDLIsWhatThePlaybookSays checks that the access list can be read
// by Windows and says: SYSTEM and Administrators, all access, nobody else,
// and nothing inherited.
func TestPipeSDDLIsWhatThePlaybookSays(t *testing.T) {
	sd, err := windows.SecurityDescriptorFromString(pipeSDDL)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		t.Error("the access list is not protected: Windows would add the default rights")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if dacl.AceCount != 2 {
		t.Fatalf("the access list has %d entries, want 2", dacl.AceCount)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatal(err)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || uint32(ace.Mask) != windows.GENERIC_ALL {
			t.Errorf("entry %d: type %d, mask %#x; want an allow entry with all access", i, ace.Header.AceType, ace.Mask)
		}
		if !sid.Equals(system) && !sid.Equals(admins) {
			t.Errorf("entry %d gives access to %s, want SYSTEM or Administrators", i, sid.String())
		}
	}
}

// TestDialWithoutServer says that the CLI can tell "no server" from "no
// right". This needs no rights: a pipe that does not exist is not found
// for everyone.
func TestDialWithoutServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := DialContext(ctx)
	if !errors.Is(err, ErrNotRunning) {
		t.Fatalf("without a server the error is %v, want %v", err, ErrNotRunning)
	}
}

// TestListenAndDial needs administrator rights: the pipe lies in the
// protected folder, and only SYSTEM and Administrators may open it.
func TestListenAndDial(t *testing.T) {
	if !isAdmin() {
		t.Skip("this test needs administrator rights")
	}
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// A second server cannot have the same pipe.
	if second, err := Listen(); !errors.Is(err, ErrRunning) {
		if err == nil {
			second.Close()
		}
		t.Fatalf("a second Listen gave %v, want %v", err, ErrRunning)
	}

	echo := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			echo <- err
			return
		}
		defer conn.Close()
		_, err = io.Copy(conn, conn)
		echo <- err
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := DialContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	wrote := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("status\n"))
		wrote <- err
	}()
	buf := make([]byte, 7)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "status\n" {
		t.Fatalf("the server sent back %q", buf)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	conn.Close()
	<-echo // the goroutine of the server ended
}

func isAdmin() bool {
	sid, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return false
	}
	member, err := windows.GetCurrentProcessToken().IsMember(sid)
	return err == nil && member
}

// TestPipeExists: the server tells "a pipe is there" from "no pipe is
// there" by looking, because Windows does not always say "already
// exists" to a second server. This needs administrator rights, to make
// the pipe. It is skipped when a tuntap server runs on this machine.
func TestPipeExists(t *testing.T) {
	if !isAdmin() {
		t.Skip("this test needs administrator rights")
	}
	if exists, err := pipeExists(); err != nil || exists {
		t.Skipf("a pipe of the server is there already (%v, %v): a tuntap server runs here", exists, err)
	}
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if exists, err := pipeExists(); err != nil || !exists {
		t.Errorf("with the pipe of the server there, pipeExists gives %v, %v; want true, nil", exists, err)
	}
}

// TestPipeExistsWithoutPipe: where no pipe is, the look says so and
// nothing else. This needs no rights: a pipe that does not exist is not
// found for everyone.
func TestPipeExistsWithoutPipe(t *testing.T) {
	exists, err := pipeExists()
	if exists {
		t.Skip("a pipe of the server is there: a tuntap server runs here")
	}
	if err != nil {
		t.Fatalf("without a pipe the look gives %v", err)
	}
}

// TestPipeExistsSaysAFailedClose: when the handle of the look at the pipe
// cannot be closed, the pipe is there all the same, and the error of the
// close comes with what was done. A second server hears that one runs, and
// gets that error too. Only the close is made up. This needs administrator
// rights, to make the pipe, and is skipped when a tuntap server runs on
// this machine.
//
// The listener accepts, as the server does. Only a listener that accepts
// has an instance that a look can open. Without one, Windows answers the
// look with "all pipe instances are busy", which says too that a pipe is
// there, and nothing is opened (seen on the runner of GitHub). Between two
// instances of the listener it answers that too. So the test waits for a
// look that opened the pipe.
func TestPipeExistsSaysAFailedClose(t *testing.T) {
	if !isAdmin() {
		t.Skip("this test needs administrator rights")
	}
	if exists, err := pipeExists(); err != nil || exists {
		t.Skipf("a pipe of the server is there already (%v, %v): a tuntap server runs here", exists, err)
	}
	ln, err := Listen()
	if err != nil {
		t.Fatal(err)
	}
	accepting := make(chan struct{})
	go func() {
		defer close(accepting)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			conn.Close()
		}
	}()
	defer func() {
		ln.Close()
		<-accepting
	}()

	closeErr := errors.New("made up: the handle of the look did not close")
	oldClose := closeHandle
	closed := 0
	closeHandle = func(h windows.Handle) error {
		closed++
		// The handle is really closed: the test must not leak it.
		if err := oldClose(h); err != nil {
			t.Errorf("closing the handle for real gives %v", err)
		}
		return closeErr
	}
	t.Cleanup(func() { closeHandle = oldClose })

	var exists bool
	var looked error
	until(t, "a look that opened the pipe", func() bool {
		exists, looked = pipeExists()
		return looked != nil
	})
	if !exists || !errors.Is(looked, closeErr) ||
		!strings.Contains(looked.Error(), "closing the handle") {
		t.Errorf("pipeExists gives %v, %v; want true, and the error of the close with what was done", exists, looked)
	}

	// What a second server hears. Windows is not asked to make the pipe
	// here: that answer is given. The look at the pipe is the real one.
	oldMake := makePipe
	makePipe = func(*windows.SECURITY_DESCRIPTOR) (net.Listener, error) {
		return nil, windows.ERROR_ACCESS_DENIED
	}
	t.Cleanup(func() { makePipe = oldMake })
	var heard error
	until(t, "a second server whose look opened the pipe", func() bool {
		_, heard = Listen()
		return errors.Is(heard, closeErr)
	})
	if !errors.Is(heard, ErrRunning) || !errors.Is(heard, closeErr) {
		t.Errorf("the second Listen gives %v; want that another server runs, with the error of the close in it", heard)
	}
	if closed < 2 {
		t.Errorf("the close was asked %d time(s); want it at least twice: once in pipeExists, once in the second Listen", closed)
	}
}

// until calls test so often, ten milliseconds apart, until it says true,
// at most for five seconds. Then the test fails, and says what.
func until(t *testing.T, what string, test func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !test() {
		if time.Now().After(deadline) {
			t.Fatalf("%s did not happen in five seconds", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// nowhereListener stands for the pipe of the server: nothing listens
// anywhere.
type nowhereListener struct{}

func (nowhereListener) Accept() (net.Conn, error) { return nil, io.EOF }
func (nowhereListener) Close() error              { return nil }
func (nowhereListener) Addr() net.Addr            { return nowhereAddr{} }

type nowhereAddr struct{}

func (nowhereAddr) Network() string { return "nowhere" }
func (nowhereAddr) String() string  { return "nowhere" }

// TestListenSaysWhatIsThere gives listen the answers of Windows one by
// one, through stand-ins, and looks at what it concludes from them. This
// needs no rights.
func TestListenSaysWhatIsThere(t *testing.T) {
	denied := windows.ERROR_ACCESS_DENIED
	closeErr := errors.New("made up: the handle of the look did not close")
	lookErr := errors.New("made up: the look at the pipe failed")
	outOfMemory := windows.ERROR_NOT_ENOUGH_MEMORY
	tests := []struct {
		name string
		// What making the pipe gave, call by call. The last answer
		// comes again when there are more calls.
		made []error
		// What the look at the pipe said.
		exists  bool
		lookErr error
		// The error the result must be. nil: the pipe was made.
		want error
		// What the result must have in it.
		causes []error
		// How often the pipe was made, and looked for.
		makes, looks int
	}{
		{name: "made", made: []error{nil}, makes: 1},
		{name: "already exists", made: []error{windows.ERROR_ALREADY_EXISTS},
			want: ErrRunning, causes: []error{windows.ERROR_ALREADY_EXISTS}, makes: 1},
		{name: "file exists", made: []error{windows.ERROR_FILE_EXISTS},
			want: ErrRunning, causes: []error{windows.ERROR_FILE_EXISTS}, makes: 1},
		{name: "every instance is busy", made: []error{windows.ERROR_PIPE_BUSY},
			want: ErrRunning, causes: []error{windows.ERROR_PIPE_BUSY}, makes: 1},
		{name: "denied, and the pipe is there", made: []error{denied}, exists: true,
			want: ErrRunning, causes: []error{denied}, makes: 1, looks: 1},
		{name: "denied, the pipe is there, and the handle of the look did not close",
			made: []error{denied}, exists: true, lookErr: closeErr,
			want: ErrRunning, causes: []error{denied, closeErr}, makes: 1, looks: 1},
		{name: "denied, no pipe, and made the second time",
			made: []error{denied, nil}, makes: 2, looks: 1},
		{name: "denied, and no pipe, twice", made: []error{denied, denied},
			want: ErrDenied, causes: []error{denied}, makes: 2, looks: 2},
		{name: "denied, and the look at the pipe failed",
			made: []error{denied}, lookErr: lookErr,
			want: ErrDenied, causes: []error{denied, lookErr}, makes: 1, looks: 1},
		{name: "another error", made: []error{outOfMemory},
			want: outOfMemory, causes: []error{outOfMemory}, makes: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var makes, looks int
			oldMake, oldProbe := makePipe, probePipe
			makePipe = func(*windows.SECURITY_DESCRIPTOR) (net.Listener, error) {
				answer := test.made[min(makes, len(test.made)-1)]
				makes++
				if answer != nil {
					return nil, answer
				}
				return nowhereListener{}, nil
			}
			probePipe = func() (bool, error) {
				looks++
				return test.exists, test.lookErr
			}
			t.Cleanup(func() { makePipe, probePipe = oldMake, oldProbe })

			ln, err := Listen()
			if test.want == nil {
				if err != nil {
					t.Fatalf("making the pipe gives %v; want the listener", err)
				}
				ln.Close()
			} else {
				if ln != nil {
					ln.Close()
				}
				if !errors.Is(err, test.want) {
					t.Fatalf("Listen gives %v, want %v", err, test.want)
				}
				for _, cause := range test.causes {
					if !errors.Is(err, cause) {
						t.Errorf("Listen gives %v; it must have in it: %v", err, cause)
					}
				}
				// The other answer must not be in it.
				notWanted := ErrDenied
				if errors.Is(test.want, ErrDenied) {
					notWanted = ErrRunning
				}
				if errors.Is(err, notWanted) {
					t.Errorf("Listen gives %v, which says it is %v", err, notWanted)
				}
			}
			if makes != test.makes || looks != test.looks {
				t.Errorf("the pipe was made %d time(s) and looked for %d time(s); want %d and %d",
					makes, looks, test.makes, test.looks)
			}
		})
	}
}
