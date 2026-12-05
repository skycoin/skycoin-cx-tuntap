//go:build windows

package ipc

import (
	"context"
	"errors"
	"io"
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
