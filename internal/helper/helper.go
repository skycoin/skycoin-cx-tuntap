//go:build linux && !android

// Package helper gives the window of tuntap on Linux its way to the service
// (docs/design/M9-linux.md, section 4). The window runs as the user, and only
// root may open the socket of the service. So the window starts a second process
// of tuntap as root, by pkexec: the desktop asks for the password. That process
// does two things, and nothing else: it opens the socket of the service and hands
// the open connection to the window, and it starts the service.
//
// The two speak over a pair of sockets that the window made and that no other
// process has: the helper gets its end as its standard input. Nothing listens
// anywhere. The helper ends when the window does.
package helper

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
)

// Command is the argument that makes tuntap the helper.
const Command = "window-helper"

// What the window asks: one byte.
const (
	askConnection = 'c'
	askStart      = 's'
)

// What the helper answers: one byte, and after an error its text.
const (
	saysYes        = 'y'
	saysNotRunning = 'n'
	saysError      = 'e'
)

// maxText is the longest text of an error that is sent.
const maxText = 4096

// pkexec starts a program as root, after the desktop asked for the password.
var pkexec = "/usr/bin/pkexec"

// The errors of the start.
var (
	// ErrRefused: the user did not give the password, or may not.
	ErrRefused = errors.New("the password was not given")
	// ErrNoPkexec: the machine has no pkexec.
	ErrNoPkexec = errors.New("the program pkexec is not on this machine, and the window needs it to " +
		"ask for the rights of root: install the package pkexec (polkit)")
)

// Serve is the helper: it answers the window at the other end of conn until the
// window is gone. dial opens the socket of the service, and start starts it.
func Serve(conn *net.UnixConn, dial func(context.Context) (net.Conn, error), start func() error) error {
	if _, err := conn.Write([]byte{saysYes}); err != nil { // the rights are there
		return err
	}
	ask := make([]byte, 1)
	for {
		if n, err := conn.Read(ask); err != nil || n == 0 {
			return nil // the window is gone
		}
		var err error
		switch ask[0] {
		case askConnection:
			err = giveConnection(conn, dial)
			if err == nil {
				continue
			}
		case askStart:
			err = start()
		default:
			return fmt.Errorf("the window asked for %q, which there is not", ask)
		}
		answer := []byte{saysYes}
		switch {
		case errors.Is(err, ipc.ErrNotRunning):
			answer[0] = saysNotRunning
		case err != nil:
			text := err.Error()
			answer = append([]byte{saysError}, text[:min(len(text), maxText)]...)
		}
		if _, err := conn.Write(answer); err != nil {
			return nil
		}
	}
}

// giveConnection opens the socket of the service and hands it over.
func giveConnection(to *net.UnixConn, dial func(context.Context) (net.Conn, error)) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	service, err := dial(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = service.Close() }() // the window has its own
	unixConn, ok := service.(*net.UnixConn)
	if !ok {
		return fmt.Errorf("the connection to the service is a %T", service)
	}
	file, err := unixConn.File()
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()
	_, _, err = to.WriteMsgUnix([]byte{saysYes}, unix.UnixRights(int(file.Fd())), nil)
	return err
}

// Stdin is the socket that the helper got as its standard input.
func Stdin() (*net.UnixConn, error) {
	conn, err := net.FileConn(os.Stdin)
	if err != nil {
		return nil, errors.New("this command is for the window of tuntap alone")
	}
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return nil, errors.Join(errors.New("this command is for the window of tuntap alone"), conn.Close())
	}
	return unixConn, nil
}

// Helper is the window's end.
type Helper struct {
	conn *net.UnixConn
	// turn has one place: one question is asked at a time.
	turn chan struct{}
	gone chan struct{} // closed when the process ended
}

// Start starts program with args as root, and waits until it answers: until the
// user gave the password. When ctx ends first, the box of the desktop is gone, and
// the process with it, when Start returns.
func Start(ctx context.Context, program string, args ...string) (*Helper, error) {
	if _, err := os.Stat(pkexec); err != nil {
		return nil, ErrNoPkexec
	}
	// The socket is the way to root. No other program of the user is to take it out
	// of this process, or to look in: on some systems every one could
	// (kernel.yama.ptrace_scope is 0). It is not done earlier: the services of the
	// desktop answer no process that is closed to them, and they know this one now.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return nil, fmt.Errorf("closing the window to other programs: %w", err)
	}
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("making the sockets of the helper: %w", err)
	}
	ours, theirs := os.NewFile(uintptr(pair[0]), "helper"), os.NewFile(uintptr(pair[1]), "window")
	conn, err := net.FileConn(ours)
	if err = errors.Join(err, ours.Close()); err != nil {
		return nil, errors.Join(err, theirs.Close())
	}
	var said bytes.Buffer
	cmd := exec.Command(pkexec, append([]string{"--disable-internal-agent", program}, args...)...)
	cmd.Stdin, cmd.Stderr = theirs, &said
	err = cmd.Start()
	if err = errors.Join(err, theirs.Close()); err != nil {
		return nil, errors.Join(err, conn.Close())
	}
	h := &Helper{conn: conn.(*net.UnixConn), turn: make(chan struct{}, 1), gone: make(chan struct{})}
	var ended error
	go func() { // ends with the process, which ends with the window
		ended = cmd.Wait()
		close(h.gone)
	}()
	stop := context.AfterFunc(ctx, func() { _ = h.conn.SetReadDeadline(time.Now()) })
	defer stop()
	first := make([]byte, 1)
	if n, err := h.conn.Read(first); err != nil || n == 0 || first[0] != saysYes {
		_ = h.conn.Close()
		if ctx.Err() != nil {
			// The box goes with pkexec, which reads nothing while it is up, and so
			// does not see that the socket is closed. After the password pkexec is
			// root, and this user may not end it: then the helper starts, finds the
			// socket closed, and ends.
			_ = cmd.Process.Kill()
			<-h.gone
			return nil, ctx.Err()
		}
		<-h.gone
		// 126: the dialog was dismissed. 127: not allowed, or nothing of the
		// desktop could ask; pkexec says which.
		var exit *exec.ExitError
		if errors.As(ended, &exit) && exit.ExitCode() == 126 {
			return nil, ErrRefused
		}
		return nil, fmt.Errorf("the helper of the window did not start: %v: %s", ended, strings.TrimSpace(said.String()))
	}
	return h, nil
}

// Alive says whether the helper is there.
func (h *Helper) Alive() bool {
	select {
	case <-h.gone:
		return false
	default:
		return true
	}
}

// Close lets the helper go: it ends.
func (h *Helper) Close() error { return h.conn.Close() }

// ask asks one thing, and gives the connection that came with the answer: nil
// when none did.
func (h *Helper) ask(ctx context.Context, what byte, wait time.Duration) (net.Conn, error) {
	select {
	case h.turn <- struct{}{}:
		defer func() { <-h.turn }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := h.conn.SetDeadline(time.Now().Add(wait)); err != nil {
		return nil, err
	}
	if _, err := h.conn.Write([]byte{what}); err != nil {
		return nil, fmt.Errorf("the helper of the window is gone: %w", err)
	}
	text, rights := make([]byte, 1+maxText), make([]byte, unix.CmsgSpace(4))
	n, rn, _, _, err := h.conn.ReadMsgUnix(text, rights)
	if err != nil || n == 0 {
		// What comes later would be taken for the answer to another question.
		return nil, errors.Join(fmt.Errorf("the helper of the window does not answer: %w", err), h.conn.Close())
	}
	switch text[0] {
	case saysYes:
		return connectionIn(rights[:rn])
	case saysNotRunning:
		return nil, ipc.ErrNotRunning
	}
	return nil, errors.New(string(text[1:n]))
}

// connectionIn is the connection that came with a message.
func connectionIn(rights []byte) (net.Conn, error) {
	if len(rights) == 0 {
		return nil, nil
	}
	messages, err := unix.ParseSocketControlMessage(rights)
	if err != nil || len(messages) != 1 {
		return nil, fmt.Errorf("the helper of the window sent what is no connection: %v", err)
	}
	fds, err := unix.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 1 {
		return nil, fmt.Errorf("the helper of the window sent what is no connection: %v", err)
	}
	unix.CloseOnExec(fds[0])
	file := os.NewFile(uintptr(fds[0]), "service")
	conn, err := net.FileConn(file)
	return conn, errors.Join(err, file.Close())
}

// Dial is a connection to the service.
func (h *Helper) Dial(ctx context.Context) (net.Conn, error) {
	conn, err := h.ask(ctx, askConnection, 10*time.Second)
	if err == nil && conn == nil {
		err = errors.New("the helper of the window sent no connection")
	}
	return conn, err
}

// StartService starts the service, and returns when it runs.
func (h *Helper) StartService(ctx context.Context) error {
	_, err := h.ask(ctx, askStart, 3*time.Minute)
	return err
}
