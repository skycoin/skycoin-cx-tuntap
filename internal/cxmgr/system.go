package cxmgr

import (
	"errors"
	"io"
	"os"
	"strconv"
)

// Run is what a process of an instance is given: the program and its
// arguments, where it runs, where its input and output go, and its limits.
// It is what the manager knows, and the System says how the system takes
// it.
type Run struct {
	// Name is the name of the instance. The system may give the process
	// an account of its own by it.
	Name string
	// Program is the cx program, with its path.
	Program string
	// Args are the arguments of cx: its flags, the program, and the
	// arguments of the program.
	Args []string
	// Enable is the system libraries of cx that Args name: a system that
	// gives none refuses the start.
	Enable []string
	// Dir is the folder the process works in. It is there.
	Dir string
	// Stdin is what the process reads. It is a file, so that the system
	// can give it to the process as it is: nothing has to copy into it,
	// and Wait ends when the process ends. The manager holds the other
	// end of the pipe, and closes it to say that there is no more input.
	Stdin *os.File
	// Stdout and Stderr take what the process prints, as it prints it.
	Stdout, Stderr io.Writer
	// Memory is the most the process may use, in bytes.
	Memory uint64
}

// Exit is how a process ended.
type Exit struct {
	// Code is the code the process ended with. It is -1 when a signal
	// ended it, or when the system does not say.
	Code int
	// Signal is the signal that ended the process, as "terminated" or
	// "killed". "" when no signal did.
	Signal string
	// Err is what went wrong with the process itself, when something
	// did: for example that it could not be waited for.
	Err error
}

// failure says whether the process failed: with another code than 0, or by
// a signal, or with what went wrong with it.
func (e Exit) failure() bool {
	return e.Code != 0 || e.Signal != "" || e.Err != nil
}

// String is how the process ended, in words.
func (e Exit) String() string {
	switch {
	case e.Err != nil:
		return "with an error: " + e.Err.Error()
	case e.Signal != "":
		return "with the signal " + e.Signal
	default:
		return "with the code " + strconv.Itoa(e.Code)
	}
}

// Tree is a process of an instance and every process it started: they are
// started together and ended together.
type Tree interface {
	// PID is the process id of the process.
	PID() int
	// Ask says to the process that it should end by itself: with SIGTERM
	// where the system has it. On Windows there is no such signal, and
	// the end of its input is all a process is told there, so Ask does
	// nothing.
	Ask() error
	// Kill ends the process and every process it started.
	Kill() error
	// Wait ends when the process ended, and says how.
	Wait() Exit
	// Problem is what is not as it should be with the process: for
	// example that it is in no job object, so that its limits are not
	// set and what it started may outlive it. "" when all is as asked.
	Problem() string
}

// ErrPortCheckUnsupported says that the system cannot check which process owns
// a local port, so "process" and "port open" fail closed (M-Fixing, section 5.1).
var ErrPortCheckUnsupported = errors.New("checking port ownership is not supported on this system")

// PortOwner is an optional interface that a Tree may implement on systems that
// can verify whether a local loopback listener, UDP socket or established TCP
// peer belongs to the process tree (Windows job object; M-Fixing, section 5.1).
// Where a Tree does not implement PortOwner, the manager refuses the port.
type PortOwner interface {
	// OwnsListener reports whether 127.0.0.1:<port> for proto ("tcp" or "udp")
	// has at least one listener or socket, and every process bound to
	// 127.0.0.1:<port> belongs to this tree. Wildcard listeners (0.0.0.0) are
	// not accepted.
	OwnsListener(proto string, port uint16) (bool, error)
	// OwnsTCPPeer reports whether the established loopback TCP socket on the
	// peer side (local 127.0.0.1:<ownPort>, remote 127.0.0.1:<clientPort>) is
	// owned by a process of this tree.
	OwnsTCPPeer(ownPort, clientPort uint16) (bool, error)
}

// System starts the processes of the instances as the system needs it, and
// says how they are ended. The engine gives svc.CXProcesses. A test gives
// one that decides itself how a process ends.
type System interface {
	// Start starts the process of run. When it returns an error, there
	// is no process and nothing to look after. What went wrong after the
	// process is there is no error: Tree.Problem says it, for the process
	// must be looked after all the same.
	Start(run Run) (Tree, error)
}
