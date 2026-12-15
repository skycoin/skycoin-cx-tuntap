package svc

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// Use 2 of CX (docs/design/CX-and-the-tunnel.md, section 3): a CX program
// opens sockets with the library net of cx, as a process of the machine.
// The programs are echo-server.cx and echo-client.cx of testdata, and the
// process is one of the manager: on Windows it has the account of CX
// (S4-01), which is what a program has under the service.

// freePort is a TCP port of this machine that nothing listens on now.
func freePort(t testing.TB) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	return strconv.Itoa(port)
}

// printed waits until the instance printed the line, and says what it
// printed when the line does not come.
func (ct *cxTest) printed(name, line string) {
	ct.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !slices.Contains(ct.logs(name), line) {
		if time.Now().After(deadline) {
			ct.t.Fatalf("%s did not print %q. It printed %q", name, line, ct.logs(name))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// withNet gives the instance the library net and the address to use.
func withNet(port string) func(*state.CXInstance) {
	return func(i *state.CXInstance) {
		i.Enable = []string{"net"}
		i.Args = []string{"127.0.0.1", port}
	}
}

func TestTwoCXProgramsTalkOverTheNetwork(t *testing.T) {
	ct := newRealCX(t)
	port := freePort(t)

	server := ct.start(instance("echo-server", "echo-server.cx", withNet(port)))
	ct.logHas("echo-server", "listening on 127.0.0.1 port "+port)

	client := ct.start(instance("echo-client", "echo-client.cx", withNet(port)))
	st := ct.isExited("echo-client")
	if st.Exit.Code != 0 {
		t.Fatalf("the client ended %s, want with the code 0: what it sent came "+
			"back. Its log is %q, and that of the server %q", st.Exit,
			ct.logs("echo-client"), ct.logs("echo-server"))
	}
	want := []string{"connected to 127.0.0.1 port " + port,
		"got back: hello through the tunnel"}
	if log := ct.logs("echo-client"); !slices.Equal(log, want) {
		t.Errorf("the client printed %q, want %q", log, want)
	}
	for _, line := range []string{"a connection came in", "sent back 24 bytes",
		"a connection was closed"} {
		ct.printed("echo-server", line)
	}

	if st := ct.stop("echo-server"); st.State != cxmgr.StateStopped {
		t.Errorf("after the stop the server is %+v", st)
	}
	noProcessLeft(t, server.PID, client.PID)
}

// TestACXProgramOpensNoSocketWithoutTheLibrary: the network is what an
// administrator gives an instance, with "net" in enable. Without it cx
// refuses the program before it runs.
func TestACXProgramOpensNoSocketWithoutTheLibrary(t *testing.T) {
	ct := newRealCX(t)
	port := freePort(t)
	pid := ct.start(instance("no-net", "echo-server.cx", func(i *state.CXInstance) {
		i.Args = []string{"127.0.0.1", port}
	})).PID
	st := ct.isExited("no-net")
	if st.Exit.Code != 12 {
		t.Errorf("the process ended %s, want with the code 12 of a library that "+
			"is not enabled", st.Exit)
	}
	if log := ct.logs("no-net"); !slices.ContainsFunc(log, func(line string) bool {
		return strings.Contains(line, "library net is not enabled")
	}) {
		t.Errorf("the log is %q, want that the library net is not enabled", log)
	}
	// Nothing listens: the program never ran.
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", port))
	if err == nil {
		t.Errorf("something listens on the port %s", port)
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	}
	noProcessLeft(t, pid)
}

// TestTheExamplesAreThePrograms: the example programs of CX in examples/cx,
// which the build puts next to the program, are the ones these tests run:
// what an administrator is given to try is what was tried. The folder is
// in the repository; where the tests run without it, there is nothing to
// compare.
func TestTheExamplesAreThePrograms(t *testing.T) {
	examples := filepath.Join("..", "..", "examples", "cx")
	entries, err := os.ReadDir(examples)
	if errors.Is(err, os.ErrNotExist) {
		t.Skip("the repository is not here: no folder examples/cx")
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		t.Fatal("examples/cx is empty")
	}
	for _, entry := range entries {
		example, err := os.ReadFile(filepath.Join(examples, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		tested, err := os.ReadFile(filepath.Join("testdata", entry.Name()))
		if err != nil {
			t.Errorf("%s is an example and no program of the tests: %v", entry.Name(), err)
			continue
		}
		if !bytes.Equal(example, tested) {
			t.Errorf("%s in examples/cx is not the program of testdata", entry.Name())
		}
	}
}
