package svc

import (
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// Use 4 of CX (docs/design/CX-and-the-tunnel.md, section 5): a CX program
// asks the server with a line of its output, and reads the answer on its
// input. The program is control.cx of testdata, under the real cx; what
// answers is of the test, as the engine is for the server.

// asking gives the instance a control, and the command that control.cx
// asks.
func asking(control []string, command ...string) func(*state.CXInstance) {
	return func(i *state.CXInstance) { i.Control, i.Args = control, command }
}

func TestACXProgramAsksWithALineOfItsOutputAndReadsTheAnswer(t *testing.T) {
	ct := newRealCX(t)
	var (
		mu    sync.Mutex
		asked []cxmgr.Command
	)
	ct.controlMu.Lock()
	ct.control = func(c cxmgr.Command) string {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, c)
		if c.Text == "deny list" {
			return "ok 1 10.10.0.9/32"
		}
		return `refused the instance may not ask "up": its control has not the word tunnel`
	}
	ct.controlMu.Unlock()

	// What was asked for comes back, and the program ends well.
	pid := ct.start(instance("reader", "control.cx",
		asking([]string{cxmgr.ControlStatus}, "deny", "list"))).PID
	if st := ct.isExited("reader"); st.Exit.Code != 0 {
		t.Errorf("the program ended %s, want with the code 0. Its log is %q", st.Exit, ct.logs("reader"))
	}
	want := []string{"@tuntap deny list", "answer: ok 1 10.10.0.9/32"}
	if log := ct.logs("reader"); !slices.Equal(log, want) {
		t.Errorf("the program printed %q, want %q", log, want)
	}

	// What is refused is read as that, and the program ends with 1.
	pid2 := ct.start(instance("pusher", "control.cx",
		asking([]string{cxmgr.ControlStatus}, "up"))).PID
	if st := ct.isExited("pusher"); st.Exit.Code != 1 {
		t.Errorf("the program ended %s, want with the code 1. Its log is %q", st.Exit, ct.logs("pusher"))
	}
	ct.printed("pusher", `answer: refused the instance may not ask "up": its control has not the word tunnel`)

	mu.Lock()
	got := slices.Clone(asked)
	mu.Unlock()
	if len(got) != 2 || got[0].Instance != "reader" || got[0].Text != "deny list" ||
		!slices.Equal(got[0].May, []string{cxmgr.ControlStatus}) ||
		got[1].Instance != "pusher" || got[1].Text != "up" {
		t.Errorf("what was asked came as %+v", got)
	}

	// An instance without a control asks nothing: its line is output and
	// no more, no answer comes, and it waits until it is stopped.
	pid3 := ct.start(instance("plain", "control.cx", asking(nil, "down"))).PID
	ct.printed("plain", "@tuntap down")
	if st := ct.stop("plain"); st.State != cxmgr.StateStopped {
		t.Errorf("after the stop the instance is %+v", st)
	}
	if log := ct.logs("plain"); len(log) == 0 || log[0] != "@tuntap down" ||
		slices.ContainsFunc(log, func(line string) bool { return strings.HasPrefix(line, "answer: ") }) {
		t.Errorf("the instance without a control printed %q, want no answer", log)
	}
	mu.Lock()
	if len(asked) != 2 {
		t.Errorf("the instance without a control asked: %+v", asked[2:])
	}
	mu.Unlock()
	noProcessLeft(t, pid, pid2, pid3)
}
