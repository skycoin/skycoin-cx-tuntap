package svc

import (
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/cxmgr"
	"github.com/skycoin/tuntap/internal/state"
)

// Use 3 of CX (docs/design/CX-and-the-tunnel.md, section 4): a CX program
// is told the events of the tunnel as lines on its standard input. The
// program is events.cx of testdata, which reads them with
// os.InputLineRead of cx, and the process is one of the manager: on
// Windows it has the account of CX (S4-01).

// cxKinds are the three kinds of events.
var cxKinds = []string{cxmgr.EventTunnel, cxmgr.EventPeers, cxmgr.EventConns}

// withEvents names the events that the instance is told of.
func withEvents(kinds ...string) func(*state.CXInstance) {
	return func(i *state.CXInstance) { i.Events = kinds }
}

// TestACXProgramReadsTheEventsItIsTold: the real cx gives a program each
// line as it comes, and the end of the input, which is the stop.
func TestACXProgramReadsTheEventsItIsTold(t *testing.T) {
	ct := newRealCX(t)
	pid := ct.start(instance("watch", "events.cx", withEvents(cxKinds...))).PID
	ct.printed("watch", "waiting for events")

	ct.m.Events(cxKinds, []cxmgr.Event{
		{Kind: cxmgr.EventTunnel, Line: "event tunnel up"},
		{Kind: cxmgr.EventPeers, Line: "event peer online 10.10.0.2"},
	}, nil)
	ct.printed("watch", "1: event tunnel up")
	ct.printed("watch", "2: event peer online 10.10.0.2")

	conn := "event conn open allow in tcp 10.10.0.2 51691 10.10.0.1 7007"
	ct.m.Events(cxKinds, nil, []cxmgr.Event{{Kind: cxmgr.EventConns, Line: conn}})
	ct.printed("watch", "3: "+conn)

	// The stop closes the input. The program reads that, and ends by
	// itself: it is not killed.
	if st := ct.stop("watch"); st.State != cxmgr.StateStopped || st.Error != nil {
		t.Errorf("after the stop the instance is %+v", st)
	}
	ct.printed("watch", "the input ended after 3 lines")
	noProcessLeft(t, pid)
}

// TestACXProgramThatReadsNoEventIsStoppedAsEveryOther: a program that
// never reads its input fills the pipe, and the goroutine that writes to
// it waits in its write. The server waits for neither: the events are
// dropped, and the stop takes what a stop takes.
func TestACXProgramThatReadsNoEventIsStoppedAsEveryOther(t *testing.T) {
	ct := newRealCX(t, cxmgr.StopTimeout, cxTestRestartMin, cxTestRestartMax, time.Hour)
	pid := ct.start(instance("spinner", "spin.cx", withEvents(cxmgr.EventTunnel))).PID
	ct.logHas("spinner", "spinning")

	line := cxmgr.Event{Kind: cxmgr.EventTunnel,
		Line: "event tunnel up, and some more words to fill the pipe with"}
	before := time.Now()
	ct.m.Events(cxKinds, []cxmgr.Event{line}, nil)
	for n := 0; n < 100000; n++ {
		ct.m.Events(cxKinds, nil, []cxmgr.Event{line})
	}
	if took := time.Since(before); took > 5*time.Second {
		t.Errorf("telling a program that does not read took %v", took)
	}

	before = time.Now()
	st := ct.stop("spinner")
	if took := time.Since(before); st.State != cxmgr.StateStopped || st.PID != 0 ||
		st.Error != nil || took >= cxmgr.StopTimeout+3*time.Second {
		t.Errorf("after %v the instance is %+v; want stopped within the %v of the "+
			"server and a moment", took, st, cxmgr.StopTimeout)
	}
	noProcessLeft(t, pid)
}
