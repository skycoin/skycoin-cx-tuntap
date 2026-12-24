package pagedata

import (
	"errors"
	"fmt"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
)

func TestMillisIsZeroWhenThereIsNoTime(t *testing.T) {
	for _, none := range []string{"", "yesterday", "2026-13-40T99:00:00Z"} {
		if millis(none) != 0 {
			t.Errorf("millis(%q) is %d, want 0", none, millis(none))
		}
	}
	if got := millis("2026-01-02T03:04:05.5Z"); got != 1767323045500 {
		t.Errorf("millis of a time is %d", got)
	}
}

func TestDecodeTakesOneObjectWithTheFieldsItKnows(t *testing.T) {
	var w Watch
	if err := Decode(`{"conns": true, "logs": ["decide"]}`, &w); err != nil || !w.Conns {
		t.Errorf("a watch gave %+v and %v", w, err)
	}
	for _, args := range []string{"", "null", "[]", `{"other": 1}`, `{} {}`, `{"conns": 1}`} {
		if err := Decode(args, &w); !errors.Is(err, ErrArgs) {
			t.Errorf("Decode(%q) gave %v, want ErrArgs", args, err)
		}
	}
}

// TestFailureOfTheServiceIsInCodesOfTheWindow: 503 when it does not
// run, 403 when this program may not ask, and 500 for the rest, with
// what went wrong.
func TestFailureOfTheServiceIsInCodesOfTheWindow(t *testing.T) {
	for _, test := range []struct {
		err  error
		code int
		text string
	}{
		{ipc.ErrNotRunning, 503, "The tuntap service is not running."},
		{ipc.ErrDenied, 403, "The service answers only programs that run as administrator."},
		{errors.New("i/o timeout"), 500,
			"The service did not answer: GET /v1/status: i/o timeout"},
	} {
		f := failureOf(fmt.Errorf("GET /v1/status: %w", test.err))
		if f == nil || f.Code != test.code || f.Text != test.text {
			t.Errorf("%v gave %+v, want %d %q", test.err, f, test.code, test.text)
		}
	}
}

// TestWhatIsEmptyIsAnEmptyList: the page reads the length of every list,
// so the world gives lists, also where the service sent none.
func TestWhatIsEmptyIsAnEmptyList(t *testing.T) {
	st := statusOf(api.Status{})
	if st.Routes == nil || st.Filter.Allow == nil || st.Filter.Deny == nil {
		t.Errorf("an empty status gives the lists %q, %q and %q",
			st.Routes, st.Filter.Allow, st.Filter.Deny)
	}
	one := cxsOf([]api.CXStatus{{}})[0]
	if one.Args == nil || one.Enable == nil || len(one.Args) != 0 {
		t.Errorf("a program without arguments gives %q and %q", one.Args, one.Enable)
	}
	if connsOf(nil) == nil || len(connsOf([]api.Conn{{}})) != 1 {
		t.Errorf("the connection table is not a list when the service sends none")
	}
}

func TestTheWorldSaysFullTunnel(t *testing.T) {
	got := statusOf(api.Status{Capture: true, KillSwitch: true, Lock: true,
		DNS: []string{"1.1.1.1", "8.8.8.8"}})
	if !got.Capture || !got.KillSwitch || !got.Lock || got.LockError != "" ||
		len(got.DNS) != 2 || got.DNS[1] != "8.8.8.8" {
		t.Errorf("the world is %+v; want the capture, the kill switch, the lock and the servers", got)
	}
	got = statusOf(api.Status{LockError: "the network lock is not on: no"})
	if got.Capture || got.Lock || got.LockError != "the network lock is not on: no" ||
		got.DNS == nil || len(got.DNS) != 0 {
		t.Errorf("the world is %+v; want no capture, the error of the lock, and an empty list of servers", got)
	}
}
