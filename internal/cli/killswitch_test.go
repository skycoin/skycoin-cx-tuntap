package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
)

// The command "kill-switch" (M6).

// switchServer is the server for "kill-switch": it answers the status,
// and writes down what turning the switch was asked.
type switchServer struct {
	status api.Status
	asked  []string // the method, the path and the body of what was not "status"
	fail   error
}

func (s *switchServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == api.KillSwitchPath {
		body, _ := io.ReadAll(r.Body)
		s.asked = append(s.asked, r.Method+" "+r.URL.Path+" "+string(body))
		if s.fail != nil {
			http.Error(w, `{"error":"`+s.fail.Error()+`"}`, http.StatusInternalServerError)
			return
		}
		var sw api.Switch
		_ = json.Unmarshal(body, &sw)
		s.status.KillSwitch = sw.On
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(s.status)
}

// withServer makes the commands talk to server.
func withServer(t *testing.T, server http.Handler) {
	t.Helper()
	ts := httptest.NewServer(server)
	oldDial, oldTimeout := dial, timeout
	dial = func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", strings.TrimPrefix(ts.URL, "http://"))
	}
	timeout = 10 * time.Second
	t.Cleanup(func() {
		dial, timeout = oldDial, oldTimeout
		ts.Close()
	})
}

// withoutServer makes the commands find no service.
func withoutServer(t *testing.T, err error) {
	t.Helper()
	oldDial := dial
	dial = func(context.Context) (net.Conn, error) { return nil, err }
	t.Cleanup(func() { dial = oldDial })
}

func TestKillSwitchSaysWhetherItIsOn(t *testing.T) {
	for _, c := range []struct {
		name       string
		on, tunnel bool
		want       string
	}{
		{"off", false, false, killIsOff},
		{"on", true, true, killIsOn},
		{"on outside a full tunnel", true, false, killIsIdle},
	} {
		withServer(t, &switchServer{status: api.Status{KillSwitch: c.on, FullTunnel: c.tunnel}})
		out, errOut, code := runCLI(t, "kill-switch")
		if code != 0 || errOut != "" || out != c.want+"\n" {
			t.Errorf("%s: the code is %d, stdout %q, stderr %q; want 0, %q and nothing",
				c.name, code, out, errOut, c.want)
		}
	}
}

func TestKillSwitchTurnsOnAndOff(t *testing.T) {
	for _, c := range []struct {
		word string
		want string
	}{
		{"on", killIsOn}, {"off", killIsOff},
	} {
		s := &switchServer{}
		withServer(t, s)
		out, errOut, code := runCLI(t, "kill-switch", c.word)
		if code != 0 || errOut != "" || out != c.want+"\n" {
			t.Errorf("kill-switch %s: the code is %d, stdout %q, stderr %q; want 0, %q and nothing",
				c.word, code, out, errOut, c.want)
		}
		on := "false"
		if c.word == "on" {
			on = "true"
		}
		if len(s.asked) != 1 || s.asked[0] != "PUT /v1/kill-switch {\"on\":"+on+"}" {
			t.Errorf("kill-switch %s: the server was asked %q", c.word, s.asked)
		}
	}
}

// TestKillSwitchOffWorksWithoutTheService: the rules that stay would keep
// the machine without a network.
func TestKillSwitchOffWorksWithoutTheService(t *testing.T) {
	calls := 0
	old := turnOffWithoutService
	turnOffWithoutService = func() error { calls++; return nil }
	t.Cleanup(func() { turnOffWithoutService = old })
	withoutServer(t, ipc.ErrNotRunning)
	out, errOut, code := runCLI(t, "kill-switch", "off")
	if code != 0 || errOut != "" || out != killFreed+"\n" || calls != 1 {
		t.Errorf("the code is %d, stdout %q, stderr %q, turned off without the service %d times; "+
			"want 0, %q, nothing, once", code, out, errOut, calls, killFreed)
	}
	// Turning it on needs the service.
	out, errOut, code = runCLI(t, "kill-switch", "on")
	if code != 1 || !strings.Contains(errOut, "not running") || calls != 1 || out != "" {
		t.Errorf("kill-switch on without the service: the code is %d, stdout %q, stderr %q; want 1, nothing, the reason",
			code, out, errOut)
	}
}

func TestKillSwitchSaysWhatWentWrong(t *testing.T) {
	withServer(t, &switchServer{fail: errors.New("the firewall said no")})
	_, errOut, code := runCLI(t, "kill-switch", "on")
	if code != 1 || !strings.Contains(errOut, "the firewall said no") {
		t.Errorf("the code is %d and stderr %q; want 1 and the reason", code, errOut)
	}
	turned := errors.New("the rules could not be taken off")
	old := turnOffWithoutService
	turnOffWithoutService = func() error { return turned }
	t.Cleanup(func() { turnOffWithoutService = old })
	withoutServer(t, ipc.ErrNotRunning)
	if _, errOut, code := runCLI(t, "kill-switch", "off"); code != 1 ||
		!strings.Contains(errOut, turned.Error()) {
		t.Errorf("the code is %d and stderr %q; want 1 and the reason", code, errOut)
	}
}

func TestKillSwitchTakesOnOrOff(t *testing.T) {
	for _, args := range [][]string{{"kill-switch", "maybe"}, {"kill-switch", "on", "off"}} {
		_, errOut, code := runCLI(t, args...)
		if code != 2 || !strings.Contains(errOut, `kill-switch takes "on" or "off"`) ||
			!strings.Contains(errOut, "Usage: tuntap <command>") {
			t.Errorf("%q gave the code %d and stderr %q; want 2, the reason and the usage",
				strings.Join(args, " "), code, errOut)
		}
	}
}

// TestStatusSaysFullTunnel: only when something of it is set.
func TestStatusSaysFullTunnel(t *testing.T) {
	full := upStatus
	full.FullTunnel, full.KillSwitch, full.Lock = true, true, true
	full.DNS = []string{"1.1.1.1", "8.8.8.8"}
	withServer(t, &switchServer{status: full})
	out, _, code := runCLI(t, "status")
	if code != 0 {
		t.Fatalf("the code is %d", code)
	}
	for _, want := range []string{"Full tunnel: on\n", "Kill switch: on\n", "Lock:        on\n",
		"DNS:         1.1.1.1, 8.8.8.8\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("the status does not say %q:\n%s", want, out)
		}
	}
	broken := full
	broken.Lock, broken.LockError = false, "the network lock is not on: no"
	withServer(t, &switchServer{status: broken})
	if out, _, _ := runCLI(t, "status"); !strings.Contains(out, "Lock:        off, but: the network lock is not on: no\n") {
		t.Errorf("the status does not say what went wrong with the lock:\n%s", out)
	}
	// Outside full-tunnel mode nothing of it is said.
	startCLI(t, &fakeServer{status: upStatus})
	if out, _, _ := runCLI(t, "status"); strings.Contains(out, "Kill switch") || strings.Contains(out, "DNS:") {
		t.Errorf("the status speaks of full-tunnel mode where none is:\n%s", out)
	}
}
