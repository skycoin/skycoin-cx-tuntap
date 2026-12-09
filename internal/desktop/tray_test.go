package desktop

import (
	"slices"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/sign"
)

// What the tray says of the tunnel: the title of its menu, the one thing
// to do from there, and the icon.

// trayWorld is a world as the service gives it when the tunnel is up: a
// client with its hub, heard a moment ago.
func trayWorld() world {
	return world{
		Status: statusOf(api.Status{
			Version: "1.2.3", State: api.StateUp, Address: "10.10.0.2",
			Role: "client", PublicKey: ownKey,
			Peers: []api.PeerStatus{{
				PublicKey: hubKey, Address: "10.10.0.1",
				LastHandshake: time.Now().UTC().Add(-20 * time.Second).
					Format(time.RFC3339),
			}},
		}),
		CX: []cx{{Name: "worker", State: api.CXStateRunning}, {Name: "ticker", State: "exited"}},
	}
}

// TestTheTraySaysWhatTheTunnelIs: for every state of the tunnel, the
// menu of the tray has the title, the one thing to do from there with
// the command that does it, and the icon has the state. A hub is not
// taken down from the tray, and nothing is asked of a service that is
// not there but to start it.
func TestTheTraySaysWhatTheTunnelIs(t *testing.T) {
	up := trayWorld()
	busy := trayWorld()
	busy.Status.Busy = true
	hub := trayWorld()
	hub.Status.Role = "hub"
	hub.Status.Peers = append(hub.Status.Peers, peer{
		PublicKey: ownKey, Address: "10.10.0.3",
		LastHandshake: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).UnixMilli()})
	lonely := trayWorld()
	lonely.Status.Peers = nil
	down := trayWorld()
	down.Status.State = api.StateDown
	failed := trayWorld()
	failed.Status.State, failed.Status.Error = api.StateDown, "wintun.dll was not found"
	badconfig := failed
	badconfig.Status.Role, badconfig.Badconfig = "", true

	for _, test := range []struct {
		what             string
		w                world
		title, sub, main string
		arg              []string
		icon             sign.State
	}{
		{"the service does not run", world{Fail: &failure{Code: 503}},
			"The service is not running", "", "Start the service", nil, sign.Off},
		{"the service says no", world{Fail: &failure{Code: 403, Text: "only an administrator"}},
			"tuntap needs administrator rights", "only an administrator", "", nil, sign.Off},
		{"the service fails", world{Fail: &failure{Code: 500, Text: "the pipe is closed"}},
			"The service did not answer", "the pipe is closed", "", nil, sign.Off},
		{"nothing was read", world{}, "tuntap", "", "", nil, sign.Off},
		{"busy", busy, "tuntap is busy", "bringing the adapter up or taking it down", "", nil, sign.Busy},
		{"config.json has an error", badconfig, "config.json has an error", "", "", nil, sign.Failed},
		{"the adapter could not come up", failed, "The adapter could not come up", "",
			"Try again", []string{"up"}, sign.Failed},
		{"a client is up", up, "tuntap is up", "10.10.0.2, hub 10.10.0.1", "Take down",
			[]string{"down"}, sign.Up},
		{"a hub is up", hub, "tuntap is up", "10.10.0.2, 1 of 2 clients heard", "", nil, sign.Up},
		{"up without a peer", lonely, "tuntap is up", "10.10.0.2", "Take down",
			[]string{"down"}, sign.Up},
		{"down", down, "tuntap is down", "10.10.0.2", "Bring up", []string{"up"}, sign.Down},
	} {
		title, sub, main, arg := trayTexts(&test.w)
		if title != test.title || sub != test.sub || main != test.main ||
			!slices.Equal(arg, test.arg) {
			t.Errorf("%s: the tray says %q, %q, %q, %q; want %q, %q, %q, %q", test.what,
				title, sub, main, arg, test.title, test.sub, test.main, test.arg)
		}
		if trayOf(test.w) != test.icon {
			t.Errorf("%s: the icon is %v, want %v", test.what, trayOf(test.w), test.icon)
		}
	}
}

// TestHeardCountsThePeersOfTheLastThreeMinutes.
func TestHeardCountsThePeersOfTheLastThreeMinutes(t *testing.T) {
	w := trayWorld()
	w.Status.Peers = []peer{
		{PublicKey: "a", LastHandshake: time.Now().Add(-3*time.Minute + 5*time.Second).UnixMilli()},
		{PublicKey: "b", LastHandshake: time.Now().Add(-3*time.Minute - time.Second).UnixMilli()},
		{PublicKey: "c"}, // never heard
		{PublicKey: "d", LastHandshake: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC).UnixMilli()},
	}
	if got := heard(&w); got != 1 {
		t.Errorf("heard says %d, want 1", got)
	}
}

// TestTheTooltipNamesTheStateOfTheTunnel.
func TestTheTooltipNamesTheStateOfTheTunnel(t *testing.T) {
	for state, want := range map[sign.State]string{
		sign.Up: "up", sign.Down: "down", sign.Busy: "busy",
		sign.Failed: "could not come up", sign.Off: "service not running",
	} {
		if got := trayTitle(state, nil); got != want {
			t.Errorf("the tooltip of %v is %q, want %q", state, got, want)
		}
	}
}

// TestTheMenuOfTheTrayIsMadeAgainWhenAProgramChanges: what the menu
// shows of the programs is part of what says whether it must be made
// again.
func TestTheMenuOfTheTrayIsMadeAgainWhenAProgramChanges(t *testing.T) {
	w := trayWorld()
	if got, want := cxMenuNames(&w), "worker running,ticker exited"; got != want {
		t.Errorf("the programs of the menu are %q, want %q", got, want)
	}
	w.CX[0].State = api.CXStateStopped
	if got, want := cxMenuNames(&w), "worker stopped,ticker exited"; got != want {
		t.Errorf("the programs of the menu are %q, want %q", got, want)
	}
	if got := cxMenuNames(&world{}); got != "" {
		t.Errorf("without programs the menu has %q", got)
	}
}

// TestTheMenuOfTheTrayIsMadeAgainOnlyWhenTheSettingChanges (R5-D02): the
// key of the menu held the place where the value of the setting is kept,
// and that is another one in every world, so the menu was made again with
// every world. The key follows the state of the setting.
func TestTheMenuOfTheTrayIsMadeAgainOnlyWhenTheSettingChanges(t *testing.T) {
	on, again := new(bool), new(bool)
	*on, *again = true, true
	first, second, third, unknown := trayWorld(), trayWorld(), trayWorld(), trayWorld()
	first.SignIn, second.SignIn, third.SignIn = on, again, new(bool)
	if got, want := menuKey(&first), menuKey(&second); got != want {
		t.Errorf("the key of the menu changed with the place of the setting: %q and %q", got, want)
	}
	if menuKey(&first) == menuKey(&third) {
		t.Error("the key of the menu is the same with the setting off and on")
	}
	if menuKey(&first) == menuKey(&unknown) {
		t.Error("the key of the menu is the same with the setting not known and on")
	}
	fourth := trayWorld()
	fourth.Pinned = true
	if menuKey(&third) == menuKey(&fourth) {
		t.Error("the key of the menu is the same with the window kept open and in the tray")
	}
	for setting, want := range map[*bool]string{nil: "not known", on: "on", third.SignIn: "off"} {
		if got := signInState(setting); got != want {
			t.Errorf("the state of the setting is %q, want %q", got, want)
		}
	}
}
