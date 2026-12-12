package desktop

import (
	"testing"

	"github.com/skycoin/tuntap/internal/api"
)

// Full-tunnel mode in the world of the page (M6).

func TestTheWorldSaysFullTunnel(t *testing.T) {
	got := statusOf(api.Status{FullTunnel: true, KillSwitch: true, Lock: true,
		DNS: []string{"1.1.1.1", "8.8.8.8"}})
	if !got.FullTunnel || !got.KillSwitch || !got.Lock || got.LockError != "" ||
		len(got.DNS) != 2 || got.DNS[1] != "8.8.8.8" {
		t.Errorf("the world is %+v; want the full tunnel, the kill switch, the lock and the servers", got)
	}
	got = statusOf(api.Status{LockError: "the network lock is not on: no"})
	if got.FullTunnel || got.Lock || got.LockError != "the network lock is not on: no" ||
		got.DNS == nil || len(got.DNS) != 0 {
		t.Errorf("the world is %+v; want no full tunnel, the error of the lock, and an empty list of servers", got)
	}
}

func TestTurningTheKillSwitchGivesTheWorldBack(t *testing.T) {
	for _, c := range []struct {
		argv []string
		want bool
	}{
		{[]string{"kill-switch"}, false},
		{[]string{"kill-switch", "on"}, true},
		{[]string{"kill-switch", "off"}, true},
	} {
		if got := changes(c.argv); got != c.want {
			t.Errorf("changes(%q) says %v; want %v", c.argv, got, c.want)
		}
	}
}
