package desktop

import "testing"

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
