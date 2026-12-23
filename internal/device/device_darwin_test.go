//go:build darwin

package device

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"golang.org/x/sys/unix"
)

// TestOnlyWhatCannotChangeEndsTheTries: without root, and with an MTU that
// utun refuses, trying again gives the same. A tool of the system that failed,
// or took too long, in the first moments of a boot can work a second later.
func TestOnlyWhatCannotChangeEndsTheTries(t *testing.T) {
	for _, c := range []struct {
		err  error
		want bool
	}{
		{fmt.Errorf("creating the adapter: %w", unix.EPERM), true},
		{fmt.Errorf("creating the adapter: %w", unix.EINVAL), true},
		{unix.EBUSY, false},
		{unix.ENXIO, false},
		{errors.New("ifconfig: exit status 1"), false},
		{fmt.Errorf("route: %w", context.DeadlineExceeded), false},
	} {
		if got := permanent(c.err); got != c.want {
			t.Errorf("permanent(%v) is %v; want %v", c.err, got, c.want)
		}
	}
}
