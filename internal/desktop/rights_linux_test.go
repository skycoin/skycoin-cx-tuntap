//go:build linux && !android && purego

package desktop

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/helper"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
)

// TestThePasswordIsAskedForOnceAtATime: a second request while the box is up asks
// for no second box; after a no the window says why, and asks again when it is told
// to; and the end of the program ends the box.
func TestThePasswordIsAskedForOnceAtATime(t *testing.T) {
	boxes, answer := make(chan context.Context, 5), make(chan error)
	r := &rights{start: func(ctx context.Context) (*helper.Helper, error) {
		boxes <- ctx
		select {
		case err := <-answer:
			return nil, err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}}
	if _, err := r.there(); !errors.Is(err, ipc.ErrDenied) || len(boxes) != 0 {
		t.Errorf("before it was asked: %v, %d boxes; want ErrDenied and no box", err, len(boxes))
	}
	for says, want := range map[error]error{helper.ErrRefused: helper.ErrRefused, context.DeadlineExceeded: errNoAnswer} {
		r.ask()
		<-boxes
		r.ask()
		answer <- says
		for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			if _, err := r.there(); errors.Is(err, want) && errors.Is(err, ipc.ErrDenied) {
				break
			} else if time.Now().After(end) {
				t.Fatalf("after %v: %v; want %v", says, err, want)
			}
		}
		if len(boxes) != 0 {
			t.Error("two boxes were up at once")
		}
	}
	r.ask()
	box := <-boxes
	r.close()
	select {
	case <-box.Done():
	case <-time.After(5 * time.Second):
		t.Error("the box outlives the program")
	}
	r.ask()
	if len(boxes) != 0 {
		t.Error("a program that ends asks for the password")
	}
}

// TestTheWindowSaysWhatItNeeds: as root, without a desktop and without a library of
// the system it says so, before Wails starts.
func TestTheWindowSaysWhatItNeeds(t *testing.T) {
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	want := "there is no desktop here"
	if os.Geteuid() == 0 {
		want = "without sudo"
	}
	if _, err := begin(); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%v; want that it says %q", err, want)
	}
	if err := libraries("libtuntap-has-no-such.so.1"); err == nil ||
		!strings.Contains(err.Error(), "libtuntap-has-no-such.so.1") || !strings.Contains(err.Error(), "WebKitGTK 6.0") {
		t.Errorf("a library that is missing: %v", err)
	}
}
