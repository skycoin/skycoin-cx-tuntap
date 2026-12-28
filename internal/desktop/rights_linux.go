//go:build linux && !android && purego

package desktop

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/helper"
	"github.com/skycoin/skycoin-cx-tuntap/internal/ipc"
)

// passwordWait is how long the box that asks for the password may stay.
const passwordWait = 5 * time.Minute

// rights is the way of the window to the service. The window runs as the user, and
// only root may speak to the service: a helper that runs as root opens the
// connections (package helper). The password for it is asked for when the window
// opens the first time, and again only when the user asks for it on the page.
type rights struct {
	mu     sync.Mutex
	helper *helper.Helper
	stop   context.CancelFunc // ends the box, while it is up
	why    error              // why there are no rights
	closed bool
	// start asks for the password and starts the helper. A test stands in.
	start func(context.Context) (*helper.Helper, error)
}

// ofWindow are the rights of this program.
var ofWindow = &rights{start: startHelper}

// startHelper starts tuntap, next to this program, as the helper.
func startHelper(ctx context.Context) (*helper.Helper, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("finding the folder of tuntap: %w", err)
	}
	return helper.Start(ctx, filepath.Join(filepath.Dir(exe), "tuntap"), helper.Command)
}

// ask asks for the rights, when there are none and no box is up. It does not wait.
func (r *rights) ask() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.stop != nil || r.helper != nil && r.helper.Alive() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), passwordWait)
	r.stop, r.why = cancel, nil
	go func() { // ends with the box, which close ends
		defer cancel()
		h, err := r.start(ctx)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.stop = nil
		if err != nil {
			r.why = err
			return
		}
		if r.closed {
			_ = h.Close() // the program ended meanwhile
			return
		}
		r.helper = h
	}()
}

// there is the helper, or why there is none.
func (r *rights) there() (*helper.Helper, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	switch {
	case r.helper != nil && r.helper.Alive():
		return r.helper, nil
	case r.why != nil:
		return nil, fmt.Errorf("%w: %w", ipc.ErrDenied, r.why)
	}
	return nil, ipc.ErrDenied
}

// close lets the helper go, and ends the box when it is up.
func (r *rights) close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	if r.stop != nil {
		r.stop()
	}
	if r.helper != nil {
		_ = r.helper.Close() // it ends with this program in any case
	}
}

func dialService(ctx context.Context) (net.Conn, error) {
	h, err := ofWindow.there()
	if err != nil {
		return nil, err
	}
	return h.Dial(ctx)
}

func startService() error {
	h, err := ofWindow.there()
	if err != nil {
		return err
	}
	return h.StartService(context.Background())
}

func elevate() { ofWindow.ask() }

func closeRights() { ofWindow.close() }
