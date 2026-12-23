//go:build !windows && !darwin

package netcfg

import (
	"sync"
	"sync/atomic"
	"syscall"
)

// On Linux no socket is bound yet: it comes with M9 (SO_BINDTODEVICE or a
// mark). The ways of the stack are those of every system (bound.go), and
// each of them begins with Interface, which asks watch first: that says
// here at once that there is no support, so that a machine with no
// transport cannot come up half way.

// Bound keeps the copy of the table of routes as it does on every system
// (bound.go). On Linux nothing is read into it.
type Bound struct {
	tunnel uint64
	stale  atomic.Bool

	mu     sync.Mutex
	table4 []forward
	table6 []forward
}

// NewBound makes a Bound that passes the routes of the adapter over.
func NewBound(uint64) *Bound { return &Bound{} }

// watch says that no socket is bound on Linux yet (M9).
func (b *Bound) watch() error { return ErrUnsupported }

// Close ends the asking of the system.
func (b *Bound) Close() error { return nil }

// routesOf is not asked on Linux, as watch ends Interface before the
// table: it comes with M9.
func routesOf(bool) ([]forward, error) { return nil, ErrUnsupported }

// boundTo binds no socket on Linux (M9): it is not asked either.
func boundTo(string, uint32) func(syscall.RawConn) error {
	return func(syscall.RawConn) error { return ErrUnsupported }
}

// unwatched is never so on Linux yet (M9).
func (b *Bound) unwatched() bool { return false }
