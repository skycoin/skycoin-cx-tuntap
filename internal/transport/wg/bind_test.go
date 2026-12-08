package wg

import (
	"errors"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
)

// fakeBind is a bind with one function of receive, which says what the
// test wants.
type fakeBind struct {
	receive conn.ReceiveFunc
	opened  uint16
	closed  bool
}

func (b *fakeBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.opened = port
	return []conn.ReceiveFunc{b.receive}, port, nil
}

func (b *fakeBind) Close() error         { b.closed = true; return nil }
func (b *fakeBind) SetMark(uint32) error { return nil }
func (b *fakeBind) Send([][]byte, conn.Endpoint) error {
	return nil
}
func (b *fakeBind) ParseEndpoint(string) (conn.Endpoint, error) { return nil, nil }
func (b *fakeBind) BatchSize() int                              { return 1 }

var _ conn.Bind = (*fakeBind)(nil)

// TestTheBindSaysNothingOfAReset: a receive that gives the reset of a
// connection gives nothing instead, as if no packet came. Every other
// answer is the bind's own: an error of another kind is given as it is,
// and a packet as it was.
func TestTheBindSaysNothingOfAReset(t *testing.T) {
	other := errors.New("the socket is gone")
	calls := 0
	inner := &fakeBind{receive: func(packets [][]byte, sizes []int,
		eps []conn.Endpoint) (int, error) {
		calls++
		switch calls {
		case 1:
			return 1, wsaEConnReset
		case 2:
			return 1, errors.Join(errors.New("receiving"), wsaEConnReset)
		case 3:
			return 1, other
		}
		packets[0][0], sizes[0] = 7, 1
		return 1, nil
	}}

	fns, port, err := bindNoReset{inner}.Open(51820)
	if err != nil || port != 51820 || len(fns) != 1 {
		t.Fatalf("Open gave %d functions, port %d and %v, want one function and port 51820", len(fns), port, err)
	}
	bufs := [][]byte{make([]byte, 16)}
	sizes := []int{0}
	eps := make([]conn.Endpoint, 1)

	if n, err := fns[0](bufs, sizes, eps); n != 0 || err != nil {
		t.Errorf("a reset gave %d and %v, want nothing: no packet and no error", n, err)
	}
	if n, err := fns[0](bufs, sizes, eps); n != 0 || err != nil {
		t.Errorf("a reset with another error gave %d and %v, want nothing", n, err)
	}
	if n, err := fns[0](bufs, sizes, eps); n != 1 || !errors.Is(err, other) {
		t.Errorf("another error gave %d and %v, want the error as it is", n, err)
	}
	if n, err := fns[0](bufs, sizes, eps); n != 1 || err != nil || sizes[0] != 1 || bufs[0][0] != 7 {
		t.Errorf("a packet gave %d, sizes %d, %v and %d in the buffer; want 1, [1], nil and 7",
			n, sizes, err, bufs[0][0])
	}

	// The rest of the bind is the bind's own.
	bind := conn.Bind(bindNoReset{inner})
	if err := bind.Send(nil, nil); err != nil {
		t.Errorf("Send gave %v", err)
	}
	if bind.BatchSize() != 1 {
		t.Errorf("BatchSize is %d, want 1", bind.BatchSize())
	}
	if err := bind.Close(); err != nil || !inner.closed {
		t.Errorf("Close gave %v; the bind is closed: %v", err, inner.closed)
	}
	if _, err := bind.ParseEndpoint("192.0.2.1:51820"); err != nil {
		t.Errorf("ParseEndpoint gave %v", err)
	}

}
