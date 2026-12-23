package tun

import (
	"os"
	"testing"
)

// TestAhead: an adapter that keeps something before the packet says how
// much, and one that says nothing keeps nothing (Ahead).
func TestAhead(t *testing.T) {
	for _, c := range []struct {
		name string
		dev  Device
		want int
	}{
		{"says nothing", &plainDev{}, 0},
		{"keeps 4 bytes", &aheadDev{plainDev{}, 4}, 4},
		{"says a number that is not one", &aheadDev{plainDev{}, -1}, 0},
	} {
		if got := Ahead(c.dev); got != c.want {
			t.Errorf("Ahead of an adapter that %s is %d; want %d", c.name, got, c.want)
		}
	}
}

// plainDev is a Device that does nothing and says nothing of room before
// the packet.
type plainDev struct{}

func (*plainDev) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	return 0, nil
}
func (*plainDev) Write(bufs [][]byte, offset int) (int, error) { return 0, nil }
func (*plainDev) MTU() (int, error)                            { return 1420, nil }
func (*plainDev) Name() (string, error)                        { return "none", nil }
func (*plainDev) Events() <-chan Event                         { return nil }
func (*plainDev) Close() error                                 { return nil }
func (*plainDev) BatchSize() int                               { return 1 }
func (*plainDev) File() *os.File                               { return nil }

// aheadDev is a plainDev that keeps n bytes before the packet.
type aheadDev struct {
	plainDev
	n int
}

func (d *aheadDev) Ahead() int { return d.n }
