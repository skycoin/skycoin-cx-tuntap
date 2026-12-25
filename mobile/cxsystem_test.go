package mobile

import (
	"errors"
	"slices"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

type systemFake struct{ started *[]cxmgr.Run }

func (s systemFake) Start(run cxmgr.Run) (cxmgr.Tree, error) {
	*s.started = append(*s.started, run)
	return nil, nil
}

func TestCXIsStartedBehindTheFilter(t *testing.T) {
	var started []cxmgr.Run
	s := cxSystem{System: systemFake{&started}, self: "/lib/libtuntap.so"}
	args := []string{"--sandbox=/d", "--", "/p/hello.cx"}
	if _, err := s.Start(cxmgr.Run{Program: "/lib/libcx.so", Args: args}); err != nil {
		t.Fatal(err)
	}
	if len(started) != 1 || started[0].Program != "/lib/libtuntap.so" ||
		!slices.Equal(started[0].Args, append([]string{"cx", "/lib/libcx.so"}, args...)) {
		t.Errorf("started %+v", started)
	}
	// A library is given to nobody, wherever the instance is from.
	for _, library := range []string{"file", "net", "osproc", "cipher.HashStateNew"} {
		if _, err := s.Start(cxmgr.Run{Program: "cx", Enable: []string{library}}); !errors.Is(err, errLibraries) {
			t.Errorf("with %s: %v", library, err)
		}
	}
	if len(started) != 1 {
		t.Errorf("%d programs were started", len(started))
	}
}
