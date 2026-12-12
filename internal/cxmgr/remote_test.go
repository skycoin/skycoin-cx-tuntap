package cxmgr

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Who an instance is open to (docs/design/CX-and-the-tunnel.md, section
// 6): "remote" of an instance.

// openTo names the peers that an instance is open to.
func openTo(addresses ...string) func(*Instance) {
	return func(i *Instance) { i.Remote = addresses }
}

// TestAnInstanceNamesThePeersItIsOpenTo: addresses of peers in the
// tunnel, as the server writes them, or the one word "any". Nothing is
// the default: no other machine can do anything with the instance.
func TestAnInstanceNamesThePeersItIsOpenTo(t *testing.T) {
	good := Instance{Name: "worker", File: "worker.cx"}.Filled()
	if good.Remote == nil || len(good.Remote) != 0 {
		t.Fatalf("an instance that says nothing is open to %#v, want an empty list", good.Remote)
	}
	for _, addr := range []string{"10.10.0.2", "fd00::2", "192.168.1.1"} {
		if good.OpenTo(netip.MustParseAddr(addr)) {
			t.Errorf("an instance that says nothing is open to %s", addr)
		}
	}
	for _, remote := range [][]string{{}, {"10.10.0.2"}, {"10.10.0.2", "fd00::2", "10.10.0.3"}, {"any"}} {
		good.Remote = remote
		if err := good.Validate(); err != nil {
			t.Errorf("open to %q is refused: %v", remote, err)
		}
	}
	many := make([]string, 0, MaxRemote+1)
	for n := 0; n <= MaxRemote; n++ {
		many = append(many, netip.AddrFrom4([4]byte{10, 10, 0, byte(n + 2)}).String())
	}
	for _, tt := range []struct {
		remote []string
		want   string
	}{
		{[]string{"any", "10.10.0.2"}, `instance "worker" is open to "any" and addresses: "any" alone is every peer`},
		{[]string{"10.10.0.0/24"}, `is open to "10.10.0.0/24": it is the address of a peer in the tunnel`},
		{[]string{"hub.example"}, `is open to "hub.example": it is the address of a peer`},
		{[]string{""}, `is open to "": it is the address of a peer`},
		{[]string{"all"}, `is open to "all": it is the address of a peer in the tunnel, as 10.10.0.2 or fd00::2, or "any"`},
		{[]string{"Any"}, `is open to "Any"`},
		{[]string{"fe80::1%eth0"}, `is open to "fe80::1%eth0"`},
		{[]string{"::ffff:10.10.0.2"}, `is open to "::ffff:10.10.0.2"`},
		{[]string{"FD00::2"}, `is open to "FD00::2": the address is written as fd00::2`},
		{[]string{"010.10.0.2"}, `is open to "010.10.0.2"`},
		{[]string{"0.0.0.0"}, `is open to "0.0.0.0": it is the address of one peer`},
		{[]string{"::"}, `is open to "::": it is the address of one peer`},
		{[]string{"127.0.0.1"}, `is open to "127.0.0.1": it is the address of one peer`},
		{[]string{"224.0.0.1"}, `is open to "224.0.0.1": it is the address of one peer`},
		{[]string{"10.10.0.2", "10.10.0.2"}, `is open to "10.10.0.2" twice`},
		{many, `is open to 17 addresses, and at most 16 are allowed`},
	} {
		bad := good
		bad.Remote = tt.remote
		if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("open to %q gave %v, want an error with %q", tt.remote, err, tt.want)
		}
	}
	if err := (Instance{Name: "w", File: "w.cx", Remote: many[:MaxRemote]}.Filled()).Validate(); err != nil {
		t.Errorf("%d addresses are refused: %v", MaxRemote, err)
	}
}

// TestAnInstanceIsOpenToThePeersItNamesAndToNoOther: by the address as
// a connection has it.
func TestAnInstanceIsOpenToThePeersItNamesAndToNoOther(t *testing.T) {
	some := Instance{Remote: []string{"10.10.0.2", "fd00::2"}}
	for addr, want := range map[string]bool{
		"10.10.0.2": true, "fd00::2": true, "::ffff:10.10.0.2": true, // as a listener of both kinds has it
		"10.10.0.3": false, "fd00::3": false, "10.10.0.20": false, "10.10.0.1": false,
	} {
		if got := some.OpenTo(netip.MustParseAddr(addr)); got != want {
			t.Errorf("an instance that is open to %q is open to %s: %v, want %v", some.Remote, addr, got, want)
		}
	}
	all := Instance{Remote: []string{RemoteAny}}
	for _, addr := range []string{"10.10.0.2", "10.10.0.77", "fd00::9"} {
		if !all.OpenTo(netip.MustParseAddr(addr)) {
			t.Errorf("an instance that is open to every peer is not open to %s", addr)
		}
	}
}

// TestOpeningAndClosingChangeTheListOfAnInstance: what "cx open" and "cx
// close" make of the list.
func TestOpeningAndClosingChangeTheListOfAnInstance(t *testing.T) {
	type change struct {
		from   []string
		open   bool
		typed  []string
		want   []string
		failed string
	}
	for _, tt := range []change{
		{nil, true, []string{"10.10.0.2"}, []string{"10.10.0.2"}, ""},
		{[]string{"10.10.0.2"}, true, []string{"10.10.0.3", "FD00::3"}, []string{"10.10.0.2", "10.10.0.3", "fd00::3"}, ""},
		{[]string{"10.10.0.2"}, true, []string{"10.10.0.2"}, []string{"10.10.0.2"}, ""}, // there already
		{[]string{"10.10.0.2"}, true, []string{"any"}, []string{"any"}, ""},
		{[]string{"any"}, true, []string{"10.10.0.3"}, []string{"any"}, ""}, // every peer already
		{nil, true, nil, nil, "say who the instance is opened to"},
		{nil, true, []string{"any", "10.10.0.2"}, nil, `"any" is every peer already: give it alone`},
		{nil, true, []string{"10.10.0.0/24"}, nil, `"10.10.0.0/24" is no address of a peer in the tunnel`},
		{nil, true, []string{"all"}, nil, `"all" is no address of a peer`},
		{nil, true, []string{"0.0.0.0"}, nil, "it is the address of one peer"},

		{[]string{"10.10.0.2", "10.10.0.3"}, false, []string{"10.10.0.2"}, []string{"10.10.0.3"}, ""},
		{[]string{"10.10.0.2", "fd00::2"}, false, []string{"FD00:0::2"}, []string{"10.10.0.2"}, ""},
		{[]string{"10.10.0.2", "10.10.0.3"}, false, nil, []string{}, ""}, // to everybody
		{[]string{"10.10.0.2"}, false, []string{"any"}, []string{}, ""},
		{[]string{"any"}, false, nil, []string{}, ""},
		{[]string{"any"}, false, []string{"any"}, []string{}, ""},
		{nil, false, nil, []string{}, ""}, // closed already
		{[]string{"any"}, false, []string{"10.10.0.2"}, nil, "is open to every peer, and cannot be closed to one of them"},
		{[]string{"10.10.0.2"}, false, []string{"10.10.0.3"}, nil, "the instance is not open to 10.10.0.3"},
		{[]string{"10.10.0.2"}, false, []string{"hub"}, nil, `"hub" is no address of a peer`},
	} {
		inst := Instance{Name: "worker", File: "worker.cx", Remote: tt.from}.Filled()
		var got []string
		var err error
		if tt.open {
			got, err = inst.OpenedTo(tt.typed)
		} else {
			got, err = inst.ClosedTo(tt.typed)
		}
		switch {
		case tt.failed != "":
			if err == nil || !strings.Contains(err.Error(), tt.failed) {
				t.Errorf("%+v gave %q, %v; want an error with %q", tt, got, err, tt.failed)
			}
		case err != nil || got == nil || !slices.Equal(got, tt.want):
			t.Errorf("%+v gave %#v, %v; want %q", tt, got, err, tt.want)
		default:
			inst.Remote = got
			if err := inst.Validate(); err != nil {
				t.Errorf("%+v gave a list that an instance cannot have: %v", tt, err)
			}
		}
		if !slices.Equal(inst.Remote, got) && tt.failed == "" {
			t.Errorf("%+v", tt)
		}
	}
	// The list of the instance itself is not what is changed.
	inst := Instance{Remote: []string{"10.10.0.2"}}
	if _, err := inst.OpenedTo([]string{"10.10.0.3"}); err != nil || !slices.Equal(inst.Remote, []string{"10.10.0.2"}) {
		t.Errorf("opening changed the instance to %q, %v", inst.Remote, err)
	}
	// One more than the most.
	full := Instance{}
	for n := 0; n < MaxRemote; n++ {
		full.Remote = append(full.Remote, netip.AddrFrom4([4]byte{10, 10, 1, byte(n)}).String())
	}
	if _, err := full.OpenedTo([]string{"10.10.2.1"}); err == nil ||
		!strings.Contains(err.Error(), "17 addresses, and at most 16 are allowed") {
		t.Errorf("the address number 17 gave %v", err)
	}
}

// TestWhoASavedInstanceIsOpenToChangesWhileItRuns: it is nothing of the
// process. A run is open to nobody, and stays so.
func TestWhoASavedInstanceIsOpenToChangesWhileItRuns(t *testing.T) {
	tm := newTestManager(t)
	tm.add(tm.instance("worker", "worker.cx"))
	tm.start("worker")
	tree := tm.sys.last()

	st, err := tm.m.SetRemote("worker", []string{"10.10.0.2"})
	if err != nil || !slices.Equal(st.Instance.Remote, []string{"10.10.0.2"}) || st.State != StateRunning {
		t.Fatalf("SetRemote gave %+v, %v", st, err)
	}
	if got := tm.status("worker"); !got.Instance.OpenTo(netip.MustParseAddr("10.10.0.2")) ||
		got.Instance.OpenTo(netip.MustParseAddr("10.10.0.3")) {
		t.Errorf("after that the instance is open to %q", got.Instance.Remote)
	}
	tm.sys.mu.Lock()
	started := len(tm.sys.runs)
	tm.sys.mu.Unlock()
	if tree.asked() != 0 || tree.killed() != 0 || started != 1 {
		t.Errorf("the process was touched: asked %d, killed %d, started %d times",
			tree.asked(), tree.killed(), started)
	}
	// To nobody again: an empty list, and not none.
	st, err = tm.m.SetRemote("worker", nil)
	if err != nil || st.Instance.Remote == nil || len(st.Instance.Remote) != 0 {
		t.Errorf("SetRemote with none gave %#v, %v", st.Instance.Remote, err)
	}

	if _, err := tm.m.SetRemote("worker", []string{"10.10.0.0/24"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("a network gave %v, want ErrInvalid", err)
	}
	if got := tm.status("worker"); len(got.Instance.Remote) != 0 {
		t.Errorf("what was refused changed the instance to %q", got.Instance.Remote)
	}
	if _, err := tm.m.SetRemote("nobody", []string{"10.10.0.2"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("an instance that is not there gave %v, want ErrNotFound", err)
	}
	if _, err := tm.m.Run(tm.instance("once", "once.cx")); err != nil {
		t.Fatal(err)
	}
	if _, err := tm.m.SetRemote("once", []string{"any"}); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "a run is open to no other machine") {
		t.Errorf("a run gave %v, want that it is open to nobody", err)
	}
	if got := tm.status("once"); len(got.Instance.Remote) != 0 {
		t.Errorf("the run is open to %q", got.Instance.Remote)
	}
	// And a run cannot be started open.
	if _, err := tm.m.Run(tm.instance("twice", "twice.cx", openTo("any"))); !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "a run is open to no other machine") {
		t.Errorf("a run that names peers gave %v, want that it is refused", err)
	}
	if _, err := tm.m.Status("twice"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the run that was refused is there: %v", err)
	}
}
