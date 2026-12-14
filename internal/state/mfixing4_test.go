package state

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Config version 13 and 14, the control words of part 4, and the address of
// tuntap in the network of the adapter (M-Fixing, part 4, sections 5.3, 8, 14).

func TestConfigVersion13IsReadAsItIsAndVersion14HasPart4Words(t *testing.T) {
	if ConfigVersion != 14 {
		t.Fatalf("ConfigVersion is %d; want 14", ConfigVersion)
	}
	// Version 13 file with decide and ask_ms (no forward, process, ports).
	v13 := `{
	  "version": 13,
	  "address": "10.10.0.2",
	  "routes": ["10.10.0.0/24"],
	  "mtu": 1420,
	  "up": true,
	  "filter": {"default": "deny", "allow": [], "deny": []},
	  "cx": {
	    "ask_ms": 1500,
	    "instances": [
	      {"name": "decider", "file": "examples/decide.cx", "control": ["decide"]}
	    ]
	  }
	}`
	c13, err := ParseConfig([]byte(v13))
	if err != nil {
		t.Fatalf("version 13 config refused: %v", err)
	}
	if c13.Version != 14 || c13.CX.AskMs != 1500 ||
		len(c13.CX.Instances) != 1 || !slices.Equal(c13.CX.Instances[0].Control, []string{"decide"}) {
		t.Errorf("version 13 parsed as %+v", c13)
	}

	// Version 14 file with forward, process (with decide) and ports (without decide).
	v14 := `{
	  "version": 14,
	  "address": "10.10.0.2",
	  "routes": ["10.10.0.0/24"],
	  "mtu": 1420,
	  "up": true,
	  "filter": {"default": "deny", "allow": [], "deny": []},
	  "cx": {
	    "instances": [
	      {"name": "handler", "file": "examples/process.cx", "enable": ["net"], "control": ["decide", "forward", "process"]},
	      {"name": "opener", "file": "examples/port.cx", "enable": ["net"], "control": ["ports"]}
	    ]
	  }
	}`
	c14, err := ParseConfig([]byte(v14))
	if err != nil {
		t.Fatalf("version 14 config refused: %v", err)
	}
	if len(c14.CX.Instances) != 2 ||
		!slices.Equal(c14.CX.Instances[0].Control, []string{"decide", "forward", "process"}) ||
		!slices.Equal(c14.CX.Instances[1].Control, []string{"ports"}) {
		t.Errorf("version 14 parsed as %+v", c14.CX.Instances)
	}
	// Round-trip marshal/unmarshal keeps version 14 and all control words.
	data, err := json.Marshal(c14)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseConfig(data)
	if err != nil || !sameConfig(back, c14) {
		t.Errorf("version 14 round-trip gave %+v, %v", back, err)
	}

	// forward and process without decide are refused; ports with reserved
	// names allow/deny/default is refused.
	for _, tc := range []struct {
		name, ctrl, want string
	}{
		{"bad1", `["forward"]`, `"forward" without "decide"`},
		{"bad2", `["process"]`, `"process" without "decide"`},
		{"bad3", `["ports", "forward"]`, `"forward" without "decide"`},
		{"allow", `["ports"]`, `"allow"`},
		{"deny", `["ports"]`, `"deny"`},
		{"default", `["ports"]`, `"default"`},
	} {
		raw := `{"version": 14, "address": "10.10.0.2", "cx": {"instances": [{"name": "` +
			tc.name + `", "file": "a.cx", "control": ` + tc.ctrl + `}]}}`
		_, err := ParseConfig([]byte(raw))
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("instance %s with %s gave %v; want ErrInvalid containing %q", tc.name, tc.ctrl, err, tc.want)
		}
	}
}

func TestTuntapAddresses(t *testing.T) {
	p := netip.MustParsePrefix
	a := netip.MustParseAddr
	for _, tc := range []struct {
		name   string
		addr   netip.Addr
		second netip.Addr
		routes []netip.Prefix
		want   []netip.Addr
	}{
		{
			name:   "new installation",
			addr:   a("10.10.0.2"),
			routes: []netip.Prefix{p("10.10.0.0/24")},
			want:   []netip.Addr{a("10.10.0.1")},
		},
		{
			name:   "machine has first host address",
			addr:   a("10.10.0.1"),
			routes: []netip.Prefix{p("10.10.0.0/24")},
			want:   []netip.Addr{a("10.10.0.2")},
		},
		{
			name:   "capture includes default route",
			addr:   a("10.10.0.2"),
			routes: []netip.Prefix{p("0.0.0.0/0"), p("10.10.0.0/24")},
			want:   []netip.Addr{a("10.10.0.1")},
		},
		{
			name:   "dual stack IPv4 and IPv6",
			addr:   a("10.10.0.2"),
			second: a("fd00::2"),
			routes: []netip.Prefix{p("10.10.0.0/24"), p("fd00::/64")},
			want:   []netip.Addr{a("10.10.0.1"), a("fd00::1")},
		},
		{
			name:   "dual stack where machine has fd00::1",
			addr:   a("10.10.0.2"),
			second: a("fd00::1"),
			routes: []netip.Prefix{p("10.10.0.0/24"), p("fd00::/64")},
			want:   []netip.Addr{a("10.10.0.1"), a("fd00::2")},
		},
		{
			name:   "small /30 still has two hosts",
			addr:   a("10.10.0.1"),
			routes: []netip.Prefix{p("10.10.0.0/30")},
			want:   []netip.Addr{a("10.10.0.2")},
		},
		{
			name:   "/31 and /127 have no room",
			addr:   a("10.10.0.0"),
			second: a("fd00::1"),
			routes: []netip.Prefix{p("10.10.0.0/31"), p("fd00::/127")},
			want:   nil,
		},
		{
			name:   "narrowest containing route wins",
			addr:   a("10.10.5.2"),
			routes: []netip.Prefix{p("10.10.0.0/16"), p("10.10.5.0/24")},
			want:   []netip.Addr{a("10.10.5.1")},
		},
	} {
		cfg := DefaultConfig()
		cfg.Address = tc.addr
		cfg.SecondAddress = tc.second
		cfg.Routes = tc.routes
		got := cfg.TuntapAddresses()
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: TuntapAddresses = %v; want %v", tc.name, got, tc.want)
		}
	}
}
