package state

import (
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The adapter ends in the program, and there is no tunnel between machines
// (M-Fixing, parts 1 and 6; docs/design/M-Fixing.md, sections 2.1, 2.2
// and 7).

// TestANewInstallationHasNoTunnel: the config of a new installation is of
// this version, and its file says nothing of a tunnel between machines: no
// role, no port, no transport and no peers. It is valid as it is: the
// adapter has its own network alone.
func TestANewInstallationHasNoTunnel(t *testing.T) {
	c := DefaultConfig()
	if c.Version != ConfigVersion || ConfigVersion < firstNoTunnelVersion {
		t.Fatalf("the config of a new installation has version %d; want %d, the first without a tunnel",
			c.Version, firstNoTunnelVersion)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("the config of a new installation is refused: %v", err)
	}
	text, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{`"role"`, `"port"`, `"transport"`, `"peers"`, `"remote"`} {
		if strings.Contains(string(text), gone) {
			t.Errorf("the file of a new installation names %s:\n%s", gone, text)
		}
	}
	back, err := ParseConfig(text)
	if err != nil || len(back.LeftOut) != 0 || !sameConfig(back, c) {
		t.Errorf("the file of a new installation is read back as %+v, %v", back, err)
	}
	// A file of this version that names one of them by hand is refused,
	// as a field that is not known: it is not of this version.
	for _, field := range []string{`"role": "hub"`, `"port": 51820`, `"transport": "none"`, `"peers": []`} {
		_, err := ParseConfig([]byte(`{"version": ` + strconv.Itoa(ConfigVersion) +
			`, "address": "10.10.0.2", ` + field + `}`))
		if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "unknown field") {
			t.Errorf("a file of version %d with %s gave %v; want ErrInvalid, and that the field is not known",
				ConfigVersion, field, err)
		}
	}
	for _, field := range []string{
		`"remote_port": 51821`,
		`"instances": [{"name": "watch", "file": "watch.cx", "remote": ["any"]}]`,
		`"instances": [{"name": "watch", "file": "watch.cx", "events": ["tunnel", "peers"]}]`,
		`"instances": [{"name": "ask", "file": "ask.cx", "control": ["status", "peers"]}]`,
	} {
		_, err := ParseConfig([]byte(`{"version": ` + strconv.Itoa(ConfigVersion) +
			`, "address": "10.10.0.2", "cx": {` + field + `}}`))
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("a file of version %d with %s gave %v; want ErrInvalid", ConfigVersion, field, err)
		}
	}
}

// tunnelFile is a config.json of version 11, as a machine had it with the
// tunnel: a hub over WireGuard with two peers, one of which is not one that
// the program of before would have taken; the lists with rules of a port;
// and two CX instances, one of them open to every peer, and told of peers.
// Its lists and its CX instances are what has to be kept.
const tunnelFile = `{
  "version": 11, "address": "10.10.0.1", "address6": "fd00::1",
  "routes": ["10.10.0.0/24"], "mtu": 1400, "up": false,
  "role": "hub", "port": 51820, "transport": "wireguard",
  "peers": [
    {"public_key": "KEY", "address": "10.10.0.2", "endpoint": "192.168.1.138:51820",
     "allowed_ips": ["10.10.0.2/32"], "keepalive": 25},
    {"public_key": "not a key", "address": "10.10.0.3"}
  ],
  "filter": {"default": "allow", "allow": ["10.20.0.0/16 tcp 443"], "deny": ["0.0.0.0/0 tcp 80"]},
  "cx": {"remote_port": 51821, "instances": [
    {"name": "watch", "file": "examples/events.cx", "events": ["tunnel", "peers"],
     "control": ["status", "peers"], "remote": ["any"]},
    {"name": "hello", "file": "examples/hello.cx", "args": ["a b"], "memory": 536870912}
  ]},
  "dns": [], "kill_switch": false
}`

// TestAFileOfAnOlderVersionIsReadWithoutTheTunnel: what the file says of
// the tunnel between machines is left out, its lists and its CX instances
// are kept, and LeftOut says what was left out, for the log. A peer that
// is not one is left out as well: nothing of it is checked. Saved, the
// file is of this version and says nothing of the tunnel.
func TestAFileOfAnOlderVersionIsReadWithoutTheTunnel(t *testing.T) {
	file := strings.Replace(tunnelFile, "KEY", strings.Repeat("ab", 32), 1)
	c, err := ParseConfig([]byte(file))
	if err != nil {
		t.Fatalf("a file of version 11 with a tunnel is refused: %v", err)
	}
	want := []string{
		`role ("hub")`, `port (51820)`, `transport ("wireguard")`, `peers (2)`,
		`"remote_port" of "cx" (51821)`,
		`"remote" of 1 CX instance`,
		`"peers" in the events of 1 CX instance`,
		`"peers" in the control of 1 CX instance`,
	}
	if !slices.Equal(c.LeftOut, want) {
		t.Errorf("LeftOut is %q; want %q", c.LeftOut, want)
	}
	for _, gone := range []string{"ababab", "192.168.1.138"} {
		if slices.ContainsFunc(c.LeftOut, func(said string) bool { return strings.Contains(said, gone) }) {
			t.Errorf("LeftOut says something of a peer: %q", c.LeftOut)
		}
	}
	// The rest is as the file has it, and of this version.
	if c.Version != ConfigVersion || c.Address.String() != "10.10.0.1" ||
		c.SecondAddress.String() != "fd00::1" || c.MTU != 1400 || c.Up ||
		len(c.Routes) != 1 || c.Routes[0].String() != "10.10.0.0/24" ||
		len(c.DNS) != 0 || c.KillSwitch {
		t.Errorf("the config is %+v", c)
	}
	// The lists are kept, with a protocol and a port.
	if c.Filter.Default != DefaultAllow ||
		!sameRules(c.Filter.Allow, []Rule{mustRule("10.20.0.0/16 tcp 443")}) ||
		!sameRules(c.Filter.Deny, []Rule{mustRule("0.0.0.0/0 tcp 80")}) {
		t.Errorf("the lists are %+v; want those of the file", c.Filter)
	}
	// The CX instances are kept, without what they said of the tunnel.
	inst := c.CX.Instances
	if len(inst) != 2 || inst[0].Name != "watch" || inst[0].File != "examples/events.cx" ||
		!slices.Equal(inst[0].Events, []string{"tunnel"}) ||
		!slices.Equal(inst[0].Control, []string{"status"}) {
		t.Errorf("the first instance is %+v; want watch, told of the tunnel alone, with the status alone", first(inst))
	}
	if len(inst) != 2 || inst[1].Name != "hello" || !slices.Equal(inst[1].Args, []string{"a b"}) ||
		inst[1].Memory != 536870912 {
		t.Errorf("the second instance is %+v; want hello, with its argument and its memory as written", last(inst))
	}
	if err := c.Validate(); err != nil {
		t.Errorf("the config that was read is refused: %v", err)
	}

	s := testStore(t)
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	text := readFile(t, filepath.Join(s.Dir(), ConfigFile))
	for _, gone := range []string{`"role"`, `"port"`, `"transport"`, `"peers"`, `"remote"`, "192.168.1.138"} {
		if strings.Contains(text, gone) {
			t.Errorf("the file that was saved still says %s:\n%s", gone, text)
		}
	}
	for _, kept := range []string{`"version": ` + strconv.Itoa(ConfigVersion), `"0.0.0.0/0 tcp 80"`, `"address6": "fd00::1"`,
		`"name": "watch"`, `"name": "hello"`, `"memory": 536870912`} {
		if !strings.Contains(text, kept) {
			t.Errorf("the file that was saved has no %s:\n%s", kept, text)
		}
	}
}

// TestAnOldFileIsRefusedWhereTheProgramCannotUseIt: left out is what the
// file says of the tunnel. What it says that the program cannot use is
// refused, with the reason: the hub of M6 as the DNS server, which is in
// the network of the adapter now; and the full tunnel of M6, which had the
// default route alone.
func TestAnOldFileIsRefusedWhereTheProgramCannotUseIt(t *testing.T) {
	file := strings.Replace(tunnelFile, "KEY", strings.Repeat("ab", 32), 1)
	withDNS := strings.Replace(file, `"dns": []`, `"dns": ["10.10.0.1"]`, 1)
	_, err := ParseConfig([]byte(withDNS))
	if !errors.Is(err, ErrInvalid) ||
		!strings.Contains(err.Error(), "dns 10.10.0.1 is in the network of the adapter") {
		t.Errorf("a file with the hub as its DNS server gave %v; want ErrInvalid, and where the server is", err)
	}
	full := strings.Replace(file, `"routes": ["10.10.0.0/24"]`, `"routes": ["0.0.0.0/0"]`, 1)
	_, err = ParseConfig([]byte(full))
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "no network of the adapter") {
		t.Errorf("a file with the default route alone gave %v; want ErrInvalid, and the network of the adapter", err)
	}
}

// first and last are the first and the last instance, for the errors.
func first(list []CXInstance) CXInstance { return list[0] }
func last(list []CXInstance) CXInstance  { return list[len(list)-1] }

// TestAFileOfEveryOlderVersionIsRead: from the first version on, with what
// it says of the tunnel and without it. Without it nothing is left out. A
// field that is not known, and not of the tunnel, is refused as before.
func TestAFileOfEveryOlderVersionIsRead(t *testing.T) {
	for version := firstConfigVersion; version < firstNoTunnelVersion; version++ {
		head := `{"version": ` + strconv.Itoa(version) + `, "address": "10.10.0.2"`
		c, err := ParseConfig([]byte(head + `}`))
		if err != nil || len(c.LeftOut) != 0 || c.Version != ConfigVersion {
			t.Errorf("a file of version %d without a tunnel gave %+v, %v; want version %d and nothing left out",
				version, c, err, ConfigVersion)
			continue
		}
		c, err = ParseConfig([]byte(head + `, "role": "client", "port": 51820, "peers": []}`))
		if err != nil || !slices.Equal(c.LeftOut, []string{`role ("client")`, `port (51820)`, `peers (0)`}) {
			t.Errorf("a file of version %d with a tunnel gave %+v, %v", version, c, err)
		}
		if nets := c.AdapterNetworks(); len(nets) != 1 || nets[0].String() != "10.10.0.0/24" {
			t.Errorf("a file of version %d has the adapter networks %v; want the one route that is not to everything",
				version, nets)
		}
		if _, err := ParseConfig([]byte(head + `, "transportt": "ssh"}`)); !errors.Is(err, ErrInvalid) {
			t.Errorf("a file of version %d with a field that is not known gave %v; want ErrInvalid", version, err)
		}
	}
	// The tunnel is named or not: both are left out, and said the same.
	// Nothing is named as it was not: an empty word is said as it stands.
	file := `{"version": 11, "address": "10.10.0.2", "role": "", "port": null, "transport": 7, "peers": null, "cx": null}`
	c, err := ParseConfig([]byte(file))
	if err != nil {
		t.Fatalf("a file of version 11 that says nothing of its tunnel is refused: %v", err)
	}
	if want := []string{`role ("")`, "port", `transport (7)`, "peers (0)"}; !slices.Equal(c.LeftOut, want) {
		t.Errorf("LeftOut is %q; want %q", c.LeftOut, want)
	}
}

// capture is a machine that captures, as config.json has it: the route to
// everything next to the network of the adapter.
func capture() Config {
	c := DefaultConfig()
	c.Routes = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("10.10.0.0/24")}
	c.DNS = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	return c
}

// TestCaptureNeedsTheNetworkOfTheAdapter: under capture the stack would
// send on into the network of the adapter, out by the card, if the file
// did not name it. So the file has to, and one that has only the route to
// everything is refused, with a line that says what to write.
func TestCaptureNeedsTheNetworkOfTheAdapter(t *testing.T) {
	c := capture()
	if err := c.Validate(); err != nil {
		t.Fatalf("a capture next to the network of the adapter is refused: %v", err)
	}
	if nets := c.AdapterNetworks(); len(nets) != 1 || nets[0].String() != "10.10.0.0/24" {
		t.Errorf("the adapter networks are %v; want 10.10.0.0/24 alone: the route to everything is not one", nets)
	}
	c.Routes = c.Routes[:1]
	err := c.Validate()
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "no network of the adapter") ||
		!strings.Contains(err.Error(), `"0.0.0.0/0", "10.10.0.0/24"`) {
		t.Errorf("a file with the route to everything alone gave %v; want ErrInvalid, and what to write", err)
	}
	// A network of the adapter that has the address of the machine is
	// not enough for its second address: each has to be in one.
	c = capture()
	c.SecondAddress = netip.MustParseAddr("fd00::2")
	c.Routes = append(c.Routes, netip.MustParsePrefix("::/0"))
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "fd00::2") {
		t.Errorf("a capture of two families with no network for the second address gave %v; want ErrInvalid about fd00::2", err)
	}
	c.Routes = append(c.Routes, netip.MustParsePrefix("fd00::/64"))
	if err := c.Validate(); err != nil {
		t.Errorf("a capture of two families with a network for each address is refused: %v", err)
	}
	// Without capture the file names what it likes: nothing comes to the
	// adapter that a route of the file does not name.
	plain := DefaultConfig()
	plain.Routes = nil
	if err := plain.Validate(); err != nil {
		t.Errorf("a machine with no route is refused: %v", err)
	}
}

// TestADNSServerInTheNetworkOfTheAdapterIsRefused: the stack sends nothing
// on there, and nothing answers before part 4, so the name would never be
// looked up.
func TestADNSServerInTheNetworkOfTheAdapterIsRefused(t *testing.T) {
	c := DefaultConfig()
	c.DNS = []netip.Addr{netip.MustParseAddr("10.10.0.1")}
	err := c.Validate()
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "dns 10.10.0.1 is in the network of the adapter") {
		t.Errorf("a DNS server in the network of the adapter gave %v; want ErrInvalid", err)
	}
	// The defaults of a capture are outside it.
	if c := capture(); len(c.Servers()) != 1 || c.Servers()[0].String() != "1.1.1.1" {
		t.Errorf("a capture without a DNS server in the file has %v; want the default that its routes reach", c.Servers())
	}
}

// TestAPrivateKeyThatIsThereIsLeftWhereItIs: the program makes no key any
// more, reads none, and takes none away. What an older program left in the
// state folder stays, and nothing is said of it.
func TestAPrivateKeyThatIsThereIsLeftWhereItIs(t *testing.T) {
	s := testStore(t)
	path := filepath.Join(s.Dir(), "private.key")
	if err := os.WriteFile(path, []byte("what a program of before left here"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUp(false); err != nil {
		t.Fatalf("SetUp gave %v", err)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "what a program of before left here" {
		t.Errorf("private.key is %q, %v; want what was there", got, err)
	}
	if names := listDir(t, s.Dir()); !slices.Contains(names, ConfigFile) || !slices.Contains(names, "private.key") {
		t.Errorf("the state folder has %v", names)
	}
}

// TestAFileOfVersion12IsReadForPart13: the step of version 13 keeps what
// the file says (R-Fixing-16). The file of version 12 has the word
// decide of nothing and no time limit: an instance without the word
// decides nothing, and the limit is what a file without ask_ms says.
func TestAFileOfVersion12IsReadForPart13(t *testing.T) {
	file := `{
	  "version": 12,
	  "address": "10.10.0.2",
	  "routes": ["10.10.0.0/24"],
	  "mtu": 1420,
	  "filter": {"default": "deny", "allow": ["10.0.0.0/8 tcp 443"], "deny": []},
	  "cx": {"instances": [{"name": "w", "file": "w.cx", "autostart": true,
	    "control": ["status", "lists"]}]}
	}`
	cfg, err := ParseConfig([]byte(file))
	if err != nil {
		t.Fatalf("the file of version 12 is refused: %v", err)
	}
	if cfg.Version != ConfigVersion {
		t.Errorf("the version read is %d; want %d", cfg.Version, ConfigVersion)
	}
	if len(cfg.Filter.Allow) != 1 || cfg.Filter.Allow[0].String() != "10.0.0.0/8 tcp 443" {
		t.Errorf("the allow list is %v; want the rule with its port", cfg.Filter.Allow)
	}
	if len(cfg.CX.Instances) != 1 {
		t.Fatalf("%d instances; want the one", len(cfg.CX.Instances))
	}
	w := cfg.CX.Instances[0]
	if w.Name != "w" || !w.Autostart {
		t.Errorf("the instance is %+v; want w, kept as it is", w)
	}
	if slices.Contains(w.Control, "decide") {
		t.Error("the instance decides; a file of version 12 says the word decide nowhere")
	}
	if cfg.CX.AskMs != AskMsDefault && cfg.CX.AskMs != 0 {
		t.Errorf("the time limit is %d; want what a file without it says", cfg.CX.AskMs)
	}
	// The file is written whole, and read again.
	out, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseConfig(out)
	if err != nil {
		t.Fatalf("the file that was written is refused: %v (from %s)", err, out)
	}
	if !slices.EqualFunc(again.CX.Instances, cfg.CX.Instances,
		func(a, b CXInstance) bool { return a.Name == b.Name && a.File == b.File }) {
		t.Errorf("the instance changed on the way round: %+v to %+v",
			cfg.CX.Instances, again.CX.Instances)
	}
}
