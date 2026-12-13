package state

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/skycoin/tuntap/internal/filter"
)

// A rule with a protocol and a port in config.json (M-Fixing, part 2;
// docs/design/M-Fixing.md, sections 3, 8 and 14). A rule is its text in
// the file, so the text grows and nothing else.

// TestParseConfigReadsARuleWithAProtocolAndAPort: whatever version the
// file names, a rule is read as its text. It comes back as it is kept,
// sorted as the filter keeps it, and the file is of the version of this
// program.
func TestParseConfigReadsARuleWithAProtocolAndAPort(t *testing.T) {
	for version := firstConfigVersion; version <= ConfigVersion; version++ {
		doc := `{"version": ` + strconv.Itoa(version) + `, "address": "10.10.0.2", "filter": {
	  "default": "deny",
	  "allow": ["10.20.0.0/16 tcp 443", "fd00::/64 udp 53-54", "10.20.0.7 icmp", "0.0.0.0/0"],
	  "deny": ["0.0.0.0/0 tcp 80", "10.20.9.0/24 udp 6881-6999", "fd00::/8 icmp"]
	}}`
		got, err := ParseConfig([]byte(doc))
		if err != nil {
			t.Fatalf("version %d: %v", version, err)
		}
		if got.Version != ConfigVersion {
			t.Errorf("version %d: the file is read as version %d, want %d", version, got.Version, ConfigVersion)
		}
		want := Filter{Default: DefaultDeny,
			Allow: []Rule{mustRule("0.0.0.0/0"), mustRule("10.20.0.0/16 tcp 443"),
				mustRule("10.20.0.7/32 icmp"), mustRule("fd00::/64 udp 53-54")},
			Deny: []Rule{mustRule("0.0.0.0/0 tcp 80"),
				mustRule("10.20.9.0/24 udp 6881-6999"), mustRule("fd00::/8 icmp")}}
		if got.Filter.Default != want.Default || !sameRules(got.Filter.Allow, want.Allow) ||
			!sameRules(got.Filter.Deny, want.Deny) {
			t.Fatalf("version %d: the filter is %+v, want %+v", version, got.Filter, want)
		}
		// What the filter makes of it.
		rules := got.Filter.Rules()
		if rules.Default != filter.Deny || len(rules.Allow) != 4 || len(rules.Deny) != 3 ||
			rules.Deny[0].String() != "0.0.0.0/0 tcp 80" || rules.Allow[3].Proto != 17 ||
			rules.Allow[3].First != 53 || rules.Allow[3].Last != 54 {
			t.Errorf("version %d: the filter takes %+v", version, rules)
		}
		// What the server writes.
		data, err := json.Marshal(got.Filter)
		if err != nil {
			t.Fatal(err)
		}
		if want := `{"default":"deny","allow":["0.0.0.0/0","10.20.0.0/16 tcp 443",` +
			`"10.20.0.7/32 icmp","fd00::/64 udp 53-54"],` +
			`"deny":["0.0.0.0/0 tcp 80","10.20.9.0/24 udp 6881-6999","fd00::/8 icmp"]}`; string(data) != want {
			t.Errorf("version %d: the filter is written as %s, want %s", version, data, want)
		}
	}

	// A file of version 10, the last without such a rule, is read as it
	// is: its rules say no protocol, and come back as they do today.
	file := `{"version": 10, "address": "10.10.0.2", "transport": "none", "routes": ["10.10.0.0/24"],
	  "filter": {"allow": ["10.20.0.1", "10.20.0.0/16"]}}`
	got, err := ParseConfig([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if texts := ruleTexts(got.Filter.Allow); !slices.Equal(texts, []string{"10.20.0.0/16", "10.20.0.1/32"}) ||
		got.Version != ConfigVersion || got.Transport != TransportNone {
		t.Errorf("a file of version 10 is read with %q and version %d; want its two rules as they are kept, and version %d",
			texts, got.Version, ConfigVersion)
	}
}

// ruleTexts is a list of the filter as its texts.
func ruleTexts(rules []Rule) []string {
	out := make([]string, 0, len(rules))
	for _, r := range rules {
		out = append(out, r.String())
	}
	return out
}

// TestParseConfigRefusesWhatIsNoRuleWithAProtocolAndAPort.
func TestParseConfigRefusesWhatIsNoRuleWithAProtocolAndAPort(t *testing.T) {
	tests := []struct {
		name string
		doc  string
		want string // is in the error
	}{
		{"a port without a protocol", `{"version": 11, "filter": {"deny": ["0.0.0.0/0 80"]}}`,
			`"0.0.0.0/0 80": the word after an address or a network is a protocol`},
		{"a protocol that a rule cannot name", `{"version": 11, "filter": {"deny": ["10.0.0.0/8 sctp"]}}`,
			`"10.0.0.0/8 sctp": the word after an address or a network is a protocol`},
		{"a port with icmp", `{"version": 11, "filter": {"deny": ["10.0.0.0/8 icmp 8"]}}`,
			`"10.0.0.0/8 icmp 8": icmp has no port`},
		{"a row that is backwards", `{"version": 11, "filter": {"deny": ["0.0.0.0/0 udp 6999-6881"]}}`,
			`after its last one`},
		{"the port zero", `{"version": 11, "filter": {"deny": ["0.0.0.0/0 tcp 0"]}}`,
			`the port is one`},
		{"a fourth word", `{"version": 11, "filter": {"deny": ["0.0.0.0/0 tcp 80 443"]}}`,
			`a rule is an address or a network, a protocol and a port`},
		{"the same rule twice, in two spellings", `{"version": 11, "filter": {"allow": ["10.0.0.0/8 tcp 443", "10.0.0.0/8 tcp 443-443"]}}`,
			"the allow list has the rule 10.0.0.0/8 tcp 443 twice"},
		{"a rule with bits after the network, and a port", `{"version": 11, "filter": {"deny": ["10.0.0.9/24 tcp 80"]}}`,
			`"10.0.0.9/24 tcp 80": 10.0.0.9/24 has bits after the network; write it as 10.0.0.0/24`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig([]byte(tt.doc))
			if err == nil {
				t.Fatalf("the document was accepted:\n%s", tt.doc)
			}
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got error %q, it must say that the config is invalid and %q", err, tt.want)
			}
		})
	}
	// A version above the one of this program is refused, as ever.
	if _, err := ParseConfig([]byte(`{"version": ` + strconv.Itoa(ConfigVersion+1) + `}`)); !errors.Is(err, ErrInvalid) {
		t.Errorf("a file of version %d is read, %v; want it refused", ConfigVersion+1, err)
	}
}

// TestSetFilterKeepsARuleWithAPort: a rule with a protocol and a port is
// saved as its text, and read back as the same rule.
func TestSetFilterKeepsARuleWithAPort(t *testing.T) {
	s := testStore(t)
	f := Filter{Default: DefaultAllow,
		Allow: []Rule{mustRule("10.0.0.0/8 tcp 443")},
		Deny:  []Rule{mustRule("0.0.0.0/0 tcp 80"), mustRule("fd00::/16 udp 6881-6999")}}
	if err := s.SetFilter(f); err != nil {
		t.Fatalf("SetFilter gave %v", err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Filter.Default != f.Default || !sameRules(got.Filter.Allow, f.Allow) ||
		!sameRules(got.Filter.Deny, f.Deny) {
		t.Errorf("after SetFilter the lists are %+v, want %+v", got.Filter, f)
	}
	text := readFile(t, filepath.Join(s.Dir(), ConfigFile))
	for _, want := range []string{`"version": ` + strconv.Itoa(ConfigVersion) + `,`,
		`"10.0.0.0/8 tcp 443"`, `"0.0.0.0/0 tcp 80"`, `"fd00::/16 udp 6881-6999"`} {
		if !strings.Contains(text, want) {
			t.Errorf("config.json has no %s:\n%s", want, text)
		}
	}
	// What cannot be used is refused, and the file stays as it was.
	before := readFile(t, filepath.Join(s.Dir(), ConfigFile))
	for name, bad := range map[string]Rule{
		"a port without a protocol": {Net: mustRule("10.0.0.0/8").Net, First: 443, Last: 443},
		"a row that is not a row":   {Net: mustRule("10.0.0.0/8").Net, Proto: 6, First: 7000, Last: 6881},
		"a protocol that is none":   {Net: mustRule("10.0.0.0/8").Net, Proto: 132},
	} {
		if err := s.SetFilter(Filter{Default: DefaultAllow, Deny: []Rule{bad}}); !errors.Is(err, ErrInvalid) {
			t.Errorf("SetFilter gives %v for %s; want it refused", err, name)
		}
	}
	if after := readFile(t, filepath.Join(s.Dir(), ConfigFile)); after != before {
		t.Errorf("a refused SetFilter changed the file")
	}
}
