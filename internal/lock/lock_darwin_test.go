//go:build darwin

package lock

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The tests of this file need no rights: pf is stood in for, the files of
// the lock are written in a folder of the test, and the rules are read for
// real by pfctl, which reads without loading (pfctl -n). What root alone
// can do is in lock_darwin_root_test.go.

// places points the files of the lock at a folder of the test: the main
// ruleset, and the file of the anchor. It makes the state folder of the
// test, and returns both paths.
func places(t *testing.T) (main, anchor string) {
	t.Helper()
	root := t.TempDir()
	main = filepath.Join(root, "pf.conf")
	anchor = filepath.Join(root, "Application Support", "tuntap", "pf.conf")
	oldMain, oldAnchor := mainRules, anchorAt
	mainRules = main
	anchorAt = func() string { return anchor }
	t.Cleanup(func() { mainRules, anchorAt = oldMain, oldAnchor })
	if err := os.MkdirAll(filepath.Dir(anchor), 0o755); err != nil {
		t.Fatal(err)
	}
	// The main ruleset of Apple, as it is on this machine.
	apple, err := os.ReadFile("/etc/pf.conf")
	if err != nil {
		apple = []byte("#\n# com.apple anchor point\n#\nanchor \"com.apple/*\"\n" +
			"load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n")
	}
	// Without the lines of ours, which are in it when tuntap is installed.
	without, _ := withoutAnchor(string(apple))
	if err := os.WriteFile(main, []byte(without), 0o644); err != nil {
		t.Fatal(err)
	}
	return main, anchor
}

// pf is pf as a test keeps it: what pfctl would load, flush and say.
type pf struct {
	mu      sync.Mutex
	calls   []string
	named   string // the name of the adapter that stands in
	enabled bool   // what "pfctl -s info" says first
	main    string // what "pfctl -sr" prints
	anchor  string // what "pfctl -a com.skycoin.tuntap -sr" prints
	// refuse is what pfctl says when it reads a file of rules, as of one
	// it does not take.
	refuse string
	// tokens are the references that pf counts: "pfctl -E" gives one, and
	// pf goes off with the last. noToken makes -E print none. stuck makes
	// -X fail.
	tokens  []string
	given   int
	noToken bool
	stuck   bool
	// cleared is how often what pf let through was forgotten; keeps makes
	// that fail.
	cleared int
	keeps   bool
}

// pfToken is the token number n of the fake: as long a number as macOS
// prints, more than 32 bits.
func pfToken(n int) string { return strconv.Itoa(1809440486742197080 + n) }

// another makes another program have pf on, with a reference of its own.
func (p *pf) another() { p.enabled, p.tokens = true, append(p.tokens, "7") }

// use makes p what pfctl talks to for the test. mainText is the main
// ruleset as the kernel has it.
func (p *pf) use(t *testing.T, mainText string) {
	t.Helper()
	p.main = mainText
	old := pfctl
	pfctl = p.run
	newProcess()
	t.Cleanup(func() { pfctl = old; newProcess() })
}

// newProcess forgets what this process knows of pf, as a new server does.
func newProcess() { enabled, noToken, made = false, false, "" }

func (p *pf) run(args ...string) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls = append(p.calls, strings.Join(args, " "))
	return p.act(args)
}

// act is what pfctl does, as pf answers it.
func (p *pf) act(args []string) (string, error) {
	if args[0] == "-n" {
		// Read, and nothing loaded.
		if p.refuse != "" {
			return p.refuse + "\n", errors.New("exit status 1")
		}
		return "", nil
	}
	switch strings.Join(args, " ") {
	case "-s info":
		if p.enabled {
			return "Status: Enabled\nDebug: Urgent\n", nil
		}
		return "Status: Disabled\nDebug: Urgent\n", nil
	case "-sr":
		return p.main, nil
	case "-E":
		p.enabled = true
		if p.noToken {
			return "pf enabled\n", nil
		}
		p.given++
		p.tokens = append(p.tokens, pfToken(p.given))
		// As macOS 27.2 prints it.
		return "pf enabled\nToken : " + pfToken(p.given) + "\nNo ALTQ support in kernel\n" +
			"ALTQ related functions disabled.\n", nil
	case "-F states":
		if p.keeps {
			return "", errors.New("exit status 1")
		}
		p.cleared++
		return "", nil
	case "-a " + Anchor + " -sr":
		return p.anchor, nil
	case "-a " + Anchor + " -F all":
		p.anchor = ""
		return "", nil
	}
	if len(args) == 2 && args[0] == "-X" {
		at := slices.Index(p.tokens, args[1])
		if p.stuck {
			return "pfctl: DIOCSTOPREF: Resource busy\n", errors.New("exit status 1")
		}
		if at < 0 {
			return "pfctl: pf: token invalid\n", errors.New("exit status 1")
		}
		p.tokens = slices.Delete(p.tokens, at, at+1)
		p.enabled = len(p.tokens) > 0
		return "", nil
	}
	if len(args) == 4 && args[0] == "-a" && args[1] == Anchor && args[2] == "-f" {
		data, err := os.ReadFile(args[3])
		if err != nil {
			return "", err
		}
		p.anchor = string(data)
		return "", nil
	}
	if args[0] == "-f" {
		// The main ruleset is loaded from its file, as at a boot: the
		// anchors it names are loaded from their files with it.
		data, err := os.ReadFile(args[1])
		if err != nil {
			return "", err
		}
		p.main = ""
		for line := range strings.Lines(string(data)) {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			p.main += line
			if from, ok := strings.CutPrefix(trimmed, `load anchor "`+Anchor+`" from `); ok {
				data, err := os.ReadFile(strings.Trim(from, `"`))
				if err != nil {
					return "", err
				}
				p.anchor = string(data)
			}
		}
		return "", nil
	}
	return "", errors.New("pfctl: the test knows no " + strings.Join(args, " "))
}

// asked is what pfctl was asked, one line for each call.
func (p *pf) asked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.calls...)
}

// rulesOfApple is the rules of Apple's main ruleset, as the kernel has
// them: without the comments.
func rulesOfApple(t *testing.T, main string) string {
	t.Helper()
	data, err := os.ReadFile(main)
	if err != nil {
		t.Fatal(err)
	}
	var rules strings.Builder
	for line := range strings.Lines(string(data)) {
		if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			rules.WriteString(line)
		}
	}
	return rules.String()
}

// readPfctl makes pfctl read a file of rules, without loading it. It says
// whether pf takes it.
func readPfctl(t *testing.T, args ...string) bool {
	t.Helper()
	if _, err := os.Stat(pfctlTool); err != nil {
		t.Skip("this machine has no pfctl")
	}
	out, err := exec.Command(pfctlTool, append([]string{"-n"}, args...)...).CombinedOutput()
	if err == nil {
		return true
	}
	// Before what pfctl says of -f: its warning that rules could be
	// flushed, which -n does not do.
	said, _, _ := strings.Cut(string(out), "\nanchor")
	t.Logf("pfctl %s: %v: %s", strings.Join(args, " "), err, said)
	return false
}

// TestTheRulesOfTheLockAreTakenByPf: what the lock writes is read by
// pfctl, the tool of the system, for real.
func TestTheRulesOfTheLockAreTakenByPf(t *testing.T) {
	for _, c := range []struct {
		name string
		stay bool
	}{
		{"utun3", false}, {"utun3", true}, {"", false}, {"", true},
	} {
		file := filepath.Join(t.TempDir(), "rules.conf")
		if err := os.WriteFile(file, []byte(ruleset(c.name, c.stay)), 0o600); err != nil {
			t.Fatal(err)
		}
		if !readPfctl(t, "-a", Anchor, "-f", file) {
			t.Errorf("pf does not take the rules for the adapter %q (stay %v)", c.name, c.stay)
		}
	}
}

// TestWhatTheRulesOfTheLockSay: what goes through and what is stopped,
// for every family and way, with the adapter and without.
func TestWhatTheRulesOfTheLockSay(t *testing.T) {
	for _, stay := range []bool{false, true} {
		rules := strings.Split(strings.TrimSuffix(ruleset("utun3", stay), "\n"), "\n")
		label := ` label "` + labelName + `"`
		if stay {
			label = ` label "` + stayLabel + `"`
		}
		var blocks, users, pings []string
		sawAdapter, sawLoopback := false, false
		for _, rule := range rules {
			if strings.HasPrefix(rule, "#") {
				continue
			}
			if !strings.Contains(rule, " quick ") {
				t.Errorf("a rule is not quick, and what comes after it decides: %s", rule)
			}
			if !strings.HasSuffix(rule, label) {
				t.Errorf("a rule is not known as ours (stay %v): %s", stay, rule)
			}
			switch {
			case strings.HasPrefix(rule, "block"):
				blocks = append(blocks, rule)
			case strings.Contains(rule, " user "):
				users = append(users, rule)
			case strings.Contains(rule, "icmp"):
				pings = append(pings, rule)
			}
			sawAdapter = sawAdapter || rule == "pass quick on utun3 all"+label
			sawLoopback = sawLoopback || strings.HasPrefix(rule, "pass quick on lo0 all")
		}
		if !sawAdapter || !sawLoopback {
			t.Errorf("the loopback and the adapter do not both go through (stay %v)", stay)
		}
		// A whole lock: a block for every family and way, for all that
		// is left.
		for _, want := range []string{
			"block drop out quick inet all", "block drop in quick inet all",
			"block drop out quick inet6 all", "block drop in quick inet6 all",
		} {
			if !containsRule(blocks, want+label) {
				t.Errorf("the rules have no %q (stay %v)", want, stay)
			}
		}
		// A connection is refused at once, and a datagram is told there
		// is no way.
		for _, want := range []string{
			"block return-rst out quick inet proto tcp all",
			"block return out quick inet proto udp all",
			"block return-rst out quick inet6 proto tcp all",
			"block return out quick inet6 proto udp all",
		} {
			if !containsRule(blocks, want+label) {
				t.Errorf("the rules have no %q (stay %v)", want, stay)
			}
		}
		// The user is asked of TCP and UDP alone: of what the program
		// sends on, and of DHCP, out and in.
		if len(users) != 8 {
			t.Errorf("%d rules name a user; want four of TCP and UDP, and four of DHCP: %v", len(users), users)
		}
		for _, rule := range users {
			if strings.Contains(rule, " port ") {
				continue // DHCP: TestNoProgramGetsAroundTheLockByThePortsOfDHCP
			}
			if !strings.HasPrefix(rule, "pass out quick inet") ||
				!(strings.Contains(rule, " proto tcp ") || strings.Contains(rule, " proto udp ")) ||
				!strings.Contains(rule, "user root") || !strings.Contains(rule, "keep state") {
				t.Errorf("a rule that names the user is not what the program sends on: %s", rule)
			}
		}
		// The pings name no user: pf finds no socket for ICMP.
		if len(pings) != 3 {
			t.Errorf("%d rules are of ICMP; want the two pings and the neighbour discovery: %v", len(pings), pings)
		}
		for _, rule := range pings {
			if strings.Contains(rule, " user ") {
				t.Errorf("a rule of ICMP names a user, which pf cannot know: %s", rule)
			}
		}
		// Without the adapter nothing passes on one.
		for _, rule := range strings.Split(ruleset("", stay), "\n") {
			if strings.HasPrefix(rule, "pass quick on utun") {
				t.Errorf("the rules without an adapter pass on one: %s", rule)
			}
			if strings.Contains(rule, "echoreq") {
				t.Errorf("the rules without an adapter let every ping out (S7-01): %s", rule)
			}
		}
	}
}

// containsRule says whether rules has rule as it is.
func containsRule(rules []string, rule string) bool {
	for _, r := range rules {
		if r == rule {
			return true
		}
	}
	return false
}

// TestTheAnchorIsNamedInTheMainRulesetBeforeTheFirstRule: install puts
// the lines of the anchor before every rule of Apple's, once, and
// uninstall takes them out again, leaving what was there. pfctl reads
// the main ruleset with our lines in it for real.
func TestTheAnchorIsNamedInTheMainRulesetBeforeTheFirstRule(t *testing.T) {
	main, anchor := places(t)
	apple, err := os.ReadFile(main)
	if err != nil {
		t.Fatal(err)
	}
	with, changed := withAnchor(string(apple))
	if !changed {
		t.Fatal("withAnchor changed nothing")
	}
	if again, changed := withAnchor(with); changed || again != with {
		t.Error("a main ruleset that names the anchor is changed again")
	}
	// Before the first filtering rule of Apple's, and after its
	// translation rules: pf takes them in that order.
	ours := strings.Index(with, `anchor "`+Anchor+`"`)
	theirs := strings.Index(with, "\nanchor \"com.apple/*\"") // not scrub-anchor and the other translation rules
	translation := strings.Index(with, "dummynet-anchor")
	if ours < 0 || theirs < 0 || ours > theirs || translation < 0 || ours < translation ||
		!strings.Contains(with, `load anchor "`+Anchor+`" from "`+anchor+`"`) {
		t.Errorf("the lines of the anchor are not between the translation rules of Apple's and its first filtering rule:\n%s", with)
	}
	if strings.Count(with, `anchor "`+Anchor+`"`) != 2 {
		t.Errorf("the anchor is named %d times; want twice: by the anchor, and by its load",
			strings.Count(with, `anchor "`+Anchor+`"`))
	}
	// Taken out again: what was there is as it was.
	back, changed := withoutAnchor(with)
	if !changed || back != string(apple) {
		t.Errorf("taking the lines of the anchor out does not give the ruleset as it was:\n%s", back)
	}
	if same, changed := withoutAnchor(string(apple)); changed || same != string(apple) {
		t.Error("a main ruleset without our lines is changed")
	}
	// A main ruleset with no rule at all, and one without its last newline.
	onlyComments := "# a\n# b\n"
	if with, _ := withAnchor(onlyComments); !strings.HasPrefix(with, onlyComments) ||
		!strings.Contains(with, `anchor "`+Anchor+`"`) {
		t.Errorf("in a ruleset of comments alone:\n%s", with)
	}
	if with, _ := withAnchor("pass quick on lo0 all"); !strings.HasSuffix(with, "\n\npass quick on lo0 all") ||
		!strings.Contains(with, `anchor "`+Anchor+`"`) {
		t.Errorf("in a ruleset of one rule, without its last newline:\n%s", with)
	}
	// Not before a translation rule: pf takes its rules in order.
	if with, _ := withAnchor("nat-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"); !strings.HasPrefix(with, "nat-anchor") {
		t.Errorf("our lines came before a translation rule:\n%s", with)
	}

	// The system's pfctl reads what install writes: the main ruleset with
	// our lines, and the file of the anchor with the rules in it.
	if err := os.WriteFile(anchor, []byte(ruleset("utun3", true)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(main, []byte(with), 0o644); err != nil {
		t.Fatal(err)
	}
	if !readPfctl(t, "-f", main) {
		t.Error("pf does not take the main ruleset with the lines of the anchor in it")
	}
}

// TestWhatPfPrintsIsRead: a whole lock is one with a block for every
// family and way, under an anchor the main ruleset names, with pf on.
func TestWhatPfPrintsIsRead(t *testing.T) {
	_, _ = places(t)
	p := &pf{}
	p.use(t, rulesOfApple(t, mainRules))
	mainWith := rulesOfApple(t, mainRules) + "anchor \"" + Anchor + "\"\n"

	// pf off: nothing is on.
	if on, err := (Locker{}).State(); err != nil || on.On || on.Stays {
		t.Errorf("with pf off: %+v, %v; want nothing on", on, err)
	}
	// pf on, and no anchor of ours in the main ruleset.
	p.enabled = true
	if on, err := (Locker{}).State(); err != nil || on.On {
		t.Errorf("pf on without our anchor: %+v, %v; want nothing on", on, err)
	}
	// The anchor is named, and has the rules: on.
	p.main = mainWith
	p.anchor = printed(ruleset("utun3", false))
	on, err := (Locker{}).State()
	if err != nil || !on.On || on.Stays || !on.AsMade {
		t.Errorf("the lock on, not staying: %+v, %v; want on, not staying", on, err)
	}
	// Rules that stay.
	p.anchor = printed(ruleset("utun3", true))
	if on, err := (Locker{}).State(); err != nil || !on.On || !on.Stays {
		t.Errorf("the lock on, staying: %+v, %v; want on and staying", on, err)
	}
	// Part of a lock is no lock: a family missing, a way missing.
	for _, missing := range []string{"block drop in quick inet all", "block drop out quick inet6 all"} {
		p.anchor = withoutLine(printed(ruleset("", true)), printedLine(missing))
		if on, err := (Locker{}).State(); err != nil || on.On {
			t.Errorf("without %s: %+v, %v; want not on", missing, on, err)
		}
	}
	// What this process loaded names an adapter, and what pf has names
	// none: not as made.
	made = "utun3"
	p.anchor = printed(ruleset("", true))
	if on, err := (Locker{}).State(); err != nil || !on.On || on.AsMade {
		t.Errorf("the rules name no adapter, as made names one: %+v, %v; want on, not as made", on, err)
	}
	// pfctl that cannot be asked: an error, and not that the lock is off.
	old := pfctl
	pfctl = func(...string) (string, error) { return "", errors.New("pf is gone") }
	if _, err := (Locker{}).State(); err == nil {
		t.Error("State with a pfctl that fails gave no error")
	}
	pfctl = old
}

// printed is how pfctl prints a file of rules: without the comments.
func printed(rules string) string {
	var out strings.Builder
	for line := range strings.Lines(rules) {
		if !strings.HasPrefix(line, "#") {
			out.WriteString(line)
		}
	}
	return out.String()
}

// printedLine is one rule as pfctl prints it, with the label of the lock.
func printedLine(rule string) string {
	return rule + ` label "` + stayLabel + `"` + "\n"
}

// withoutLine is rules without one line of it.
func withoutLine(rules, line string) string {
	return strings.Replace(rules, line, "", 1)
}

// TestTheLockGoesOnAndOff: with pf standing in, enable puts the rules in
// the anchor and makes pf on, and disable takes them off; the kill switch
// leaves at a boot what needs no adapter, and only then.
func TestTheLockGoesOnAndOff(t *testing.T) {
	main, anchor := places(t)
	apple := rulesOfApple(t, main)
	p := &pf{}
	p.use(t, apple)
	adapted := standIn(t)
	if iface, err := net.InterfaceByIndex(int(adapted)); err == nil {
		p.named = iface.Name
	}

	// The lock goes on: pf learns the anchor, the rules are read and then
	// loaded, and pf is enabled.
	on, err := (Locker{}).Enable(Options{Tunnel: adapted})
	if err != nil || !on {
		t.Fatalf("Enable: on %v, %v", on, err)
	}
	want := []string{
		"-sr",
		"-n -f", // the new main ruleset, in a file of a moment
		"-f " + main,
		"-n -a " + Anchor + " -f",
		"-a " + Anchor + " -f",
		"-E",
		"-s info", "-sr", "-a " + Anchor + " -sr",
	}
	if got := p.asked(); !askedLike(got, want) {
		t.Errorf("pfctl was asked %v; want %v", got, want)
	}
	if p.anchor != ruleset(p.named, false) {
		t.Errorf("the anchor holds:\n%s\nwant the rules of the lock with the adapter", p.anchor)
	}
	if what, err := (Locker{}).State(); err != nil || !what.On || what.Stays || !what.AsMade {
		t.Errorf("after Enable: %+v, %v; want on, not staying, as made", what, err)
	}
	if data, _ := os.ReadFile(anchor); len(data) != 0 {
		t.Errorf("with the kill switch off the file of a boot holds %q; want nothing", data)
	}
	with, _ := os.ReadFile(main)
	if !strings.Contains(string(with), `anchor "`+Anchor+`"`) || !strings.HasPrefix(string(with), "#") {
		t.Errorf("the main ruleset does not name the anchor:\n%s", with)
	}

	// Enable again changes the rules where they are: the anchor is known.
	on, err = (Locker{}).Enable(Options{Tunnel: adapted, Stay: true})
	if err != nil || !on {
		t.Fatalf("Enable with the kill switch: on %v, %v", on, err)
	}
	if p.anchor != ruleset(p.named, true) {
		t.Error("the anchor was not loaded anew with the rules that stay")
	}
	// What a boot loads: the rules that stay, and no adapter.
	if data, _ := os.ReadFile(anchor); string(data) != ruleset("", true) {
		t.Errorf("the file of a boot holds:\n%s\nwant the rules that stay, with no adapter", data)
	}
	if what, err := (Locker{}).State(); err != nil || !what.On || !what.Stays || !what.AsMade {
		t.Errorf("after Enable with the kill switch: %+v, %v; want on, staying, as made", what, err)
	}
	// A boot, or "pfctl -f", loads the file: a whole lock that stays, but
	// not as made, as it names no adapter. The server puts it on again.
	if _, err := p.run("-f", main); err != nil {
		t.Fatal(err)
	}
	if what, err := (Locker{}).State(); err != nil || !what.On || !what.Stays || what.AsMade {
		t.Errorf("after a load from the files: %+v, %v; want on, staying, not as made", what, err)
	}

	// Disable: the rules go, the file of a boot is emptied, and pf, which
	// this process enabled, is let go.
	on, err = (Locker{}).Disable()
	if err != nil || on || p.enabled || p.anchor != "" {
		t.Errorf("Disable: on %v, %v; pf enabled %v, the anchor holds %q; want off", on, err, p.enabled, p.anchor)
	}
	if data, _ := os.ReadFile(anchor); len(data) != 0 {
		t.Errorf("after Disable the file of a boot holds %q; want nothing", data)
	}
	// Let go by the token that -E gave: without it pfctl refuses -X (the
	// root test of 21 December 2026).
	if !sawOnce(p.asked(), "-E") || !sawOnce(p.asked(), "-X "+pfToken(1)) || p.given != 1 {
		t.Errorf("pf was not enabled with a reference and let go by its token: %v", p.asked())
	}

	// pf that another program has on is left on, and the lock has a
	// reference of its own: it stays on when the other lets pf go.
	p.another()
	if on, err := (Locker{}).Enable(Options{}); err != nil || !on {
		t.Fatalf("Enable with pf on already: on %v, %v", on, err)
	}
	if len(p.tokens) != 2 {
		t.Errorf("the references of pf are %v; want the one of the other program and one of the lock", p.tokens)
	}
	if _, err := (Locker{}).Disable(); err != nil || !p.enabled || !slices.Equal(p.tokens, []string{"7"}) {
		t.Errorf("Disable with pf of another program: %v, enabled %v; want no error, and pf on", err, p.enabled)
	}

	// What pf refuses changes nothing: the rules that were on still are.
	if on, err := (Locker{}).Enable(Options{}); err != nil || !on {
		t.Fatalf("Enable: on %v, %v", on, err)
	}
	before := p.anchor
	p.refuse = "rules.conf:3: syntax error"
	on, err = (Locker{}).Enable(Options{Tunnel: adapted})
	if err == nil || !strings.Contains(err.Error(), "pf does not take the rules") {
		t.Errorf("Enable with rules pf does not take: %v; want it said", err)
	}
	if !on || p.anchor != before {
		t.Errorf("a change that was refused changed something: on %v; the anchor holds %q", on, p.anchor)
	}
	p.refuse = ""

	// An adapter that is not there.
	if _, err := (Locker{}).Enable(Options{Tunnel: 65535}); err == nil ||
		!strings.Contains(err.Error(), "finding the adapter") {
		t.Errorf("Enable with an index that is no interface: %v; want it said", err)
	}

	// Uninstall: the rules, the lines of the main ruleset, and the file
	// of the anchor go.
	if err := (Locker{}).Uninstall(); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if data, err := os.ReadFile(main); err != nil || string(data) != appleText(t) {
		t.Errorf("the main ruleset after Uninstall is not as it was:\n%s", data)
	}
	if _, err := os.Stat(anchor); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file of the anchor is still there: %v", err)
	}
	if !p.enabled {
		t.Error("Uninstall let pf go although another program had it on")
	}
	// The kernel's main ruleset names the anchor no more.
	for _, line := range strings.Split(p.main, "\n") {
		if strings.TrimSpace(line) == `anchor "`+Anchor+`"` {
			t.Errorf("the kernel's main ruleset names the anchor still:\n%s", p.main)
		}
	}
}

// appleText is the main ruleset of Apple as it is on this machine, as a
// file holds it.
func appleText(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("/etc/pf.conf")
	if err != nil {
		t.Fatal(err)
	}
	// Without the lines of ours, which are in it when tuntap is installed.
	without, _ := withoutAnchor(string(data))
	return without
}

// standIn is an interface of this machine that is not the loopback, to
// stand in for the adapter: pfctl is not asked for it, and only its name
// goes in the rules. It is kept in the stand-in of pf as named.
func standIn(t *testing.T) uint64 {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback == 0 {
			return uint64(iface.Index)
		}
	}
	t.Skip("this machine has no interface but the loopback")
	return 0
}

// askedLike says whether what pfctl was asked begins like want: a line of
// want that ends before its end (a file of a moment) names the beginning
// of the line.
func askedLike(got, want []string) bool {
	if len(got) < len(want) {
		return false
	}
	for i, w := range want {
		if !strings.HasPrefix(got[i], w) {
			return false
		}
	}
	return true
}

// TestTheReferenceOfPfIsReadAndGivenBack: the token that "pfctl -E"
// prints is read from what else it prints, and given to -X as it was. When
// it prints none, the lock comes on all the same, and going off says that
// the reference stays.
func TestTheReferenceOfPfIsReadAndGivenBack(t *testing.T) {
	for out, want := range map[string]string{
		"pf enabled\nToken : 1809440486742197081\nNo ALTQ support in kernel\n": "1809440486742197081",
		"pf enabled\nToken: 42\n":            "42",
		"pf enabled\n":                       "",
		"pf enabled\nToken : not-a-number\n": "",
		"pf enabled\nToken : 12 and more\n":  "",
	} {
		if got := tokenOf(out); got != want {
			t.Errorf("tokenOf(%q) is %q; want %q", out, got, want)
		}
	}
	main, _ := places(t)
	p := &pf{}
	p.use(t, rulesOfApple(t, main))
	p.noToken = true
	if on, err := (Locker{}).Enable(Options{}); err != nil || !on {
		t.Fatalf("the lock is on: %v, %v; want on: pf was enabled, only its token is not known", on, err)
	}
	if on, err := (Locker{}).Disable(); err == nil || !strings.Contains(err.Error(), "no token") || on {
		t.Errorf("Disable: on %v, %v; want off, and an error that says the reference stays", on, err)
	}
	if !enabled || !noToken {
		t.Errorf("after Disable without a token: enabled %v, no token %v; want both", enabled, noToken)
	}
	for _, call := range p.asked() {
		if strings.HasPrefix(call, "-X") {
			t.Errorf("asked to let go a reference that was not had: %v", p.asked())
		}
	}
}

// TestTheReferenceOfAServerThatWasKilledIsLetGo: its token is in a file.
// The next server takes one of its own and lets that one go; and when no
// server comes, the lock that is taken off does it.
func TestTheReferenceOfAServerThatWasKilledIsLetGo(t *testing.T) {
	main, _ := places(t)
	p := &pf{}
	p.use(t, rulesOfApple(t, main))
	enable := func() {
		t.Helper()
		if on, err := (Locker{}).Enable(Options{}); err != nil || !on {
			t.Fatalf("Enable: on %v, %v", on, err)
		}
	}
	enable()
	enable()
	if !slices.Equal(p.tokens, []string{pfToken(1)}) {
		t.Errorf("after two changes the references are %v; want one", p.tokens)
	}
	newProcess()
	enable()
	if !slices.Equal(p.tokens, []string{pfToken(2)}) {
		t.Errorf("after the next server the references are %v; want its own alone", p.tokens)
	}
	if info, err := os.Stat(tokensAt()); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("the file of the tokens: %v, %v; want the rights 0600", info, err)
	}
	// Somebody turned pf off, and every reference with it: the next change
	// turns it on again.
	p.enabled, p.tokens = false, nil
	enable()
	if !p.enabled || !slices.Equal(p.tokens, []string{pfToken(3)}) {
		t.Errorf("after pf was turned off: on %v, %v; want on, with one reference", p.enabled, p.tokens)
	}
	// One that pf does not let go is kept for the next time, and said.
	newProcess()
	p.stuck = true
	if _, err := (Locker{}).Disable(); err == nil || !strings.Contains(err.Error(), "letting pf go") {
		t.Errorf("Disable with a pf that does not let go: %v; want it said", err)
	}
	p.stuck = false
	if _, err := (Locker{}).Disable(); err != nil || p.enabled || len(p.tokens) != 0 {
		t.Errorf("Disable by another process: %v, on %v, references %v; want pf off", err, p.enabled, p.tokens)
	}
	if _, err := os.Stat(tokensAt()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file of the tokens is still there: %v", err)
	}
}

// TestTheMainRulesetIsReadAgainOnlyWhenItMust: that takes away what other
// programs put into it. And a file that pf does not take is not written.
func TestTheMainRulesetIsReadAgainOnlyWhenItMust(t *testing.T) {
	main, _ := places(t)
	p := &pf{}
	p.use(t, rulesOfApple(t, main))
	before, _ := os.ReadFile(main)
	p.refuse = "pf.conf:3: syntax error"
	if err := (Locker{}).Install(); err == nil || !strings.Contains(err.Error(), "left as it was") {
		t.Errorf("Install with a file pf does not take: %v; want it said", err)
	}
	if after, _ := os.ReadFile(main); string(after) != string(before) {
		t.Errorf("the main ruleset was changed although pf does not take it:\n%s", after)
	}
	p.refuse = ""
	loads := func() (n int) {
		for _, call := range p.asked() {
			if call == "-f "+main {
				n++
			}
		}
		return n
	}
	if loads() != 0 {
		t.Error("a main ruleset that pf does not take was loaded")
	}
	for range 2 {
		if err := (Locker{}).Install(); err != nil {
			t.Fatal(err)
		}
	}
	if n := loads(); n != 1 {
		t.Errorf("two installs loaded the main ruleset %d times; want once", n)
	}
	for range 2 {
		if err := (Locker{}).Uninstall(); err != nil {
			t.Fatal(err)
		}
	}
	if n := loads(); n != 2 {
		t.Errorf("two uninstalls loaded the main ruleset %d times; want once", n-1)
	}
}

// TestLinesOfTheAnchorThatWereChangedByHandAreKnown: a comment behind one,
// other blanks, and one of the two lines alone.
func TestLinesOfTheAnchorThatWereChangedByHandAreKnown(t *testing.T) {
	_, anchor := places(t)
	apple := "nat-anchor \"com.apple/*\"\nanchor \"com.apple/*\"\n"
	name := `anchor "` + Anchor + `"`
	load := "load " + name + ` from "` + anchor + `"`
	both := "nat-anchor \"com.apple/*\"\n" + name + " # ours\n" + load + "\nanchor \"com.apple/*\"\n"
	if with, changed := withAnchor(both); changed || with != both {
		t.Errorf("lines with a comment behind them are not known:\n%s", with)
	}
	for _, left := range []string{both, load + "\n" + apple, apple + "  " + name + "\t# x\n"} {
		without, changed := withoutAnchor(left)
		if !changed || without != apple {
			t.Errorf("without the anchor\n%s\nis\n%s\nwant the rules of Apple alone", left, without)
		}
	}
	// One line alone: both come, once.
	for _, left := range []string{load + "\n" + apple, name + "\n" + apple} {
		with, changed := withAnchor(left)
		if named, loaded := anchorLines(with); !changed || !named || !loaded || strings.Count(with, load) != 1 {
			t.Errorf("with the anchor\n%s\nis\n%s\nwant both lines, once", left, with)
		}
	}
	// A comment of Apple's that ends as ours does stays.
	apples := "# apple\n#\n" + name + "\n" + load + "\n"
	if without, _ := withoutAnchor(apples); without != "# apple\n#\n" {
		t.Errorf("a comment that is not ours went: %q", without)
	}
}

// TestUninstallGoesOnAfterAnError: what can go goes, and what could not is
// said. The file of the anchor stays while the main ruleset names it.
func TestUninstallGoesOnAfterAnError(t *testing.T) {
	main, anchor := places(t)
	p := &pf{}
	p.use(t, rulesOfApple(t, main))
	if on, err := (Locker{}).Enable(Options{Stay: true}); err != nil || !on {
		t.Fatal(on, err)
	}
	left := filepath.Join(filepath.Dir(anchor), ".pf-123.conf")
	if err := os.WriteFile(left, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	mainRules = filepath.Join(filepath.Dir(main), "gone", "pf.conf")
	if err := (Locker{}).Uninstall(); err == nil || !strings.Contains(err.Error(), "reading "+mainRules) {
		t.Errorf("Uninstall with a main ruleset that cannot be read: %v; want it said", err)
	}
	if data, err := os.ReadFile(anchor); err != nil || len(data) != 0 {
		t.Errorf("the file of the anchor holds %q, %v; want it there, and empty", data, err)
	}
	if p.anchor != "" || len(p.tokens) != 0 {
		t.Errorf("the rules %q and the references %v stay; want them gone all the same", p.anchor, p.tokens)
	}
	if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a file that a kill left is still there: %v", err)
	}
	mainRules = main
	if err := (Locker{}).Uninstall(); err != nil {
		t.Errorf("Uninstall again: %v", err)
	}
	if _, err := os.Stat(anchor); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file of the anchor is still there: %v", err)
	}
}

// TestTheRulesNameTheGroupOfTheService: with one, a program of root that is
// not in it is stopped. pf takes the rules.
func TestTheRulesNameTheGroupOfTheService(t *testing.T) {
	OnlyGroup(498)
	t.Cleanup(func() { OnlyGroup(0) })
	rules := ruleset("utun3", true)
	if n := strings.Count(rules, " user root group 498 "); n != 4 {
		t.Errorf("%d rules name the group; want four, of TCP and UDP:\n%s", n, rules)
	}
	for line := range strings.Lines(rules) {
		if strings.Contains(line, "user root") && !strings.Contains(line, "group 498") &&
			!strings.Contains(line, "port 67 ") && !strings.Contains(line, "port 547 ") {
			t.Errorf("a rule lets every program of root out, and is not of DHCP: %s", line)
		}
	}
	file := filepath.Join(t.TempDir(), "rules.conf")
	if err := os.WriteFile(file, []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	if !readPfctl(t, "-a", Anchor, "-f", file) {
		t.Error("pf does not take the rules with the group")
	}
}

// TestNoProgramGetsAroundTheLockByThePortsOfDHCP: any program may take the
// port of a client, so every rule asks for root, and keeps no state that
// another program with the same port would go by (S7-02).
func TestNoProgramGetsAroundTheLockByThePortsOfDHCP(t *testing.T) {
	seen := 0
	for line := range strings.Lines(ruleset("utun3", false)) {
		if !strings.Contains(line, " port ") {
			continue
		}
		seen++
		if !strings.HasPrefix(line, "pass ") || !strings.Contains(line, " user root no state ") {
			t.Errorf("a program that is not root gets by: %s", line)
		}
	}
	if seen != 4 {
		t.Errorf("%d rules name a port; want four, out and in for IPv4 and IPv6", seen)
	}
}

// TestPfForgetsWhatItLetThrough when the lock goes on, by a new server and
// with another adapter; and not while the server only changes its rules,
// which would cut what it sends on.
func TestPfForgetsWhatItLetThrough(t *testing.T) {
	main, _ := places(t)
	p := &pf{}
	p.use(t, rulesOfApple(t, main))
	adapter := standIn(t)
	for i, c := range []struct {
		name   string
		before func()
		opts   Options
		clears bool
	}{
		{"the lock goes on", nil, Options{Tunnel: adapter}, true},
		{"the kill switch goes on", nil, Options{Tunnel: adapter, Stay: true}, false},
		{"the adapter is gone", nil, Options{Stay: true}, true},
		{"nothing changes", nil, Options{Stay: true}, false},
		{"another server", newProcess, Options{Stay: true}, true},
		{"off, and on again", func() { _, _ = Locker{}.Disable() }, Options{Stay: true}, true},
	} {
		if c.before != nil {
			c.before()
		}
		was := p.cleared
		if on, err := (Locker{}).Enable(c.opts); err != nil || !on {
			t.Fatalf("%d, %s: on %v, %v", i, c.name, on, err)
		}
		if got := p.cleared > was; got != c.clears {
			t.Errorf("%s: pf forgot: %v; want %v", c.name, got, c.clears)
		}
	}
	// The rules are on although pf does not forget, and it is said.
	newProcess()
	p.keeps = true
	var behind *Behind
	if on, err := (Locker{}).Enable(Options{}); !on || !errors.As(err, &behind) {
		t.Errorf("with a pf that does not forget: on %v, %v; want on, and Behind", on, err)
	}
}

// TestTheLockRestsWithoutAServer: the guard leaves the rules that a boot
// loads, with no adapter, no ping, and nothing remembered.
func TestTheLockRestsWithoutAServer(t *testing.T) {
	main, anchor := places(t)
	p := &pf{}
	p.use(t, rulesOfApple(t, main))
	OnlyGroup(498)
	t.Cleanup(func() { OnlyGroup(0) })
	if on, err := (Locker{}).Enable(Options{Tunnel: standIn(t), Stay: true}); err != nil || !on {
		t.Fatal(on, err)
	}
	want, tokens := ruleset("", true), slices.Clone(p.tokens)
	if !strings.Contains(p.anchor, "echoreq") {
		t.Error("with an adapter the pings of the program do not go through")
	}
	// The guard is another process, and was told no group.
	newProcess()
	OnlyGroup(0)
	was := p.cleared
	if err := (Locker{}).Rest(); err != nil {
		t.Fatal(err)
	}
	if p.anchor != want || p.cleared != was+1 || !p.enabled || !slices.Equal(p.tokens, tokens) {
		t.Errorf("pf forgot %d times, on %v, references %v, and has:\n%s\nwant:\n%s",
			p.cleared-was, p.enabled, p.tokens, p.anchor, want)
	}
	// A file without a whole lock takes nothing off.
	if err := os.WriteFile(anchor, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (Locker{}).Rest(); err == nil || p.anchor != want {
		t.Errorf("with an empty file: %v; want it said, and the rules left:\n%s", err, p.anchor)
	}
	// And a lock that is off is not put on.
	if _, err := (Locker{}).Disable(); err != nil {
		t.Fatal(err)
	}
	if err := (Locker{}).Rest(); err != nil || p.anchor != "" || p.enabled {
		t.Errorf("with the lock off: %v, on %v, %q; want nothing done", err, p.enabled, p.anchor)
	}
}

// TestARuleBeforeTheLockIsSeen: one that lets traffic through turns the
// lock off (S7-08). Enable loads the main ruleset again, and says it when
// the rule is in its file.
func TestARuleBeforeTheLockIsSeen(t *testing.T) {
	ours := "anchor \"" + Anchor + "\" all\n"
	for before, open := range map[string]bool{
		"":                                       false,
		"pass quick all flags S/SA keep state\n": true,
		"pass out quick on en0 all flags S/SA keep state\n":      true,
		"anchor \"other.vpn\" all\n":                             true,
		"pass quick on lo0 all flags S/SA keep state\n":          false,
		"pass all flags S/SA keep state\n":                       false, // ours come after, and are quick
		"block drop quick all\n":                                 false,
		"anchor \"com.apple.internet-sharing\" all\n":            false,
		"scrub-anchor \"com.apple/*\" all fragment reassemble\n": false,
	} {
		if got := ruleBefore(before + ours + "pass quick all\n"); (got != "") != open {
			t.Errorf("before the anchor %q: found %q; want one: %v", before, got, open)
		}
	}

	main, _ := places(t)
	p := &pf{}
	p.use(t, rulesOfApple(t, main))
	if on, err := (Locker{}).Enable(Options{}); err != nil || !on {
		t.Fatal(on, err)
	}
	clean := p.main
	p.main = "pass quick all\n" + p.main
	if what, err := (Locker{}).State(); err != nil || what.On {
		t.Errorf("with a pass before the anchor: %+v, %v; want not on", what, err)
	}
	if on, err := (Locker{}).Enable(Options{}); err != nil || !on || p.main != clean {
		t.Errorf("Enable: on %v, %v; want on, and the rule gone from:\n%s", on, err, p.main)
	}
	data, err := os.ReadFile(main)
	if err != nil {
		t.Fatal(err)
	}
	with := strings.Replace(string(data), "anchor \""+Anchor, "pass quick all\nanchor \""+Anchor, 1)
	if err := os.WriteFile(main, []byte(with), 0o644); err != nil {
		t.Fatal(err)
	}
	p.main = "pass quick all\n" + clean
	if on, err := (Locker{}).Enable(Options{}); on || err == nil || !strings.Contains(err.Error(), "pass quick all") {
		t.Errorf("Enable with the rule in the file: on %v, %v; want not on, and the rule said", on, err)
	}
}

// sawOnce says whether calls has call.
func sawOnce(calls []string, call string) bool {
	for _, c := range calls {
		if c == call {
			return true
		}
	}
	return false
}

// TestPfIsAskedForReal: pfctl is asked for real whether pf is on, which
// needs no rights to fail: the error says that it was not permitted.
func TestPfIsAskedForReal(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root may ask pf; this is the answer of an account that may not")
	}
	_, err := runPfctl("-s", "info")
	if err == nil || !strings.Contains(err.Error(), "pfctl -s info") {
		t.Errorf("pfctl -s info: %v; want the error to say what was asked", err)
	}
	// A command that goes well needs no rights: reading, not loading.
	if _, err := runPfctl("-n", "-a", Anchor, "-f", "/dev/null"); err != nil {
		t.Errorf("pfctl -n with nothing to read: %v; want no error", err)
	}
}
