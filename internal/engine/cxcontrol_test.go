package engine

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/cxmgr"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/svc"
	"github.com/skycoin/tuntap/internal/transport"
)

// The control of the CX programs (docs/design/CX-and-the-tunnel.md,
// section 5).

// allWords are the four words of a control.
var allWords = []string{cxmgr.ControlStatus, cxmgr.ControlLists, cxmgr.ControlPeers, cxmgr.ControlTunnel}

// ask is what the engine answers to a command of an instance that has
// these words.
func ask(te *testEngine, text string, may ...string) string {
	return te.e.control(cxmgr.Command{Instance: "ask", May: may, Text: text})
}

// TestAProgramAsksWhatTheCLIAsks: each command does what the command of
// the CLI does, and answers in one line.
func TestAProgramAsksWhatTheCLIAsks(t *testing.T) {
	cfg := hubConfig(false,
		state.Peer{PublicKey: aKey(2), Address: netip.MustParseAddr("10.10.0.2")})
	te := newTestEngine(t, cfg)
	stop := runServer(t, te)
	defer func() {
		if err := stop(); err != nil {
			t.Errorf("Run gave %v when the context ended", err)
		}
	}()
	waitFor(t, "the server to read its config", func() bool { return te.e.Status().MTU != 0 })
	tell := func(text, want string) {
		t.Helper()
		if got := ask(te, text, allWords...); got != want {
			t.Errorf("%q is answered\n %q\nwant\n %q", text, got, want)
		}
	}

	tell("status", "ok state=down role=hub address=10.10.0.1 peers=1 online=0")
	tell("up", "ok")
	tr := te.lastTransport()
	tr.mu.Lock()
	tr.handshake = map[string]transport.PeerStatus{aKey(2): {LastHandshake: time.Now()}}
	tr.mu.Unlock()
	tell("status", "ok state=up role=hub address=10.10.0.1 peers=1 online=1")
	tell("  status  ", "ok state=up role=hub address=10.10.0.1 peers=1 online=1")
	tell("peer list", "ok 1 "+aKey(2)+",10.10.0.2,online")

	tell("allow list", "ok 0")
	tell("allow add 10.10.0.0/24", "ok")
	tell("allow add 10.10.0.9", "ok")
	tell("allow list", "ok 2 10.10.0.0/24 10.10.0.9/32")
	tell("allow remove 10.10.0.9", "ok")
	tell("deny add 10.10.0.2", "ok")
	tell("deny list", "ok 1 10.10.0.2/32")
	if got := te.e.Rules(api.ListDeny); !slices.Equal(got, []string{"10.10.0.2/32"}) {
		t.Errorf("the deny list of the engine is %q", got)
	}
	if got := te.store.cfg.Filter; len(got.Deny) != 1 || len(got.Allow) != 1 {
		t.Errorf("config.json keeps the lists %+v, want one rule in each", got)
	}
	tell("deny remove 10.10.0.2", "ok")
	tell("deny list", "ok 0")

	tell("peer add "+aKey(3)+" 10.10.0.3", "ok")
	tell("peer list", "ok 2 "+aKey(2)+",10.10.0.2,online "+aKey(3)+",10.10.0.3,offline")
	tell("peer remove "+aKey(3), "ok")
	if got := te.e.Status().Peers; len(got) != 1 || got[0].PublicKey != aKey(2) {
		t.Errorf("the peers of the engine are %+v", got)
	}

	tell("down", "ok")
	tell("status", "ok state=down role=hub address=10.10.0.1 peers=1 online=0")
}

// TestAProgramMayAskOnlyWhatTheWordsOfItsInstanceSay: each command needs
// one word of the four, and without that word it is refused and not done,
// whatever other words the instance has.
func TestAProgramMayAskOnlyWhatTheWordsOfItsInstanceSay(t *testing.T) {
	cfg := hubConfig(true,
		state.Peer{PublicKey: aKey(2), Address: netip.MustParseAddr("10.10.0.2")})
	te := newTestEngine(t, cfg)
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	te.store.mu.Lock()
	before := len(te.store.setUps)
	te.store.mu.Unlock()

	// The whole of each command, as a program would ask it.
	whole := map[string]string{
		"status": "status", "peer list": "peer list", "allow list": "allow list",
		"deny list": "deny list", "allow add": "allow add 10.9.0.0/16",
		"allow remove": "allow remove 10.9.0.0/16", "deny add": "deny add 10.9.0.0/16",
		"deny remove": "deny remove 10.9.0.0/16", "peer add": "peer add " + aKey(7) + " 10.10.0.7",
		"peer remove": "peer remove " + aKey(2), "up": "up", "down": "down",
	}
	need := map[string]string{
		"status": "status", "peer list": "status", "allow list": "status", "deny list": "status",
		"allow add": "lists", "allow remove": "lists", "deny add": "lists", "deny remove": "lists",
		"peer add": "peers", "peer remove": "peers", "up": "tunnel", "down": "tunnel",
	}
	if len(controlCommands) != len(need) {
		t.Fatalf("there are %d commands, and the test knows %d", len(controlCommands), len(need))
	}
	for _, cmd := range controlCommands {
		name := strings.Join(cmd.words, " ")
		if cmd.need != need[name] || !slices.Contains(allWords, cmd.need) {
			t.Errorf("%q needs the word %q, want %q", name, cmd.need, need[name])
			continue
		}
		// Every word but the one it needs, and no word at all.
		others := slices.DeleteFunc(slices.Clone(allWords), func(w string) bool { return w == cmd.need })
		want := "refused the instance may not ask " + strconv.Quote(name) +
			": its control has not the word " + cmd.need
		for _, may := range [][]string{others, nil} {
			if got := ask(te, whole[name], may...); got != want {
				t.Errorf("%q with the words %q is answered\n %q\nwant\n %q", whole[name], may, got, want)
			}
		}
	}
	// Nothing of it was done, to the tunnel or to config.json.
	st := te.e.Status()
	te.store.mu.Lock()
	saved, ups := te.store.cfg, len(te.store.setUps)
	te.store.mu.Unlock()
	if st.State != api.StateUp || len(st.Peers) != 1 || len(st.Filter.Allow) != 0 ||
		len(st.Filter.Deny) != 0 {
		t.Errorf("after the refusals the status is %+v", st)
	}
	if len(saved.Peers) != 1 || len(saved.Filter.Allow) != 0 || len(saved.Filter.Deny) != 0 ||
		!saved.Up || ups != before {
		t.Errorf("after the refusals config.json has %+v, and \"up\" was saved %d times more",
			saved, ups-before)
	}
}

// TestWhatIsNoCommandIsAnErrorInOneLine: nothing else can be asked, and
// what fails says why, as one line of plain text.
func TestWhatIsNoCommandIsAnErrorInOneLine(t *testing.T) {
	te := newTestEngine(t, hubConfig(false))
	for _, tt := range []struct{ text, want string }{
		{"kill-switch off", `error "kill-switch off" is no command that a program may ask. They are: status, peer list,`},
		{"cx start worker", `error "cx start worker" is no command`},
		{"cx run -control tunnel examples/control.cx down", `is no command`},
		{"key", `error "key" is no command`},
		{"allow", `error "allow" is no command`},
		{"Status", `error "Status" is no command`},
		{"", `error "" is no command`},
		{"status now", `error "status" takes nothing after it, and got 1 words`},
		{"up -force", `error "up" takes nothing after it, and got 1 words`},
		{"allow add", `error "allow add" takes a rule, and got 0 words`},
		{"deny add 10.0.0.1 10.0.0.2", `error the word after an address or a network is a protocol`},
		{"deny add 10.0.0.0/8 tcp 443 udp", `error "deny add" takes a rule, and got 4 words`},
		{"allow add 10.0.0.0/8 icmp 8", `error icmp has no port`},
		{"allow add 10.0.0.0/8 tcp 0", `error the port is one`},
		{"peer add " + aKey(3), `error "peer add" takes a public key, an address, and an endpoint or none, and got 1 words`},
		{"allow add not-an-address", `error `},
		{"allow remove 10.99.0.0/16", `error the allow list has no rule 10.99.0.0/16`},
		{"peer add short 10.10.0.3", `error `},
		{"peer remove " + aKey(9), `error `},
	} {
		got := ask(te, tt.text, allWords...)
		if !strings.HasPrefix(got, "error ") || !strings.Contains(got, tt.want) {
			t.Errorf("%q is answered %q, want an error with %q", tt.text, got, tt.want)
		}
		if len(got) > cxmgr.MaxAnswer || strings.ContainsAny(got, "\r\n\t\x1b") {
			t.Errorf("%q is answered with what is no line: %q", tt.text, got)
		}
	}
	if st := te.e.Status(); len(st.Peers) != 0 || len(st.Filter.Allow) != 0 || st.State != api.StateDown {
		t.Errorf("after the errors the status is %+v", st)
	}
}

// TestAnAnswerIsOneLineThatIsNotTooLong: what an error says in more than
// one line is said in one, and a list that is too long for an answer is
// cut by whole items, with the count of all in front.
func TestAnAnswerIsOneLineThatIsNotTooLong(t *testing.T) {
	if got := answerLine("error", "line one\nline two\r\n\tand \x1b[31mthree"); got !=
		"error line one line two and [31mthree" {
		t.Errorf("the answer is %q", got)
	}
	if got := answerLine("ok", ""); got != "ok" {
		t.Errorf("the answer with nothing to say is %q", got)
	}
	if got := answerLine("error", strings.Repeat("é", cxmgr.MaxAnswer)); len(got) > cxmgr.MaxAnswer ||
		!strings.HasPrefix(got, "error é") || strings.ContainsRune(got, '�') {
		t.Errorf("a long answer has %d bytes, or ends in half a character", len(got))
	}
	var rules []string
	for n := 0; n < 1024; n++ {
		rules = append(rules, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(n >> 8), byte(n), 0}), 24).String())
	}
	got := "ok " + counted(rules)
	words := strings.Fields(got)
	if len(got) > cxmgr.MaxAnswer || words[1] != "1024" || len(words) < 200 || len(words) >= 1026 {
		t.Fatalf("the list is answered in %d bytes and %d words, beginning %q", len(got), len(words), got[:40])
	}
	for n, word := range words[2:] {
		if word != rules[n] {
			t.Fatalf("the item %d of the answer is %q, want the whole rule %q", n, word, rules[n])
		}
	}
	if got := counted(nil); got != "0" {
		t.Errorf("an empty list is answered %q", got)
	}
}

// TestACXProgramAsksTheServerAndReadsTheAnswer: from the output of a real
// process to config.json and back to its input. An instance with the word
// gets what it asked; one without is refused, and nothing changes; one
// with no control at all asks nothing.
func TestACXProgramAsksTheServerAndReadsTheAnswer(t *testing.T) {
	programs := t.TempDir()
	if err := os.WriteFile(filepath.Join(programs, "ask.cx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	te := newTestEngineCX(t, hubConfig(false), CXOptions{Program: exe, Programs: programs,
		System: svc.CXProcesses{}})
	stop := runServer(t, te)
	waitFor(t, "the server to read its config", func() bool { return te.e.Status().MTU != 0 })
	ctx := context.Background()
	add := func(name string, control []string, args ...string) {
		t.Helper()
		if _, err := te.e.CXAdd(ctx, api.CXConfig{Name: name, File: "ask.cx", Args: args,
			Control: control}); err != nil {
			t.Fatal(err)
		}
		if _, err := te.e.CXStart(name); err != nil {
			t.Fatal(err)
		}
	}
	logged := func(name string, want ...string) {
		t.Helper()
		var log []string
		deadline := time.Now().Add(10 * time.Second)
		for !slices.Equal(log, want) {
			if time.Now().After(deadline) {
				t.Fatalf("the log of %s is\n %q\nwant\n %q", name, log, want)
			}
			time.Sleep(5 * time.Millisecond)
			if log, err = te.e.CXLogs(name, 100); err != nil {
				t.Fatal(err)
			}
		}
	}

	add("guard", []string{"lists"}, "deny", "add", "10.10.0.9")
	logged("guard", "@tuntap deny add 10.10.0.9", "answer: ok")
	if got := te.e.Rules(api.ListDeny); !slices.Equal(got, []string{"10.10.0.9/32"}) {
		t.Errorf("the deny list is %q, want the rule that the program asked for", got)
	}
	if got := te.store.cfg.Filter.Deny; len(got) != 1 {
		t.Errorf("config.json keeps the deny list %v", got)
	}

	add("reader", []string{"status"}, "deny", "add", "10.10.0.8")
	logged("reader", "@tuntap deny add 10.10.0.8",
		`answer: refused the instance may not ask "deny add": its control has not the word lists`)
	add("plain", nil, "deny", "add", "10.10.0.7")
	logged("plain", "@tuntap deny add 10.10.0.7")
	time.Sleep(100 * time.Millisecond)
	if got := te.e.Rules(api.ListDeny); !slices.Equal(got, []string{"10.10.0.9/32"}) {
		t.Errorf("the deny list is %q after what was refused and what was not asked", got)
	}
	// Each command is in the log of the server, with what came of it.
	for _, said := range []string{
		`cx guard: asked "deny add 10.10.0.9": ok`,
		`cx reader: asked "deny add 10.10.0.8": refused`,
	} {
		if !strings.Contains(te.log.String(), said) {
			t.Errorf("the log of the server does not say %q", said)
		}
	}
	if strings.Contains(te.log.String(), "cx plain: asked") {
		t.Error("the log says that the instance without a control asked something")
	}
	if err := stop(); err != nil {
		t.Fatalf("Run gave %v when the context ended", err)
	}
}

// lockedClient is a client in a full tunnel, with the tunnel up and the
// network lock on, and the lock of the test.
func lockedClient(t *testing.T, killSwitch bool) (*testEngine, *fakeLock) {
	t.Helper()
	te := newTestEngine(t, fullTunnel(killSwitch))
	l := &fakeLock{}
	wire(te, l, newFinder())
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := te.e.Status(); !st.Lock || !st.FullTunnel {
		t.Fatalf("the client is not locked: lock %v, full tunnel %v", st.Lock, st.FullTunnel)
	}
	return te, l
}

// lockOffs is how often the lock of the test was taken off.
func lockOffs(l *fakeLock) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.disabled
}

// TestAProgramWithTheWordTunnelKeepsTheLock (CXT-06 of the security review
// of 2026-12-13): the "down" of a CX program is not the "down" of an
// administrator. While the kill switch holds the network lock, the tunnel
// goes and the lock stays, and config.json still says that the tunnel
// should be up, so that a server that starts again does not take the lock
// off either. The log says that a program asked.
func TestAProgramWithTheWordTunnelKeepsTheLock(t *testing.T) {
	te, l := lockedClient(t, true)

	if got, want := ask(te, "down", cxmgr.ControlTunnel), "ok "+saidLockStays; got != want {
		t.Fatalf("\"down\" is answered\n %q\nwant\n %q", got, want)
	}
	st := te.e.Status()
	if st.State != api.StateDown || !st.Lock || !st.KillSwitch {
		t.Errorf("after the \"down\" of a program: state %s, lock %v, kill switch %v; "+
			"want down, and the lock and the kill switch on", st.State, st.Lock, st.KillSwitch)
	}
	if n := lockOffs(l); n != 0 {
		t.Errorf("the lock was taken off %d times by the \"down\" of a program", n)
	}
	te.store.mu.Lock()
	up, saved := te.store.cfg.Up, slices.Clone(te.store.setUps)
	te.store.mu.Unlock()
	if !up || slices.Contains(saved, false) {
		t.Errorf("config.json says up %v after the \"down\" of a program (saved: %v): a server "+
			"that starts again would take the lock off", up, saved)
	}
	if want := `down: asked by the CX program of the instance "ask"`; !strings.Contains(te.log.String(), want) {
		t.Errorf("the log does not say who asked:\n%s", te.log.String())
	}
	if strings.Contains(te.log.String(), "down: asked through the API") {
		t.Errorf("the log says that the API asked for the \"down\" of a program:\n%s", te.log.String())
	}

	// The program brings the tunnel up again, under the lock.
	if got := ask(te, "up", cxmgr.ControlTunnel); got != "ok" {
		t.Fatalf("\"up\" is answered %q", got)
	}
	if st := te.e.Status(); st.State != api.StateUp || !st.Lock {
		t.Errorf("after \"up\": state %s, lock %v", st.State, st.Lock)
	}
	if n := lockOffs(l); n != 0 {
		t.Errorf("the lock was taken off %d times", n)
	}

	// An administrator leaves the tunnel, also after a program took it
	// down: the lock goes, and config.json says down.
	if got := ask(te, "down", cxmgr.ControlTunnel); got != "ok "+saidLockStays {
		t.Fatalf("the second \"down\" is answered %q", got)
	}
	if err := te.e.Down(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st := te.e.Status(); st.Lock {
		t.Error("the lock is on after the \"down\" of an administrator")
	}
	if lockOffs(l) == 0 {
		t.Error("the \"down\" of an administrator did not take the lock off")
	}
	te.store.mu.Lock()
	up = te.store.cfg.Up
	te.store.mu.Unlock()
	if up {
		t.Error("config.json says up after the \"down\" of an administrator")
	}
}

// TestTheDownOfAProgramIsADownWithoutTheKillSwitch: with the kill switch
// off nothing holds the lock, for a program as for a server that dies. The
// word "tunnel" gives that, and the documents say so.
func TestTheDownOfAProgramIsADownWithoutTheKillSwitch(t *testing.T) {
	te, l := lockedClient(t, false)
	if got := ask(te, "down", cxmgr.ControlTunnel); got != "ok" {
		t.Fatalf("\"down\" is answered %q", got)
	}
	if st := te.e.Status(); st.State != api.StateDown || st.Lock {
		t.Errorf("state %s, lock %v; want down and no lock", st.State, st.Lock)
	}
	if lockOffs(l) == 0 {
		t.Error("the lock was not taken off")
	}
	te.store.mu.Lock()
	up := te.store.cfg.Up
	te.store.mu.Unlock()
	if up {
		t.Error("config.json says up after a \"down\" that left the tunnel")
	}
}

// TestAProgramCannotChangeTheHubOfAClient (CXT-08): on a client "peer add"
// and "peer remove" are refused, with every word, with the adapter up and
// with it down, in a full tunnel and without one. config.json is as it
// was, and so is the peer of the transport. A program could take the place
// of the hub of a client otherwise: "down", "peer remove", "peer add" with
// a key and an endpoint of its own, "up".
func TestAProgramCannotChangeTheHubOfAClient(t *testing.T) {
	mine := aKey(9) + " 10.10.0.9 203.0.113.9:51820"
	for _, full := range []bool{true, false} {
		var te *testEngine
		if full {
			te, _ = lockedClient(t, true)
		} else {
			te = newTestEngine(t, clientConfig(false))
			if err := te.e.Up(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		te.store.mu.Lock()
		before := slices.Clone(te.store.cfg.Peers)
		te.store.mu.Unlock()
		refused := func(when string) {
			t.Helper()
			for _, text := range []string{"peer remove " + hubKey, "peer add " + mine} {
				if got, want := ask(te, text, allWords...), "refused "+saidHubOnly; got != want {
					t.Errorf("full tunnel %v, %s: %q is answered\n %q\nwant\n %q", full, when, text, got, want)
				}
			}
			te.store.mu.Lock()
			now := slices.Clone(te.store.cfg.Peers)
			te.store.mu.Unlock()
			if !slices.EqualFunc(now, before, func(a, b state.Peer) bool {
				return a.PublicKey == b.PublicKey && a.Address == b.Address && a.Endpoint == b.Endpoint
			}) {
				t.Fatalf("full tunnel %v, %s: the peers of config.json are %+v, and were %+v", full, when, now, before)
			}
		}
		refused("with the adapter up")
		if got := ask(te, "down", allWords...); !strings.HasPrefix(got, "ok") {
			t.Fatalf("full tunnel %v: \"down\" is answered %q", full, got)
		}
		refused("with the adapter down")
		if got := ask(te, "up", allWords...); got != "ok" {
			t.Fatalf("full tunnel %v: \"up\" is answered %q", full, got)
		}
		// The tunnel that came up again is the one to the hub.
		tr := te.lastTransport()
		tr.mu.Lock()
		peers := slices.Clone(tr.peers)
		tr.mu.Unlock()
		if len(peers) != 1 || peers[0].PublicKey != hubKey {
			t.Errorf("full tunnel %v: after \"up\" the transport has the peers %+v, want the hub alone", full, peers)
		}
		// It may still read them.
		if got := ask(te, "peer list", allWords...); !strings.HasPrefix(got, "ok 1 "+hubKey) {
			t.Errorf("full tunnel %v: \"peer list\" is answered %q", full, got)
		}
		if !strings.Contains(te.log.String(), "this machine is no hub: refused") {
			t.Errorf("full tunnel %v: the log does not say what was refused:\n%s", full, te.log.String())
		}
	}
}

// TestNoAnswerOfTheControlNamesAFile (CXT-03): an error that names a file
// of this machine, as a save of config.json that failed does, goes to the
// log of the server and not to the program. What the engine refuses for
// what the program sent is still said to it.
func TestNoAnswerOfTheControlNamesAFile(t *testing.T) {
	te := newTestEngine(t, hubConfig(false))
	place := filepath.Join(`C:\ProgramData\tuntap`, "config.json")
	te.store.mu.Lock()
	te.store.setErr = &os.PathError{Op: "rename", Path: place + ".tmp", Err: os.ErrPermission}
	te.store.mu.Unlock()
	for _, text := range []string{"allow add 10.10.0.9", "deny add 10.10.0.8",
		"peer add " + aKey(3) + " 10.10.0.3"} {
		got := ask(te, text, allWords...)
		if got != "error "+saidFailed {
			t.Errorf("%q is answered\n %q\nwant\n %q", text, got, "error "+saidFailed)
		}
		if strings.Contains(got, "config.json") || strings.Contains(got, "ProgramData") {
			t.Errorf("the answer to %q names a file: %q", text, got)
		}
	}
	if !strings.Contains(te.log.String(), place) || !strings.Contains(te.log.String(), "asked by its program, failed") {
		t.Errorf("the log of the server does not say what failed:\n%s", te.log.String())
	}
	te.store.mu.Lock()
	te.store.setErr = nil
	te.store.mu.Unlock()
	// What is refused for what was asked is said as before.
	if got := ask(te, "allow add no-rule-at-all", allWords...); !strings.HasPrefix(got, "error ") || got == "error "+saidFailed {
		t.Errorf("a rule that is none is answered %q", got)
	}
	if got := ask(te, "peer remove "+aKey(7), allWords...); !strings.Contains(got, "there is no peer") {
		t.Errorf("a peer that is not there is answered %q", got)
	}
}
