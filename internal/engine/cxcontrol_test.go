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
		{"deny add 10.0.0.1 10.0.0.2", `error "deny add" takes a rule, and got 2 words`},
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
