package desktop

import (
	"encoding/json"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/pagedata"
)

// The yes of the administrator before a change that the page asks for
// (S5-17).

// changed says what of the service and of the machine a call reached that
// is more than a reading: the requests of the service that are no GET,
// and what the hooks did.
func changed(service *fakeService, hooks *fakeHooks) []string {
	var what []string
	service.mu.Lock()
	for _, request := range service.got {
		if !strings.HasPrefix(request, "GET ") {
			what = append(what, request)
		}
	}
	service.mu.Unlock()
	hooks.mu.Lock()
	defer hooks.mu.Unlock()
	if hooks.starts > 0 {
		what = append(what, "the service was started")
	}
	for _, opened := range hooks.opens {
		if opened != "folder" {
			what = append(what, "opened "+opened)
		}
	}
	for _, on := range hooks.sets {
		what = append(what, "the sign-in task was set to "+map[bool]string{true: "on", false: "off"}[on])
	}
	return what
}

// whyNot is why a call was not made: the "err" of a command of the CLI, or
// the "error" of another call.
func whyNot(t *testing.T, answer string) string {
	t.Helper()
	var a struct {
		Code  int    `json:"code"`
		Err   string `json:"err"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(answer), &a); err != nil {
		t.Fatalf("the answer %q is not as it should be: %v", answer, err)
	}
	return a.Err + a.Error
}

// args is the arguments of a call of "cli" with these words.
func argvOf(words ...string) string {
	data, _ := json.Marshal(map[string]any{"argv": words})
	return string(data)
}

// theChanges are the calls of the page that change something, with what
// the box says of each.
var theChanges = []struct {
	name, args, shown string
}{
	{"cli", argvOf("up"), "tuntap up"},
	{"cli", argvOf("down"), "tuntap down"},
	{"cli", argvOf("allow", "add", "10.10.0.0/24"), "tuntap allow add 10.10.0.0/24"},
	{"cli", argvOf("allow", "remove", "10.10.0.0/24"), "tuntap allow remove 10.10.0.0/24"},
	{"cli", argvOf("deny", "add", "10.10.0.9"), "tuntap deny add 10.10.0.9"},
	{"cli", argvOf("deny", "remove", "10.10.0.9"), "tuntap deny remove 10.10.0.9"},
	{"cli", argvOf("kill-switch", "off"), "tuntap kill-switch off"},
	{"cli", argvOf("cx", "start", "relay"), "tuntap cx start relay"},
	{"cli", argvOf("cx", "stop", "relay"), "tuntap cx stop relay"},
	{"cli", argvOf("cx", "run", "relay.cx", "an argument"), `tuntap cx run relay.cx "an argument"`},
	{"cli", argvOf("cx", "remove", "relay"), "tuntap cx remove relay"},
	{"cli", argvOf("service", "start"), "tuntap service start"},
	{"cli", argvOf("sign-in", "on"), "tuntap sign-in on"},
	{"cli", `{"line":"deny add  10.10.0.9"}`, "tuntap deny add 10.10.0.9"},
	{"cli", argvOf("deny", "add", "0.0.0.0/0", "tcp", "80"), "tuntap deny add 0.0.0.0/0 tcp 80"},
	{"cli", `{"line":"deny add 0.0.0.0/0 tcp 80"}`, "tuntap deny add 0.0.0.0/0 tcp 80"},
	{"startService", `{}`, "start the service of CX TUNTAP"},
	{"openConfig", `{}`, openConfigChange},
	{"setSignIn", `{"on":true}`, signInChange},
	{"setSignIn", `{"on":false}`, "do not open CX TUNTAP at sign-in any more"},
}

// TestAChangeFromThePageWaitsForTheAdministrator: the word of the run is
// in the processes of the web engine, which every program of the user can
// read (S5-17). So with the word alone nothing is changed: each call that
// changes something shows the administrator the change in a box, and
// after a no it reaches neither the service nor the machine.
func TestAChangeFromThePageWaitsForTheAdministrator(t *testing.T) {
	for _, c := range theChanges {
		if c.shown == "" {
			continue // nothing is asked for it on this system (openConfigChange)
		}
		service := newService()
		b, hooks := startBridge(t, service)
		hooks.answers = []bool{false}
		answer := call(t, b, c.name, c.args)
		boxes := hooks.asked()
		if len(boxes) != 1 {
			t.Fatalf("%s %s showed %d boxes; want one", c.name, c.args, len(boxes))
		}
		if !strings.Contains(boxes[0], "\n\n    "+c.shown+"\n\n") {
			t.Errorf("the box of %s %s is\n%s\nwant the change %q in it, on a line of its own",
				c.name, c.args, boxes[0], c.shown)
		}
		if what := changed(service, hooks); len(what) != 0 {
			t.Errorf("after a no, %s %s still did: %v", c.name, c.args, what)
		}
		if why := whyNot(t, answer); !strings.Contains(why, "The administrator said no") {
			t.Errorf("after a no, %s %s answered %q; want it to say that the administrator said no",
				c.name, c.args, answer)
		}
		if c.name == "cli" && !strings.Contains(answer, `"code":1`) {
			t.Errorf("after a no, the command answered %q; want the code 1", answer)
		}
	}
}

// TestAfterAYesTheChangeIsMade: the same calls, with a yes.
func TestAfterAYesTheChangeIsMade(t *testing.T) {
	// Opening config.json is asked for where an editor starts with the
	// rights of this program; where none does, nothing is asked and the
	// answer says how the file is edited (openConfigChange).
	openConfigBoxes := 1
	if openConfigChange == "" {
		openConfigBoxes = 0
	}
	for _, c := range []struct {
		name, args, does string
		boxes            int
	}{
		{"cli", argvOf("up"), "POST /v1/up", 1},
		{"cli", argvOf("deny", "add", "10.10.0.9"), `POST /v1/deny {"rule":"10.10.0.9"}`, 1},
		{"startService", `{}`, "the service was started", 1},
		{"openConfig", `{}`, "opened config", openConfigBoxes},
		{"setSignIn", `{"on":true}`, "the sign-in task was set to on", 1},
	} {
		service := newService()
		b, hooks := startBridge(t, service)
		call(t, b, c.name, c.args)
		if boxes := hooks.asked(); len(boxes) != c.boxes {
			t.Fatalf("%s %s showed %d boxes; want %d", c.name, c.args, len(boxes), c.boxes)
		}
		what := changed(service, hooks)
		found := false
		for _, one := range what {
			found = found || strings.HasPrefix(one, c.does)
		}
		if !found {
			t.Errorf("after a yes, %s %s did %v; want %q", c.name, c.args, what, c.does)
		}
	}
}

// TestWhatOnlyReadsIsNotAsked: a call that changes nothing of the tunnel,
// of the service or of the machine is answered without a box.
func TestWhatOnlyReadsIsNotAsked(t *testing.T) {
	service := newService()
	b, hooks := startBridge(t, service)
	hooks.answers = []bool{false} // a box, if one came, would say no
	for _, c := range []struct{ name, args string }{
		{"snapshot", `{}`},
		{"watch", `{"conns":true,"logs":[]}`},
		{"cli", argvOf("status")},
		{"cli", argvOf("status", "-json")},
		{"cli", argvOf("version")},
		{"cli", argvOf("help")},
		{"cli", argvOf("conns")},
		{"cli", argvOf("allow", "list")},
		{"cli", argvOf("deny", "list")},
		{"cli", argvOf("kill-switch")},
		{"cli", argvOf("sign-in")},
		{"cli", argvOf("cx", "list")},
		{"cli", argvOf("cx", "files")},
		{"cli", argvOf("cx", "logs", "relay")},
		{"cli", argvOf()}, // no command: the CLI says how it is used
		{"openFolder", `{}`},
		{"copy", `{"text":"10.10.0.1"}`},
		{"setPinned", `{"on":true}`},
		{"minimize", `{}`},
		{"hide", `{}`},
	} {
		call(t, b, c.name, c.args)
		if boxes := hooks.asked(); len(boxes) != 0 {
			t.Fatalf("%s %s showed a box:\n%s\nwant none: it only reads", c.name, c.args, boxes[0])
		}
	}
	if what := changed(service, hooks); len(what) != 0 {
		t.Errorf("the calls that only read did: %v", what)
	}
}

// TestTheMenuOfTheTrayIsAskedOnLinux: there every program of the user can choose in
// the menu of the tray. What it asks is asked about as what the page asks, and
// after a no nothing is changed.
func TestTheMenuOfTheTrayIsAskedOnLinux(t *testing.T) {
	if b, _ := startBridge(t, newService()); b.trayAsks != (runtime.GOOS == "linux") {
		t.Errorf("the menu of the tray is asked about: %v on %s", b.trayAsks, runtime.GOOS)
	}
	for _, c := range []struct{ name, args string }{
		{"cli", argvOf("down")},
		{"cli", argvOf("cx", "stop", "relay")},
		{"cli", argvOf("cx", "start", "relay")},
		{"startService", `{}`},
		{"setSignIn", `{"on":true}`},
	} {
		service := newService()
		b, hooks := startBridge(t, service)
		b.trayAsks = true
		hooks.answers = []bool{false}
		if _, err := b.Tray(c.name, c.args); err != nil {
			t.Fatalf("the menu of the tray asked %s %s: %v", c.name, c.args, err)
		}
		if boxes := hooks.asked(); len(boxes) != 1 {
			t.Errorf("%s %s of the menu showed %d boxes; want one", c.name, c.args, len(boxes))
		}
		if what := changed(service, hooks); len(what) != 0 {
			t.Errorf("after a no, %s %s of the menu did %v", c.name, c.args, what)
		}
	}
	// What changes nothing is not asked about there either.
	b, hooks := startBridge(t, newService())
	b.trayAsks = true
	if _, err := b.Tray("copy", `{"text":"10.10.0.1"}`); err != nil || len(hooks.asked()) != 0 {
		t.Errorf("copying the address from the menu: %v, %d boxes; want none", err, len(hooks.asked()))
	}
}

// TestTheMenuOfTheTrayIsNotAsked: elsewhere the menu of the tray is of the
// program itself, and no program below the administrator can choose in it. What
// it asks is made without a box.
func TestTheMenuOfTheTrayIsNotAsked(t *testing.T) {
	service := newService()
	b, hooks := startBridge(t, service)
	b.trayAsks = false
	hooks.answers = []bool{false}
	for _, c := range []struct{ name, args string }{
		{"cli", argvOf("up")},
		{"startService", `{}`},
		{"setSignIn", `{"on":true}`},
	} {
		if _, err := b.Tray(c.name, c.args); err != nil {
			t.Fatalf("the menu of the tray asked %s %s: %v", c.name, c.args, err)
		}
	}
	if boxes := hooks.asked(); len(boxes) != 0 {
		t.Fatalf("the menu of the tray showed %d boxes; want none", len(boxes))
	}
	what := strings.Join(changed(service, hooks), "; ")
	for _, want := range []string{"POST /v1/up", "the service was started", "the sign-in task was set to on"} {
		if !strings.Contains(what, want) {
			t.Errorf("the menu of the tray did %q; want %q in it", what, want)
		}
	}
}

// TestTheBoxShowsTheCommandAsItIsRun: what the administrator says yes to
// is the words that are run. A word that has something in it that is not
// plain to read is in quotes, with those characters as numbers: a page
// cannot write a line of its own into the box, or turn the text around.
func TestTheBoxShowsTheCommandAsItIsRun(t *testing.T) {
	for _, c := range []struct {
		argv []string
		want string
	}{
		{[]string{"up"}, "tuntap up"},
		{[]string{"cx", "run", "a.cx", ""}, `tuntap cx run a.cx ""`},
		{[]string{"cx", "run", "a.cx", "two words"}, `tuntap cx run a.cx "two words"`},
		{[]string{"cx", "run", "a.cx", `say "hi"`}, `tuntap cx run a.cx "say \"hi\""`},
		{[]string{"cx", "run", "a.cx", "x\n\nMake it?\n\n    tuntap status"},
			`tuntap cx run a.cx "x\n\nMake it?\n\n    tuntap status"`},
		{[]string{"deny", "add", "10.10.0.9\u202e"}, `tuntap deny add "10.10.0.9\u202e"`},
		{[]string{"cx", "start", "na\u200bme"}, `tuntap cx start "na\u200bme"`},
		{[]string{"cx", "start", "\xff"}, `tuntap cx start "\xff"`},
		{[]string{"cx", "start", "relé"}, "tuntap cx start relé"},
	} {
		if got := commandText(c.argv); got != c.want {
			t.Errorf("the command %q is shown as %s; want %s", c.argv, got, c.want)
		}
	}
	// In the box the change stands alone on its line, between two empty
	// lines, whatever is in it.
	service := newService()
	b, hooks := startBridge(t, service)
	hooks.answers = []bool{false}
	call(t, b, "cli", argvOf("cx", "run", "a.cx", "x\n\nMake it?"))
	boxes := hooks.asked()
	if len(boxes) != 1 || strings.Count(boxes[0], "\n\nMake it?\n\n") != 1 ||
		!strings.Contains(boxes[0], `    tuntap cx run a.cx "x\n\nMake it?"`+"\n") {
		t.Errorf("the box is\n%s\nwant the words of the page in quotes, on the one line of the change", boxes)
	}

	// A change that the box cannot show whole is not asked, and not made.
	long := strings.Repeat("a", maxChangeText)
	answer := call(t, b, "cli", argvOf("cx", "run", "a.cx", long))
	if len(hooks.asked()) != 1 {
		t.Errorf("a change of more than %d characters showed a box; want none", maxChangeText)
	}
	if why := whyNot(t, answer); !strings.Contains(why, "terminal of an administrator") {
		t.Errorf("a change too long to show answered %q; want it to say where to give it", answer)
	}
	if what := changed(service, hooks); len(what) != 0 {
		t.Errorf("a change too long to show still did: %v", what)
	}
}

// TestAYesThatComesTooFastIsNotTaken: a yes within a second of the box is
// the click or the key that was meant for something else. The box is
// shown again, and after three such answers the change is not made.
func TestAYesThatComesTooFastIsNotTaken(t *testing.T) {
	service := newService()
	b, hooks := startBridge(t, service)
	hooks.step = 300 * time.Millisecond // every yes comes 0.3 s after its box
	answer := call(t, b, "cli", argvOf("up"))
	boxes := hooks.asked()
	if len(boxes) != fastYeses {
		t.Fatalf("with a yes after 0.3 s each time, %d boxes were shown; want %d", len(boxes), fastYeses)
	}
	if strings.Contains(boxes[0], "was not taken") || !strings.Contains(boxes[1], "was not taken") {
		t.Errorf("the second box does not say that the yes was not taken:\n%s", boxes[1])
	}
	if what := changed(service, hooks); len(what) != 0 {
		t.Errorf("after yeses that came too fast, the command still did: %v", what)
	}
	if why := whyNot(t, answer); !strings.Contains(why, "under a second") {
		t.Errorf("the answer is %q; want it to say that the yes came too fast", answer)
	}

	// One yes that is too fast, and then one that was read: the change is
	// made, after two boxes.
	service = newService()
	b, hooks = startBridge(t, service)
	hooks.step = 300 * time.Millisecond
	hooks.held = make(chan struct{})
	done := make(chan string, 1)
	go func() {
		answer, _ := b.Call(b.Token(), "cli", argvOf("up"))
		done <- answer
	}()
	waitBoxes(t, hooks, 1)
	hooks.held <- struct{}{} // the first yes, at once
	waitBoxes(t, hooks, 2)
	hooks.mu.Lock()
	hooks.step = 2 * time.Second
	hooks.mu.Unlock()
	hooks.held <- struct{}{} // the second, after it was read
	<-done
	if what := changed(service, hooks); len(what) != 1 || what[0] != "POST /v1/up" {
		t.Errorf("after a yes that was read, the command did %v; want the up", what)
	}
}

// waitBoxes waits until n boxes were shown.
func waitBoxes(t *testing.T, hooks *fakeHooks, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(hooks.asked()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d boxes were shown; want %d", len(hooks.asked()), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestOneChangeIsAskedAtATime: while a box waits for its answer, another
// change is not asked and not made. So a row of boxes cannot be put under
// the one that the administrator reads.
func TestOneChangeIsAskedAtATime(t *testing.T) {
	service := newService()
	b, hooks := startBridge(t, service)
	hooks.held = make(chan struct{})
	done := make(chan string, 1)
	go func() {
		answer, _ := b.Call(b.Token(), "cli", argvOf("up"))
		done <- answer
	}()
	waitBoxes(t, hooks, 1)

	answer := call(t, b, "cli", argvOf("deny", "add", "10.10.0.9"))
	if why := whyNot(t, answer); !strings.Contains(why, "Another change waits") {
		t.Errorf("a second change answered %q; want it to say that another one waits", answer)
	}
	if boxes := hooks.asked(); len(boxes) != 1 {
		t.Errorf("%d boxes were shown; want the first one only", len(boxes))
	}
	if what := changed(service, hooks); len(what) != 0 {
		t.Errorf("while the box waited, this was done: %v", what)
	}
	// What only reads is answered while the box waits.
	call(t, b, "cli", argvOf("status"))

	hooks.held <- struct{}{}
	<-done
	if what := changed(service, hooks); len(what) != 1 || what[0] != "POST /v1/up" {
		t.Errorf("after the yes, this was done: %v; want the up, and not the rule", what)
	}
}

// TestAfterANoTheWindowAsksForNothingForAWhile: after a no the window may
// ask for no change for two seconds, and for twice as long after each no
// that follows. A program that asks again and again does not keep the box
// on the screen. A yes ends it.
func TestAfterANoTheWindowAsksForNothingForAWhile(t *testing.T) {
	service := newService()
	b, hooks := startBridge(t, service)
	hooks.step = time.Nanosecond // the clock stands, but for what the test adds
	later := func(d time.Duration) {
		hooks.mu.Lock()
		hooks.at = hooks.at.Add(d)
		hooks.mu.Unlock()
	}
	hooks.answers = []bool{false, false, false}
	up := argvOf("up")

	call(t, b, "cli", up) // the first no
	answer := call(t, b, "cli", up)
	if why := whyNot(t, answer); !strings.Contains(why, "said no a moment ago") || len(hooks.asked()) != 1 {
		t.Fatalf("right after a no, the next change answered %q after %d boxes; want it refused without a box",
			answer, len(hooks.asked()))
	}
	later(quietFirst)
	call(t, b, "cli", up) // asked again: the second no
	if len(hooks.asked()) != 2 {
		t.Fatalf("%v after a no, %d boxes were shown; want the second one", quietFirst, len(hooks.asked()))
	}
	later(quietFirst)
	call(t, b, "cli", up)
	if len(hooks.asked()) != 2 {
		t.Fatalf("%v after the second no a box was shown; want none for %v", quietFirst, 2*quietFirst)
	}
	later(quietFirst)
	call(t, b, "cli", up) // the third no
	if len(hooks.asked()) != 3 {
		t.Fatalf("%v after the second no, %d boxes were shown; want the third", 2*quietFirst, len(hooks.asked()))
	}
	if what := changed(service, hooks); len(what) != 0 {
		t.Fatalf("after three noes this was done: %v", what)
	}
	// After a yes the next no counts as the first again.
	later(4 * quietFirst)
	hooks.mu.Lock()
	hooks.step = 2 * time.Second
	hooks.answers = []bool{true, false, false}
	hooks.mu.Unlock()
	call(t, b, "cli", up)
	if what := changed(service, hooks); len(what) != 1 {
		t.Fatalf("after a yes this was done: %v; want the up", what)
	}
	call(t, b, "cli", up) // a no again
	hooks.mu.Lock()
	hooks.step = time.Nanosecond
	hooks.mu.Unlock()
	later(quietFirst)
	call(t, b, "cli", up)
	if len(hooks.asked()) != 6 {
		t.Errorf("%v after a no that followed a yes, %d boxes were shown in all; want 6", quietFirst, len(hooks.asked()))
	}
}

// TestTheWordAloneChangesNothing: what S5-17 measured, as a test. A
// program that has the word of the run and calls the bridge as the page
// does, with an administrator who says no to what was not asked in the
// window, reads what the page reads and changes nothing.
func TestTheWordAloneChangesNothing(t *testing.T) {
	service := newService()
	b, hooks := startBridge(t, service)
	hooks.answers = []bool{false}
	word := b.Token() // as read in the memory of the engine
	if _, err := b.Call(word, "snapshot", `{}`); err != nil {
		t.Fatalf("with the word, the world is not read: %v", err)
	}
	if _, err := b.Call(word, "cli", argvOf("deny", "add", "10.10.0.66")); err != nil {
		t.Fatal(err)
	}
	if what := changed(service, hooks); len(what) != 0 {
		t.Fatalf("with the word alone, this was done: %v", what)
	}
	if len(hooks.asked()) != 1 {
		t.Fatalf("the change with the word showed %d boxes; want one", len(hooks.asked()))
	}
}

// TestWhatIsNoCommandIsNotAskedAbout: a word that is no command, a word
// too many and a flag that is not known have nothing that is run, so
// there is no change to say yes to. Until 2026-12-12 a mistyped line in
// the command line of the window ("allowcx list") brought the box, which
// asked whether "this change" is made, and a no to it kept the window
// from asking for a while. Now the CLI says how it is used, as in a
// terminal: no box, nothing asked of the service, and the next change is
// asked about as ever.
func TestWhatIsNoCommandIsNotAskedAbout(t *testing.T) {
	service := newService()
	b, hooks := startBridge(t, service)
	hooks.answers = []bool{false} // a box, if one came, would say no
	asked := func() int {
		service.mu.Lock()
		defer service.mu.Unlock()
		return len(service.got)
	}
	for _, c := range []struct{ args, says string }{
		{argvOf("allowcx", "list"), `"allowcx" is not a command`},
		{argvOf("something", "new"), `"something" is not a command`},
		{`{"line":"stauts"}`, `"stauts" is not a command`},
		{`{"line":"allow  ad 10.10.0.0/24"}`, "Usage"},
		{argvOf("allow", "add"), "Usage"},
		{argvOf("deny", "add", "10.0.0.0/8", "tcp", "443", "udp"), "Usage"}, // a rule is one to three words
		{argvOf("up", "now"), `up takes no argument "now"`},
		{argvOf("down", "-force"), `down takes no argument "-force"`},
		{argvOf("kill-switch", "maybe"), "Usage"},
		{argvOf("sign-in", "perhaps"), "Usage"},
		{argvOf("service"), "service takes start"},
		{argvOf("service", "stop"), "service takes start"},
		{argvOf("cx"), "Usage"},
		{argvOf("cx", "frobnicate", "relay"), "Usage"},
		{argvOf("cx", "start"), "Usage"},
		{argvOf("cx", "run", "-nosuchflag", "relay.cx"), "nosuchflag"},
	} {
		before := asked()
		r := ran(t, b, c.args)
		if boxes := hooks.asked(); len(boxes) != 0 {
			t.Fatalf("cli %s showed a box:\n%s\nwant none: it is no command, and nothing would be run",
				c.args, boxes[0])
		}
		if r.Code != 2 || !strings.Contains(r.Err, c.says) || r.Out != "" || r.World != nil {
			t.Errorf("cli %s answered the code %d, %q, %q and the world %v; want the code 2 and %q on stderr",
				c.args, r.Code, r.Out, r.Err, r.World, c.says)
		}
		if after := asked(); after != before {
			t.Errorf("cli %s asked the service %d times; want nothing asked", c.args, after-before)
		}
	}
	if what := changed(service, hooks); len(what) != 0 {
		t.Errorf("what is no command did: %v", what)
	}
	// Nothing was answered with a no, so the window is not kept from
	// asking: the next change shows its box, and is made after a yes.
	hooks.answers = []bool{true}
	if r := ran(t, b, argvOf("deny", "add", "10.10.0.9")); r.Code != 0 {
		t.Errorf("the change after them answered the code %d and %q", r.Code, r.Err)
	}
	if boxes := hooks.asked(); len(boxes) != 1 || !strings.Contains(boxes[0], "tuntap deny add 10.10.0.9") {
		t.Errorf("the change after them showed the boxes %q; want its own", boxes)
	}
	if what := changed(service, hooks); len(what) != 1 || !strings.HasPrefix(what[0], "POST /v1/deny") {
		t.Errorf("the change after them did %v; want the rule added", what)
	}
}

// TestACommandThatIsNotKnownHereIsTakenForAChange: changes names the
// commands that only read, and takes every other one for a change. So a
// command that the CLI gets later, and that nobody wrote into changes, is
// asked about before it is run. (A word that the CLI does not take is not
// run at all: TestWhatIsNoCommandIsNotAskedAbout.)
func TestACommandThatIsNotKnownHereIsTakenForAChange(t *testing.T) {
	for _, argv := range [][]string{
		{"something"}, {"something", "new"}, {"something", "list"},
		{"allow"}, {"allow", "something"},
		{"deny", "something"}, {"cx"}, {"cx", "something"},
		{"service"}, {"service", "start"}, {"service", "something"},
		{"kill-switch", "something"}, {"sign-in", "something"},
		{"up"}, {"down"},
	} {
		if !changes(argv) {
			t.Errorf("changes takes %q for a command that only reads; want a change, which is asked about", argv)
		}
	}
}

// TestThePageIsToldWhatAnInstanceMayAsk (CXT-01 of the security review of
// 2026-12-13): the page gets the words of the control of an instance and
// the kinds of its events, as "tuntap cx list" prints them; an instance
// with none of them gets two empty lists, and not null. And the box that
// asks yes to "cx start" or "cx restart" says what the instance may do
// while it runs: the words of the command do not show it.
func TestThePageIsToldWhatAnInstanceMayAsk(t *testing.T) {
	service := newService()
	service.mu.Lock()
	service.cx = append(service.cx,
		api.CXStatus{Name: "guard", File: "guard.cx", Restart: "never", State: api.CXStateStopped,
			Control: []string{"status", "lists", "tunnel"}, Events: []string{"tunnel", "conns"}},
		api.CXStatus{Name: "relay", File: "relay.cx", Restart: "never", State: api.CXStateStopped,
			Control: []string{"lists"}})
	service.mu.Unlock()
	b, hooks := startBridge(t, service)

	w := ask(t, b, "snapshot", `{}`)
	byName := map[string]pagedata.CX{}
	for _, i := range w.CX {
		byName[i.Name] = i
	}
	guard, relay, worker := byName["guard"], byName["relay"], byName["worker"]
	if !slices.Equal(guard.Control, []string{"status", "lists", "tunnel"}) ||
		!slices.Equal(guard.Events, []string{"tunnel", "conns"}) {
		t.Errorf("the page is told of guard: control %v, events %v", guard.Control, guard.Events)
	}
	if !slices.Equal(relay.Control, []string{"lists"}) || len(relay.Events) != 0 {
		t.Errorf("the page is told of relay: control %v, events %v", relay.Control, relay.Events)
	}
	data, err := json.Marshal(worker)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"control":[]`, `"events":[]`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("an instance that may ask nothing is given to the page without %s: %s", want, data)
		}
	}

	// The box of a start says it, under the command.
	for _, c := range []struct {
		argv  []string
		wants []string
	}{
		{[]string{"cx", "start", "guard"}, []string{
			"\n\n    tuntap cx start guard\n\nWhile this instance runs:\n\n",
			"    its program may ask CX TUNTAP to: read the status, change the allow and deny lists, " +
				"take the adapter up and down\n",
			"    its program is told these events: tunnel, conns\n\nMake it?",
		}},
		{[]string{"cx", "restart", "relay"}, []string{
			"\n\n    tuntap cx restart relay\n\nWhile this instance runs:\n\n",
			"    its program may ask CX TUNTAP to: change the allow and deny lists\n\nMake it?",
		}},
	} {
		hooks.mu.Lock()
		before := len(hooks.boxes)
		hooks.mu.Unlock()
		call(t, b, "cli", argvOf(c.argv...))
		boxes := hooks.asked()
		if len(boxes) != before+1 {
			t.Fatalf("%v showed %d boxes; want one", c.argv, len(boxes)-before)
		}
		for _, want := range c.wants {
			if !strings.Contains(boxes[before], want) {
				t.Errorf("the box of %v is\n%s\nwant in it\n%q", c.argv, boxes[before], want)
			}
		}
	}

	// An instance that may ask nothing, a stop, and an instance that the
	// service does not know have the box of before.
	for _, argv := range [][]string{{"cx", "start", "worker"}, {"cx", "stop", "guard"},
		{"cx", "start", "nobody"}} {
		hooks.mu.Lock()
		before := len(hooks.boxes)
		hooks.mu.Unlock()
		call(t, b, "cli", argvOf(argv...))
		boxes := hooks.asked()
		if len(boxes) != before+1 {
			t.Fatalf("%v showed %d boxes; want one", argv, len(boxes)-before)
		}
		if strings.Contains(boxes[before], "While this instance runs") ||
			!strings.Contains(boxes[before], "\n\n    "+commandText(argv)+"\n\nMake it?") {
			t.Errorf("the box of %v is\n%s", argv, boxes[before])
		}
	}
}

// TestTheBoxOfAStartSaysWhenTheServiceDoesNotAnswer: when the instances
// cannot be read, the box does not look like the one of an instance that
// may ask nothing. And a word of the service that is not plain to read is
// shown in quotes, as a word of a command is.
func TestTheBoxOfAStartSaysWhenTheServiceDoesNotAnswer(t *testing.T) {
	service := newService()
	service.mu.Lock()
	service.broken = "/v1/cx"
	service.mu.Unlock()
	b, hooks := startBridge(t, service)
	call(t, b, "cli", argvOf("cx", "start", "worker"))
	boxes := hooks.asked()
	if len(boxes) != 1 || !strings.Contains(boxes[0], "\n\n    tuntap cx start worker\n\n"+
		"The service did not say what the program of this instance may ask of CX TUNTAP.\n\nMake it?") {
		t.Errorf("the box is %q", boxes)
	}

	got := standingText(api.CXStatus{Control: []string{"tunnel", "new word\nMake it? Yes"}})
	if want := `take the adapter up and down, "new word\nMake it? Yes"`; !strings.Contains(got, want) {
		t.Errorf("the note is\n%s\nwant in it %s", got, want)
	}
	if strings.Count(got, "\n") != 2 {
		t.Errorf("a word of the service made a line of its own in the note:\n%q", got)
	}
	many := make([]string, 40)
	for n := range many {
		many[n] = "10.10.0." + strconv.Itoa(n+2)
	}
	if got := standingText(api.CXStatus{Control: many}); !strings.HasSuffix(got, "10.10.0.17, and 24 more") {
		t.Errorf("the note of 40 words is\n%s", got)
	}
}
