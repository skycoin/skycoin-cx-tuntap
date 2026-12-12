package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/ipc"
	"github.com/skycoin/tuntap/internal/sign"
	"github.com/skycoin/tuntap/internal/version"
)

// The bridge, with a service of the test (the API over a local
// connection) and fakes for what the program does outside the service.

// fakeService is the API of a service that says what the test put into
// it, changes as the CLI asks it to, and remembers what was asked of it.
type fakeService struct {
	mu     sync.Mutex
	status api.Status
	conns  []api.Conn
	cx     []api.CXStatus
	files  []string
	logs   map[string][]string
	// broken is a path that is answered with "the pipe is closed".
	broken string
	// got is what came in: the method, the path with its query, and the
	// body.
	got []string
}

func (s *fakeService) write(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(value)
}

func (s *fakeService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	got := r.Method + " " + r.URL.EscapedPath()
	var body []byte
	if r.Method == http.MethodPost || r.Method == http.MethodDelete {
		body, _ = io.ReadAll(r.Body)
		if len(body) > 0 && r.URL.Path != api.UpPath && r.URL.Path != api.DownPath {
			got += " " + string(body)
		}
	}
	if r.URL.RawQuery != "" {
		got += "?" + r.URL.RawQuery
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, got)
	if r.URL.Path == s.broken {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(api.Error{
			Code: http.StatusInternalServerError, Message: "the pipe is closed"})
		return
	}

	path, method := r.URL.Path, r.Method
	switch {
	case path == api.StatusPath && method == http.MethodGet:
		s.write(w, s.status)
	case path == api.UpPath && method == http.MethodPost:
		s.status.State, s.status.Busy = api.StateUp, false
		s.write(w, s.status)
	case path == api.DownPath && method == http.MethodPost:
		s.status.State, s.status.Busy = api.StateDown, false
		s.write(w, s.status)
	case path == api.ConnsPath && method == http.MethodGet:
		s.write(w, s.conns)
	case path == api.CXPath && method == http.MethodGet:
		s.write(w, s.cx)
	case path == api.CXFilesPath && method == http.MethodGet:
		s.write(w, s.files)
	case path == api.CXPath && method == http.MethodPost:
		var instance api.CXConfig
		_ = json.Unmarshal(body, &instance)
		s.cx = append(s.cx, api.CXStatus{
			Name: instance.Name, File: instance.File, Args: instance.Args,
			Autostart: instance.Autostart, Restart: instance.Restart,
			Memory: instance.Memory, Enable: instance.Enable,
			State: api.CXStateStopped})
		s.write(w, s.cx[len(s.cx)-1])
	case path == api.CXRunPath && method == http.MethodPost:
		var run api.CXRun
		_ = json.Unmarshal(body, &run)
		s.cx = append(s.cx, api.CXStatus{
			Name: strings.TrimSuffix(run.File, ".cx"), File: run.File,
			Args: run.Args, Memory: run.Memory, Enable: run.Enable,
			Run: true, State: api.CXStateExited})
		s.write(w, s.cx[len(s.cx)-1])
	case path == api.PeersPath && method == http.MethodPost:
		var peer api.PeerConfig
		_ = json.Unmarshal(body, &peer)
		s.status.Peers = append(s.status.Peers, api.PeerStatus{
			PublicKey: peer.PublicKey, Address: peer.Address, Endpoint: peer.Endpoint})
		s.write(w, s.status)
	case strings.HasPrefix(path, api.PeerPath) && method == http.MethodDelete:
		key := strings.TrimPrefix(path, api.PeerPath)
		s.status.Peers = slices.DeleteFunc(s.status.Peers,
			func(p api.PeerStatus) bool { return p.PublicKey == key })
		s.write(w, api.Status{State: s.status.State})
	case (path == api.AllowPath || path == api.DenyPath) && method == http.MethodPost:
		var rule api.RuleConfig
		_ = json.Unmarshal(body, &rule)
		rules := s.rules(path)
		if slices.Contains(*rules, rule.Rule) {
			s.refuse(w, http.StatusConflict,
				fmt.Sprintf("the %s list has the rule %s already", s.listName(path), rule.Rule))
			return
		}
		*rules = append(*rules, rule.Rule)
		s.write(w, s.status)
	case (strings.HasPrefix(path, api.AllowPath+"/") ||
		strings.HasPrefix(path, api.DenyPath+"/")) && method == http.MethodDelete:
		rules := s.rules(path)
		taken := path[strings.LastIndex(path, "/")+1:]
		if !slices.Contains(*rules, taken) {
			s.refuse(w, http.StatusNotFound,
				fmt.Sprintf("the %s list has no rule %s", s.listName(path), taken))
			return
		}
		*rules = slices.DeleteFunc(*rules, func(one string) bool { return one == taken })
		s.write(w, api.Status{State: s.status.State})
	case strings.HasSuffix(path, "/start") && method == http.MethodPost:
		s.write(w, s.cxState(path, api.CXStateRunning, 4321))
	case strings.HasSuffix(path, "/restart") && method == http.MethodPost:
		s.write(w, s.cxState(path, api.CXStateRunning, 4322))
	case strings.HasSuffix(path, "/stop") && method == http.MethodPost:
		s.write(w, s.cxState(path, api.CXStateStopped, 0))
	case strings.HasSuffix(path, "/logs") && method == http.MethodGet:
		name := strings.TrimSuffix(strings.TrimPrefix(path, api.CXNamePath), "/logs")
		lines, ok := s.logs[name]
		if !ok {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(api.Error{
				Code: http.StatusNotFound, Message: "there is no CX instance \"" + name + "\""})
			return
		}
		s.write(w, lines)
	case strings.HasPrefix(path, api.CXNamePath) && method == http.MethodDelete:
		name := strings.TrimPrefix(path, api.CXNamePath)
		s.cx = slices.DeleteFunc(s.cx, func(one api.CXStatus) bool { return one.Name == name })
		s.write(w, api.Status{State: s.status.State})
	default:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(api.Error{
			Code: http.StatusNotFound, Message: "there is no API path " + path})
	}
}

// refuse is an answer that says no, in the one form of the API.
func (s *fakeService) refuse(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(api.Error{Code: code, Message: message})
}

// listName is the name of the list that a path of one of the two lists
// names.
func (s *fakeService) listName(path string) string {
	if strings.HasPrefix(path, api.DenyPath) {
		return "deny"
	}
	return "allow"
}

// rules is where the list of the path is kept in the status.
func (s *fakeService) rules(path string) *[]string {
	if strings.HasPrefix(path, api.DenyPath) {
		return &s.status.Filter.Deny
	}
	return &s.status.Filter.Allow
}

// cxState sets the state and the process of the instance that the path
// names, and answers it.
func (s *fakeService) cxState(path, state string, pid int) api.CXStatus {
	name := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSuffix(
		strings.TrimSuffix(path, "/start"), "/stop"), "/restart"), api.CXNamePath)
	for i := range s.cx {
		if s.cx[i].Name == name {
			s.cx[i].State, s.cx[i].PID = state, pid
			return s.cx[i]
		}
	}
	return api.CXStatus{Name: name, State: api.CXStateStopped}
}

// asked says whether the request came in.
func (s *fakeService) asked(request string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.got, request)
}

// fakeHooks is what the program does outside the service, in a test: it
// remembers what it was asked, and says what the test put into it.
type fakeHooks struct {
	mu        sync.Mutex
	startErr  error
	openErr   error
	signIn    bool
	signInErr error
	setErr    error
	copyErr   error
	starts    int
	opens     []string
	sets      []bool
	copies    []string
	pins      []bool
	hides     int
	minimizes int
	quits     int
	tray      []sign.State
	pushes    []world
	logs      []string
	// boxes are the texts of the boxes that asked the administrator about
	// a change. answers are what the administrator says to the next ones,
	// in order: after them, and without any, the answer is yes. held,
	// when it is set, keeps a box on the screen until it is closed.
	boxes   []string
	answers []bool
	held    chan struct{}
	// at is the time of the bridge, and step how far each reading of it
	// moves it on: two seconds when nothing is set, so that a yes is one
	// that was read.
	at   time.Time
	step time.Duration
}

// now is the clock of the bridge in a test.
func (h *fakeHooks) now() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.at.IsZero() {
		h.at = time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	}
	step := h.step
	if step == 0 {
		step = 2 * time.Second
	}
	h.at = h.at.Add(step)
	return h.at
}

// asked is the boxes that were shown so far.
func (h *fakeHooks) asked() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.boxes)
}

func (h *fakeHooks) hooks() Hooks {
	return Hooks{
		StartService: func() error {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.starts++
			return h.startErr
		},
		OpenFolder: func() error { return h.opened("folder") },
		OpenConfig: func() error { return h.opened("config") },
		SignIn: func() (bool, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.signIn, h.signInErr
		},
		SetSignIn: func(on bool) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.sets = append(h.sets, on)
			if h.setErr == nil {
				h.signIn = on
			}
			return h.setErr
		},
		Copy: func(text string) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.copies = append(h.copies, text)
			return h.copyErr
		},
		Confirm: func(text string) bool {
			h.mu.Lock()
			h.boxes = append(h.boxes, text)
			yes := true
			if len(h.answers) > 0 {
				yes, h.answers = h.answers[0], h.answers[1:]
			}
			held := h.held
			h.mu.Unlock()
			if held != nil {
				<-held
			}
			return yes
		},
		Pin: func(on bool) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.pins = append(h.pins, on)
		},
		Minimize: func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.minimizes++
		},
		Hide: func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.hides++
		},
		Quit: func() {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.quits++
		},
		Tray: func(state sign.State) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.tray = append(h.tray, state)
		},
		Push: func(w world) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.pushes = append(h.pushes, w)
		},
		Logf: func(format string, args ...any) {
			h.mu.Lock()
			defer h.mu.Unlock()
			h.logs = append(h.logs, fmt.Sprintf(format, args...))
		},
	}
}

// told is what the tray was told, in order.
func (h *fakeHooks) told() []sign.State {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.tray)
}

// said is what the hooks wrote to the log, in order.
func (h *fakeHooks) said() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.logs)
}

// worlds is what the page was given, in order.
func (h *fakeHooks) worlds() []world {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.pushes)
}

func (h *fakeHooks) opened(what string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.opens = append(h.opens, what)
	return h.openErr
}

// newService is a service with the tunnel up, one peer, one connection
// and one program that runs.
func newService() *fakeService {
	return &fakeService{
		status: upStatus,
		conns: []api.Conn{{
			Verdict: api.VerdictAllow, Direction: "out", Protocol: "tcp",
			Src: "10.10.0.2", SrcPort: 50112, Dst: "10.10.0.1", DstPort: 22,
			FirstSeen: "2026-01-02T03:00:00Z", LastSeen: "2026-01-02T03:04:04.5Z",
			Packets: 18420, Bytes: 2731008,
		}},
		cx: []api.CXStatus{{
			Name: "worker", File: "worker.cx", Args: []string{"--mode", "fast"},
			Autostart: true, Restart: "on-failure", Memory: 256 * 1024 * 1024,
			State: api.CXStateRunning, PID: 4120,
			StartedAt: "2026-01-02T03:00:00Z",
		}},
		files: []string{"ticker.cx", "worker.cx"},
		logs:  map[string][]string{"worker": {"worker 0.3.1: mode fast", "job 1 done"}},
	}
}

// Two public keys, made up: 32 bytes of 0x11 (of this machine) and of
// 0x22 (of the hub).
var (
	ownKey = strings.Repeat("11", 32)
	hubKey = strings.Repeat("22", 32)
)

var upStatus = api.Status{
	Version: "1.2.3", State: api.StateUp, Adapter: "tuntap",
	Address: "10.10.0.2", Routes: []string{"10.10.0.0/24"}, MTU: 1420,
	Role: "client", PublicKey: ownKey, UDPPort: 51820,
	Peers: []api.PeerStatus{{
		PublicKey: hubKey, Address: "10.10.0.1", Endpoint: "192.0.2.1:51820",
		LastHandshake: "2026-01-02T03:04:05.123Z", TxBytes: 1500, RxBytes: 2500000,
	}},
	Filter: api.FilterStatus{
		Default: api.VerdictDeny, Allow: []string{"10.10.0.0/24"}, Deny: []string{"10.20.0.1/32"},
	},
}

// startBridge makes the bridge reach service through the API client, as
// the program reaches the service. It is undone when the test ends.
func startBridge(t *testing.T, service http.Handler) (*Bridge, *fakeHooks) {
	t.Helper()
	server := httptest.NewServer(service)
	dialer := &net.Dialer{}
	return newBridge(t, api.NewClient(func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", strings.TrimPrefix(server.URL, "http://"))
	}))
}

// unreachable is a bridge whose service cannot be reached: every request
// fails with err.
func unreachable(t *testing.T, err error) (*Bridge, *fakeHooks) {
	t.Helper()
	return newBridge(t, api.NewClient(func(context.Context) (net.Conn, error) {
		return nil, err
	}))
}

func newBridge(t *testing.T, client *api.Client) (*Bridge, *fakeHooks) {
	t.Helper()
	hooks := &fakeHooks{}
	bridge, err := NewBridge(client, hooks.hooks())
	if err != nil {
		t.Fatal(err)
	}
	bridge.clock = hooks.now
	t.Cleanup(client.Close)
	return bridge, hooks
}

// call asks the bridge, and returns what it answered.
func call(t *testing.T, b *Bridge, name, args string) string {
	t.Helper()
	answer, err := b.Call(b.Token(), name, args)
	if err != nil {
		t.Fatalf("the page asked %s %s: %v", name, args, err)
	}
	return answer
}

// ask is the world that the bridge answered to a call.
func ask(t *testing.T, b *Bridge, name, args string) world {
	t.Helper()
	var w world
	if err := json.Unmarshal([]byte(call(t, b, name, args)), &w); err != nil {
		t.Fatalf("the answer of %s is not a world: %v", name, err)
	}
	return w
}

// ran is what the bridge answered to a command of the CLI.
func ran(t *testing.T, b *Bridge, args string) cliResult {
	t.Helper()
	var r cliResult
	if err := json.Unmarshal([]byte(call(t, b, "cli", args)), &r); err != nil {
		t.Fatalf("the answer of the CLI is not as it should be: %v", err)
	}
	return r
}

// refused is what the bridge answered with an error in it.
func refused(t *testing.T, b *Bridge, name, args string) string {
	t.Helper()
	var f failed
	if err := json.Unmarshal([]byte(call(t, b, name, args)), &f); err != nil || f.Error == "" {
		t.Fatalf("the answer of %s is not an error: %v, %q", name, err, f.Error)
	}
	return f.Error
}

// TestTheBridgeAnswersOnlyThePageOfThisRun: the word of the run is asked
// of every call, is new at every start, and is 256 bits.
func TestTheBridgeAnswersOnlyThePageOfThisRun(t *testing.T) {
	b, _ := startBridge(t, newService())
	if len(b.Token()) != 64 {
		t.Errorf("the word of the run has %d characters, want 64", len(b.Token()))
	}
	_, err := b.Call(strings.Repeat("0", 64), "snapshot", "{}")
	if err == nil || !strings.Contains(err.Error(), "not the page") {
		t.Errorf("a call with another word gave %v, want that it is refused", err)
	}
	_, err = b.Call(b.Token()+"0", "snapshot", "{}")
	if err == nil {
		t.Errorf("a call with the word and one character more was answered")
	}
	other, _ := startBridge(t, newService())
	if other.Token() == b.Token() {
		t.Errorf("two runs have the same word")
	}

	_, err = NewBridge(nil, (&fakeHooks{}).hooks())
	if err == nil || !strings.Contains(err.Error(), "a client") {
		t.Errorf("a bridge without a client gave %v, want an error", err)
	}
	hooks := (&fakeHooks{}).hooks()
	hooks.Quit = nil
	if _, err = NewBridge(api.NewClient(nil), hooks); err == nil ||
		!strings.Contains(err.Error(), "nothing was given for quitting") {
		t.Errorf("a bridge without a way to quit gave %v, want an error that says so", err)
	}
}

// TestTheBridgeRefusesWhatThePageMayNotAsk: a name that is not of the
// table, and arguments that are not as they should be, are an error and
// reach nothing.
func TestTheBridgeRefusesWhatThePageMayNotAsk(t *testing.T) {
	service := newService()
	b, hooks := startBridge(t, service)
	for _, name := range []string{"shell", "exec", "open", "Call", "snapshot ", "setStatus"} {
		_, err := b.Call(b.Token(), name, "{}")
		if err == nil || !strings.Contains(err.Error(), "is not something the page may ask") {
			t.Errorf("%s gave %v, want that the page may not ask it", name, err)
		}
	}
	for _, call := range [][2]string{
		{"snapshot", "not json"},
		{"snapshot", ""},
		{"snapshot", `null`},
		{"snapshot", `[1]`},
		{"snapshot", `{} {}`},
		{"snapshot", `{"conns": true}`},
		{"watch", `{"conns": true, "logs": [], "all": true}`},
		{"startService", `{"wait": false}`},
		{"minimize", `{"to": "tray"}`},
		{"cli", `{"argv": "status"}`},
		{"cli", `{"argv": [1]}`},
		{"setPinned", `{"on": "yes"}`},
		{"copy", `{"text": 7}`},
		{"hide", `{"window": "other"}`},
	} {
		if _, err := b.Call(b.Token(), call[0], call[1]); err == nil ||
			!strings.Contains(err.Error(), "arguments of the call") {
			t.Errorf("%s %s gave %v, want that the arguments are refused", call[0], call[1], err)
		}
	}
	if len(service.got) != 0 {
		t.Errorf("the service was asked %q by calls that are refused", service.got)
	}
	if len(hooks.pins)+len(hooks.copies)+hooks.hides != 0 {
		t.Errorf("the program was asked something by calls that are refused")
	}
}

// TestTheBridgeKeepsWhatThePageAsksSmall is S5-16: the page may look at a
// few logs at once and no more, a command of the CLI and a text for the
// clipboard have a longest size, and so has every call. What is too much
// is not read from the service, not run and not copied.
func TestTheBridgeKeepsWhatThePageAsksSmall(t *testing.T) {
	service := newService()
	b, hooks := startBridge(t, service)
	asked := func() int { service.mu.Lock(); defer service.mu.Unlock(); return len(service.got) }
	list := func(names ...string) string {
		data, err := json.Marshal(watch{Logs: names})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	// The logs: as many as the limit are read, each from the service.
	many := make([]string, maxWatchedLogs+1)
	for n := range many {
		many[n] = fmt.Sprintf("worker%d", n)
	}
	w := ask(t, b, "watch", list(many[:maxWatchedLogs]...))
	if len(w.Logs) != maxWatchedLogs || !service.asked("GET /v1/cx/worker0/logs?lines=1000") {
		t.Errorf("%d logs were asked for and %d came: %q", maxWatchedLogs, len(w.Logs), service.got)
	}
	// One more, and none is read; the page keeps what it looked at.
	before := asked()
	for name, args := range map[string]string{
		"one log too many":              list(many...),
		"a thousand logs":               list(slices.Repeat([]string{"worker"}, 1000)...),
		"a name with a way out":         list("../../v1/key"),
		"a name with a letter too high": list("Worker"),
		"a name that is too long":       list(strings.Repeat("a", 33)),
		"no name":                       list(""),
		"the name of a device":          list("con"),
	} {
		if _, err := b.Call(b.Token(), "watch", args); err == nil ||
			!strings.Contains(err.Error(), "arguments of the call") {
			t.Errorf("%s: the watch gave %v, want that the arguments are refused", name, err)
		}
	}
	if asked() != before {
		t.Errorf("the service was asked %d times by watches that are refused", asked()-before)
	}
	if w := ask(t, b, "snapshot", "{}"); len(w.Logs) != maxWatchedLogs {
		t.Errorf("after the refused watches the page looks at %d logs, want the %d of before",
			len(w.Logs), maxWatchedLogs)
	}
	call(t, b, "watch", `{"conns": false, "logs": []}`)

	// A command of the CLI: too long, it is not run, and says so as the
	// CLI says of what is no command.
	before = asked()
	long := strings.Repeat("x", maxCLIBytes)
	for name, args := range map[string]string{
		"a line":  `{"line": "status ` + long + `"}`,
		"a word":  `{"argv": ["status", "` + long + `"]}`,
		"words":   `{"argv": [` + strings.Repeat(`"x",`, maxCLIBytes/2) + `"x"]}`,
		"nothing": `{"argv": [` + strings.Repeat(`"",`, maxCLIBytes) + `""]}`,
	} {
		r := ran(t, b, args)
		if r.Code != 2 || !strings.Contains(r.Err, "at most") || r.Out != "" || r.World != nil {
			t.Errorf("%s that is too long: the answer is code %d, %q, want code 2 and why",
				name, r.Code, r.Err)
		}
	}
	if asked() != before {
		t.Errorf("the service was asked %d times by commands that are too long", asked()-before)
	}
	// At the limit it is the CLI that answers: a command of that length
	// is run.
	word := strings.Repeat("x", maxCLIBytes-len("version")-2)
	if r := ran(t, b, `{"argv": ["version", "`+word+`"]}`); strings.Contains(r.Err, "at most") {
		t.Errorf("a command of %d bytes was not run: %q", maxCLIBytes, r.Err)
	}

	// The clipboard: at the limit the text is copied, and one byte more
	// it is not, and the page is told why.
	text := strings.Repeat("y", maxCopyBytes)
	if answer := call(t, b, "copy", `{"text": "`+text+`"}`); answer != "{}" ||
		len(hooks.copies) != 1 || hooks.copies[0] != text {
		t.Errorf("a text of %d bytes was not copied: %.60s", maxCopyBytes, answer)
	}
	if got := refused(t, b, "copy", `{"text": "`+text+`y"}`); !strings.Contains(got, "Nothing is copied") ||
		len(hooks.copies) != 1 {
		t.Errorf("a text of %d bytes: the answer is %q, and the clipboard was given %d texts",
			maxCopyBytes+1, got, len(hooks.copies))
	}

	// And every call: one that is longer than any the window makes is not
	// read at all.
	before = asked()
	for _, name := range []string{"snapshot", "watch", "cli", "copy", "quit"} {
		_, err := b.Call(b.Token(), name, "{"+strings.Repeat(" ", maxCallBytes)+"}")
		if err == nil || !strings.Contains(err.Error(), "arguments of the call") {
			t.Errorf("%s with %d bytes of arguments gave %v, want it refused", name, maxCallBytes+2, err)
		}
	}
	if asked() != before || hooks.quits != 0 {
		t.Errorf("calls that are too long reached the service (%d) or the program (%d quits)",
			asked()-before, hooks.quits)
	}
}

// TestASnapshotIsTheWorldOfTheService: the world is what the service
// says, with the times as the page reads them, and with every list there,
// also when it is empty.
func TestASnapshotIsTheWorldOfTheService(t *testing.T) {
	service := newService()
	service.conns, service.cx, service.files, service.logs = nil, nil, nil, nil
	service.status.Peers = nil
	b, _ := startBridge(t, service)

	answer := call(t, b, "snapshot", "{}")
	if strings.Contains(answer, "private") {
		t.Errorf("the world says something of a private key: %s", answer)
	}
	var shape map[string]json.RawMessage
	if err := json.Unmarshal([]byte(answer), &shape); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"conns": "[]", "cx": "[]", "folder": "[]", "logs": "{}", "fail": "null",
	} {
		if string(shape[name]) != want {
			t.Errorf("the world says %q for %s, want %s", shape[name], name, want)
		}
	}
	if string(shape["sign_in"]) != "null" {
		t.Errorf("the world says %s of the sign-in before it was asked, want null", shape["sign_in"])
	}
	for _, name := range []string{"badconfig", "sign_in_error",
		"cx_error", "files_error", "conns_error", "logs_error"} {
		if _, there := shape[name]; there {
			t.Errorf("the world says %s when there is nothing to say", name)
		}
	}
	w := ask(t, b, "snapshot", "{}")
	st := w.Status
	if st == nil || st.Version != "1.2.3" || st.State != api.StateUp ||
		st.Address != "10.10.0.2" || st.Role != "client" || st.PublicKey != ownKey ||
		st.UDPPort != 51820 || st.MTU != 1420 || st.Adapter != "tuntap" || st.Busy {
		t.Errorf("the status of the world is %+v", st)
	}
	if !slices.Equal(st.Routes, []string{"10.10.0.0/24"}) ||
		!slices.Equal(st.Filter.Allow, []string{"10.10.0.0/24"}) ||
		!slices.Equal(st.Filter.Deny, []string{"10.20.0.1/32"}) ||
		st.Filter.Default != api.VerdictDeny {
		t.Errorf("the lists of the world are %+v", st.Filter)
	}
	if st.Peers == nil || len(st.Peers) != 0 {
		t.Errorf("the peers of the world are %+v, want an empty list", st.Peers)
	}
	if w.Version != version.Version || w.Pinned || w.Badconfig || w.SignIn != nil {
		t.Errorf("the world says version %q, pinned %v, badconfig %v, sign_in %v",
			w.Version, w.Pinned, w.Badconfig, w.SignIn)
	}
}

// TestTheWorldHasTheTimesOfTheServiceAsThePageReadsThem: the RFC 3339 of
// the API is milliseconds since 1970 in the world, and 0 when there was
// no time.
func TestTheWorldHasTheTimesOfTheServiceAsThePageReadsThem(t *testing.T) {
	b, _ := startBridge(t, newService())
	w := ask(t, b, "watch", `{"conns": true, "logs": ["worker"]}`)

	handshake := time.Date(2026, 1, 2, 3, 4, 5, 123000000, time.UTC).UnixMilli()
	if len(w.Status.Peers) != 1 || w.Status.Peers[0].LastHandshake != handshake ||
		w.Status.Peers[0].TxBytes != 1500 || w.Status.Peers[0].Endpoint != "192.0.2.1:51820" {
		t.Errorf("the peers of the world are %+v", w.Status.Peers)
	}
	if len(w.Conns) != 1 {
		t.Fatalf("the connection table of the world has %d entries, want 1", len(w.Conns))
	}
	c := w.Conns[0]
	if c.FirstSeen != time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC).UnixMilli() ||
		c.LastSeen != time.Date(2026, 1, 2, 3, 4, 4, 500000000, time.UTC).UnixMilli() ||
		c.SrcPort != 50112 || c.DstPort != 22 || c.Bytes != 2731008 || c.Verdict != "allow" {
		t.Errorf("the connection of the world is %+v", c)
	}
	if len(w.CX) != 1 || w.CX[0].StartedAt != c.FirstSeen || w.CX[0].EndedAt != 0 ||
		w.CX[0].PID != 4120 || w.CX[0].Memory != 256*1024*1024 ||
		!slices.Equal(w.CX[0].Args, []string{"--mode", "fast"}) || w.CX[0].Run {
		t.Errorf("the programs of the world are %+v", w.CX)
	}
	if !slices.Equal(w.Folder, []string{"ticker.cx", "worker.cx"}) ||
		!slices.Equal(w.Logs["worker"], []string{"worker 0.3.1: mode fast", "job 1 done"}) {
		t.Errorf("the folder of the world is %q and the logs are %q", w.Folder, w.Logs)
	}
	for _, none := range []string{"", "yesterday", "2026-13-40T99:00:00Z"} {
		if millis(none) != 0 {
			t.Errorf("millis(%q) is %d, want 0", none, millis(none))
		}
	}
}

// TestWatchingGivesThePageWhatItLooksAt: the connection table and the
// logs come only while the page looks at them, and a log that cannot be
// read says so in its place.
func TestWatchingGivesThePageWhatItLooksAt(t *testing.T) {
	service := newService()
	b, _ := startBridge(t, service)
	if w := ask(t, b, "snapshot", "{}"); len(w.Conns) != 0 || len(w.Logs) != 0 ||
		service.asked("GET /v1/conns") {
		t.Fatalf("a snapshot read the connection table: %+v", w)
	}

	w := ask(t, b, "watch", `{"conns": true, "logs": ["worker"]}`)
	if len(w.Conns) != 1 || len(w.Logs["worker"]) != 2 {
		t.Errorf("the watched world has %d connections and the logs %q", len(w.Conns), w.Logs)
	}
	if !service.asked("GET /v1/cx/worker/logs?lines=1000") {
		t.Errorf("the log was not asked for as the CLI asks for it: %q", service.got)
	}
	// The page is given what it looks at from then on, until it says else.
	if w := ask(t, b, "snapshot", "{}"); len(w.Conns) != 1 || len(w.Logs["worker"]) != 2 {
		t.Errorf("after the watch a snapshot has %d connections and the logs %q",
			len(w.Conns), w.Logs)
	}
	w = ask(t, b, "watch", `{"conns": false, "logs": []}`)
	if len(w.Conns) != 0 || len(w.Logs) != 0 || w.Logs == nil {
		t.Errorf("the unwatched world has %d connections and the logs %q", len(w.Conns), w.Logs)
	}

	w = ask(t, b, "watch", `{"conns": true, "logs": ["gone"]}`)
	if !slices.Equal(w.Logs["gone"], []string{}) ||
		!strings.Contains(w.LogsError["gone"], "there is no CX instance") {
		t.Errorf("a log that cannot be read is %q, and says %q", w.Logs["gone"], w.LogsError["gone"])
	}
}

// TestACommandOfTheCLIIsRunByTheBridge: the page gives the words, and
// the CLI runs as tuntap runs, with what it said, and with the world
// after it when the command can change anything.
func TestACommandOfTheCLIIsRunByTheBridge(t *testing.T) {
	service := newService()
	b, hooks := startBridge(t, service)

	r := ran(t, b, `{"argv": ["status"]}`)
	if r.Code != 0 || !strings.Contains(r.Out, "State:    up") || r.Err != "" || r.World != nil {
		t.Errorf("status gave %d, %q, %q and a world %v", r.Code, r.Out, r.Err, r.World)
	}
	if len(hooks.tray) != 0 {
		t.Errorf("a command that changes nothing told the tray %v", hooks.tray)
	}
	r = ran(t, b, `{"argv": ["up"]}`)
	if r.Code != 0 || r.World == nil || r.World.Status.State != api.StateUp ||
		!slices.Equal(hooks.tray, []sign.State{sign.Up}) {
		t.Errorf("up gave %d and the world %v; the tray was told %v",
			r.Code, r.World, hooks.tray)
	}
	r = ran(t, b, `{"argv": ["down"]}`)
	if r.Code != 0 || r.World == nil || r.World.Status.State != api.StateDown ||
		!slices.Equal(hooks.tray, []sign.State{sign.Up, sign.Down}) {
		t.Errorf("down gave %d and the world %v; the tray was told %v",
			r.Code, r.World, hooks.tray)
	}

	// The command line of the window is cut as Windows cuts it.
	r = ran(t, b, `{"line": "allow add 10.10.0.9"}`)
	if r.Code != 0 || !service.asked(`POST /v1/allow {"rule":"10.10.0.9"}`) ||
		r.World == nil || !slices.Contains(r.World.Status.Filter.Allow, "10.10.0.9") {
		t.Errorf("allow add gave %d and %q, and the service got %q", r.Code, r.Err, service.got)
	}
	// What the service refuses is said, and the world is the one before.
	if r := ran(t, b, `{"line": "allow add 10.10.0.9"}`); r.Code != 1 ||
		!strings.Contains(r.Err, "the allow list has the rule 10.10.0.9 already") ||
		r.World == nil || len(r.World.Status.Filter.Allow) != 2 {
		t.Errorf("a rule that is in the list already gave %d, %q and the world %v",
			r.Code, r.Err, r.World)
	}
	hooks.tray = nil
	if r := ran(t, b, `{"line": "deny remove 10.10.0.9"}`); r.Code != 1 ||
		!service.asked("DELETE /v1/deny/10.10.0.9") || r.World == nil || len(hooks.tray) != 0 {
		t.Errorf("a rule that is not in the list gave %d, %q; the tray was told %v",
			r.Code, r.Err, hooks.tray)
	}

	r = ran(t, b, `{"line": "version"}`)
	if r.Code != 0 || r.Out != "tuntap "+version.Version+"\n" {
		t.Errorf("version gave %d, %q, %q", r.Code, r.Out, r.Err)
	}
	// A command that is not one asks nothing, and gives no world.
	hooks.tray = nil
	r = ran(t, b, `{"argv": ["bogus"]}`)
	if r.Code != 2 || !strings.Contains(r.Err, `"bogus" is not a command`) ||
		!strings.Contains(r.Err, "Usage") || r.World != nil {
		t.Errorf("a command that is not one gave %d, %q and the world %v", r.Code, r.Err, r.World)
	}
	r = ran(t, b, `{"line": ""}`)
	if r.Code != 2 || !strings.Contains(r.Err, "Usage") || r.World != nil || len(hooks.tray) != 0 {
		t.Errorf("nothing to run gave %d, %q, %q and the world %v; the tray was told %v",
			r.Code, r.Out, r.Err, r.World, hooks.tray)
	}
	if _, err := b.Call(b.Token(), "cli", `{"argv": ["up"], "line": "down"}`); err == nil ||
		!strings.Contains(err.Error(), "twice") {
		t.Errorf("a command given twice gave %v, want an error", err)
	}
	if service.asked("POST /v1/down {") {
		t.Errorf("a call that was refused reached the service")
	}
}

// TestWhatTheSheetsSendIsWhatTheCLITakes: the words that the forms of
// the window make are a command as the CLI takes it, with what the
// service expects.
func TestWhatTheSheetsSendIsWhatTheCLITakes(t *testing.T) {
	service := newService()
	b, _ := startBridge(t, service)

	// "Add a CX program" with a memory limit and the file library.
	r := ran(t, b, `{"line": "cx add -memory 134217728 -enable file pulse ticker.cx --n 3 --out \"a b\""}`)
	if r.Code != 0 {
		t.Fatalf("cx add gave %d, %q, %q", r.Code, r.Out, r.Err)
	}
	if instance := added(t, service, "POST /v1/cx "); instance.Name != "pulse" ||
		instance.File != "ticker.cx" || instance.Memory != 134217728 ||
		!slices.Equal(instance.Enable, []string{"file"}) ||
		!slices.Equal(instance.Args, []string{"--n", "3", "--out", "a b"}) || instance.Autostart {
		t.Errorf("the service was given %+v", instance)
	}
	// ... with everything as the form has it first.
	if r := ran(t, b, `{"line": "cx add -autostart -restart on-failure hello hello.cx"}`); r.Code != 0 {
		t.Fatalf("cx add gave %d, %q, %q", r.Code, r.Out, r.Err)
	}
	if instance := added(t, service, "POST /v1/cx "); !instance.Autostart ||
		instance.Restart != "on-failure" || instance.Memory != 0 || instance.Enable != nil {
		t.Errorf("the service was given %+v", instance)
	}

	// "Run a program once".
	if r := ran(t, b, `{"line": "cx run -memory 67108864 ticker.cx --once"}`); r.Code != 0 {
		t.Fatalf("cx run gave %d, %q, %q", r.Code, r.Out, r.Err)
	}
	var run api.CXRun
	for _, got := range service.got {
		if strings.HasPrefix(got, "POST /v1/cx/run ") {
			_ = json.Unmarshal([]byte(strings.TrimPrefix(got, "POST /v1/cx/run ")), &run)
		}
	}
	if run.File != "ticker.cx" || run.Memory != 67108864 ||
		!slices.Equal(run.Args, []string{"--once"}) {
		t.Errorf("the service was given %+v", run)
	}

	// "Add a peer".
	peerArgs := fmt.Sprintf(`{"argv": ["peer", "add", %q, "10.10.0.5", "198.51.100.7:51820"]}`, ownKey)
	if r := ran(t, b, peerArgs); r.Code != 0 {
		t.Fatalf("peer add gave %d, %q, %q", r.Code, r.Out, r.Err)
	}
	var peer api.PeerConfig
	for _, got := range service.got {
		if strings.HasPrefix(got, "POST /v1/peers ") {
			_ = json.Unmarshal([]byte(strings.TrimPrefix(got, "POST /v1/peers ")), &peer)
		}
	}
	if peer.PublicKey != ownKey || peer.Address != "10.10.0.5" ||
		peer.Endpoint != "198.51.100.7:51820" {
		t.Errorf("the service was given %+v", peer)
	}

	// The program's menu: start, stop, restart, remove.
	for _, argv := range [][]string{
		{"cx", "stop", "worker"}, {"cx", "start", "worker"},
		{"cx", "restart", "worker"}, {"cx", "remove", "worker"},
	} {
		args, _ := json.Marshal(map[string][]string{"argv": argv})
		if r := ran(t, b, string(args)); r.Code != 0 {
			t.Errorf("%q gave %d, %q", argv, r.Code, r.Err)
		}
	}
	for _, request := range []string{
		"POST /v1/cx/worker/stop", "POST /v1/cx/worker/start",
		"POST /v1/cx/worker/restart", "DELETE /v1/cx/worker",
	} {
		if !service.asked(request) {
			t.Errorf("the service was not asked %s; it was asked %q", request, service.got)
		}
	}
}

// added is what the request that starts with prefix gave the service, as
// the config of a CX instance.
func added(t *testing.T, service *fakeService, prefix string) api.CXConfig {
	t.Helper()
	service.mu.Lock()
	defer service.mu.Unlock()
	var instance api.CXConfig
	for _, got := range slices.Backward(service.got) {
		if strings.HasPrefix(got, prefix) {
			if err := json.Unmarshal([]byte(strings.TrimPrefix(got, prefix)), &instance); err != nil {
				t.Fatalf("the body of %q is not the config of an instance: %v", got, err)
			}
			return instance
		}
	}
	t.Fatalf("the service was not asked anything that starts with %s: %q", prefix, service.got)
	return instance
}

// TestWhenTheServiceIsNotThere: the world says why, in the codes of the
// design, and the tray is told nothing before the service.
func TestWhenTheServiceIsNotThere(t *testing.T) {
	for _, test := range []struct {
		err   error
		code  int
		text  string
		title string
	}{
		{ipc.ErrNotRunning, 503, "is not running", "The service is not running"},
		{ipc.ErrDenied, 403, "administrator", "tuntap needs administrator rights"},
		{errors.New("the pipe is being closed"), 500, "the pipe is being closed",
			"The service did not answer"},
	} {
		b, hooks := unreachable(t, test.err)
		w := ask(t, b, "snapshot", "{}")
		if w.Status != nil || w.Fail == nil || w.Fail.Code != test.code ||
			!strings.Contains(w.Fail.Text, test.text) || len(w.CX) != 0 || w.Folder == nil {
			t.Errorf("%v gave the world %+v, %+v", test.err, w.Status, w.Fail)
		}
		if title, _, _, _ := trayTexts(&w); title != test.title {
			t.Errorf("%v: the tray says %q, want %q", test.err, title, test.title)
		}
		if !slices.Equal(hooks.tray, []sign.State{}) || trayOf(w) != sign.Off {
			t.Errorf("%v: the tray is %v for the world, and was told %v; want Off",
				test.err, trayOf(w), hooks.tray)
		}
		r := ran(t, b, `{"argv": ["up"]}`)
		if r.Code != 1 || r.World == nil || r.World.Fail == nil || r.Err == "" {
			t.Errorf("%v: up gave %d, %q, %q and the world %+v",
				test.err, r.Code, r.Out, r.Err, r.World)
		}
		if !slices.Equal(hooks.tray, []sign.State{sign.Off}) {
			t.Errorf("%v: the tray was told %v, want Off once", test.err, hooks.tray)
		}
	}
}

// TestAPartOfTheServiceThatDoesNotAnswerSaysSo: the rest of the world is
// there, and the part says why it is not.
func TestAPartOfTheServiceThatDoesNotAnswerSaysSo(t *testing.T) {
	service := newService()
	service.broken = api.CXPath
	b, _ := startBridge(t, service)
	w := ask(t, b, "snapshot", "{}")
	if w.Status == nil || w.Status.State != api.StateUp || !strings.Contains(w.CXError, "the pipe is closed") ||
		w.CX == nil || len(w.CX) != 0 || !slices.Equal(w.Folder, []string{"ticker.cx", "worker.cx"}) {
		t.Errorf("the world is %+v, %+v", w.Status, w.CXError)
	}

	service.broken = api.CXFilesPath
	w = ask(t, b, "snapshot", "{}")
	if !strings.Contains(w.FilesError, "the pipe is closed") || w.Folder == nil ||
		len(w.Folder) != 0 || w.CXError != "" || len(w.CX) != 1 {
		t.Errorf("the folder says %q and is %q; the programs say %q", w.FilesError, w.Folder, w.CXError)
	}

	service.broken = api.ConnsPath
	w = ask(t, b, "watch", `{"conns": true, "logs": []}`)
	if !strings.Contains(w.ConnsError, "the pipe is closed") || w.Conns == nil || len(w.Conns) != 0 {
		t.Errorf("the connection table says %q and is %+v", w.ConnsError, w.Conns)
	}
}

// TestTheWindowAsksTheProgram: what is not of the service is asked of the
// program, and what goes wrong is in the answer and in the log.
func TestTheWindowAsksTheProgram(t *testing.T) {
	b, hooks := startBridge(t, newService())

	if w := ask(t, b, "startService", "{}"); w.Status == nil || hooks.starts != 1 {
		t.Errorf("startService gave the world %+v; the service was started %d times",
			w.Status, hooks.starts)
	}
	hooks.startErr = errors.New("the tuntap service is not installed")
	if got := refused(t, b, "startService", "{}"); got != hooks.startErr.Error() ||
		!slices.Contains(hooks.logs, "starting the service: "+got) || hooks.starts != 2 {
		t.Errorf("a start that failed gave %q; the log says %q", got, hooks.logs)
	}

	for _, name := range []string{"openFolder", "openConfig"} {
		if answer := call(t, b, name, "{}"); answer != "{}" {
			t.Errorf("%s answered %q, want an empty answer", name, answer)
		}
	}
	if !slices.Equal(hooks.opens, []string{"folder", "config"}) {
		t.Errorf("the program opened %q, want the folder and config.json", hooks.opens)
	}
	hooks.openErr = errors.New("the folder is not there")
	if got := refused(t, b, "openConfig", "{}"); got != hooks.openErr.Error() ||
		!slices.Contains(hooks.logs, "openConfig: "+got) {
		t.Errorf("an open that failed gave %q; the log says %q", got, hooks.logs)
	}

	if answer := call(t, b, "setPinned", `{"on": true}`); answer != "{}" ||
		!slices.Equal(hooks.pins, []bool{true}) {
		t.Errorf("setPinned answered %q; the program was pinned %v", answer, hooks.pins)
	}
	if w := ask(t, b, "snapshot", "{}"); !w.Pinned {
		t.Errorf("the world says pinned %v after the window was kept open", w.Pinned)
	}
	call(t, b, "setPinned", `{"on": false}`)
	if w := ask(t, b, "snapshot", "{}"); w.Pinned || !slices.Equal(hooks.pins, []bool{true, false}) {
		t.Errorf("the world says pinned %v; the program was pinned %v", w.Pinned, hooks.pins)
	}

	if answer := call(t, b, "copy", `{"text": "10.10.0.2"}`); answer != "{}" ||
		!slices.Equal(hooks.copies, []string{"10.10.0.2"}) {
		t.Errorf("copy answered %q; the clipboard was given %q", answer, hooks.copies)
	}
	hooks.copyErr = errors.New("the clipboard did not take it")
	if got := refused(t, b, "copy", `{"text": "x"}`); got != hooks.copyErr.Error() ||
		!slices.Contains(hooks.logs, "copy: "+got) {
		t.Errorf("a copy that failed gave %q; the log says %q", got, hooks.logs)
	}

	for _, name := range []string{"hide", "minimize", "quit"} {
		if answer := call(t, b, name, "{}"); answer != "{}" {
			t.Errorf("%s answered %q, want an empty answer", name, answer)
		}
	}
	if hooks.hides != 1 || hooks.minimizes != 1 || hooks.quits != 1 {
		t.Errorf("the window was hidden %d times, minimized %d times and the program ended %d times",
			hooks.hides, hooks.minimizes, hooks.quits)
	}
}

// TestWhatTheWorldSaysOfTheSignInTask: it is asked once, and said after
// every change; when it cannot be said, the world says why.
func TestWhatTheWorldSaysOfTheSignInTask(t *testing.T) {
	b, hooks := startBridge(t, newService())
	if w := ask(t, b, "snapshot", "{}"); w.SignIn != nil {
		t.Fatalf("the world says %v of the sign-in before it was asked", *w.SignIn)
	}

	hooks.signIn = true
	b.AskSignIn()
	if w := ask(t, b, "snapshot", "{}"); w.SignIn == nil || !*w.SignIn || w.SignInErr != "" {
		t.Errorf("the world says %v, %q; want that the program starts at sign-in", w.SignIn, w.SignInErr)
	}
	if answer := call(t, b, "setSignIn", `{"on": false}`); answer != "{}" ||
		!slices.Equal(hooks.sets, []bool{false}) {
		t.Errorf("setSignIn answered %q; the task was set %v", answer, hooks.sets)
	}
	if w := ask(t, b, "snapshot", "{}"); w.SignIn == nil || *w.SignIn {
		t.Errorf("the world says %v after the task was taken away", w.SignIn)
	}
	hooks.setErr = errors.New("must be in the folder of the programs")
	if got := refused(t, b, "setSignIn", `{"on": true}`); got != hooks.setErr.Error() ||
		!slices.Equal(hooks.sets, []bool{false, true}) {
		t.Errorf("a task that could not be made gave %q; the task was set %v", got, hooks.sets)
	}
	if w := ask(t, b, "snapshot", "{}"); w.SignIn == nil || *w.SignIn {
		t.Errorf("the world says %v after the task could not be made", w.SignIn)
	}

	hooks.signInErr = errors.New("schtasks said no")
	b.AskSignIn()
	w := ask(t, b, "snapshot", "{}")
	if w.SignIn != nil || w.SignInErr != hooks.signInErr.Error() ||
		!slices.Contains(hooks.logs, "asking whether tuntap starts at sign-in: "+w.SignInErr) {
		t.Errorf("the world says %v, %q; the log says %q", w.SignIn, w.SignInErr, hooks.logs)
	}
}

// TestTheTrayIsToldOfAChangeAndThePageOfEveryWorld: the program asks the
// service until it ends; the icon of the tray changes only when the
// tunnel does.
func TestTheTrayIsToldOfAChangeAndThePageOfEveryWorld(t *testing.T) {
	b, hooks := startBridge(t, newService())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.Poll(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	if !within(t, 3*time.Second, func() bool { return len(hooks.worlds()) >= 2 }) {
		t.Fatalf("the page was given %d worlds; the log says %q", len(hooks.worlds()), hooks.said())
	}
	if got := hooks.told(); !slices.Equal(got, []sign.State{sign.Up}) {
		t.Errorf("the tray was told %v, want Up once", got)
	}

	if r := ran(t, b, `{"argv": ["down"]}`); r.Code != 0 {
		t.Fatalf("down gave %d, %q", r.Code, r.Err)
	}
	if !within(t, 3*time.Second, func() bool {
		return slices.Equal(hooks.told(), []sign.State{sign.Up, sign.Down})
	}) {
		t.Errorf("the tray was told %v, want Up and Down", hooks.told())
	}
	if !within(t, 3*time.Second, func() bool {
		worlds := hooks.worlds()
		return len(worlds) >= 3 && worlds[len(worlds)-1].Status.State == api.StateDown
	}) {
		t.Errorf("the page was not given the tunnel as down; the log says %q", hooks.said())
	}

	// Poll ends when it is told to, and tells nothing more.
	cancel()
	<-done
	told, worlds := len(hooks.told()), len(hooks.worlds())
	time.Sleep(pollEvery / 4)
	if len(hooks.told()) != told || len(hooks.worlds()) != worlds {
		t.Errorf("the program went on asking after it was told to end")
	}

	// What the window is shown again is asked for at once.
	b.PushNow()
	if got := hooks.worlds(); len(got) != worlds+1 ||
		got[len(got)-1].Status.State != api.StateDown {
		t.Errorf("PushNow gave %d worlds, the last %+v; want one more, of the tunnel down",
			len(got)-worlds, got[len(got)-1])
	}
	if got := hooks.told(); len(got) != 2 {
		t.Errorf("the tray was told %v, want Up and Down only", got)
	}
}

// TestAConfigJSONThatCouldNotBeRead: the world says it, and the tray
// says it, as the tunnel is down until the file is right.
func TestAConfigJSONThatCouldNotBeRead(t *testing.T) {
	service := newService()
	service.status = api.Status{
		Version: "1.2.3", State: api.StateDown, Adapter: "tuntap",
		Error: `"10.10.0.9/24" has bits after the network; write it as 10.10.0.0/24`,
	}
	b, _ := startBridge(t, service)
	w := ask(t, b, "snapshot", "{}")
	if !w.Badconfig || w.Status == nil || w.Status.Role != "" || w.Status.Error == "" ||
		trayOf(w) != sign.Failed {
		t.Errorf("the world is %+v; the tray is %v", w, trayOf(w))
	}
	if title, sub, main, _ := trayTexts(&w); title != "config.json has an error" ||
		sub != "" || main != "" {
		t.Errorf("the tray says %q, %q, %q", title, sub, main)
	}
}

// within waits until what is true, and says whether it came to be.
func within(t *testing.T, wait time.Duration, what func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(wait)
	for !what() {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}
