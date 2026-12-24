package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/pagedata"
)

// cxFake has the programs of a new installation, and refuses what the
// manager refuses: two that decide at a time, and a change of one that runs.
type cxFake struct {
	list  []api.CXStatus
	fails string // the program that does not start
}

func newCXFake() *cxFake {
	f := &cxFake{}
	for _, i := range firstInstances() {
		one := api.CXStatus{Name: i.Name, File: i.File, Autostart: i.Autostart, Restart: string(i.Restart),
			Control: i.Control, State: api.CXStateStopped}
		if i.Autostart {
			one.State = api.CXStateRunning
		}
		f.list = append(f.list, one)
	}
	return f
}

func (f *cxFake) CXList() []api.CXStatus { return slices.Clone(f.list) }

func (f *cxFake) the(name string) *api.CXStatus {
	for i := range f.list {
		if f.list[i].Name == name {
			return &f.list[i]
		}
	}
	return &api.CXStatus{}
}

func (f *cxFake) CXStart(name string) (api.CXStatus, error) {
	one := f.the(name)
	for _, other := range f.list {
		if decidesOf(*one) && decidesOf(other) && other.State == api.CXStateRunning {
			return *one, fmt.Errorf("%s decides already", other.Name)
		}
	}
	if name == f.fails {
		return *one, errors.New("it does not start")
	}
	one.State = api.CXStateRunning
	return *one, nil
}

func (f *cxFake) CXStop(name string) (api.CXStatus, error) {
	f.the(name).State = api.CXStateStopped
	return *f.the(name), nil
}

func (f *cxFake) CXReplace(c api.CXConfig) error {
	one := f.the(c.Name)
	if one.State == api.CXStateRunning {
		return errors.New("it runs")
	}
	one.Args, one.Autostart = c.Args, c.Autostart
	return nil
}

// now is what runs, and what is started with tuntap.
func (f *cxFake) now() string {
	var out []string
	for _, one := range f.list {
		text := one.Name
		if one.Autostart {
			text += "*"
		}
		if one.State == api.CXStateRunning {
			out = append(out, strings.TrimSpace(text+" "+strings.Join(one.Args, " ")))
		}
	}
	return strings.Join(out, ", ")
}

func TestOneProgramDecidesAtATime(t *testing.T) {
	f := newCXFake()
	var decided []string
	p := &page{cx: f, decided: func() { decided = append(decided, decidedBy(f.CXList())) }}
	for _, step := range []struct {
		do, fails, want, err string
	}{
		{"cx start hello", "", "decide*, hello", ""},
		{"cx start forward", "", "decide*, hello", "give the address and the port"},
		{"cx start forward here 80", "", "decide*, hello", "not an address"},
		{"cx start forward 192.0.2.7 0", "", "decide*, hello", "not a port"},
		{"cx start decide -x", "", "decide*, hello", "takes no arguments"},
		{"cx start forward 192.0.2.7 8443", "forward", "decide*, hello", "it does not start"},
		{"cx start forward 192.0.2.7 8443", "", "forward* 192.0.2.7 8443, hello", ""},
		{"cx start forward 192.0.2.8 80", "", "forward* 192.0.2.8 80, hello", ""},
		{"cx restart forward", "", "forward* 192.0.2.8 80, hello", ""},
		{"cx start decide", "", "decide*, hello", ""},
		{"cx stop hello", "", "decide*", ""},
		{"cx stop decide", "", "", ""},
		{"cx start decide", "", "decide*", ""},
		{"cx start nobody", "", "decide*", "no program"},
		{"cx remove decide", "", "decide*", "cannot do"},
		{"up", "", "decide*", "cannot do"},
		{"allow list", "", "decide*", "cannot do"},
	} {
		f.fails = step.fails
		err := p.change(context.Background(), strings.Fields(step.do))
		if (err == nil) != (step.err == "") || (err != nil && !strings.Contains(err.Error(), step.err)) {
			t.Errorf("%q gave %v, want %q", step.do, err, step.err)
		}
		if got := f.now(); got != step.want {
			t.Errorf("after %q there runs %q, want %q", step.do, got, step.want)
		}
	}
	if last := decided[len(decided)-1]; last != "decide.cx" {
		t.Errorf("the app was told that %q decides", last)
	}
	if !slices.Contains(decided, "") || !slices.Contains(decided, "forward.cx") {
		t.Errorf("the app was told only of %q", decided)
	}
}

// served is a client of handler.
func served(t *testing.T, handler http.Handler) *api.Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go func() { _ = server.Serve(ln) }()
	client := api.NewClient(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", ln.Addr().String())
	})
	t.Cleanup(func() { client.Close(); server.Close() })
	return client
}

func TestThePageIsGivenTheLatestConnections(t *testing.T) {
	began := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	var conns []api.Conn
	for i := range maxConns + 7 {
		at := began.Add(time.Duration(i) * time.Second).Format(time.RFC3339)
		conns = append(conns, api.Conn{Verdict: "allow", Direction: "out", Protocol: "tcp",
			Src: "10.10.0.2", SrcPort: uint16(40000 + i), Dst: "192.0.2.7", DstPort: 443,
			FirstSeen: at, LastSeen: at})
	}
	mux := http.NewServeMux()
	give := func(path string, v any) {
		mux.HandleFunc(path, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		})
	}
	give("/v1/status", api.Status{State: api.StateUp})
	give("/v1/conns", conns)
	p := &page{client: served(t, mux), cx: newCXFake(), apps: newApps()}

	w, ok := p.answer(context.Background(), call{Name: "snapshot",
		Args: json.RawMessage(`{"conns": true, "logs": []}`)}).(pagedata.World)
	if !ok || w.Platform != "android" || w.ConnsError != "" {
		t.Fatalf("the world is %+v", w)
	}
	if len(w.Conns) != maxConns || w.MoreConns != 7 || w.Conns[0].SrcPort != uint16(40000+maxConns+6) {
		t.Errorf("%d connections and %d more, the first from %d", len(w.Conns), w.MoreConns, w.Conns[0].SrcPort)
	}
	// Those without a name were asked about, and have it the next time.
	q := <-p.apps.questions
	p.apps.answered(named{ID: q.ID, Name: "Browser"})
	p.apps.answered(named{ID: q.ID + 1000, Name: "Nobody"})
	p.apps.fill(w.Conns)
	if w.Conns[0].App != "Browser" || w.Conns[1].App != "" {
		t.Errorf("the apps are %q and %q", w.Conns[0].App, w.Conns[1].App)
	}

	for _, bad := range []call{{Name: "other"}, {Name: "snapshot", Args: json.RawMessage(`[]`)},
		{Name: "cli", Args: json.RawMessage(`{"line": "status"}`)}} {
		if _, ok := p.answer(context.Background(), bad).(failed); !ok {
			t.Errorf("the call %s %s was answered", bad.Name, bad.Args)
		}
	}
}

// A connection is asked about while it is decided, and nothing waits for the
// app: neither when it does not answer nor when it does not read.
func TestAppsAreAskedWithoutWaiting(t *testing.T) {
	a := newApps()
	o := forward.Options{Decide: func(forward.Question) forward.Answer {
		return forward.Answer{Allow: true}
	}}
	a.watch(&o)
	for i := range 3 * maxNames {
		q := forward.Question{Proto: forward.ProtoTCP, Src: netip.MustParseAddr("10.10.0.2"),
			SrcPort: uint16(i + 1), Dst: netip.MustParseAddr("192.0.2.7"), DstPort: 443}
		if !o.Decide(q).Allow {
			t.Fatal("the answer is another one")
		}
		if i >= maxWaiting {
			w := <-a.questions
			a.answered(named{ID: w.ID, Name: strings.Repeat("é", 100)})
		}
	}
	o.Decide(forward.Question{Proto: forward.ProtoICMP})
	if len(a.names) > maxNames || len(a.names) != len(a.order) || len(a.asked) > maxAsked {
		t.Errorf("%d names, %d in order, %d asked", len(a.names), len(a.order), len(a.asked))
	}
	for _, name := range a.names {
		if len([]rune(name)) != maxNameLength {
			t.Fatalf("the name %q is kept", name)
		}
	}
}

// A connection that is refused waits for its name, but not for long, and not
// when the stack wants its answer at once.
func TestARefusalWaitsForTheName(t *testing.T) {
	a := newApps()
	o := forward.Options{Decide: func(forward.Question) forward.Answer { return forward.Answer{} }}
	a.watch(&o)
	q := forward.Question{Proto: forward.ProtoTCP, Src: netip.MustParseAddr("10.10.0.2"), SrcPort: 40000,
		Dst: netip.MustParseAddr("192.0.2.7"), DstPort: 5228}
	go func() {
		w := <-a.questions
		a.answered(named{ID: w.ID, Name: "Mail"})
	}()
	o.Decide(q)
	conns := []pagedata.Conn{{Direction: "out", Protocol: "tcp", Src: "10.10.0.2", SrcPort: 40000,
		Dst: "192.0.2.7", DstPort: 5228}}
	if a.fill(conns); conns[0].App != "Mail" {
		t.Errorf("the name is %q as the connection is refused", conns[0].App)
	}

	began := time.Now()
	q.Bounded = true
	o.Decide(q)
	if took := time.Since(began); took >= nameWithin {
		t.Errorf("an answer that is wanted at once took %v", took)
	}
	q.Bounded = false
	o.Decide(q) // nobody answers
	if took := time.Since(began); took < nameWithin {
		t.Errorf("the refusal waited %v for the name, want %v", took, nameWithin)
	}
}
