package engine

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/remote"
	"github.com/skycoin/tuntap/internal/state"
)

// The remote start of the CX instances (docs/design/CX-and-the-tunnel.md,
// section 6).

// tunnelNet stands in for the tunnel between the engines of a test: who
// listens at which address of the tunnel, and connections in memory that
// come from the address that made them.
type tunnelNet struct {
	mu        sync.Mutex
	listeners map[netip.AddrPort]*tunnelListener
	listened  []netip.AddrPort // every listener that was made, in order
	dialed    []netip.AddrPort // every address that was dialed
	fail      error            // what the next Listen gives
}

func newTunnelNet() *tunnelNet {
	return &tunnelNet{listeners: make(map[netip.AddrPort]*tunnelListener)}
}

func (n *tunnelNet) options() RemoteOptions {
	return RemoteOptions{Listen: n.listen, Dial: n.dial}
}

func (n *tunnelNet) listen(at netip.AddrPort) (net.Listener, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.fail != nil {
		return nil, n.fail
	}
	if n.listeners[at] != nil {
		return nil, errors.New("the address is in use")
	}
	l := &tunnelListener{net: n, at: at, accept: make(chan net.Conn), closed: make(chan struct{})}
	n.listeners[at] = l
	n.listened = append(n.listened, at)
	return l, nil
}

func (n *tunnelNet) dial(ctx context.Context, from netip.Addr, to netip.AddrPort) (net.Conn, error) {
	n.mu.Lock()
	n.dialed = append(n.dialed, to)
	l := n.listeners[to]
	n.mu.Unlock()
	if l == nil {
		return nil, errors.New("connection refused")
	}
	here, there := net.Pipe()
	select {
	case l.accept <- tunnelConn{there, tunnelAddr(netip.AddrPortFrom(from, 50000).String())}:
		return here, nil
	case <-l.closed:
		return nil, errors.New("connection refused")
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// listening is where something listens now, sorted.
func (n *tunnelNet) listening() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	var at []string
	for addr := range n.listeners {
		at = append(at, addr.String())
	}
	slices.Sort(at)
	return at
}

func (n *tunnelNet) dials() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.dialed)
}

type tunnelListener struct {
	net    *tunnelNet
	at     netip.AddrPort
	accept chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *tunnelListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.accept:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *tunnelListener) Close() error {
	l.once.Do(func() {
		close(l.closed)
		l.net.mu.Lock()
		delete(l.net.listeners, l.at)
		l.net.mu.Unlock()
	})
	return nil
}

func (l *tunnelListener) Addr() net.Addr { return tunnelAddr(l.at.String()) }

type tunnelAddr string

func (tunnelAddr) Network() string  { return "tcp" }
func (a tunnelAddr) String() string { return string(a) }

// tunnelConn is a connection that comes from an address of the tunnel.
type tunnelConn struct {
	net.Conn
	from net.Addr
}

func (c tunnelConn) RemoteAddr() net.Addr { return c.from }

// openTo names the peers that an instance is open to.
func openTo(addresses ...string) func(*state.CXInstance) {
	return func(i *state.CXInstance) { i.Remote = addresses }
}

// tunnelOf is a hub and its clients, each a server of its own, with the
// tunnel between them.
type tunnelOf struct {
	t       *testing.T
	net     *tunnelNet
	hub     *testEngine
	hubCX   *fakeCXSystem
	clients []*testEngine
}

// newTunnel makes a hub with the instances, and clients at 10.10.0.2 and
// up, each the peer of the hub by its real key. The servers run.
func newTunnel(t *testing.T, clients int, instances ...state.CXInstance) *tunnelOf {
	t.Helper()
	tn := &tunnelOf{t: t, net: newTunnelNet()}
	cx, system := newCXSystem(t, "worker.cx", "other.cx", "once.cx")
	system.output = "hello from the hub\n"
	tn.hubCX = system
	tn.hub = newTestEngineCX(t, hubConfig(true), cx)
	tn.hub.store.cfg.CX.Instances = instances
	for n := 0; n < clients; n++ {
		tn.addClient(netip.AddrFrom4([4]byte{10, 10, 0, byte(2 + n)}), true)
	}
	tn.run(tn.hub)
	return tn
}

// addClient makes a client at the address, and runs it. known says
// whether the hub has it as a peer.
func (tn *tunnelOf) addClient(addr netip.Addr, known bool) *testEngine {
	tn.t.Helper()
	cfg := clientConfig(true)
	cfg.Address = addr
	cfg.Peers[0].PublicKey = hexOf(tn.hub.store.publicKey())
	client := newTestEngine(tn.t, cfg)
	if known {
		tn.hub.store.mu.Lock()
		tn.hub.store.cfg.Peers = append(tn.hub.store.cfg.Peers,
			state.Peer{PublicKey: hexOf(client.store.publicKey()), Address: addr})
		tn.hub.store.mu.Unlock()
	}
	tn.clients = append(tn.clients, client)
	tn.run(client)
	return client
}

func (tn *tunnelOf) run(te *testEngine) {
	tn.t.Helper()
	te.e.opts.Remote = tn.net.options()
	te.e.remoteEvery = 2 * time.Millisecond
	stop := runServer(tn.t, te)
	tn.t.Cleanup(func() {
		if err := stop(); err != nil {
			tn.t.Errorf("Run gave %v when the context ended", err)
		}
	})
	waitFor(tn.t, "the tunnel of a machine to be up", func() bool { return te.e.Status().State == api.StateUp })
}

// listens waits until the listeners are these, and no other.
func (tn *tunnelOf) listens(at ...string) {
	tn.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !slices.Equal(tn.net.listening(), at) {
		if time.Now().After(deadline) {
			tn.t.Fatalf("something listens at %q, want %q", tn.net.listening(), at)
		}
		time.Sleep(time.Millisecond)
	}
	// And it stays so.
	time.Sleep(20 * time.Millisecond)
	if got := tn.net.listening(); !slices.Equal(got, at) {
		tn.t.Fatalf("a moment later something listens at %q, want %q", got, at)
	}
}

// askHub is what the client asks the hub.
func askHub(client *testEngine, command, name string) (api.CXRemoteAnswer, error) {
	return client.e.CXRemote(context.Background(),
		api.CXRemote{Address: hubAddress, Command: command, Name: name})
}

// refused says whether the error is the one that a machine gives for
// everything it does not do.
func refused(t *testing.T, err error) bool {
	t.Helper()
	if err == nil {
		return false
	}
	apiErr := theError(t, err, http.StatusConflict)
	return strings.HasPrefix(apiErr.Message, "10.10.0.1 refused. A machine does this for a peer "+
		"that one of its saved instances is open to")
}

// TestAClientStartsAndStopsAnInstanceThatItsHubOpenedToIt: the list, the
// start, the log, the restart and the stop, from the server of the
// client to the manager of the hub and back.
func TestAClientStartsAndStopsAnInstanceThatItsHubOpenedToIt(t *testing.T) {
	tn := newTunnel(t, 1,
		cxInstance("worker", "worker.cx", openTo("10.10.0.2")),
		cxInstance("other", "other.cx"))
	client := tn.clients[0]
	tn.listens("10.10.0.1:51821")

	list, err := askHub(client, "list", "")
	if err != nil {
		t.Fatal(err)
	}
	if list.Address != "10.10.0.1" || list.Command != "list" || len(list.Instances) != 1 ||
		list.Instances[0].Name != "worker" || list.Instances[0].State != api.CXStateStopped ||
		list.Lines == nil {
		t.Fatalf("the list is %+v, want the one instance that is open to the client", list)
	}

	started, err := askHub(client, "start", "worker")
	if err != nil || len(started.Instances) != 1 || started.Instances[0].State != api.CXStateRunning ||
		started.Instances[0].StartedAt == "" {
		t.Fatalf("the start gave %+v, %v", started, err)
	}
	if tn.hubCX.started() != 1 {
		t.Fatalf("the hub started %d processes, want 1", tn.hubCX.started())
	}
	if hubList := tn.hub.e.CXList(); hubList[1].Name != "worker" || hubList[1].State != api.CXStateRunning {
		t.Errorf("on the hub the instances are %+v", hubList)
	}
	// What the peer is told has nothing of what the instance runs.
	if in := started.Instances[0]; in.Exit != nil || in.Problem {
		t.Errorf("the instance came as %+v", in)
	}

	// What goes wrong with a command that the hub took is said.
	_, err = askHub(client, "start", "worker")
	if got := theError(t, err, http.StatusConflict).Message; got != `10.10.0.1 says: the instance "worker" runs already` {
		t.Errorf("a second start gave %q", got)
	}

	log, err := client.e.CXRemote(context.Background(), api.CXRemote{Address: hubAddress,
		Command: "logs", Name: "worker", Lines: 10})
	if err != nil || !slices.Equal(log.Lines, []string{"hello from the hub"}) || len(log.Instances) != 0 {
		t.Errorf("the log is %+v, %v", log, err)
	}

	again, err := askHub(client, "restart", "worker")
	if err != nil || again.Instances[0].State != api.CXStateRunning || tn.hubCX.started() != 2 {
		t.Errorf("the restart gave %+v, %v, and the hub started %d processes", again, err, tn.hubCX.started())
	}
	stopped, err := askHub(client, "stop", "worker")
	if err != nil || stopped.Instances[0].State != api.CXStateStopped {
		t.Errorf("the stop gave %+v, %v", stopped, err)
	}

	// The instance that is open to nobody, one that is not there, and a
	// run of the hub: one answer, and nothing done.
	if _, err := tn.hub.e.CXRun(context.Background(), api.CXRun{File: "once.cx"}); err != nil {
		t.Fatal(err)
	}
	before := tn.hubCX.started()
	var said []string
	for _, name := range []string{"other", "nobody", "once"} {
		for _, command := range []string{"start", "stop", "restart", "logs"} {
			_, err := askHub(client, command, name)
			if !refused(t, err) {
				t.Errorf("%s %s gave %v, want the refusal", command, name, err)
				continue
			}
			said = append(said, err.Error())
		}
	}
	slices.Sort(said)
	if len(slices.Compact(said)) != 1 {
		t.Errorf("the refusals say %d different things: %q", len(slices.Compact(said)), said)
	}
	if tn.hubCX.started() != before {
		t.Errorf("a refused request started a process on the hub")
	}
	if hubList := tn.hub.e.CXList(); hubList[0].Name != "once" || hubList[0].State != api.CXStateRunning ||
		hubList[1].State != api.CXStateStopped {
		t.Errorf("after the refusals the instances of the hub are %+v", hubList)
	}

	// Every request is in the log of the hub, with the address it came
	// from; and what the client asked is in its own.
	for _, said := range []string{
		"cx remote: listening on 10.10.0.1:51821",
		"cx remote: 10.10.0.2 asked for the instances that are open to it: 1",
		`cx remote: 10.10.0.2 asked to start "worker": it is running`,
		`cx remote: 10.10.0.2 read the last 1 lines of the log of "worker"`,
		`cx remote: 10.10.0.2 asked to stop "worker": it is stopped`,
		`cx remote: 10.10.0.2 is refused: it asked to start "other", and no saved instance of that name is open to it`,
	} {
		if !strings.Contains(tn.hub.log.String(), said) {
			t.Errorf("the log of the hub does not say %q", said)
		}
	}
	if said := `cx remote: "10.10.0.1" was asked for "start" "worker", and did it`; !strings.Contains(client.log.String(), said) {
		t.Errorf("the log of the client does not say %q", said)
	}
	// The private keys are read for each request, and not kept: the
	// engine has only the public key.
	if tn.hub.store.askedKey() < 5 || client.store.askedKey() < 5 {
		t.Errorf("the private key was read %d times on the hub and %d on the client",
			tn.hub.store.askedKey(), client.store.askedKey())
	}
}

// TestTheHubSaysWhichClientsMayAsk: an instance is open to the peers it
// names, to every peer with "any", and to nobody when nothing says so.
// "cx open" and "cx close" change it while the server runs, and a
// machine that is no peer of the hub, or that has the address of a peer
// and not its key, is refused whatever the instance says.
func TestTheHubSaysWhichClientsMayAsk(t *testing.T) {
	tn := newTunnel(t, 2, cxInstance("worker", "worker.cx", openTo("10.10.0.2")))
	first, second := tn.clients[0], tn.clients[1]
	tn.listens("10.10.0.1:51821")
	ctx := context.Background()
	may := func(client *testEngine) bool {
		t.Helper()
		_, err := askHub(client, "list", "")
		if err != nil && !refused(t, err) {
			t.Fatalf("the list gave %v", err)
		}
		if _, lerr := askHub(client, "logs", "worker"); (lerr == nil) != (err == nil) {
			t.Fatalf("the list gave %v, and the log %v", err, lerr)
		}
		return err == nil
	}
	if !may(first) || may(second) {
		t.Fatalf("open to 10.10.0.2: the first client may %v and the second %v", may(first), may(second))
	}

	// One more client.
	st, err := tn.hub.e.CXOpen(ctx, "worker", []string{"10.10.0.3"})
	if err != nil || !slices.Equal(st.Remote, []string{"10.10.0.2", "10.10.0.3"}) {
		t.Fatalf("cx open gave %+v, %v", st, err)
	}
	if got := tn.hub.store.cfg.CX.Instances[0].Remote; !slices.Equal(got, []string{"10.10.0.2", "10.10.0.3"}) {
		t.Errorf("config.json keeps the instance open to %q", got)
	}
	if !may(first) || !may(second) {
		t.Errorf("open to both: the first client may %v and the second %v", may(first), may(second))
	}
	// One fewer.
	if st, err := tn.hub.e.CXClose(ctx, "worker", []string{"10.10.0.2"}); err != nil ||
		!slices.Equal(st.Remote, []string{"10.10.0.3"}) {
		t.Fatalf("cx close gave %+v, %v", st, err)
	}
	if may(first) || !may(second) {
		t.Errorf("closed to the first: the first client may %v and the second %v", may(first), may(second))
	}
	// Every client of the hub.
	if st, err := tn.hub.e.CXOpen(ctx, "worker", []string{"any"}); err != nil ||
		!slices.Equal(st.Remote, []string{"any"}) {
		t.Fatalf("cx open any gave %+v, %v", st, err)
	}
	if !may(first) || !may(second) {
		t.Errorf("open to every peer: the first client may %v and the second %v", may(first), may(second))
	}

	// Every peer is not every machine. One that the hub does not have as
	// a peer is refused; and one that has the address of a peer and a key
	// of its own is refused too: the proof is of the key.
	stranger := tn.addClient(netip.MustParseAddr("10.10.0.9"), false)
	if may(stranger) {
		t.Error("a machine that is no peer of the hub may ask")
	}
	impostor := tn.addClient(netip.MustParseAddr("10.10.0.2"), false)
	if may(impostor) {
		t.Error("a machine with the address of a peer, and not its key, may ask")
	}
	for _, said := range []string{
		"cx remote: 10.10.0.9 is refused: its address is that of no peer",
		"its public key is not the key of the peer with its address",
	} {
		// The log has a line a second for what it refuses: the second
		// reason may be counted, and not said.
		if !strings.Contains(tn.hub.log.String(), said) && !strings.Contains(tn.hub.log.String(), "is refused: ") {
			t.Errorf("the log of the hub does not say %q", said)
		}
	}

	// To nobody again: nothing listens any more, and the client is told
	// that the hub cannot be reached.
	if st, err := tn.hub.e.CXClose(ctx, "worker", nil); err != nil || st.Remote == nil || len(st.Remote) != 0 {
		t.Fatalf("cx close gave %+v, %v", st, err)
	}
	if got := tn.hub.store.cfg.CX.Instances[0].Remote; got == nil || len(got) != 0 {
		t.Errorf("config.json keeps the instance open to %#v", got)
	}
	tn.listens()
	_, err = askHub(first, "list", "")
	if got := theError(t, err, http.StatusConflict).Message; !strings.HasPrefix(got,
		"10.10.0.1 cannot be reached at the port 51821: connection refused. A machine listens there while") {
		t.Errorf("with nothing open the client is told %q", got)
	}
	for _, said := range []string{
		`cx open: the instance worker is open to 10.10.0.2, 10.10.0.3`,
		`cx close: the instance worker is open to 10.10.0.3`,
		`cx open: the instance worker is open to every peer of this machine`,
		`cx close: the instance worker is open to no other machine`,
	} {
		if !strings.Contains(tn.hub.log.String(), said) {
			t.Errorf("the log of the hub does not say %q", said)
		}
	}
}

// TestOpenAndCloseSayWhatCannotBeDone: nothing is saved then.
func TestOpenAndCloseSayWhatCannotBeDone(t *testing.T) {
	cx, _ := newCXSystem(t, "worker.cx", "once.cx")
	te := newTestEngineCX(t, hubConfig(false), cx)
	te.store.cfg.CX.Instances = []state.CXInstance{cxInstance("worker", "worker.cx", openTo("any"))}
	stop := runServer(t, te)
	defer func() {
		if err := stop(); err != nil {
			t.Error(err)
		}
	}()
	waitFor(t, "the server to have its instances", func() bool { return len(te.e.CXList()) == 1 })
	ctx := context.Background()
	if _, err := te.e.CXRun(ctx, api.CXRun{File: "once.cx"}); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		open      bool
		name      string
		addresses []string
		code      int
		want      string
	}{
		{true, "nobody", []string{"10.10.0.2"}, http.StatusNotFound, `there is no instance with the name "nobody"`},
		{true, "once", []string{"10.10.0.2"}, http.StatusConflict, `"once" is a run of "cx run", and a run is open to no other machine`},
		{false, "once", nil, http.StatusConflict, `a run is open to no other machine`},
		{true, "worker", nil, http.StatusBadRequest, "say who the instance is opened to"},
		{true, "worker", []string{"10.10.0.0/24"}, http.StatusBadRequest, `"10.10.0.0/24" is no address of a peer in the tunnel`},
		{true, "worker", []string{"any", "10.10.0.2"}, http.StatusBadRequest, `"any" is every peer already`},
		{false, "worker", []string{"10.10.0.2"}, http.StatusBadRequest, "is open to every peer, and cannot be closed to one of them"},
	} {
		var err error
		if tt.open {
			_, err = te.e.CXOpen(ctx, tt.name, tt.addresses)
		} else {
			_, err = te.e.CXClose(ctx, tt.name, tt.addresses)
		}
		if got := theError(t, err, tt.code).Message; !strings.Contains(got, tt.want) {
			t.Errorf("%+v gave %q, want %q in it", tt, got, tt.want)
		}
	}
	if got := te.store.cfg.CX.Instances; len(got) != 1 || !slices.Equal(got[0].Remote, []string{"any"}) {
		t.Errorf("after what could not be done config.json has %+v", got)
	}
	// A change that config.json does not take is not made in the server.
	te.store.mu.Lock()
	te.store.setErr = errDisk
	te.store.mu.Unlock()
	if _, err := te.e.CXClose(ctx, "worker", nil); !errors.Is(err, errDisk) {
		t.Errorf("with a disk that fails cx close gave %v", err)
	}
	if list := te.e.CXList(); !slices.Equal(list[1].Remote, []string{"any"}) {
		t.Errorf("after a change that was not saved the instance is open to %q", list[1].Remote)
	}
}

// TestTheHubListensWhileItsTunnelIsUpAndAnInstanceIsOpen: at its address
// in the tunnel and at no other, and at no time else.
func TestTheHubListensWhileItsTunnelIsUpAndAnInstanceIsOpen(t *testing.T) {
	tn := newTunnel(t, 1, cxInstance("other", "other.cx"))
	ctx := context.Background()
	// Nothing is open: nothing listens.
	tn.listens()
	if _, err := tn.hub.e.CXAdd(ctx, api.CXConfig{Name: "worker", File: "worker.cx",
		Remote: []string{"10.10.0.2"}}); err != nil {
		t.Fatal(err)
	}
	tn.listens("10.10.0.1:51821")
	// A run is open to nobody, and keeps nothing listening.
	if err := tn.hub.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	tn.listens()
	if err := tn.hub.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	tn.listens("10.10.0.1:51821")
	if err := tn.hub.e.CXRemove("worker"); err != nil {
		t.Fatal(err)
	}
	tn.listens()
	if _, err := tn.hub.e.CXOpen(ctx, "other", []string{"any"}); err != nil {
		t.Fatal(err)
	}
	tn.listens("10.10.0.1:51821")

	// An address that is not there yet is tried again, and said once.
	if err := tn.hub.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	tn.listens()
	tn.net.mu.Lock()
	tn.net.fail = errors.New("the requested address is not valid in its context")
	tn.net.mu.Unlock()
	if err := tn.hub.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond) // many looks of the engine
	if said := strings.Count(tn.hub.log.String(), "cannot listen on 10.10.0.1:51821 yet, and it is tried again: "+
		"the requested address is not valid in its context"); said != 1 {
		t.Errorf("the log says %d times that the hub cannot listen, want once", said)
	}
	tn.net.mu.Lock()
	tn.net.fail = nil
	tn.net.mu.Unlock()
	tn.listens("10.10.0.1:51821")
	if _, err := askHub(tn.clients[0], "start", "other"); err != nil {
		t.Errorf("after that the start gave %v", err)
	}
}

// TestTheHubListensAtItsPortAndAtBothItsAddresses: "cx.remote_port" of
// config.json, and the second address of a machine that has two.
func TestTheHubListensAtItsPortAndAtBothItsAddresses(t *testing.T) {
	n := newTunnelNet()
	cx, _ := newCXSystem(t, "worker.cx")
	cfg := hubConfig(true)
	cfg.SecondAddress = netip.MustParseAddr("fd00::1")
	cfg.CX.RemotePort = 40000
	cfg.CX.Instances = []state.CXInstance{cxInstance("worker", "worker.cx", openTo("any"))}
	te := newTestEngineCX(t, cfg, cx)
	te.e.opts.Remote, te.e.remoteEvery = n.options(), 2*time.Millisecond
	stop := runServer(t, te)
	want := []string{"10.10.0.1:40000", "[fd00::1]:40000"}
	waitFor(t, "the hub to listen at both its addresses", func() bool { return slices.Equal(n.listening(), want) })
	// When the server stops nothing listens any more.
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if got := n.listening(); len(got) != 0 {
		t.Errorf("after the server stopped something listens at %q", got)
	}
}

// TestWhatCannotBeAskedIsSaidBeforeAnythingIsSent: by the server of the
// machine that asks.
func TestWhatCannotBeAskedIsSaidBeforeAnythingIsSent(t *testing.T) {
	tn := newTunnel(t, 1, cxInstance("worker", "worker.cx", openTo("any")))
	client := tn.clients[0]
	tn.listens("10.10.0.1:51821")
	ctx := context.Background()
	for _, tt := range []struct {
		ask  api.CXRemote
		code int
		want string
	}{
		{api.CXRemote{Address: "hub", Command: "list"}, http.StatusBadRequest, `"hub" is no address of a machine in the tunnel`},
		{api.CXRemote{Address: "10.10.0.1\nx", Command: "list"}, http.StatusBadRequest, `is no address of a machine`},
		{api.CXRemote{Address: "10.10.0.7", Command: "list"}, http.StatusNotFound, "no peer of this machine has the address 10.10.0.7"},
		{api.CXRemote{Address: "10.10.0.2", Command: "list"}, http.StatusNotFound, "no peer of this machine has the address 10.10.0.2"},
		{api.CXRemote{Address: hubAddress, Command: "remove", Name: "worker"}, http.StatusBadRequest, `"remove" is not what another machine can be asked`},
		{api.CXRemote{Address: hubAddress, Command: "run", Name: "worker"}, http.StatusBadRequest, `"run" is not what another machine can be asked`},
		{api.CXRemote{Address: hubAddress, Command: "list", Name: "worker"}, http.StatusBadRequest, "the list takes no name"},
		{api.CXRemote{Address: hubAddress, Command: "start"}, http.StatusBadRequest, `start takes the name of an instance of the other machine, and "" is none`},
		{api.CXRemote{Address: hubAddress, Command: "start", Name: "../x"}, http.StatusBadRequest, "takes the name of an instance"},
		{api.CXRemote{Address: hubAddress, Command: "start", Name: "worker", Lines: 5}, http.StatusBadRequest, "start takes no number of lines"},
		{api.CXRemote{Address: hubAddress, Command: "logs", Name: "worker", Lines: 201}, http.StatusBadRequest, "another machine sends at most 200 lines of a log"},
		{api.CXRemote{Address: hubAddress, Command: "logs", Name: "worker", Lines: -1}, http.StatusBadRequest, "at most 200 lines"},
		{api.CXRemote{Address: hubAddress, Port: 70000, Command: "list"}, http.StatusBadRequest, "70000 is no port"},
		{api.CXRemote{Address: "fd00::1", Command: "list"}, http.StatusNotFound, "no peer of this machine has the address fd00::1"},
	} {
		_, err := client.e.CXRemote(ctx, tt.ask)
		if got := theError(t, err, tt.code).Message; !strings.Contains(got, tt.want) {
			t.Errorf("%+v gave %q, want %q in it", tt.ask, got, tt.want)
		}
	}
	if tn.net.dials() != 0 {
		t.Errorf("%d connections were made for what cannot be asked", tn.net.dials())
	}
	// What the API gave is in the log as text, and breaks no line of it.
	if strings.Contains(client.log.String(), "10.10.0.1\nx") {
		t.Error("an address with the end of a line in it is in the log as it came")
	}
	// Another port than the hub listens at.
	_, err := client.e.CXRemote(ctx, api.CXRemote{Address: hubAddress, Port: 40000, Command: "list"})
	if got := theError(t, err, http.StatusConflict).Message; !strings.Contains(got, "cannot be reached at the port 40000") {
		t.Errorf("another port gave %q", got)
	}
	// With the tunnel down nothing is sent.
	before := tn.net.dials()
	if err := client.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = askHub(client, "list", "")
	if got := theError(t, err, http.StatusConflict).Message; !strings.Contains(got, "the tunnel is down, and 10.10.0.1 is asked through it") {
		t.Errorf("with the tunnel down the client is told %q", got)
	}
	if tn.net.dials() != before {
		t.Error("a connection was made with the tunnel down")
	}
}

// TestAProgramAtThePortOfAHubCannotAnswerForIt: the client takes an
// answer only with the proof of the hub.
func TestAProgramAtThePortOfAHubCannotAnswerForIt(t *testing.T) {
	tn := newTunnel(t, 1)
	client := tn.clients[0]
	tn.listens() // the hub opened nothing, so its server does not listen
	// Another program of the hub does, with a key of its own.
	other, err := key.Generate()
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tn.net.listen(netip.MustParseAddrPort("10.10.0.1:51821"))
	if err != nil {
		t.Fatal(err)
	}
	srv := remote.NewServer(fakeHost{private: other, peer: client.store.publicKey()}, t.Logf)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	defer func() {
		ln.Close()
		srv.Close()
		<-served
	}()
	_, err = askHub(client, "list", "")
	if got := theError(t, err, http.StatusConflict).Message; !strings.Contains(got,
		"what answered at 10.10.0.1:51821 is not the tuntap server of the peer with that address") &&
		!strings.Contains(got, "refused") {
		t.Errorf("the answer of another program gave %q", got)
	}
	if err == nil {
		t.Error("the client took the answer of a program that is not the server of the hub")
	}
}

// fakeHost is a host of the remote start that does everything it is
// asked: what a program that is not the server of a machine would be.
type fakeHost struct {
	private key.Private
	peer    key.Key
}

func (h fakeHost) PeerKey(netip.Addr) (key.Key, bool) { return h.peer, true }
func (h fakeHost) Private() (key.Private, error)      { return h.private, nil }
func (h fakeHost) Do(netip.Addr, remote.Request) (remote.Result, error) {
	return remote.Result{Instances: []remote.Instance{{Name: "worker", State: "running"}}}, nil
}
