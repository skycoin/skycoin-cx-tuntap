package engine

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// The CX manager as the engine owns it: the instances of config.json, what
// the CLI asks through the engine, and the start and the stop of the
// server. The processes are fakes here (fakeCXSystem), save for the tests
// with real ones; how a process is started and ended is in internal/svc.

// TestMain lets the test binary stand in for cx for the tests with real
// processes (standInCX).
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && strings.HasPrefix(os.Args[1], "--cxpath=") {
		os.Exit(standInCX(os.Args[1:]))
	}
	os.Exit(m.Run())
}

// standInCX is what the test binary does for cx: the program of its file.
// ticker.cx prints "tick" every 100 milliseconds, for ever; listen.cx
// prints every line of its input, until that ends; ask.cx asks the server
// what its arguments say; anything else ends well at once.
func standInCX(args []string) int {
	for n := 0; n < len(args); n++ {
		switch {
		case args[n] == "-output-mode":
			n++ // "instant", its value
		case strings.HasPrefix(args[n], "-"):
		case filepath.Base(args[n]) == "ticker.cx":
			for {
				fmt.Println("tick")
				time.Sleep(100 * time.Millisecond)
			}
		case filepath.Base(args[n]) == "listen.cx":
			lines := bufio.NewScanner(os.Stdin)
			for lines.Scan() {
				fmt.Println("read: " + lines.Text())
			}
			return 0
		case filepath.Base(args[n]) == "ask.cx":
			// It asks the server what its arguments say, prints the
			// answer, and waits for the end of its input.
			var words []string
			for _, arg := range args[n+1:] {
				words = append(words, strings.TrimPrefix(arg, "++"))
			}
			fmt.Println("@tuntap " + strings.Join(words, " "))
			lines := bufio.NewScanner(os.Stdin)
			for lines.Scan() {
				fmt.Println("answer: " + lines.Text())
			}
			return 0
		case filepath.Base(args[n]) == "one.cx" || filepath.Base(args[n]) == "two.cx":
			// The instances of the tests of part 3 that only run.
			time.Sleep(time.Hour)
			return 0
		case filepath.Base(args[n]) == "decide.cx":
			// The instance that decides, for the tests of part 3. Its
			// first argument says what it answers: "accept", "block",
			// "deaf" (nothing, and it does not read), "slow" (accept,
			// after a moment), "forward" (a place that is refused). The
			// first question gets "accept" at once whatever the argument
			// says: by that the test knows that the program runs, and
			// "deaf" does not read from there on.
			what := "accept"
			for _, arg := range args[n+1:] {
				if word := strings.TrimPrefix(arg, "++"); word != "" {
					what = word
				}
			}
			lines := bufio.NewScanner(os.Stdin)
			first := true
			for lines.Scan() {
				line := lines.Text()
				if !strings.HasPrefix(line, "ask ") {
					continue
				}
				number, _, _ := strings.Cut(line[len("ask "):], " ")
				if first {
					first = false
					fmt.Printf("@tuntap answer %s accept\n", number)
					if what == "deaf" {
						time.Sleep(time.Hour)
					}
					continue
				}
				switch what {
				case "slow":
					time.Sleep(500 * time.Millisecond)
					fmt.Printf("@tuntap answer %s accept\n", number)
				case "block":
					fmt.Printf("@tuntap answer %s block\n", number)
				case "forward":
					fmt.Printf("@tuntap answer %s forward 192.0.2.7 8443\n", number)
				default:
					fmt.Printf("@tuntap answer %s accept\n", number)
				}
			}
			return 0
		case filepath.Base(args[n]) == "part4.cx":
			// Interactive stand-in CX process for part 4 tests: connects
			// to the test's loopback control socket given as its first
			// argument, forwards every line read from stdin to the test,
			// and prints every line received from the test to stdout
			// ("__EXIT__" ends the process with code 0). "__UDP__" opens
			// a port of UDP on the loopback: the test is told "UDP" and
			// its number, and what comes to it is sent back with "one:"
			// in front.
			var ctlAddr string
			for _, arg := range args[n+1:] {
				if word := strings.TrimPrefix(arg, "++"); word != "" {
					ctlAddr = word
					break
				}
			}
			conn, err := net.Dial("tcp4", ctlAddr)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			defer conn.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				sc := bufio.NewScanner(os.Stdin)
				for sc.Scan() {
					_, _ = fmt.Fprintln(conn, sc.Text())
				}
				_ = conn.Close()
			}()
			sc := bufio.NewScanner(conn)
			for sc.Scan() {
				line := sc.Text()
				switch line {
				case "__EXIT__":
					return 0
				case "__UDP__":
					own, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						fmt.Fprintln(os.Stderr, err)
						return 2
					}
					defer own.Close()
					go func() {
						buf := make([]byte, 2048)
						for {
							n, from, err := own.ReadFromUDP(buf)
							if err != nil {
								return
							}
							_, _ = own.WriteToUDP(append([]byte("one:"), buf[:n]...), from)
						}
					}()
					_, _ = fmt.Fprintln(conn, "UDP", own.LocalAddr().(*net.UDPAddr).Port)
					continue
				}
				fmt.Println(line)
			}
			<-done
			return 0
		default:
			return 0
		}
	}
	return 6
}

// fakeCXSystem starts no process: it gives each instance a fakeCXTree, and
// the test says how that ends.
type fakeCXSystem struct {
	mu     sync.Mutex
	runs   []cxmgr.Run
	trees  []*fakeCXTree
	next   int
	fail   error
	output string // what each process prints when it starts
}

func (s *fakeCXSystem) Start(run cxmgr.Run) (cxmgr.Tree, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs = append(s.runs, run)
	if s.fail != nil {
		return nil, s.fail
	}
	if s.output != "" {
		fmt.Fprint(run.Stdout, s.output)
	}
	s.next++
	t := &fakeCXTree{pid: s.next, end: make(chan cxmgr.Exit, 1)}
	s.trees = append(s.trees, t)
	return t, nil
}

// started is how many processes were started.
func (s *fakeCXSystem) started() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.trees)
}

// tree is the n-th process that was started, from 0.
func (s *fakeCXSystem) tree(n int) *fakeCXTree {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n >= len(s.trees) {
		return nil
	}
	return s.trees[n]
}

// fakeCXTree is a process of the test. It ends by itself when it is asked
// to, as a program that reads the error of a signal does, unless the test
// says it does not (stubborn).
type fakeCXTree struct {
	pid int

	mu       sync.Mutex
	asked    int
	killed   int
	stubborn bool
	end      chan cxmgr.Exit
}

func (t *fakeCXTree) PID() int        { return t.pid }
func (t *fakeCXTree) Problem() string { return "" }
func (t *fakeCXTree) Wait() cxmgr.Exit {
	return <-t.end
}

func (t *fakeCXTree) Ask() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.asked++
	if !t.stubborn {
		t.ends(cxmgr.Exit{}) // it ends by itself, as it was asked
	}
	return nil
}

func (t *fakeCXTree) Kill() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.killed++
	t.ends(cxmgr.Exit{Code: -1, Signal: "killed"})
	return nil
}

// ends says how the process ended, once.
func (t *fakeCXTree) ends(e cxmgr.Exit) {
	select {
	case t.end <- e:
	default:
	}
}

// endByItself makes the process end by itself.
func (t *fakeCXTree) endByItself(e cxmgr.Exit) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ends(e)
}

func (t *fakeCXTree) askedTimes() int  { t.mu.Lock(); defer t.mu.Unlock(); return t.asked }
func (t *fakeCXTree) killedTimes() int { t.mu.Lock(); defer t.mu.Unlock(); return t.killed }

// newCXSystem is what the engine is told of cx: a program that is there, a
// folder of programs with an empty file for each of the names, and the
// fake system.
func newCXSystem(t testing.TB, names ...string) (CXOptions, *fakeCXSystem) {
	t.Helper()
	programs := t.TempDir()
	for _, name := range names {
		path := filepath.Join(programs, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	program := filepath.Join(t.TempDir(), "cx")
	if err := os.WriteFile(program, nil, 0o700); err != nil {
		t.Fatal(err)
	}
	system := &fakeCXSystem{}
	return CXOptions{Program: program, Programs: programs, System: system}, system
}

// cxInstance is an instance as config.json keeps it.
func cxInstance(name, file string, change ...func(*state.CXInstance)) state.CXInstance {
	def := state.CXInstance{Name: name, File: file}.Filled()
	for _, c := range change {
		c(&def)
	}
	return def
}

// theError is the error of the API that the engine gave, and fails the test
// when it is none, or has another code.
func theError(t testing.TB, err error, code int) api.Error {
	t.Helper()
	var apiErr *api.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("the engine gave %v (%T), want an error of the API with the code %d",
			err, err, code)
	}
	if apiErr.Code != code {
		t.Fatalf("the engine gave %v, want the code %d", err, code)
	}
	return *apiErr
}

// sameCXInstances says whether the lists hold the same instances, field
// for field.
func sameCXInstances(a, b []state.CXInstance) bool {
	if len(a) != len(b) {
		return false
	}
	for n := range a {
		x, y := a[n], b[n]
		if x.Name != y.Name || x.File != y.File || x.Autostart != y.Autostart ||
			x.Restart != y.Restart || x.Memory != y.Memory ||
			!slices.Equal(x.Args, y.Args) || !slices.Equal(x.Enable, y.Enable) ||
			!slices.Equal(x.Events, y.Events) || !slices.Equal(x.Control, y.Control) {
			return false
		}
	}
	return true
}

// theFault is the error of the engine for what went wrong in the server.
// It is no error of the API: the API says it as a fault (500) with the
// reason. The test fails when the reason is another.
func theFault(t testing.TB, err error, reason string) {
	t.Helper()
	var apiErr *api.Error
	if err == nil || errors.As(err, &apiErr) || !strings.Contains(err.Error(), reason) {
		t.Fatalf("the engine gave %v (%T), want a fault with %q in it", err, err, reason)
	}
}

// namesOfCX is what the engine says of each instance: their names.
func namesOfCX(list []api.CXStatus) []string {
	out := make([]string, len(list))
	for n, st := range list {
		out[n] = st.Name
	}
	return out
}

// runServer runs the engine as the server does, and returns how to stop
// it and get its answer. The API answers when it returns: before that the
// server has not given the CX manager the instances of config.json, and
// one that a test adds is lost when it does. A test that fails before it
// stops the server has it stopped at its end: what is left of an engine is
// waited for then, and that would never end.
func runServer(t testing.TB, te *testEngine) (stop func() error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		done <- te.e.Run(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-ended:
		case <-time.After(30 * time.Second):
			t.Error("Run did not return at the end of the test")
		}
	})
	client := http.Client{Timeout: 30 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true}}
	answer, err := client.Get("http://" + ln.Addr().String() + "/")
	if err != nil {
		t.Fatalf("the API of the server does not answer: %v", err)
	}
	_ = answer.Body.Close()
	return func() error {
		t.Helper()
		cancel()
		select {
		case err := <-done:
			return err
		case <-time.After(30 * time.Second):
			t.Fatal("Run did not return when the context ended")
			return nil
		}
	}
}

func TestTheInstancesWithAutostartRunWhenTheServerRuns(t *testing.T) {
	cfg := downConfig()
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("second", "b.cx", func(i *state.CXInstance) { i.Autostart = true }),
		cxInstance("manual", "c.cx"),
		cxInstance("first", "a.cx", func(i *state.CXInstance) { i.Autostart = true }),
	}
	cx, system := newCXSystem(t, "a.cx", "b.cx", "c.cx")
	te := newTestEngineCX(t, cfg, cx)

	stop := runServer(t, te)
	waitFor(t, "the two instances with autostart", func() bool { return system.started() == 2 })
	// In the order of config.json, and each as the manager starts it.
	for n, name := range []string{"second", "first"} {
		if tree := system.tree(n); tree == nil || tree.pid == 0 {
			t.Errorf("no process was started for %s", name)
			continue
		}
		if run := system.runs[n]; !strings.HasSuffix(run.Dir, string(filepath.Separator)+name) {
			t.Errorf("the %dth process works in %q, want the folder of %s", n, run.Dir, name)
		}
	}
	list := te.e.CXList()
	if got := namesOfCX(list); !slices.Equal(got, []string{"first", "manual", "second"}) {
		t.Fatalf("the list has %q", got)
	}
	for _, st := range list {
		want := api.CXStateRunning
		if st.Name == "manual" {
			want = api.CXStateStopped
		}
		if st.State != want || (st.Name != "manual" && st.PID == 0) || st.Run ||
			st.Warning != "" || st.Error != "" {
			t.Errorf("%s is %+v, want %s", st.Name, st, want)
		}
	}

	if err := stop(); err != nil {
		t.Fatalf("Run gave %v when the context ended", err)
	}
	// Every process was asked to end, and none is left.
	for n := 0; n < 2; n++ {
		if asked := system.tree(n).askedTimes(); asked != 1 {
			t.Errorf("process %d was asked %d times to end, want once", n, asked)
		}
	}
	for _, st := range te.e.CXList() {
		if st.State != api.CXStateStopped || st.PID != 0 {
			t.Errorf("after the server stopped %s is %+v, want stopped with no process",
				st.Name, st)
		}
	}
	// Nothing is started any more.
	_, err := te.e.CXStart("first")
	if !errors.Is(err, cxmgr.ErrClosed) {
		t.Errorf("a start after the server stopped gave %v, want ErrClosed", err)
	}
	if !strings.Contains(te.log.String(), "cx: 2 of 2 instances with autostart are started") {
		t.Errorf("the log does not say how many instances were started:\n%s", te.log.String())
	}
}

func TestAnInstanceWithAutostartThatCannotBeStartedIsSaidAndTheServerRunsOn(t *testing.T) {
	cfg := downConfig()
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("missing", "nowhere.cx", func(i *state.CXInstance) { i.Autostart = true }),
		cxInstance("there", "a.cx", func(i *state.CXInstance) { i.Autostart = true }),
	}
	cx, system := newCXSystem(t, "a.cx") // nowhere.cx is not, as its name says
	te := newTestEngineCX(t, cfg, cx)

	stop := runServer(t, te)
	waitFor(t, "the instance that can be started", func() bool { return system.started() == 1 })
	var st api.CXStatus
	for _, s := range te.e.CXList() {
		if s.Name == "missing" {
			st = s
		}
	}
	if st.State != api.CXStateStopped || st.PID != 0 || st.Error == "" ||
		!strings.Contains(st.Error, "nowhere.cx is not in the folder of the CX programs") {
		t.Errorf("the instance is %+v, want it stopped with the reason", st)
	}
	if te.e.Status().State != api.StateDown {
		t.Errorf("the adapter is %+v: a CX instance that cannot be started is not to change it",
			te.e.Status())
	}
	if err := stop(); err != nil {
		t.Fatalf("Run gave %v: the server runs on when an instance cannot be started", err)
	}
}

func TestCXAddSavesAnInstanceAndItIsThereAtTheNextStart(t *testing.T) {
	te := newTestEngineCX(t, downConfig(), mustCXSystem(t, "a.cx", "b.cx"))
	ctx := context.Background()

	st, err := te.e.CXAdd(ctx, api.CXConfig{Name: "worker", File: "a.cx",
		Args: []string{"-v"}, Autostart: true, Restart: "on-failure",
		Memory: 128 << 20, Enable: []string{"file"}, Events: []string{"tunnel", "conns"},
		Control: []string{"status"}})
	if err != nil {
		t.Fatal(err)
	}
	if st.Name != "worker" || st.File != "a.cx" || !slices.Equal(st.Args, []string{"-v"}) ||
		!st.Autostart || st.Restart != "on-failure" || st.Memory != 128<<20 ||
		!slices.Equal(st.Enable, []string{"file"}) ||
		!slices.Equal(st.Events, []string{"tunnel", "conns"}) ||
		!slices.Equal(st.Control, []string{"status"}) || st.State != api.CXStateStopped ||
		st.PID != 0 || st.Run {
		t.Errorf("the engine says %+v", st)
	}
	if got := namesOfCX(te.e.CXList()); !slices.Equal(got, []string{"worker"}) {
		t.Errorf("the manager has %q", got)
	}
	// Saved in config.json, with every field.
	want := state.CXInstance{Name: "worker", File: "a.cx", Args: []string{"-v"},
		Autostart: true, Restart: state.RestartOnFailure, Memory: 128 << 20,
		Enable: []string{"file"}, Events: []string{"tunnel", "conns"},
		Control: []string{"status"}}
	if got := te.store.cfg.CX.Instances; !sameCXInstances(got, []state.CXInstance{want}) {
		t.Errorf("config.json has %+v, want %+v", got, want)
	}
	// What is left out gets its value, and is saved with it.
	if _, err := te.e.CXAdd(ctx, api.CXConfig{Name: "plain", File: "b.cx"}); err != nil {
		t.Fatal(err)
	}
	plain := te.e.CXList()[0]
	if plain.Restart != "never" || plain.Memory != state.DefaultCXMemory || plain.Enable == nil ||
		len(plain.Enable) != 0 || plain.Args == nil || len(plain.Args) != 0 ||
		plain.Events == nil || len(plain.Events) != 0 ||
		plain.Control == nil || len(plain.Control) != 0 {
		t.Errorf("the engine says %+v, want the values of what was left out", plain)
	}

	// The name of an instance that is there is refused, and what is
	// invalid too, in the words of config.json; and nothing is saved then.
	_, err = te.e.CXAdd(ctx, api.CXConfig{Name: "worker", File: "b.cx"})
	if e := theError(t, err, http.StatusConflict); !strings.Contains(e.Message, `"cx remove worker"`) {
		t.Errorf("the error is %q, want that it says what to do", e.Message)
	}
	_, err = te.e.CXAdd(ctx, api.CXConfig{Name: "Worker", File: "b.cx"})
	if e := theError(t, err, http.StatusBadRequest); !strings.Contains(e.Message, "not in lower case") {
		t.Errorf("the error is %q", e.Message)
	}
	_, err = te.e.CXAdd(ctx, api.CXConfig{Name: "out", File: "../b.cx"})
	theError(t, err, http.StatusBadRequest)
	_, err = te.e.CXAdd(ctx, api.CXConfig{Name: "run", File: "b.cx"})
	theError(t, err, http.StatusBadRequest)
	if got := namesOfCX(te.e.CXList()); !slices.Equal(got, []string{"plain", "worker"}) ||
		len(te.store.cfg.CX.Instances) != 2 {
		t.Errorf("the manager has %q and config.json %d instances, want plain and worker",
			got, len(te.store.cfg.CX.Instances))
	}

	// At the next start the server has them, as they were saved, and
	// starts those with autostart (what Run does, giveCX).
	if err := te.e.cx.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := te.store.cfg
	next := newTestEngineCX(t, cfg, mustCXSystem(t, "a.cx", "b.cx"))
	defer next.e.cx.Close()
	if got := namesOfCX(next.e.CXList()); len(got) != 0 {
		t.Errorf("before the server starts the manager has %q, want nothing", got)
	}
	next.e.giveCX(cfg.CX.Instances)
	list := next.e.CXList()
	if got := namesOfCX(list); !slices.Equal(got, []string{"plain", "worker"}) {
		t.Fatalf("at the next start the manager has %q", got)
	}
	if st := list[0]; st.State != api.CXStateStopped {
		t.Errorf("plain is %+v at the start, want stopped: no autostart", st)
	}
	if st := list[1]; !st.Autostart || st.Restart != "on-failure" ||
		st.State != api.CXStateRunning {
		t.Errorf("worker is %+v at the next start, want it running: it has autostart", st)
	}
}

func TestCXAddKeepsWhatConfigJSONHadWhenTheManagerRefusesTheInstance(t *testing.T) {
	cx, _ := newCXSystem(t, "a.cx")
	te := newTestEngineCX(t, downConfig(), cx)
	// The manager is closed: what the server saves is given back.
	if err := te.e.cx.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := te.e.CXAdd(context.Background(), api.CXConfig{Name: "worker", File: "a.cx"})
	theFault(t, err, "closed")
	if len(te.store.cfg.CX.Instances) != 0 || len(te.e.CXList()) != 0 {
		t.Errorf("config.json has %+v and the manager %q, want nothing: what was saved got "+
			"back what it had", te.store.cfg.CX.Instances, namesOfCX(te.e.CXList()))
	}
}

func TestCXStartStopAndRestartThroughTheEngine(t *testing.T) {
	cx, system := newCXSystem(t, "a.cx", "b.cx")
	system.output = "a line\n"
	te := newTestEngineCX(t, downConfig(), cx)
	ctx := context.Background()
	if _, err := te.e.CXAdd(ctx, api.CXConfig{Name: "worker", File: "a.cx"}); err != nil {
		t.Fatal(err)
	}

	st, err := te.e.CXStart("worker")
	if err != nil || st.State != api.CXStateRunning || st.PID != 1 || st.StartedAt == "" ||
		st.Exit != nil || st.EndedAt != "" {
		t.Fatalf("the engine says %+v, %v, want the instance running", st, err)
	}
	if run := system.runs[0]; run.Program != cx.Program ||
		run.Args[len(run.Args)-1] != filepath.Join(cx.Programs, "a.cx") {
		t.Errorf("the process is started as %q", run.Args)
	}
	_, err = te.e.CXStart("worker")
	theError(t, err, http.StatusConflict)
	_, err = te.e.CXStart("nope")
	theError(t, err, http.StatusNotFound)

	// A process that ends by itself: the list says how.
	system.tree(0).endByItself(cxmgr.Exit{Code: 3})
	waitFor(t, "the instance to be exited", func() bool {
		return te.e.CXList()[0].State == api.CXStateExited
	})
	if st := te.e.CXList()[0]; st.Exit == nil || st.Exit.Code != 3 || st.Exit.Signal != "" ||
		st.PID != 0 || st.EndedAt == "" {
		t.Errorf("the engine says %+v, want it exited with the code 3", st)
	}

	// A stop, and a restart: one that does not run is only started.
	st, err = te.e.CXStop("worker")
	if err != nil || st.State != api.CXStateExited {
		t.Errorf("the stop of an instance that ended gave %+v, %v, want it as it was", st, err)
	}
	st, err = te.e.CXRestart("worker")
	if err != nil || st.State != api.CXStateRunning || st.PID != 2 {
		t.Errorf("the engine says %+v, %v, want the instance running again", st, err)
	}
	first := system.tree(1)
	st, err = te.e.CXRestart("worker")
	if err != nil || st.State != api.CXStateRunning || st.PID != 3 ||
		first.askedTimes() != 1 || first.killedTimes() != 0 {
		t.Errorf("after the restart the engine says %+v, %v; the process before was asked %d "+
			"times and killed %d times", st, err, first.askedTimes(), first.killedTimes())
	}
	_, err = te.e.CXStop("nope")
	theError(t, err, http.StatusNotFound)
	_, err = te.e.CXRestart("nope")
	theError(t, err, http.StatusNotFound)

	st, err = te.e.CXStop("worker")
	if err != nil || st.State != api.CXStateStopped || st.PID != 0 || st.Exit != nil {
		t.Errorf("the engine says %+v, %v, want the instance stopped, with nothing said of how "+
			"a process ended", st, err)
	}

	// A start that fails is the fault of the server, with the reason.
	system.mu.Lock()
	system.fail = errors.New("the disk is full")
	system.mu.Unlock()
	_, err = te.e.CXStart("worker")
	theFault(t, err, "the disk is full")
	if st := te.e.CXList()[0]; st.State != api.CXStateStopped || st.Error == "" {
		t.Errorf("the engine says %+v, want it stopped with the reason", st)
	}
}

func TestCXLogsIsWhatTheInstancePrinted(t *testing.T) {
	cx, system := newCXSystem(t, "a.cx")
	system.output = "first line\nsecond line\n"
	te := newTestEngineCX(t, downConfig(), cx)
	ctx := context.Background()
	if _, err := te.e.CXAdd(ctx, api.CXConfig{Name: "quiet", File: "a.cx"}); err != nil {
		t.Fatal(err)
	}
	if _, err := te.e.CXAdd(ctx, api.CXConfig{Name: "talker", File: "a.cx"}); err != nil {
		t.Fatal(err)
	}
	if _, err := te.e.CXStart("talker"); err != nil {
		t.Fatal(err)
	}
	if log, err := te.e.CXLogs("talker", 1); err != nil ||
		!slices.Equal(log, []string{"second line"}) {
		t.Errorf("the last line of the log is %q, %v", log, err)
	}
	if log, err := te.e.CXLogs("talker", 50); err != nil ||
		!slices.Equal(log, []string{"first line", "second line"}) {
		t.Errorf("the log is %q, %v", log, err)
	}
	// One that never ran has no log, and no error.
	if log, err := te.e.CXLogs("quiet", 50); err != nil || log == nil || len(log) != 0 {
		t.Errorf("the log of an instance that never ran is %#v, %v", log, err)
	}
	_, err := te.e.CXLogs("nope", 50)
	theError(t, err, http.StatusNotFound)
	if _, err := te.e.CXLogs("talker", 0); err == nil {
		t.Error("no line is asked for, and there is no error")
	}
}

func TestCXRemoveTakesTheInstanceOutOfTheFileAndTheManager(t *testing.T) {
	cx, _ := newCXSystem(t, "worker.cx", "other.cx")
	te := newTestEngineCX(t, downConfig(), cx)
	ctx := context.Background()
	for _, name := range []string{"worker", "other"} {
		if _, err := te.e.CXAdd(ctx, api.CXConfig{Name: name, File: name + ".cx"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := te.e.CXStart("worker"); err != nil {
		t.Fatal(err)
	}
	err := te.e.CXRemove("worker")
	if e := theError(t, err, http.StatusConflict); !strings.Contains(e.Message, "stop") {
		t.Errorf("the error is %q, want that it says to stop the instance", e.Message)
	}
	if _, err := te.e.CXStop("worker"); err != nil {
		t.Fatal(err)
	}

	if err := te.e.CXRemove("worker"); err != nil {
		t.Fatal(err)
	}
	if got := namesOfCX(te.e.CXList()); !slices.Equal(got, []string{"other"}) {
		t.Errorf("the manager has %q", got)
	}
	if got := te.store.cfg.CX.Instances; len(got) != 1 || got[0].Name != "other" {
		t.Errorf("config.json has %+v", got)
	}
	_, err = te.e.CXStart("worker")
	theError(t, err, http.StatusNotFound)
	err = te.e.CXRemove("worker")
	theError(t, err, http.StatusNotFound)
}

func TestCXRemoveKeepsTheInstanceWhenTheManagerRefusesIt(t *testing.T) {
	cx, _ := newCXSystem(t, "a.cx")
	te := newTestEngineCX(t, downConfig(), cx)
	ctx := context.Background()
	if _, err := te.e.CXAdd(ctx, api.CXConfig{Name: "worker", File: "a.cx"}); err != nil {
		t.Fatal(err)
	}
	if err := te.e.cx.Close(); err != nil {
		t.Fatal(err)
	}
	theFault(t, te.e.CXRemove("worker"), "closed")
	if got := te.store.cfg.CX.Instances; len(got) != 1 || got[0].Name != "worker" {
		t.Errorf("config.json has %+v, want the instance back", got)
	}
}

func TestCXReplaceChangesTheFileAndTheManager(t *testing.T) {
	cx, system := newCXSystem(t, "a.cx")
	te := newTestEngineCX(t, downConfig(), cx)
	if _, err := te.e.CXAdd(context.Background(), api.CXConfig{Name: "worker", File: "a.cx"}); err != nil {
		t.Fatal(err)
	}
	other := api.CXConfig{Name: "worker", File: "a.cx", Args: []string{"10.0.0.1", "80"},
		Autostart: true}

	if _, err := te.e.CXStart("worker"); err != nil {
		t.Fatal(err)
	}
	theError(t, te.e.CXReplace(other), http.StatusConflict)
	if got := te.store.cfg.CX.Instances[0]; got.Autostart || len(got.Args) != 0 {
		t.Errorf("config.json has %+v after a refused replace, want what it had", got)
	}
	if _, err := te.e.CXStop("worker"); err != nil {
		t.Fatal(err)
	}

	if err := te.e.CXReplace(other); err != nil {
		t.Fatal(err)
	}
	if got := te.store.cfg.CX.Instances[0]; !got.Autostart || !slices.Equal(got.Args, other.Args) {
		t.Errorf("config.json has %+v", got)
	}
	if _, err := te.e.CXStart("worker"); err != nil {
		t.Fatal(err)
	}
	if args := system.runs[1].Args; !slices.Equal(args[len(args)-2:], []string{"++10.0.0.1", "++80"}) {
		t.Errorf("the process is started as %q", args)
	}
	theError(t, te.e.CXReplace(api.CXConfig{Name: "nobody", File: "a.cx"}), http.StatusNotFound)
}

func TestCXRunStartsAProgramOnceAndSavesNothing(t *testing.T) {
	cx, system := newCXSystem(t, "a.cx", "saved.cx")
	te := newTestEngineCX(t, downConfig(), cx)
	ctx := context.Background()
	if _, err := te.e.CXAdd(ctx, api.CXConfig{Name: "saved", File: "a.cx"}); err != nil {
		t.Fatal(err)
	}

	st, err := te.e.CXRun(ctx, api.CXRun{File: "a.cx", Args: []string{"x"}, Memory: 128 << 20})
	if err != nil {
		t.Fatal(err)
	}
	if st.Name != "a" || !st.Run || st.State != api.CXStateRunning || st.Restart != "never" ||
		st.Autostart || st.Memory != 128<<20 || !slices.Equal(st.Args, []string{"x"}) {
		t.Errorf("the engine says %+v", st)
	}
	if run := system.runs[0]; !slices.Equal(run.Args[len(run.Args)-2:],
		[]string{filepath.Join(cx.Programs, "a.cx"), "++x"}) {
		t.Errorf("the process is started as %q", run.Args)
	}
	if len(te.store.cfg.CX.Instances) != 1 {
		t.Errorf("config.json has %+v, want the saved instance only: a run is not saved",
			te.store.cfg.CX.Instances)
	}
	_, err = te.e.CXRun(ctx, api.CXRun{File: "a.cx"})
	theError(t, err, http.StatusConflict) // it runs
	// The name of a run is the name of its file: that of a saved instance
	// cannot be one.
	_, err = te.e.CXRun(ctx, api.CXRun{File: "saved.cx"})
	if e := theError(t, err, http.StatusConflict); !strings.Contains(e.Message, "saved") {
		t.Errorf("the error is %q", e.Message)
	}
	_, err = te.e.CXRun(ctx, api.CXRun{File: "My File.cx"})
	theError(t, err, http.StatusBadRequest)
	_, err = te.e.CXRun(ctx, api.CXRun{File: "../a.cx"})
	theError(t, err, http.StatusBadRequest)
	_, err = te.e.CXRun(ctx, api.CXRun{File: "a.cx", Memory: 256}) // not in bytes
	theError(t, err, http.StatusBadRequest)

	// A run is taken away as an instance is, and only from the manager.
	system.tree(0).endByItself(cxmgr.Exit{})
	waitFor(t, "the run to be exited", func() bool {
		return te.e.CXList()[0].State == api.CXStateExited
	})
	if err := te.e.CXRemove("a"); err != nil {
		t.Fatal(err)
	}
	if got := namesOfCX(te.e.CXList()); !slices.Equal(got, []string{"saved"}) {
		t.Errorf("the manager has %q", got)
	}
}

func TestWhatWasEditedByHandInConfigJSONIsKeptAndReadAtTheNextStart(t *testing.T) {
	cx, _ := newCXSystem(t, "a.cx", "hand.cx")
	te := newTestEngineCX(t, downConfig(), cx)
	ctx := context.Background()
	// An administrator edits config.json while the server runs. The server
	// does not read it again: the edit is read at the next start.
	te.store.mu.Lock()
	te.store.cfg.CX.Instances = []state.CXInstance{cxInstance("handmade", "hand.cx")}
	te.store.mu.Unlock()
	if got := namesOfCX(te.e.CXList()); len(got) != 0 {
		t.Errorf("the manager has %q, want nothing: an edit by hand is read at the next start", got)
	}
	// What the CLI changes next keeps the edit, as it keeps every other
	// field of config.json.
	if _, err := te.e.CXAdd(ctx, api.CXConfig{Name: "added", File: "a.cx"}); err != nil {
		t.Fatal(err)
	}
	if got := namesOfCX(te.e.CXList()); !slices.Equal(got, []string{"added"}) {
		t.Errorf("the manager has %q", got)
	}
	if got := te.store.cfg.CX.Instances; len(got) != 2 || got[0].Name != "handmade" ||
		got[1].Name != "added" {
		t.Errorf("config.json has %+v, want handmade then added", got)
	}
	// At the next start the server has both.
	if err := te.e.cx.Close(); err != nil {
		t.Fatal(err)
	}
	cfg := te.store.cfg
	next := newTestEngineCX(t, cfg, mustCXSystem(t, "a.cx", "hand.cx"))
	defer next.e.cx.Close()
	next.e.giveCX(cfg.CX.Instances)
	if got := namesOfCX(next.e.CXList()); !slices.Equal(got, []string{"added", "handmade"}) {
		t.Errorf("at the next start the manager has %q", got)
	}
}

// TestANameThatIsNoNameIsQuotedInTheLog: the name comes from the path of
// the request before anything checks it. It is quoted in the log, so a
// name with a newline cannot make a line of its own (S4-03).
func TestANameThatIsNoNameIsQuotedInTheLog(t *testing.T) {
	te := newTestEngineCX(t, downConfig(), mustCXSystem(t, "a.cx"))
	const name = "worker\nfake: cx remove everything"
	_, err := te.e.CXStart(name)
	theError(t, err, http.StatusNotFound)

	log := te.log.String()
	if strings.Contains(log, "\nfake:") {
		t.Errorf("the name made a line of its own in the log:\n%s", log)
	}
	if !strings.Contains(log, `"worker\nfake: cx remove everything"`) {
		t.Errorf("the name is not quoted in the log:\n%s", log)
	}
}

// TestCXRunOverTheLimitIsAConflict: a run counts against MaxInstances, and
// the engine says that as the conflict it is (S4-04).
func TestCXRunOverTheLimitIsAConflict(t *testing.T) {
	te := newTestEngineCX(t, downConfig(), mustCXSystem(t, "a.cx"))
	instances := make([]state.CXInstance, cxmgr.MaxInstances)
	for n := range instances {
		instances[n] = state.CXInstance{Name: fmt.Sprintf("i%02d", n), File: "a.cx"}.Filled()
	}
	if err := te.e.cx.SetInstances(instances); err != nil {
		t.Fatal(err)
	}
	_, err := te.e.CXRun(context.Background(), api.CXRun{File: "a.cx"})
	theError(t, err, http.StatusConflict)
	if !strings.Contains(err.Error(), "at most 64") {
		t.Errorf("the error is %v, want it to say the limit", err)
	}
}

func TestTheCXCommandsWaitForNoUp(t *testing.T) {
	// An "up" that waits for the adapter holds nothing that the CX
	// commands need (rule C2): they are answered while it waits.
	cx, _ := newCXSystem(t, "a.cx")
	te := newTestEngineCX(t, downConfig(), cx)
	ctx := context.Background()
	if _, err := te.e.CXAdd(ctx, api.CXConfig{Name: "worker", File: "a.cx"}); err != nil {
		t.Fatal(err)
	}
	te.mu.Lock()
	te.block = make(chan struct{})
	te.mu.Unlock()
	upDone := make(chan error, 1)
	go func() { upDone <- te.e.Up(ctx) }()
	waitFor(t, "the call that makes the adapter", func() bool {
		opens, _ := te.count()
		return opens == 1
	})

	answered := make(chan error, 1)
	go func() {
		_, err := te.e.CXStart("worker")
		answered <- err
	}()
	select {
	case err := <-answered:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cx start was not answered while an up waits for the adapter")
	}
	if st := te.e.CXList()[0]; st.State != api.CXStateRunning {
		t.Errorf("the instance is %+v", st)
	}
	close(te.block)
	if err := <-upDone; err != nil {
		t.Fatal(err)
	}
	if _, err := te.e.CXStop("worker"); err != nil {
		t.Fatal(err)
	}
}

// mustCXSystem is newCXSystem for a test that needs the options only.
func mustCXSystem(t testing.TB, names ...string) CXOptions {
	t.Helper()
	cx, _ := newCXSystem(t, names...)
	return cx
}

func TestNoCXProcessIsLeftWhenTheServerStops(t *testing.T) {
	// Real processes, as the server starts them: svc.CXProcesses, and the
	// test binary for cx (standInCX).
	programs := t.TempDir()
	if err := os.WriteFile(filepath.Join(programs, "ticker.cx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cfg := downConfig()
	cfg.CX.Instances = []state.CXInstance{
		cxInstance("one", "ticker.cx", func(i *state.CXInstance) { i.Autostart = true }),
		cxInstance("two", "ticker.cx", func(i *state.CXInstance) { i.Autostart = true }),
	}
	te := newTestEngineCX(t, cfg, CXOptions{Program: exe, Programs: programs,
		System: svc.CXProcesses{}})

	stop := runServer(t, te)
	waitFor(t, "the two instances to run", func() bool {
		list := te.e.CXList()
		return len(list) == 2 && list[0].PID != 0 && list[1].PID != 0
	})
	pids := []int{te.e.CXList()[0].PID, te.e.CXList()[1].PID}
	for _, pid := range pids {
		if !processAlive(pid) {
			t.Fatalf("there is no process %d", pid)
		}
	}

	if err := stop(); err != nil {
		t.Fatalf("Run gave %v when the context ended", err)
	}
	for _, pid := range pids {
		if !processGone(pid) {
			t.Errorf("process %d is still there after the server stopped", pid)
		}
	}
	for _, st := range te.e.CXList() {
		if st.State != api.CXStateStopped || st.PID != 0 {
			t.Errorf("%s is %+v after the server stopped", st.Name, st)
		}
	}
}

// TestCXFilesAreTheFilesOfTheFolder: the engine answers with what the
// folder of the CX programs holds, each time it is asked, and a folder
// that cannot be read is a fault that says which.
func TestCXFilesAreTheFilesOfTheFolder(t *testing.T) {
	cx, _ := newCXSystem(t, "a.cx", "b.cx", "net/c.cx")
	te := newTestEngineCX(t, downConfig(), cx)
	files, err := te.e.CXFiles()
	if err != nil || !slices.Equal(files, []string{"a.cx", "b.cx", "net/c.cx"}) {
		t.Fatalf("the files are %v, %v", files, err)
	}
	if err := os.WriteFile(filepath.Join(cx.Programs, "later.cx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if files, err := te.e.CXFiles(); err != nil ||
		!slices.Equal(files, []string{"a.cx", "b.cx", "later.cx", "net/c.cx"}) {
		t.Errorf("with a file that came later the files are %v, %v", files, err)
	}

	if err := os.RemoveAll(cx.Programs); err != nil {
		t.Fatal(err)
	}
	_, err = te.e.CXFiles()
	theFault(t, err, "opening the folder of the CX programs")
}
