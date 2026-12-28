//go:build (windows && (amd64 || arm64)) || (darwin && purego) || (linux && !android && purego)

package desktop

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
)

// The program of the tray where the window runs (app.go). There is no
// Wails in these tests: what is asked of it without the guard is not
// there, and the test fails. What is of one system alone is tested in
// app_windows_test.go and in app_darwin_test.go.

// TestTheWorkersEndBeforeTheClientAndTheLog (R5-D03): when the program
// ends, its workers are told to end and waited for; only then is the
// client of the service closed, and then the log. An error of the log is
// returned. After that nothing is started, and Wails is given nothing.
func TestTheWorkersEndBeforeTheClientAndTheLog(t *testing.T) {
	var mu sync.Mutex
	var order []string
	note := func(what string) {
		mu.Lock()
		order = append(order, what)
		mu.Unlock()
	}
	g := &gui{log: log.New(io.Discard, "", 0)}
	ctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	for i := 0; i < 3; i++ {
		g.worker(func() {
			<-ctx.Done()
			note("worker")
		})
	}
	notClosed := errors.New("the log did not close")
	err := g.end(func() { note("client") }, func() error {
		note("log")
		return notClosed
	})
	if !errors.Is(err, notClosed) {
		t.Errorf("end gave %v, want the error of the log", err)
	}
	// A worker saw the end before the log was closed: that is the order
	// that lets it write what it has to say.
	want := []string{"worker", "worker", "worker", "client", "log"}
	if !slices.Equal(order, want) {
		t.Errorf("the end was %v, want %v", order, want)
	}
	if g.live() {
		t.Error("the window and the tray are said to be there after the end")
	}
	g.worker(func() { note("late") })
	g.push(world{})
	g.trayState(sign.Up)
	if !slices.Equal(order, want) {
		t.Errorf("after the end something was started or given: %v", order)
	}
}

// TestAWorkerStillBusyIsNotWaitedFor (R5-D03): end waits for the workers
// for a moment only, so that one that cannot end does not keep the program
// from ending. That it was left is said in the log, and the client and
// the log are closed all the same.
func TestAWorkerStillBusyIsNotWaitedFor(t *testing.T) {
	busy, release := make(chan struct{}), make(chan struct{})
	var said bytes.Buffer
	short, long := 20*time.Millisecond, endWait
	endWait = short
	defer func() { endWait = long }()
	g := &gui{log: log.New(&said, "", 0), cancel: func() {}}
	g.worker(func() {
		close(busy)
		<-release
	})
	<-busy
	var order []string
	err := g.end(func() { order = append(order, "client") },
		func() error { order = append(order, "log"); return nil })
	if err != nil {
		t.Errorf("end gave %v, want nothing", err)
	}
	if !slices.Equal(order, []string{"client", "log"}) {
		t.Errorf("the end was %v, want the client and then the log", order)
	}
	if !strings.Contains(said.String(), "still busy") {
		t.Errorf("the log says %q, want that a worker was left", said.String())
	}
	close(release)
	g.workers.Wait()
}

// TestNothingIsGivenToWailsAfterTheEnd (R5-D03): after the program began
// to end, the page and the tray are given nothing. There is no Wails in
// this test: without the guard, what is asked for here is not there, and
// the test fails.
func TestNothingIsGivenToWailsAfterTheEnd(t *testing.T) {
	// The pictures of the tray are real, so that only the guard keeps
	// trayState from the tray of Wails, which is not there in this test.
	pictures, err := trayIcons()
	if err != nil {
		t.Fatal(err)
	}
	g := &gui{log: log.New(io.Discard, "", 0), icons: pictures}
	if !g.live() {
		t.Fatal("the window and the tray are said to be gone before the end")
	}
	g.beginEnd()
	if g.live() {
		t.Fatal("the window and the tray are said to be there after the end")
	}
	g.trayState(sign.Up)
	g.push(world{})
}

// TestQuitBeginsTheEndAndAsksWailsOnce (R5-D03): quitting begins the end
// before Wails is asked, and Wails is asked once, however many times the
// page or the tray asks.
func TestQuitBeginsTheEndAndAsksWailsOnce(t *testing.T) {
	asked := make(chan struct{}, 2)
	g := &gui{log: log.New(io.Discard, "", 0), endApp: func() { asked <- struct{}{} }}
	g.quit()
	if g.live() {
		t.Error("the program was asked to quit, and the end has not begun")
	}
	g.quit()
	select {
	case <-asked:
	case <-time.After(3 * time.Second):
		t.Fatal("Wails was not asked to end the program")
	}
	select {
	case <-asked:
		t.Error("Wails was asked twice")
	case <-time.After(50 * time.Millisecond):
	}
}

// TestTheEndLetsGoWhatWaits: when the program begins to end, what waits
// for something that may not come any more, as the answer of a box, is
// let go: ended is closed, once, whichever way began the end.
func TestTheEndLetsGoWhatWaits(t *testing.T) {
	g := &gui{ended: make(chan struct{})}
	if g.beginEnd() != true {
		t.Error("the first call did not begin the end")
	}
	select {
	case <-g.ended:
	default:
		t.Error("the end began, and what waits was not let go")
	}
	// Asked again: the end is not begun again, and nothing is closed twice.
	if g.beginEnd() {
		t.Error("the end was begun a second time")
	}
	select {
	case <-g.ended:
	default:
		t.Error("the end was let go and then not")
	}
	// A gui that was not started (a test) has nothing to let go, and
	// says nothing of it.
	if g := (&gui{}); !g.beginEnd() || g.live() {
		t.Error("a gui that was not started does not begin its end")
	}
}

// TestTheWindowIsNeverLeftInvisible: the first show makes it invisible until
// the page says that it is painted, or until pageWait is over; the shows after
// it change nothing. When the system refuses, the window opens as it is.
func TestTheWindowIsNeverLeftInvisible(t *testing.T) {
	short, long := 20*time.Millisecond, pageWait
	defer func() { pageWait = long }()
	for _, says := range []bool{true, false} {
		pageWait = long
		if !says {
			pageWait = short
		}
		g := &gui{log: log.New(io.Discard, "", 0), drawn: make(chan struct{}), ended: make(chan struct{})}
		var (
			mu  sync.Mutex
			set []float64
		)
		setAlpha := func(alpha float64) error {
			mu.Lock()
			defer mu.Unlock()
			set = append(set, alpha)
			return nil
		}
		g.veil(setAlpha)
		g.veil(setAlpha)
		mu.Lock()
		if len(set) != 1 || set[0] != 0 {
			t.Errorf("the page says it %v: before it is painted the window was set to %v; want 0 once", says, set)
		}
		mu.Unlock()
		if says {
			g.pageDrawn()
		}
		g.workers.Wait()
		g.veil(setAlpha)
		g.workers.Wait()
		if len(set) != 2 || set[1] != 1 {
			t.Errorf("the page says it %v: the window was set to %v; want 0 and then 1", says, set)
		}
	}
	g := &gui{log: log.New(io.Discard, "", 0), drawn: make(chan struct{}), ended: make(chan struct{})}
	asked := 0
	g.veil(func(float64) error { asked++; return errors.New("the window is not made yet") })
	g.workers.Wait()
	if asked != 1 {
		t.Errorf("a window that could not be made invisible was set %d times; want once", asked)
	}
}

// TestTheWindowOpensWhenThePageSaysItIsDrawn: at the start the window is
// opened once the page said that it drew it, and not before: the web view
// is blank until the page is painted. A page that does not say it is not
// waited for past pageWait, and when the program ends first, the window
// is not opened at all.
func TestTheWindowOpensWhenThePageSaysItIsDrawn(t *testing.T) {
	short, long := 20*time.Millisecond, pageWait
	pageWait = short
	defer func() { pageWait = long }()

	g := &gui{log: log.New(io.Discard, "", 0), drawn: make(chan struct{}), ended: make(chan struct{})}
	g.pageDrawn()
	g.pageDrawn()
	if !g.waitDrawn() {
		t.Error("the page said it drew the window, and the window is not opened")
	}
	if !g.waitDrawn() {
		t.Error("said once, the page is not taken for drawn the next time")
	}

	var said bytes.Buffer
	g = &gui{log: log.New(&said, "", 0), drawn: make(chan struct{}), ended: make(chan struct{})}
	began := time.Now()
	if !g.waitDrawn() {
		t.Error("a page that said nothing is waited for for good")
	}
	if waited := time.Since(began); waited < short {
		t.Errorf("the page was waited for for %v, want at least %v", waited, short)
	}
	if !strings.Contains(said.String(), "did not say") {
		t.Errorf("the log says %q, want that the page did not say it drew the window", said.String())
	}

	g = &gui{log: log.New(io.Discard, "", 0), drawn: make(chan struct{}), ended: make(chan struct{})}
	close(g.ended)
	if g.waitDrawn() {
		t.Error("the program ended, and the window is opened all the same")
	}
	// A gui that was not started has nothing to close.
	(&gui{}).pageDrawn()
}

// TestABoxThatIsUpKeepsTheWindow: while the box that asks for a yes is
// up, the window is said to stay under it, whatever has the focus. That is
// so also when the box cannot be shown: then it is a no.
func TestABoxThatIsUpKeepsTheWindow(t *testing.T) {
	shown, release := make(chan struct{}), make(chan struct{})
	oldBox := askBox
	t.Cleanup(func() { askBox = oldBox })
	askBox = func(*gui, string) (bool, error) {
		close(shown)
		<-release
		return true, nil
	}
	g := &gui{log: log.New(io.Discard, "", 0)}
	answer := make(chan bool, 1)
	go func() { answer <- g.confirm("Take the tunnel down?") }()
	<-shown
	if !keptByABox(g) {
		t.Error("a box is up, and the window is not said to stay under it")
	}
	close(release)
	if yes := <-answer; !yes {
		t.Error("the box said yes, and confirm says no")
	}
	if keptByABox(g) {
		t.Error("the box is gone, and the window is said to stay still")
	}

	// A box that cannot be shown is a no, and what it says is logged.
	var said bytes.Buffer
	askBox = func(*gui, string) (bool, error) {
		return false, errors.New("it was not shown")
	}
	g = &gui{log: log.New(&said, "", 0)}
	if g.confirm("Take the tunnel down?") {
		t.Error("a box that could not be shown said yes")
	}
	if !strings.Contains(said.String(), "it was not shown") {
		t.Errorf("the log says %q, want why the box was not shown", said.String())
	}
}

// TestTheCheckOfTheMenuGoesBackAfterANo: the click has turned the check of "Start
// at sign-in" over before the box is answered. After a no the menu is made again,
// from what the setting is.
func TestTheCheckOfTheMenuGoesBackAfterANo(t *testing.T) {
	b, hooks := startBridge(t, newService())
	b.trayAsks = true
	b.AskSignIn()
	hooks.answers = []bool{false}
	g := &gui{log: log.New(io.Discard, "", 0), bridge: b, menuFor: "the menu that was clicked"}
	g.askSignIn(true)
	if g.menuFor != "" || len(hooks.pushes) != 1 {
		t.Fatalf("the menu is the one for %q after %d pushes; want it made again, once", g.menuFor, len(hooks.pushes))
	}
	if on := hooks.pushes[0].SignIn; on == nil || *on || len(hooks.sets) != 0 {
		t.Errorf("after a no the menu is made with the setting %v, and it was set %d times", on, len(hooks.sets))
	}
}

// keptByABox says whether the count of confirm says that a box is up.
func keptByABox(g *gui) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.asking > 0
}

// TestTheProgramWaitsForTheTray (R5-D01): after the start the program
// asks for the icon of the tray until it is there, and gives up after the
// last try; from then on it asks once.
func TestTheProgramWaitsForTheTray(t *testing.T) {
	asks := 0
	const thereOn = 3
	if !waitFor(5, time.Millisecond, func() bool {
		asks++
		return asks == thereOn
	}) {
		t.Errorf("waitFor said no, want yes on ask %d", thereOn)
	}
	if asks != thereOn {
		t.Errorf("asked %d times, want %d", asks, thereOn)
	}
	asks = 0
	if waitFor(4, time.Millisecond, func() bool {
		asks++
		return false
	}) {
		t.Error("waitFor said yes, want no")
	}
	if asks != 4 {
		t.Errorf("asked %d times, want 4", asks)
	}
	asks = 0
	if waitFor(1, time.Millisecond, func() bool {
		asks++
		return false
	}) || asks != 1 {
		t.Errorf("with one try it asked %d times", asks)
	}
	if waitFor(0, time.Millisecond, func() bool {
		t.Error("asked once, want not at all")
		return true
	}) {
		t.Error("waitFor with no try said yes")
	}
}

// TestEveryStateHasAPictureForBothAppearances: the tray is given a
// picture for a light and for a dark appearance with every state, and
// one for a state that is not one is not had. What the pictures are is of
// the system (app_windows_test.go, app_darwin_test.go).
func TestEveryStateHasAPictureForBothAppearances(t *testing.T) {
	pictures, err := trayIcons()
	if err != nil {
		t.Fatal(err)
	}
	for _, state := range []sign.State{sign.Up, sign.Down, sign.Busy, sign.Failed, sign.Off} {
		if light, dark, ok := pictures.of(state); !ok || len(light) == 0 || len(dark) == 0 {
			t.Errorf("state %d has %d and %d bytes of picture, and ok %v; want a picture for a light and "+
				"for a dark appearance", state, len(light), len(dark), ok)
		}
	}
	if _, _, ok := pictures.of(sign.State(9)); ok {
		t.Error("a state that is not one has a picture")
	}
	if _, _, ok := (trayPictures{}).of(sign.Up); ok {
		t.Error("no pictures made, and a state is said to have one")
	}
}

// appSource is the source of the program of app.go, for the test that
// reads what the program says to Wails for the tray: the tray of Wails is
// not there in a test, and the source is in the test program, wherever it
// runs.
//
//go:embed app.go
var appSource string

// TestTheTrayIsGivenBothPictures: the program gives Wails the picture for
// a light appearance and the one for a dark appearance together, at the
// start and with every state. The tray of Wails is not there in a test, so
// this is read from what the program says.
func TestTheTrayIsGivenBothPictures(t *testing.T) {
	said := strings.ReplaceAll(appSource, "\r\n", "\n")
	for _, one := range []string{
		"SetIcon(g.icons.light[sign.Off]).\n\t\tSetDarkModeIcon(g.icons.dark[sign.Off]).",
		"SetIcon(light).SetDarkModeIcon(dark).",
	} {
		if !strings.Contains(said, one) {
			t.Errorf("the program does not say\n%s", one)
		}
	}
	if both := strings.Count(said, "SetIcon("); both != 2 {
		t.Errorf("a picture is given to the tray %d times, want twice: at the start and with a state", both)
	}
	if dark := strings.Count(said, "SetDarkModeIcon("); dark != 2 {
		t.Errorf("a picture for a dark appearance is given %d times, want twice", dark)
	}
}

// TestTheProgramDoesNotStartWithoutItsLog (R5-D03): the log is the file
// of the program's folder, and it is closed by the program. When it cannot
// be opened, the error says where, for the program to say it and not
// start: it has no console for what goes wrong to go to instead.
func TestTheProgramDoesNotStartWithoutItsLog(t *testing.T) {
	folder := t.TempDir()
	file, logger, err := openLog(folder)
	if err != nil {
		t.Fatalf("openLog gave %v", err)
	}
	logger.Print("a line of the log")
	name := filepath.Join(folder, "tuntap-gui.log")
	if err := file.Close(); err != nil {
		t.Fatalf("closing the log gave %v", err)
	}
	written, err := os.ReadFile(name)
	if err != nil || !strings.Contains(string(written), "a line of the log") {
		t.Errorf("the log %s holds %q (%v)", name, written, err)
	}

	// A folder that is not there cannot hold the log.
	away := filepath.Join(folder, "not-there")
	if _, _, err := openLog(away); err == nil || !strings.Contains(err.Error(), away) {
		t.Errorf("openLog in a folder that is not there gave %v, want an error that names %s",
			err, away)
	}
}
