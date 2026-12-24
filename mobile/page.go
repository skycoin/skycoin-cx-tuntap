package mobile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/pagedata"
)

// The calls of the page of the app. The page is that of the window of the
// desktop, and a change is the same words as there; but there is no command
// line, so only the few that the page of a phone has are answered. On and
// off are not among them: the adapter is the app's.

// call is what the page asks for.
type call struct {
	ID   uint64          `json:"id"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

const (
	// maxConns is how many connections the page is given, the latest ones.
	// The page is drawn anew each second.
	maxConns = 200
	// callWithin is how long one call may take. A program that does not
	// end when it is asked to takes the longest.
	callWithin = 30 * time.Second
)

// cxOf is what the page needs of the engine for the CX programs.
type cxOf interface {
	CXList() []api.CXStatus
	CXStart(name string) (api.CXStatus, error)
	CXStop(name string) (api.CXStatus, error)
	CXReplace(config api.CXConfig) error
}

type page struct {
	client *api.Client
	cx     cxOf
	apps   *apps
	// decided is called when another program decides, or none.
	decided func()

	changing sync.Mutex // one change at a time
}

// failed is the answer to a call that could not be done, and said the one to
// a change.
type failed struct {
	Error string `json:"error"`
}

type said struct {
	Code  int             `json:"code"`
	Err   string          `json:"err,omitempty"`
	World *pagedata.World `json:"world"`
}

// answer does what the page asks for. The page says with each call what it
// looks at, for the program may be another one than a moment ago.
func (p *page) answer(ctx context.Context, c call) any {
	ctx, cancel := context.WithTimeout(ctx, callWithin)
	defer cancel()
	switch c.Name {
	case "snapshot":
		var watch pagedata.Watch
		if err := errors.Join(pagedata.Decode(string(c.Args), &watch), watch.Check()); err != nil {
			return failed{err.Error()}
		}
		return p.world(ctx, watch)
	case "cli":
		var args struct {
			Argv  []string       `json:"argv"`
			Watch pagedata.Watch `json:"watch"`
		}
		if err := errors.Join(pagedata.Decode(string(c.Args), &args), args.Watch.Check()); err != nil {
			return failed{err.Error()}
		}
		p.changing.Lock()
		err := p.change(ctx, args.Argv)
		p.changing.Unlock()
		out := said{}
		if err != nil {
			out.Code, out.Err = 1, err.Error()
		}
		world := p.world(ctx, args.Watch)
		out.World = &world
		return out
	}
	return failed{fmt.Sprintf("the page asked for %q, which there is not", c.Name)}
}

// world is what the page shows.
func (p *page) world(ctx context.Context, watch pagedata.Watch) pagedata.World {
	w := pagedata.Read(ctx, p.client, watch)
	w.Platform = "android"
	slices.SortStableFunc(w.Conns, func(a, b pagedata.Conn) int {
		return int(b.LastSeen - a.LastSeen)
	})
	if more := len(w.Conns) - maxConns; more > 0 {
		w.Conns, w.MoreConns = w.Conns[:maxConns], more
	}
	p.apps.fill(w.Conns)
	return w
}

// change does what the words of argv say.
func (p *page) change(ctx context.Context, argv []string) error {
	word := func(i int) string {
		if i < len(argv) {
			return argv[i]
		}
		return ""
	}
	what := word(0) + " " + word(1)
	switch {
	case len(argv) == 3 && (word(0) == "allow" || word(0) == "deny"):
		list := map[string]api.List{"allow": api.ListAllow, "deny": api.ListDeny}[word(0)]
		var err error
		switch word(1) {
		case "add":
			_, err = p.client.AddRule(ctx, list, word(2))
			return err
		case "remove":
			_, err = p.client.RemoveRule(ctx, list, word(2))
			return err
		}
	case what == "cx start" && len(argv) >= 3:
		return p.start(word(2), argv[3:])
	case what == "cx restart" && len(argv) == 3:
		return p.start(word(2), nil)
	case what == "cx stop" && len(argv) == 3:
		return p.stop(word(2))
	}
	return fmt.Errorf("the page asked for %q, which this app cannot do", argv)
}

// start starts a program, or starts it again. One that decides takes the
// place of the one that decides now, for there is one at a time, and decides
// from the next start of tuntap too. When it does not start, the former one
// decides again: without one, nothing passes.
func (p *page) start(name string, args []string) error {
	one, err := p.the(name)
	if err != nil {
		return err
	}
	next := configOf(one)
	if len(args) > 0 {
		next.Args = args
	}
	if err := checkArgs(next); err != nil {
		return err
	}
	decides := decidesOf(one)
	var former []api.CXStatus
	if decides {
		defer p.decided()
		next.Autostart = true
		for _, other := range p.cx.CXList() {
			if other.Name != name && decidesOf(other) && (runs(other) || other.Autostart) {
				former = append(former, other)
			}
		}
	}
	err = p.stopFor(append(former, one))
	if err == nil {
		err = p.cx.CXReplace(next)
	}
	if err == nil {
		_, err = p.cx.CXStart(name)
	}
	if err == nil || !decides {
		return err
	}
	// Back to what was, this one first: one program decides at a time.
	for _, was := range append([]api.CXStatus{one}, former...) {
		_, stopped := p.cx.CXStop(was.Name)
		err = errors.Join(err, stopped, p.cx.CXReplace(configOf(was)))
		if runs(was) {
			_, started := p.cx.CXStart(was.Name)
			err = errors.Join(err, started)
		}
	}
	return err
}

// stopFor stops programs, and those that decide do not start by themselves
// any more.
func (p *page) stopFor(programs []api.CXStatus) error {
	for _, one := range programs {
		if _, err := p.cx.CXStop(one.Name); err != nil {
			return err
		}
		if decidesOf(one) && one.Autostart {
			next := configOf(one)
			next.Autostart = false
			if err := p.cx.CXReplace(next); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *page) stop(name string) error {
	one, err := p.the(name)
	if err != nil {
		return err
	}
	if decidesOf(one) {
		defer p.decided()
	}
	return p.stopFor([]api.CXStatus{one})
}

func (p *page) the(name string) (api.CXStatus, error) {
	for _, one := range p.cx.CXList() {
		if one.Name == name {
			return one, nil
		}
	}
	return api.CXStatus{}, fmt.Errorf("there is no program with the name %q", name)
}

// decidedBy is the file of the program that is chosen to decide, and "" when
// the lists are alone. It is the chosen one also in the moment when it is
// started again.
func decidedBy(programs []api.CXStatus) string {
	for _, one := range programs {
		if decidesOf(one) && one.Autostart {
			return path.Base(one.File)
		}
	}
	return ""
}

func decidesOf(one api.CXStatus) bool { return slices.Contains(one.Control, cxmgr.ControlDecide) }

func runs(one api.CXStatus) bool {
	return one.State == api.CXStateRunning || one.RestartAt != ""
}

// configOf is what config.json has of a program.
func configOf(one api.CXStatus) api.CXConfig {
	return api.CXConfig{Name: one.Name, File: one.File, Args: one.Args, Autostart: one.Autostart,
		Restart: one.Restart, Memory: one.Memory, Enable: one.Enable, Events: one.Events,
		Control: one.Control}
}

// checkArgs refuses what a program would end at. forward.cx alone takes
// arguments: the address and the port that connections go to. It is always
// started again, so with others it would end and start for ever.
func checkArgs(c api.CXConfig) error {
	if c.Name != forwardName {
		if len(c.Args) > 0 {
			return fmt.Errorf("the program %q takes no arguments", c.Name)
		}
		return nil
	}
	if len(c.Args) != 2 {
		return errors.New("give the address and the port that the connections go to")
	}
	if _, err := netip.ParseAddr(c.Args[0]); err != nil {
		return fmt.Errorf("%q is not an address", c.Args[0])
	}
	if port, err := strconv.ParseUint(c.Args[1], 10, 16); err != nil || port == 0 {
		return fmt.Errorf("%q is not a port, from 1 to 65535", c.Args[1])
	}
	return nil
}
