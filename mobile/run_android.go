package mobile

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/engine"
	"github.com/skycoin/skycoin-cx-tuntap/internal/forward"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// The names in the folder that the app gives.
const (
	stateFolder = "tuntap"   // config.json, the log and the CX instances
	linkSocket  = "app.sock" // the link (link.go)
	apiSocket   = "api.sock" // the control API (package api)
	cxPrograms  = "cx-files" // the .cx files that come with the app
	cxProgram   = "libcx.so" // cx, next to this program
)

// Ready is the line on the standard output that says that the app can
// connect. All that is printed after it is the log.
const Ready = "ready"

// linkWithin is how long the program waits for the app to connect. The app
// may have ended after it started the program.
const linkWithin = 30 * time.Second

// Run is the program. dir is the private folder of the app. It returns when
// the app closes the link, or when the engine cannot go on.
func Run(dir string, stdout io.Writer) (err error) {
	store, err := state.Open(filepath.Join(dir, stateFolder))
	if err != nil {
		return err
	}
	file, err := store.OpenLog()
	if err != nil {
		return fmt.Errorf("opening the log: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	logger := log.New(io.MultiWriter(stdout, file), "tuntap: ",
		log.Ldate|log.Ltime|log.LUTC|log.Lmsgprefix)
	log.SetOutput(logger.Writer())
	logger.Printf("the program %s starts", version.Version)

	programs := filepath.Join(dir, cxPrograms)
	if err := writePrograms(programs); err != nil {
		return err
	}
	cfg, err := prepare(store)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	var (
		dev      = &adapter{made: settingsOf(cfg), fd: none}
		networks = &Networks{}
		locks    = &Lock{}
		names    = newApps()
	)
	eng, err := engine.New(engine.Options{
		Store: store, Open: dev.open, Network: dev, Lock: locks, Logger: logger,
		Stack: func(_ uint64, o forward.Options) (engine.Stack, error) {
			networks.Fill(&o)
			networks.Sockets(&o)
			o.ListenEcho = listenEcho
			names.watch(&o)
			return engine.NewStack(o), nil
		},
		CX: engine.CXOptions{Program: filepath.Join(filepath.Dir(exe), cxProgram),
			Programs: programs, System: svc.CXProcesses{}},
	})
	if err != nil {
		return err
	}

	local, err := listen(filepath.Join(dir, apiSocket))
	if err != nil {
		return err
	}
	conn, err := waitForApp(filepath.Join(dir, linkSocket), stdout)
	if err != nil {
		return errors.Join(err, local.Close())
	}
	p := &program{eng: eng, dev: dev, networks: networks, locks: locks, log: logger,
		link: &link{conn: conn}}
	client := api.NewClient(func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", filepath.Join(dir, apiSocket))
	})
	defer client.Close()
	p.page = &page{client: client, cx: eng, apps: names, decided: p.sayDecides}
	return p.run(local)
}

// prepare writes the first config.json when there is none, and says in it
// that the adapter is down and the kill switch off. On Android the app says
// what they are (link.go): the adapter is the app's, and the kill switch is
// a setting of Android, which may have changed since.
func prepare(store *state.Store) (state.Config, error) {
	_, err := os.Stat(filepath.Join(store.Dir(), state.ConfigFile))
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := store.Save(firstConfig()); err != nil {
			return state.Config{}, err
		}
	case err != nil:
		return state.Config{}, err
	}
	if err := errors.Join(store.SetUp(false), store.SetKillSwitch(false)); err != nil {
		return state.Config{}, err
	}
	return store.Load()
}

// waitForApp gives the link to the app, and takes its socket away: there is
// one app.
func waitForApp(path string, stdout io.Writer) (*net.UnixConn, error) {
	ln, err := listen(path)
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	if err := ln.SetDeadline(time.Now().Add(linkWithin)); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintln(stdout, Ready); err != nil {
		return nil, err
	}
	conn, err := ln.Accept()
	if err != nil {
		return nil, fmt.Errorf("waiting for the app: %w", err)
	}
	return conn.(*net.UnixConn), nil
}

// program is the engine with the link to the app.
type program struct {
	eng      *engine.Engine
	dev      *adapter
	networks *Networks
	locks    *Lock
	log      *log.Logger
	link     *link
	page     *page
}

// run serves the API and does what the app says until one of them ends.
func (p *program) run(local net.Listener) error {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	serving := &firstAccept{Listener: local, asked: make(chan struct{})}
	ended := make(chan error, 1)
	go func() {
		ended <- p.eng.Run(ctx, serving)
		cancel()
		_ = p.link.close() // ends listen, below
	}()
	select {
	case <-serving.asked:
	case <-ctx.Done():
		return <-ended
	}

	// The network is told at once, also while the adapter comes up; the
	// rest is done one after the other.
	orders := make(chan fromApp, 16)
	var working sync.WaitGroup
	working.Add(1)
	go func() {
		defer working.Done()
		for m := range orders {
			if m.Blocks != nil {
				p.follow(ctx, *m.Blocks)
			}
			if m.On != nil {
				p.turn(ctx, m)
			}
		}
	}()
	working.Add(1)
	go func() {
		defer working.Done()
		for {
			select {
			case w := <-p.page.apps.questions:
				p.say(ctx, toApp{Who: &w})
			case <-ctx.Done():
				return
			}
		}
	}()
	err := p.link.write(toApp{Settings: &p.dev.made})
	for err == nil {
		var m fromApp
		if m, err = p.link.read(); err != nil {
			break
		}
		if m.Network != nil {
			p.networks.Set(*m.Network)
		}
		if m.App != nil {
			p.page.apps.answered(*m.App)
		}
		if m.Call != nil {
			working.Add(1)
			go func() {
				defer working.Done()
				p.say(ctx, toApp{Answer: &answer{ID: m.Call.ID, Body: p.page.answer(ctx, *m.Call)}})
			}()
		}
		if m.Blocks != nil || m.On != nil {
			orders <- m
		}
	}
	if errors.Is(err, io.EOF) || ctx.Err() != nil {
		err = nil // the app ended the program, or the engine did
	}
	p.log.Printf("the link to the app ended")
	close(orders)
	cancel()
	working.Wait()
	p.link.drop()
	return errors.Join(err, <-ended, p.dev.set(none), p.link.close())
}

// follow makes the kill switch of the engine what the setting of Android is.
// Were the two apart, with the setting off and the kill switch on, the lock
// would refuse the next "up" (Lock.Enable), and the phone would have no
// internet.
func (p *program) follow(ctx context.Context, blocks bool) {
	p.locks.blocks.Store(blocks)
	if p.eng.Status().KillSwitch == blocks {
		return
	}
	if err := p.eng.SetKillSwitch(ctx, blocks); err != nil {
		p.log.Printf("following the setting of Android: %v", err)
	}
}

// turn turns tuntap on with a new adapter, or off, and says to the app how
// it went.
func (p *program) turn(ctx context.Context, m fromApp) {
	var err error
	if p.up() {
		// Also before "on": the adapter is a new one.
		err = p.eng.Down(ctx)
	}
	err = errors.Join(err, p.dev.set(m.adapter))
	p.locks.held.Store(*m.On)
	if *m.On {
		err = p.eng.Up(ctx)
	}
	up, decides := p.up(), decidedBy(p.eng.CXList())
	done := toApp{Up: &up, Decides: &decides}
	if err != nil {
		done.Error = err.Error()
	}
	p.say(ctx, done)
}

// sayDecides tells the app who decides now, for its notification.
func (p *program) sayDecides() {
	decides := decidedBy(p.eng.CXList())
	p.say(context.Background(), toApp{Decides: &decides})
}

// say tells the app something. That it went away meanwhile is no fault.
func (p *program) say(ctx context.Context, m toApp) {
	err := p.link.write(m)
	if err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		p.log.Printf("telling the app: %v", err)
	}
}

func (p *program) up() bool { return p.eng.Status().State == api.StateUp }

// firstAccept says when the API is served: the engine has read config.json
// then, and takes an "up".
type firstAccept struct {
	net.Listener
	once  sync.Once
	asked chan struct{}
}

func (l *firstAccept) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.asked) })
	return l.Listener.Accept()
}

// ours is a listener on a Unix socket that takes only the processes with
// the account of the app.
type ours struct{ *net.UnixListener }

// listen makes the socket path, in the place of one that a program that
// died left there.
func listen(path string) (ours, error) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return ours{}, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return ours{}, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return ours{}, errors.Join(err, ln.Close())
	}
	return ours{ln}, nil
}

func (l ours) Accept() (net.Conn, error) {
	for {
		conn, err := l.AcceptUnix()
		if err != nil {
			return nil, err
		}
		if uid, err := accountOf(conn); err == nil && uid == os.Getuid() {
			return conn, nil
		}
		_ = conn.Close()
	}
}

// accountOf is the account of the process at the other end.
func accountOf(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var asked error
	if err := raw.Control(func(fd uintptr) {
		cred, asked = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if asked != nil {
		return 0, asked
	}
	return int(cred.Uid), nil
}
