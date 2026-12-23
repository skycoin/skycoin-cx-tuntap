//go:build darwin

package svc

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/netcfg"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tempfile"
)

// The guard of the service on macOS. When a server dies, its adapter goes
// with it, and three things stay in the system: the rules of the network
// lock in pf, the DNS servers in the network settings, and the CX
// processes. launchd starts the service again; but one that does not come
// back would leave the machine cut off although the kill switch is off, and
// asking for names where there is no answer.
//
// So the server starts a second process of this program, "tuntap guard",
// and holds the input of it open. The input ends when the server ends, in
// whatever way. Then the guard takes away what was left, and ends. With the
// kill switch on the rules stay: that is what it is for. They stay as a boot
// loads them, without the adapter that is gone and without the pings.
//
// One guard is in charge at a time: it holds a file locked (guardFile).
// The guard of the next server waits for it, and the next server for its
// guard, so nothing that a new server made is taken away by the guard of
// the one before.
//
// The guard is in a session of its own: launchd ends what is in the process
// group of a service with the service.

// guardFile is the file that the guard in charge holds locked. A test
// points it at a folder of its own.
var guardFile = func() string { return filepath.Join(state.DefaultDir(), "guard.lock") }

const (
	// guardReady is what the guard says when it is in charge.
	guardReady = "ready\n"
	// guardEndWait is how long a server that ends waits for its guard to
	// have done its work.
	guardEndWait = 10 * time.Second
)

var (
	// guardWait is how long a server waits for its guard to be in charge:
	// the guard of the server before may still be at work. It is less than
	// "install" waits for the server.
	guardWait = 15 * time.Second
	// guardAgain is how long a server waits before it starts another guard
	// in the place of one that ended.
	guardAgain = 5 * time.Second
	// guardCommand is the guard as it is started.
	guardCommand = func() (*exec.Cmd, error) {
		exe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		return exec.Command(exe, GuardCommand), nil
	}
	// afterServer is what the guard does when the server is gone.
	afterServer = cleanAfterServer
	// restLock, takeDNSAway and endCXLeft are parts of it, and of uninstall.
	restLock    = func() error { return lock.Locker{}.Rest() }
	takeDNSAway = func() error { return netcfg.Configurer{}.Gone(nil) }
	endCXLeft   = endLeftCX
)

func runGuard(in io.Reader, out io.Writer) error {
	// Who ends the service by a signal to every tuntap, and a console that
	// is closed, do not end the guard: it is needed then.
	signal.Ignore(syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGPIPE)
	ctx, gone := context.WithCancel(context.Background())
	go func() {
		// Ends with the input, which ends with the server; and the guard
		// ends with it.
		_, _ = io.Copy(io.Discard, in)
		gone()
	}()
	release, err := takeCharge(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil // the server is gone, and the guard was never in charge
		}
		return err
	}
	defer release()
	if _, err := io.WriteString(out, guardReady); err != nil && ctx.Err() == nil {
		return fmt.Errorf("telling the server that its guard is in charge: %w", err)
	}
	<-ctx.Done()
	return afterServer()
}

// takeCharge locks the file of the guard, and waits for that until ctx ends.
// The lock goes with the process too.
func takeCharge(ctx context.Context) (release func(), err error) {
	file, err := os.OpenFile(guardFile(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening the file of the guard: %w", err)
	}
	for {
		err := unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			return func() { _ = file.Close() }, nil // read by nobody: nothing can be lost
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return nil, errors.Join(fmt.Errorf("locking the file of the guard: %w", err), file.Close())
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(ctx.Err(), file.Close())
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// cleanAfterServer takes away what a server that is gone left. Each part
// goes although another cannot.
func cleanAfterServer() error {
	var errs []error
	if !lockStays() {
		if _, err := disableLock(); err != nil {
			errs = append(errs, fmt.Errorf("taking the network lock off: %w", err))
		}
	} else if err := restLock(); err != nil {
		errs = append(errs, fmt.Errorf("leaving the network lock with the rules that need no server: %w", err))
	}
	return errors.Join(append(errs, takeDNSAway(), endCXLeft())...)
}

// lockStays says whether the rules of the lock are to stay without a
// server: the kill switch is on in config.json, or the rules that are on
// are its rules. When neither can be read they stay, for nobody can say
// that they were to go.
func lockStays() bool {
	what, lockErr := readLock()
	if lockErr == nil && what.Stays {
		return true
	}
	store, err := openState(state.DefaultDir())
	if err == nil {
		var cfg state.Config
		if cfg, err = store.Load(); err == nil {
			return cfg.KillSwitch
		}
	}
	return lockErr != nil
}

// readLock is what pf has of the lock. A test stands in for it.
var readLock = func() (lock.State, error) { return lock.Locker{}.State() }

// guardProcess is a guard that was started.
type guardProcess struct {
	in    io.Closer     // its input: closed, the guard does its work
	ended chan struct{} // closed when it ended
}

// startGuard starts a guard, and returns when it is in charge. It gives up
// when ctx ends, or when that takes longer than guardWait.
func startGuard(ctx context.Context) (*guardProcess, error) {
	cmd, err := guardCommand()
	if err != nil {
		return nil, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	cmd.Stderr = os.Stderr // what goes wrong is with what the service prints
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errors.Join(err, in.Close())
	}
	if err := cmd.Start(); err != nil {
		return nil, err // Start closed both pipes
	}
	g := &guardProcess{in: in, ended: make(chan struct{})}
	said := make(chan string, 1)
	go func() {
		// Ends when the guard ended: it is started to outlive the server,
		// and ends soon after its input did.
		line, _ := bufio.NewReader(out).ReadString('\n')
		said <- line
		if err := cmd.Wait(); err != nil {
			log.Printf("the guard of the service: %v", err)
		}
		close(g.ended)
	}()
	timer := time.NewTimer(guardWait)
	defer timer.Stop()
	select {
	case line := <-said:
		if line == guardReady {
			return g, nil
		}
		err = errors.New("it ended before it was in charge")
	case <-timer.C:
		err = fmt.Errorf("it is not in charge after %v", guardWait)
	case <-ctx.Done():
		err = ctx.Err()
	}
	// Its input ends, and so does it: it does nothing when it was not in
	// charge.
	return nil, errors.Join(err, in.Close())
}

// keepGuard starts the guard of this server, and another one when it ends
// before the server does. inCharge says whether one is there now. end is
// called when the server ended: it lets the guard do its work, and waits for
// it (rule C3). starting ends when the server is asked to stop: then the
// first guard is not waited for.
func keepGuard(starting context.Context) (end func(), inCharge bool) {
	ctx, cancel := context.WithCancel(context.Background())
	g, err := startGuard(starting)
	if err != nil {
		log.Printf("the guard of the service could not be started, and another is tried: %v. Without "+
			"one, the rules of the network lock stay when the service is killed", err)
	}
	inCharge = err == nil
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			if g == nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(guardAgain):
				}
				if g, err = startGuard(ctx); err != nil {
					if ctx.Err() == nil {
						log.Printf("the guard of the service could not be started: %v", err)
					}
					g = nil
				}
				continue
			}
			select {
			case <-g.ended:
				log.Printf("the guard of the service ended, and another is started")
				g = nil
			case <-ctx.Done():
				_ = g.in.Close() // the end of the input is all it says
				select {
				case <-g.ended:
				case <-time.After(guardEndWait):
					log.Printf("the guard of the service is still at work, and is left to it")
				}
				return
			}
		}
	})
	return func() { cancel(); wg.Wait() }, inCharge
}

// guarded is run with the guard beside it, in the group of the service,
// after what a server that was killed left is gone. A server that is not
// root, or not alone, fails in run, which says why: nothing is done for it.
func guarded(run RunFunc) RunFunc {
	return func(ctx context.Context, ready func()) error {
		if euid() != 0 || serverAnswers() {
			return run(ctx, ready)
		}
		// The state folder is where the guard has its file.
		if _, err := openState(state.DefaultDir()); err != nil {
			return run(ctx, ready)
		}
		end, inCharge := keepGuard(ctx)
		defer end()
		if inCharge {
			// No other server runs, so nobody uses these any more.
			if err := errors.Join(cleanFiles(), endCXLeft()); err != nil {
				log.Printf("what a service before this one left: %v", err)
			}
		}
		if err := joinOwnGroup(); err != nil {
			log.Printf("the service is not in a group of its own, so the network lock lets every "+
				"program of root through: %v", err)
		}
		return run(ctx, ready)
	}
}

// cleanFiles takes away the files of a moment that a process which was
// killed left (package tempfile).
var cleanFiles = func() error {
	return errors.Join(lock.Locker{}.Clean(),
		tempfile.Clean(launchDaemonsFolder, "."+Label+".plist-", ""),
		tempfile.Clean(pathsFolder, "."+pathsFile+"-", ""))
}

// waitForGuard waits until no guard is in charge, for uninstall: the guard
// of the service that was just ended may still be at work. The file of the
// guard goes with done.
func waitForGuard() (done func() error, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), guardEndWait)
	defer cancel()
	release, err := takeCharge(ctx)
	if errors.Is(err, fs.ErrNotExist) {
		return func() error { return nil }, nil // no state folder: no guard
	}
	if err != nil {
		return func() error { return nil }, fmt.Errorf("waiting for the guard of the service: %w", err)
	}
	return func() error {
		defer release()
		if err := os.Remove(guardFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}, nil
}
