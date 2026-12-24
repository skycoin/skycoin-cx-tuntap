package engine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/filter"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The CX manager of the engine (playbook, M4; the design is in
// docs/design/M4-cx-manager.md).
//
// It is outside the packet path (rule C2): nothing here touches the
// adapter, and nothing here takes opMu. A start, a stop or a restart waits
// for no "up". cxMu has one change of the instances of config.json at a
// time, so that two changes do not lose what the other saved.

// cxFiles is what the manager keeps in the state folder for an instance.
type cxFiles struct {
	store StateStore
}

func (f cxFiles) Dir() string { return f.store.CXDir() }

func (f cxFiles) OpenLog(name string) (io.WriteCloser, error) {
	return f.store.OpenCXLog(name)
}

func (f cxFiles) TailLog(name string, lines int) ([]string, error) {
	return f.store.TailCXLog(name, lines)
}

func (f cxFiles) RemoveLog(name string) error { return f.store.RemoveCXLog(name) }

// giveCX gives the manager the instances of config.json, and starts those
// with autostart. An instance that cannot be used, or started, is said in
// the log and left: the adapter does not depend on it.
func (e *Engine) giveCX(instances []state.CXInstance) {
	if err := e.cx.SetInstances(instances); err != nil {
		e.log.Printf("cx: the instances of config.json cannot be used, so no "+
			"CX instance is started: %v", err)
		return
	}
	var wanted, started int
	for _, def := range instances {
		if !def.Autostart {
			continue
		}
		wanted++
		// What went wrong is said by the manager, with the reason.
		if _, err := e.cx.Start(def.Name); err == nil {
			started++
		}
	}
	if wanted > 0 {
		e.log.Printf("cx: %d of %d instances with autostart are started", started, wanted)
	}
}

// stopCX stops every CX instance when the server stops, and ends every
// goroutine of the manager (rule C3). The API is closed before, so that no
// request starts one meanwhile.
func (e *Engine) stopCX() error {
	err := e.cx.Close()
	if err != nil {
		err = fmt.Errorf("stopping the CX instances when the server stopped: %w", err)
		e.log.Print(err)
	}
	return err
}

// CXList is what "cx list" says: the instances the server has, by name.
// They are those of config.json when the server started, and what changed
// through the CLI since: an edit by hand is read at the next start. Of
// each instance it says whether it decides now, and which ports its
// program has open (M-Fixing, part 5, section 6).
func (e *Engine) CXList() []api.CXStatus {
	list := cxStatuses(e.cx.List())
	e.portsMu.Lock()
	defer e.portsMu.Unlock()
	for i := range list {
		st := &list[i]
		st.Ports = []string{}
		st.Decides = st.State == string(cxmgr.StateRunning) &&
			slices.Contains(st.Control, cxmgr.ControlDecide)
		if st.State != string(cxmgr.StateRunning) {
			continue // the ports went with the end of the process (OnEnd)
		}
		for k, p := range e.ports {
			if p.instance != st.Name {
				continue
			}
			st.Ports = append(st.Ports, fmt.Sprintf("%s:%d->%d",
				filter.ProtocolName(k.proto), k.port, p.ownPort))
		}
		slices.Sort(st.Ports)
	}
	return list
}

// CXFiles lists the .cx files that an instance can run, from the folder
// of the CX programs (cxmgr.Manager.ProgramFiles).
func (e *Engine) CXFiles() ([]string, error) {
	return e.cx.ProgramFiles()
}

// CXAdd registers an instance and saves it in config.json. It is not
// started: "cx start" does that. The error is api.Invalid for what cannot
// be used, and api.Conflict for a name that an instance has already.
func (e *Engine) CXAdd(_ context.Context, config api.CXConfig) (api.CXStatus, error) {
	e.log.Printf("cx add: asked through the API")
	def := instanceOf(config)
	if err := def.Validate(); err != nil {
		err = api.Invalid("%v", err)
		e.log.Printf("cx add: %v", err)
		return api.CXStatus{}, err
	}

	e.cxMu.Lock()
	defer e.cxMu.Unlock()
	if _, err := e.cx.Status(def.Name); err == nil {
		err := api.Conflict("there is an instance with the name %s already. "+
			"Give this one another name, or take that one away with "+
			"\"cx remove %s\" first", def.Name, def.Name)
		e.log.Printf("cx add: %v", err)
		return api.CXStatus{}, err
	}
	// The file is saved first. When the manager cannot take the instance,
	// the file gets back what it had.
	cfg, err := e.opts.Store.Load()
	if err != nil {
		return api.CXStatus{}, err
	}
	before := cfg.CX.Instances
	cfg.CX.Instances = append(slices.Clone(before), def)
	if err := e.opts.Store.SetCX(cfg.CX.Instances); err != nil {
		e.log.Printf("cx add: %v", err)
		return api.CXStatus{}, err
	}
	if err := e.cx.Add(def); err != nil {
		err = cxError(err)
		if rerr := e.opts.Store.SetCX(before); rerr != nil {
			err = errors.Join(err, fmt.Errorf("and config.json could not get "+
				"its instances back: %w", rerr))
		}
		e.log.Printf("cx add: %v", err)
		return api.CXStatus{}, err
	}
	st, err := e.cx.Status(def.Name)
	if err != nil {
		return api.CXStatus{}, err
	}
	e.log.Printf("cx add: the instance %s is saved in config.json, as %s",
		def.Name, def.File)
	return cxStatus(st), nil
}

// CXRun starts a program once, as an instance that is not saved in
// config.json. It is named after its file, without ".cx". The error is
// api.Invalid for what cannot be used, api.Conflict for a name that a
// saved instance has, or that of a run which still runs.
func (e *Engine) CXRun(_ context.Context, run api.CXRun) (api.CXStatus, error) {
	e.log.Printf("cx run: asked through the API")
	def, err := runInstance(run)
	if err != nil {
		e.log.Printf("cx run: %v", err)
		return api.CXStatus{}, err
	}

	e.cxMu.Lock()
	defer e.cxMu.Unlock()
	st, err := e.cx.Run(def)
	if err != nil {
		err = cxError(err)
		e.log.Printf("cx run: %v", err)
		return api.CXStatus{}, err
	}
	e.log.Printf("cx run: the run %s is started, as %s", def.Name, def.File)
	return cxStatus(st), nil
}

// CXStart starts the process of the instance. The error is api.NotFound
// when the server has no such instance, and api.Conflict when it runs
// already. Why a process could not be started is the rest: a fault that
// the administrator gets to read.
func (e *Engine) CXStart(name string) (api.CXStatus, error) {
	e.log.Printf("cx start %q: asked through the API", name)
	st, err := e.cx.Start(name)
	if err != nil {
		err = cxError(err)
		e.log.Printf("cx start %q: %v", name, err)
		return api.CXStatus{}, err
	}
	return cxStatus(st), nil
}

// CXStop asks the process of the instance to end, and waits for it up to
// the time of the manager. The error is api.NotFound when the server has
// no such instance.
func (e *Engine) CXStop(name string) (api.CXStatus, error) {
	e.log.Printf("cx stop %q: asked through the API", name)
	st, err := e.cx.Stop(name)
	if err != nil {
		err = cxError(err)
		e.log.Printf("cx stop %q: %v", name, err)
		return api.CXStatus{}, err
	}
	return cxStatus(st), nil
}

// CXRestart stops the instance and starts it again, as CXStop and CXStart.
func (e *Engine) CXRestart(name string) (api.CXStatus, error) {
	e.log.Printf("cx restart %q: asked through the API", name)
	st, err := e.cx.Restart(name)
	if err != nil {
		err = cxError(err)
		e.log.Printf("cx restart %q: %v", name, err)
		return api.CXStatus{}, err
	}
	return cxStatus(st), nil
}

// CXLogs is the last lines of what the instance printed, the last line
// last. An instance that never ran has no log, and the answer is empty.
// The error is api.NotFound when the server has no such instance.
func (e *Engine) CXLogs(name string, lines int) ([]string, error) {
	log, err := e.cx.Logs(name, lines)
	if err != nil {
		err = cxError(err)
		e.log.Printf("cx logs %q: %v", name, err)
		return nil, err
	}
	return log, nil
}

// CXRemove takes the instance out of config.json and away from the
// server. Its log and its folder stay where they are. The error is
// api.NotFound when the server has no such instance, and api.Conflict
// while it runs: stop it first.
func (e *Engine) CXRemove(name string) error {
	e.log.Printf("cx remove %q: asked through the API", name)

	e.cxMu.Lock()
	defer e.cxMu.Unlock()
	st, err := e.cx.Status(name)
	if err != nil {
		err = cxError(err)
		e.log.Printf("cx remove %q: %v", name, err)
		return err
	}
	if st.State == cxmgr.StateRunning || st.State == cxmgr.StateStopping {
		err := api.Conflict("the instance %q runs. Stop it first, with \"cx stop %q\"",
			name, name)
		e.log.Printf("cx remove %q: %v", name, err)
		return err
	}
	// A run is not in config.json: only the server forgets it.
	if st.Run {
		if err := e.cx.Remove(name); err != nil {
			return cxError(err)
		}
		e.log.Printf("cx remove: the run %q is taken away", name)
		return nil
	}

	// The file is saved first. When the manager cannot take the instance
	// away, because it was started meanwhile, the file gets it back.
	cfg, err := e.opts.Store.Load()
	if err != nil {
		return err
	}
	before := cfg.CX.Instances
	cfg.CX.Instances = slices.DeleteFunc(slices.Clone(before),
		func(i state.CXInstance) bool { return i.Name == name })
	if err := e.opts.Store.SetCX(cfg.CX.Instances); err != nil {
		e.log.Printf("cx remove %q: %v", name, err)
		return err
	}
	if err := e.cx.Remove(name); err != nil {
		err = cxError(err)
		if rerr := e.opts.Store.SetCX(before); rerr != nil {
			err = errors.Join(err, fmt.Errorf("and config.json could not get "+
				"the instance back: %w", rerr))
		}
		e.log.Printf("cx remove %q: %v", name, err)
		return err
	}
	e.log.Printf("cx remove: the instance %q is taken out of config.json", name)
	return nil
}

// CXReplace gives an instance that does not run another definition, in
// config.json and in the server: other arguments, or another autostart. The
// app of Android asks for it (package mobile): there a program that was
// started stays started, and the API has no request for it.
func (e *Engine) CXReplace(config api.CXConfig) error {
	def := instanceOf(config)
	e.cxMu.Lock()
	defer e.cxMu.Unlock()
	cfg, err := e.opts.Store.Load()
	if err != nil {
		return err
	}
	before := cfg.CX.Instances
	at := slices.IndexFunc(before, func(i state.CXInstance) bool { return i.Name == def.Name })
	if at < 0 {
		return api.NotFound("config.json has no instance with the name %q", def.Name)
	}
	// The file is saved first. When the manager cannot take the instance,
	// the file gets back what it had.
	after := slices.Clone(before)
	after[at] = def
	if err := e.opts.Store.SetCX(after); err != nil {
		return cxError(err)
	}
	if err := e.cx.Replace(def); err != nil {
		err = cxError(err)
		if rerr := e.opts.Store.SetCX(before); rerr != nil {
			err = errors.Join(err, fmt.Errorf("and config.json could not get "+
				"its instances back: %w", rerr))
		}
		return err
	}
	return nil
}

// cxError makes the error of the manager one of the API: what the request
// got wrong is Invalid, Conflict or NotFound. The rest is a fault of the
// server, and stays as it is.
func cxError(err error) error {
	switch {
	case errors.Is(err, state.ErrInvalid) || errors.Is(err, cxmgr.ErrInvalid):
		return api.Invalid("%v", err)
	case errors.Is(err, cxmgr.ErrNotFound):
		return api.NotFound("%v", err)
	case errors.Is(err, cxmgr.ErrThere):
		return api.Conflict("%v", err)
	case errors.Is(err, cxmgr.ErrRunning):
		return api.Conflict("%v", err)
	case errors.Is(err, cxmgr.ErrTooMany):
		return api.Conflict("%v", err)
	}
	return err
}

// instanceOf is an instance as the API gives it, in the form in which
// config.json keeps it: what the request leaves out gets its value.
func instanceOf(config api.CXConfig) state.CXInstance {
	return state.CXInstance{
		Name:      config.Name,
		File:      config.File,
		Args:      config.Args,
		Autostart: config.Autostart,
		Restart:   state.Restart(config.Restart),
		Memory:    config.Memory,
		Enable:    config.Enable,
		Events:    config.Events,
		Control:   config.Control,
	}.Filled()
}

// runInstance is the instance of "cx run": the program as an instance
// that is not saved, named after its file without ".cx"
// (docs/design/M4-cx-manager.md, section 3).
func runInstance(run api.CXRun) (state.CXInstance, error) {
	file := path.Base(run.File)
	name := strings.TrimSuffix(file, ".cx")
	if name != strings.ToLower(name) {
		return state.CXInstance{}, api.Invalid("the name of a run is the name "+
			"of its file without \".cx\", and %q has letters that are not in "+
			"lower case. Start it under a name of its own with \"cx add\"", file)
	}
	def := state.CXInstance{
		Name:    name,
		File:    run.File,
		Args:    run.Args,
		Restart: state.RestartNever,
		Memory:  run.Memory,
		Enable:  run.Enable,
		Events:  run.Events,
		Control: run.Control,
	}.Filled()
	if err := def.Validate(); err != nil {
		return state.CXInstance{}, api.Invalid("%v", err)
	}
	return def, nil
}

// cxStatuses is what the manager says of each instance, as the API sends
// it: a list, also when there is none.
func cxStatuses(list []cxmgr.Status) []api.CXStatus {
	out := make([]api.CXStatus, 0, len(list))
	for _, st := range list {
		out = append(out, cxStatus(st))
	}
	return out
}

// cxStatus is what the manager says of an instance, as the API sends it.
func cxStatus(st cxmgr.Status) api.CXStatus {
	out := api.CXStatus{
		Name:      st.Instance.Name,
		File:      st.Instance.File,
		Args:      st.Instance.Args,
		Autostart: st.Instance.Autostart,
		Restart:   string(st.Instance.Restart),
		Memory:    st.Instance.Memory,
		Enable:    st.Instance.Enable,
		Events:    st.Instance.Events,
		Control:   st.Instance.Control,
		Run:       st.Run,
		State:     string(st.State),
		PID:       st.PID,
		Warning:   st.Warning,
		Restarts:  st.Restarts,
	}
	if st.State == cxmgr.StateExited {
		out.Exit = &api.CXExit{Code: st.Exit.Code, Signal: st.Exit.Signal}
	}
	if st.Error != nil {
		out.Error = st.Error.Error()
	}
	if !st.StartedAt.IsZero() {
		out.StartedAt = st.StartedAt.UTC().Format(time.RFC3339)
	}
	if !st.EndedAt.IsZero() {
		out.EndedAt = st.EndedAt.UTC().Format(time.RFC3339)
	}
	if !st.RestartAt.IsZero() {
		out.RestartAt = st.RestartAt.UTC().Format(time.RFC3339)
	}
	return out
}
