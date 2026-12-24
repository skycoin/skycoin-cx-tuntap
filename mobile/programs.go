package mobile

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"

	"github.com/skycoin/skycoin-cx-tuntap/examples"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// programsFolder is where the programs are in the folder of the CX programs,
// as on the desktop: "examples/decide.cx".
const programsFolder = "examples"

// forwardName is the instance that is given an address.
const forwardName = "forward"

// cxExamples are the CX programs that the app brings, of those in
// examples/cx. The others do not work on Android: process.cx and port.cx
// need tuntap to see whose a port of the phone is, which Android does not
// say, and the two of echo connect past tuntap, for the app is left out of
// the capture. control.cx is for a command line.
var cxExamples = []string{"decide.cx", "events.cx", "forward.cx", "hello.cx"}

// writePrograms puts the programs of the app into the folder dir, and takes
// out what was there: only the programs that come with the app run, as they
// came. cx reads a program from a file, so they cannot stay in this one.
func writePrograms(dir string) error {
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("taking the old CX programs away: %w", err)
	}
	to := filepath.Join(dir, programsFolder)
	if err := os.MkdirAll(to, 0o700); err != nil {
		return fmt.Errorf("making the folder of the CX programs: %w", err)
	}
	var errs []error
	for _, name := range cxExamples {
		data, err := fs.ReadFile(examples.CX, path.Join("cx", name))
		if err == nil {
			err = os.WriteFile(filepath.Join(to, name), data, 0o400)
		}
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("writing the CX programs: %w", err)
	}
	return nil
}

// firstInstances are the CX instances of a new installation. decide.cx
// decides from the first start: with empty lists and no program that
// decides, everything is dropped, and tuntap would take the internet away.
// It is started again however it ended, for the phone has no internet
// without it. forward.cx takes its place when the user gives it an address,
// and one of them decides at a time (page.start).
func firstInstances() []state.CXInstance {
	list := []state.CXInstance{
		{Name: "decide", File: "decide.cx", Autostart: true, Restart: state.RestartAlways,
			Control: []string{cxmgr.ControlDecide}},
		{Name: forwardName, File: "forward.cx", Restart: state.RestartAlways,
			Control: []string{cxmgr.ControlDecide, cxmgr.ControlForward}},
		{Name: "events", File: "events.cx", Events: []string{"tunnel", "conns"}},
		{Name: "hello", File: "hello.cx"},
	}
	for i := range list {
		list[i].File = path.Join(programsFolder, list[i].File)
		list[i] = list[i].Filled()
	}
	return list
}
