package mobile

import (
	"errors"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// CXCommand is the first argument of the program when it is to become cx
// behind the filter (RunCX). The app starts it with a folder instead, which
// begins with "/".
const CXCommand = "cx"

// errLibraries is that an instance asks for system libraries of cx.
var errLibraries = errors.New(`on Android a CX program gets no system library of cx: take what ` +
	`"enable" names out of the instance`)

// cxSystem starts the CX programs on Android: without a system library of
// cx, whatever config.json or the API says, and through self, this program,
// which puts the filter on (confine_android.go).
type cxSystem struct {
	cxmgr.System
	self string
}

func (s cxSystem) Start(run cxmgr.Run) (cxmgr.Tree, error) {
	if len(run.Enable) > 0 {
		return nil, errLibraries
	}
	run.Args = append([]string{CXCommand, run.Program}, run.Args...)
	run.Program = s.self
	return s.System.Start(run)
}
