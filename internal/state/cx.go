package state

import "github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"

// The limits of the CX instances (docs/design/M4-cx-manager.md,
// sections 3 and 7), owned by cxmgr so cxmgr does not depend on state
// (rule C2).
const (
	MaxCXInstances = cxmgr.MaxInstances
	MaxCXName      = cxmgr.MaxName
	MaxCXFile      = cxmgr.MaxFile
	MaxCXArgs      = cxmgr.MaxArgs
	MaxCXArg       = cxmgr.MaxArg
	MaxCXArgsTotal = cxmgr.MaxArgsTotal
	MaxCXLibraries = cxmgr.MaxLibraries

	DefaultCXMemory = cxmgr.DefaultMemory
	MinCXMemory     = cxmgr.MinMemory
	MaxCXMemory     = cxmgr.MaxMemory

	RunName = cxmgr.RunName
)

// CX is what config.json keeps for the CX manager (playbook, M4;
// docs/design/M4-cx-manager.md).
type CX struct {
	// Instances are the CX program instances, in the order in which they
	// are written: those with autostart start in that order.
	Instances []CXInstance `json:"instances"`
	// AskMs is how long the answer of the instance that decides may
	// wait, in milliseconds: "cx.ask_ms" (M-Fixing, part 3, section
	// 4.5). It is 2000 when it is not given, and from 100 to 10000 when
	// it is.
	AskMs int `json:"ask_ms,omitempty"`
}

// AskMsRange is what "cx.ask_ms" may be, next to the value of a new
// installation.
const (
	AskMsDefault = 2000
	AskMsLeast   = 100
	AskMsMost    = 10000
)

// filledCX is the "cx" of the file as it is written: what may be left out
// has its value.
func (c CX) filled() CX {
	if c.AskMs == 0 {
		c.AskMs = AskMsDefault
	}
	return c
}

// validate says what cannot be used in c. The value that is not given is
// the one of a new installation, and is not asked of.
func (c CX) validate() error {
	if c.AskMs == 0 {
		return nil
	}
	if c.AskMs < AskMsLeast || c.AskMs > AskMsMost {
		return invalid(`"cx": "ask_ms" is %d, and it is %d when it is not `+
			`given, and from %d to %d when it is`,
			c.AskMs, AskMsDefault, AskMsLeast, AskMsMost)
	}
	return nil
}

// Restart is what the manager does when an instance ended by itself.
type Restart = cxmgr.Restart

const (
	RestartNever     = cxmgr.RestartNever
	RestartOnFailure = cxmgr.RestartOnFailure
	RestartAlways    = cxmgr.RestartAlways
)

// CXInstance is one CX program instance as config.json keeps it and the
// manager runs it.
type CXInstance = cxmgr.Instance

// ValidCXName says whether name can be the name of an instance.
func ValidCXName(name string) bool { return cxmgr.ValidName(name) }
