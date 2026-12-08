package state

import "github.com/skycoin/tuntap/internal/cxmgr"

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
