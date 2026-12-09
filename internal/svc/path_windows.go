//go:build windows

package svc

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// The PATH of the machine is a value of the registry, which every process
// gets that starts after it. A change is told to the programs that run
// (Explorer above all, from which a new terminal starts): a terminal that
// runs already keeps the PATH it was started with.

// pathValueName is the name of the PATH in the registry: "Path", as Windows
// writes it. The registry does not care for the case of a name.
const pathValueName = "Path"

var (
	// machineEnvironment opens the key of the registry where Windows keeps
	// the variables of the environment of the machine. A test stands in for
	// it, so that no test writes to the registry of the runner.
	machineEnvironment = func() (pathKey, error) {
		key, err := registry.OpenKey(registry.LOCAL_MACHINE,
			`SYSTEM\CurrentControlSet\Control\Session Manager\Environment`,
			registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			return nil, err
		}
		return registryKey{key}, nil
	}
	// fillVariables is what a variable of the environment in a folder of
	// the PATH comes to, as Windows fills it in at the start of a program.
	fillVariables = func(written string) string {
		if filled, err := registry.ExpandString(written); err == nil {
			return filled
		}
		return written // not one that can be filled in: it stays as it is
	}
	// tellEnvironmentChanged tells the programs that run that the
	// environment of the machine changed. A test stands in for it.
	tellEnvironmentChanged = broadcastEnvironmentChanged
)

// pathKey is what the PATH needs of a key of the registry: read and write.
type pathKey interface {
	// path reads the PATH. One that is not there is "" and 0.
	path() (raw string, kind uint32, err error)
	setPath(raw string, kind uint32) error
	Close() error
}

// registryKey is pathKey for a key of the registry.
type registryKey struct{ key registry.Key }

func (k registryKey) path() (string, uint32, error) {
	raw, kind, err := k.key.GetStringValue(pathValueName)
	switch {
	case errors.Is(err, registry.ErrNotExist):
		return "", 0, nil
	case errors.Is(err, registry.ErrUnexpectedType),
		err == nil && kind != pathKindString && kind != pathKindExpand:
		// A PATH that is not text is not ours to write over. Windows
		// says so itself for a value that is not text.
		return "", 0, fmt.Errorf("it is kept as kind %d, and not as text", kind)
	case err != nil:
		return "", 0, err
	}
	return raw, kind, nil
}

func (k registryKey) setPath(raw string, kind uint32) error {
	if kind == pathKindExpand {
		return k.key.SetExpandStringValue(pathValueName, raw)
	}
	return k.key.SetStringValue(pathValueName, raw)
}

func (k registryKey) Close() error { return k.key.Close() }

// AddProgramFolderToPath puts the program folder in the PATH of the machine,
// at its end, when no folder of it is the same. It says whether it changed
// the PATH. It needs administrator rights.
func AddProgramFolderToPath(folder string) (bool, error) {
	return changePath(func(raw string, kind uint32) (string, uint32, bool) {
		return pathWith(raw, kind, folder, fillVariables)
	})
}

// RemoveProgramFolderFromPath takes the program folder out of the PATH of
// the machine. It says whether it changed the PATH. It needs administrator
// rights.
func RemoveProgramFolderFromPath(folder string) (bool, error) {
	return changePath(func(raw string, kind uint32) (string, uint32, bool) {
		return pathWithout(raw, kind, folder, fillVariables)
	})
}

// changePath reads the PATH, gives it to change, and writes what change
// gives back when it says that it changed. It says whether it did.
//
// change gets the PATH as it is in the registry, with the variables of the
// environment as they are written, and what it gives back is written as it
// gives it, with the kind the PATH had.
func changePath(change func(raw string, kind uint32) (
	newRaw string, newKind uint32, changed bool)) (bool, error) {
	if err := requireAdmin(); err != nil {
		return false, err
	}
	key, err := machineEnvironment()
	if err != nil {
		return false, fmt.Errorf("opening the environment of the machine "+
			"in the registry: %w", err)
	}
	defer func() {
		if cerr := key.Close(); cerr != nil {
			logPrintf("closing the environment of the machine in the "+
				"registry: %v", cerr)
		}
	}()
	raw, kind, err := key.path()
	if err != nil {
		return false, fmt.Errorf("reading the PATH of the machine: %w", err)
	}
	newRaw, newKind, changed := change(raw, kind)
	if !changed {
		return false, nil
	}
	if err := key.setPath(newRaw, newKind); err != nil {
		return false, fmt.Errorf("writing the PATH of the machine: %w", err)
	}
	if err := tellEnvironmentChanged(); err != nil {
		// The PATH is changed; only what runs already was not told of it. A
		// terminal that starts after the next sign-in has it all the same.
		logPrintf("the PATH of the machine is changed, but the programs that "+
			"run could not all be told: %v", err)
	}
	return true, nil
}

// What the call that tells the desktop needs, from winuser.h.
const (
	hwndBroadcast   = ^uintptr(0) // -1: every window of the desktop
	wmSettingChange = 0x001a
	smtoAbortIfHung = 0x0002
	answerWithin    = 2000 // milliseconds for a window to answer
)

// sendSettingChange is SendMessageTimeout of Windows, from System32 and
// nowhere else (NewLazySystemDLL).
var sendSettingChange = windows.NewLazySystemDLL("user32.dll").
	NewProc("SendMessageTimeoutW")

// broadcastEnvironmentChanged is tellEnvironmentChanged on Windows: it tells
// every window of the desktop that the environment of the machine changed,
// as the system's own window does when the environment is changed by hand.
// It waits for no window that does not answer, and it says so when none took
// the message.
func broadcastEnvironmentChanged() error {
	what, err := syscall.UTF16PtrFromString("Environment")
	if err != nil {
		return err
	}
	var result uintptr
	ok, _, _ := sendSettingChange.Call(hwndBroadcast, wmSettingChange, 0,
		uintptr(unsafe.Pointer(what)), smtoAbortIfHung, answerWithin,
		uintptr(unsafe.Pointer(&result)))
	if ok == 0 {
		return errors.New("no window took the message")
	}
	return nil
}
