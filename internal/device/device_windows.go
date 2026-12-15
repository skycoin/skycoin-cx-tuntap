//go:build windows

package device

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"

	"github.com/skycoin/skycoin-cx-tuntap/internal/tun"
)

// requestedGUID is the one GUID of the adapter (playbook, M1). Windows
// makes a new network profile for every GUID. With a fixed one, the
// adapter "tuntap" is the same adapter after every start, and Windows
// keeps its profile. The value was made once with uuidgen.
const requestedGUID = "{2e8035a9-6dfd-46c0-9064-d3a656c9f7dd}"

// tunnelType is the type that Windows shows for the adapter.
const tunnelType = "Tuntap"

// adapterGUID is the GUID of the adapter, the way wintun.dll takes it.
func adapterGUID() windows.GUID {
	guid, err := windows.GUIDFromString(requestedGUID)
	if err != nil {
		// The string is a constant, and a test reads it.
		panic("device: the GUID of the adapter is not valid: " + err.Error())
	}
	return guid
}

// prepareWintun says which adapter internal/tun makes: the tunnel type
// that Windows shows, and the one GUID.
func prepareWintun() {
	// CreateTUN reads both when the adapter is made.
	guid := adapterGUID()
	tun.WintunTunnelType = tunnelType
	tun.WintunStaticRequestedGUID = &guid
}

func open(name string, mtu int) (tun.Device, error) {
	prepareWintun()

	dev, err := tun.CreateTUN(name, mtu)
	if err != nil {
		// The Go binding loads wintun.dll only from the folder of
		// the program and from System32. Trying again does not
		// help then.
		if errors.Is(err, windows.ERROR_MOD_NOT_FOUND) {
			return nil, fmt.Errorf(
				"wintun.dll was not found next to tuntap.exe, "+
					"and not in System32: %w", err)
		}
		return nil, fmt.Errorf("creating the adapter %q: %w", name, err)
	}
	return dev, nil
}

func remove(name string) error {
	adapter, err := wintun.OpenAdapter(name)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) ||
			errors.Is(err, windows.ERROR_NOT_FOUND) {
			return nil // there is no adapter left
		}
		return fmt.Errorf("finding the adapter %q: %w", name, err)
	}
	// This handle only releases its resources. Wintun takes an adapter
	// away only through a handle that WintunCreateAdapter gave (wintun.h,
	// WintunCloseAdapter).
	if err := adapter.Close(); err != nil {
		return fmt.Errorf("closing the handle of the adapter %q: %w", name, err)
	}
	// WintunCreateAdapter gives the adapter that has the name already,
	// and no second one (wintun.h). Closing that handle takes the
	// adapter away. When another program still has it open, it stays
	// until that program closes it.
	guid := adapterGUID()
	adapter, err = wintun.CreateAdapter(name, tunnelType, &guid)
	if err != nil {
		return fmt.Errorf("opening the adapter %q to take it away: %w", name,
			err)
	}
	if err := adapter.Close(); err != nil {
		return fmt.Errorf("removing the adapter %q: %w", name, err)
	}
	return nil
}

func permanent(err error) bool {
	return errors.Is(err, windows.ERROR_MOD_NOT_FOUND)
}
