//go:build windows

// TEMPORARY, for one run on a runner of Windows (the evidence of R2-02). It
// goes out of the branch with the workflow of the evidence.
//
// It asks the firewall, for a rule that is never added to it, which forms of
// the Interfaces property it takes and when: a string or an array of strings,
// for an adapter that is there and for one that is not, and for the adapter
// of the tunnel right after it was made and a moment later.

package svc

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/skycoin/tuntap/internal/device"
	"github.com/skycoin/tuntap/internal/state"
)

var (
	diagSafeArrayCreateVector = oleaut32.NewProc("SafeArrayCreateVector")
	diagSafeArrayPutElement   = oleaut32.NewProc("SafeArrayPutElement")
	diagSafeArrayDestroy      = oleaut32.NewProc("SafeArrayDestroy")
)

func TestDiagInterfaces(t *testing.T) {
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" || !state.IsAdmin() {
		t.Skip("it runs only by hand, with administrator rights")
	}
	const there = "Loopback Pseudo-Interface 1" // an adapter that is always there
	const notThere = "diag-no-such-adapter"

	try := func(what, form, name string) {
		err := withCOM(func() error {
			rule, err := createObject(&classRule, &ifaceRule)
			if err != nil {
				return err
			}
			defer rule.release()
			if err := rule.set(ruleSetName, "tuntap diag, not added"); err != nil {
				return fmt.Errorf("the name: %w", err)
			}
			if err := rule.call(ruleSetEnabled, variantOn); err != nil {
				return fmt.Errorf("on: %w", err)
			}
			if err := rule.call(ruleSetProtocol, anyProtocol); err != nil {
				return fmt.Errorf("the protocol: %w", err)
			}
			switch form {
			case "string":
				err = rule.setInterfaces(name)
			case "array":
				err = rule.diagSetInterfacesArray([]string{name})
			default:
				t.Fatalf("no form %q", form)
			}
			if err != nil {
				return fmt.Errorf("REFUSED: %w", err)
			}
			got, err := rule.interfaceNames()
			if err != nil {
				return fmt.Errorf("TAKEN, and reading it back: %w", err)
			}
			return fmt.Errorf("TAKEN; it reads back %q", got)
		})
		t.Logf("RESULT DIAG: %-58s %v", what+", "+form, err)
	}

	names := diagAdapterNames(t)
	t.Logf("RESULT DIAG: the adapters that are there: %q", names)
	try("an adapter that is there", "string", there)
	try("an adapter that is there", "array", there)
	try("an adapter that is not there", "string", notThere)
	try("an adapter that is not there", "array", notThere)
	try("every adapter (*)", "string", "*")

	dev, err := device.Open("tuntap", 1420)
	if err != nil {
		t.Fatalf("making the adapter of the tunnel: %v", err)
	}
	defer dev.Close()
	for _, wait := range []time.Duration{0, 2 * time.Second, 5 * time.Second} {
		time.Sleep(wait)
		try(fmt.Sprintf("the adapter tuntap, %v after it was made", wait), "string", "tuntap")
		try(fmt.Sprintf("the adapter tuntap, %v after it was made", wait), "array", "tuntap")
		t.Logf("RESULT DIAG: the adapters that are there, %v after it was made: %q", wait,
			diagAdapterNames(t))
	}
}

// diagSetInterfacesArray is setInterfaces with an array of one string.
func (r *comObject) diagSetInterfacesArray(adapters []string) error {
	array, _, _ := syscall.SyscallN(diagSafeArrayCreateVector.Addr(),
		uintptr(vtBSTR), 0, uintptr(len(adapters)))
	if array == 0 {
		return errors.New("COM gave no array")
	}
	defer syscall.SyscallN(diagSafeArrayDestroy.Addr(), array)
	for i, a := range adapters {
		b, err := newBSTR(a)
		if err != nil {
			return err
		}
		index := int32(i)
		hr, _, _ := syscall.SyscallN(diagSafeArrayPutElement.Addr(), array,
			uintptr(unsafe.Pointer(&index)), uintptr(unsafe.Pointer(b)))
		freeBSTR(b)
		if hr != 0 {
			return comError(hr)
		}
	}
	v := variant{kind: vtArray | vtBSTR, value: array}
	return r.call(ruleSetInterfaces, variantArgs(&v)...)
}

// diagAdapterNames is the names of the adapters that are there, as the
// folder of the network connections shows them.
func diagAdapterNames(t *testing.T) []string {
	t.Helper()
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST |
		windows.GAA_FLAG_SKIP_DNS_SERVER
	var (
		addrs *windows.IpAdapterAddresses
		size  uint32
	)
	for {
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, addrs, &size)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			t.Fatalf("asking Windows for its adapters: %v", err)
		}
		buf := make([]byte, size)
		addrs = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	}
	var names []string
	for a := addrs; a != nil; a = a.Next {
		if a.FriendlyName != nil {
			names = append(names, strings.TrimRight(windows.UTF16PtrToString(a.FriendlyName), "\x00"))
		}
	}
	return names
}
