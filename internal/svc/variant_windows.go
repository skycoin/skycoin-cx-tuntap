//go:build windows

package svc

import (
	"fmt"
	"syscall"
	"unsafe"
)

// A VARIANT is how COM passes a value that can be of more than one kind
// (oaidl.h of the Windows SDK): 2 bytes that say the kind, 6 bytes that are
// nothing, and then the value. tuntap needs it for one property of a rule of
// the firewall, which takes one and gives one: the interfaces of the rule
// (firewall_windows.go).

// The kinds that tuntap meets, from wtypes.h.
const (
	vtBSTR  = 8      // VT_BSTR: a string as COM passes it (bstr)
	vtArray = 0x2000 // VT_ARRAY: with another kind, an array of it
)

// variantSize is the size of a VARIANT: 8 bytes, and then twice a pointer.
const variantSize = 8 + 2*unsafe.Sizeof(uintptr(0))

// variant is a VARIANT. Only the value that tuntap uses is named: the
// space of the value is 16 bytes on a system of 64 bits, and a string or
// an array is a pointer in it.
type variant struct {
	kind  uint16
	_     [3]uint16
	value uintptr
	rest  uintptr // the rest of the space of the value: nothing for a pointer
}

// A VARIANT is as large as variantSize says, or the calls of the firewall
// that give one are wrong.
var _ [unsafe.Sizeof(variant{}) - variantSize]byte

// strings is what the value holds when it is a string, or an array of
// strings. Anything else is an error that says the kind.
func (v *variant) strings() ([]string, error) {
	switch v.kind {
	case vtBSTR:
		return []string{bstrToString(bstr(pointerOf(v.value)))}, nil
	case vtArray | vtBSTR:
		return stringsOfArray(pointerOf(v.value))
	}
	return nil, fmt.Errorf("a value of the kind %#04x, where a string or an "+
		"array of strings was expected", v.kind)
}

// stringsOfArray is the strings in an array of strings (a SAFEARRAY) that
// COM made. Each element is a copy that COM lets go of when it is read.
func stringsOfArray(array unsafe.Pointer) ([]string, error) {
	var lo, hi int32
	if err := callProc(safeArrayGetLBound, uintptr(array), 1,
		uintptr(unsafe.Pointer(&lo))); err != nil {
		return nil, fmt.Errorf("asking an array where it begins: %w", err)
	}
	if err := callProc(safeArrayGetUBound, uintptr(array), 1,
		uintptr(unsafe.Pointer(&hi))); err != nil {
		return nil, fmt.Errorf("asking an array where it ends: %w", err)
	}
	out := make([]string, 0, max(hi-lo+1, 0))
	for i := lo; i <= hi; i++ {
		var b bstr
		if err := callProc(safeArrayGetElement, uintptr(array),
			uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&b))); err != nil {
			return out, fmt.Errorf("reading an element of an array: %w", err)
		}
		out = append(out, bstrToString(b))
		freeBSTR(b)
	}
	return out, nil
}

// free lets what the value holds go, and makes the variant empty. It is
// VariantClear, for a variant that COM filled.
func (v *variant) free() {
	syscall.SyscallN(variantClear.Addr(), uintptr(unsafe.Pointer(v)))
}
