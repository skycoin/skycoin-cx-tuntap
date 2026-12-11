//go:build windows

package svc

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// A VARIANT is how COM passes a value that can be of more than one kind
// (oaidl.h of the Windows SDK): 2 bytes that say the kind, 6 bytes that are
// nothing, and then the value. tuntap needs it for one property of a rule of
// the firewall: the interfaces of the rule (firewall_windows.go), which
// takes one and gives one. It goes by pointer everywhere here but to the
// table of the interface, where it goes by value (variantargs_*.go).

// The kinds that tuntap meets, from wtypes.h.
const (
	// vtEmpty is VT_EMPTY: nothing. A rule that is for every adapter gives
	// its interfaces so (seen on Windows 10, 2026-12-12): it names none.
	vtEmpty   = 0
	vtBSTR    = 8      // VT_BSTR: a string as COM passes it (bstr)
	vtVariant = 12     // VT_VARIANT: a variant in a variant
	vtArray   = 0x2000 // VT_ARRAY: with another kind, an array of it
)

// variantSize is the size of a VARIANT: 8 bytes, and then twice a pointer.
const variantSize = 8 + 2*unsafe.Sizeof(uintptr(0))

// variant is a VARIANT. Only the value that tuntap uses is named: a string,
// or an array, is a pointer in the space of the value.
type variant struct {
	kind uint16
	_    [3]uint16
	// value is the value when it is a pointer: a BSTR, or a SAFEARRAY.
	value, rest uintptr
}

// A VARIANT is as large as variantSize says, or the calls of the firewall
// that give one are wrong.
var _ [unsafe.Sizeof(variant{}) - variantSize]byte

// arrayOfStrings is a variant that holds the strings as the firewall takes
// the interfaces of a rule: an array of a variant that holds one string
// each. Nothing else is taken: one string, and an array of strings, are
// refused with "The parameter is incorrect" (docs/reviews/R3.md, R2-02).
// The caller lets it go with free.
func arrayOfStrings(items []string) (*variant, error) {
	array, err := newVariantArray(items)
	if err != nil {
		return nil, err
	}
	return &variant{kind: vtArray | vtVariant, value: array}, nil
}

// newVariantArray is an array of variants that hold one string each (a
// SAFEARRAY of VT_VARIANT) that COM made. It is let go by free of a variant
// that holds it.
func newVariantArray(items []string) (uintptr, error) {
	array, _, _ := syscall.SyscallN(safeArrayCreate.Addr(), vtVariant, 0,
		uintptr(len(items)))
	if array == 0 {
		return 0, errors.New("COM gave no memory for an array")
	}
	keep := false
	defer func() {
		if !keep {
			callProc(safeArrayDestroy, array)
		}
	}()
	for i, item := range items {
		b, err := newBSTR(item)
		if err != nil {
			return 0, err
		}
		// The array gets a copy of the variant, and of the string in it.
		index := int32(i)
		element := variant{kind: vtBSTR, value: uintptr(unsafe.Pointer(b))}
		err = callProc(safeArrayPutElement, array,
			uintptr(unsafe.Pointer(&index)), uintptr(unsafe.Pointer(&element)))
		element.free()
		if err != nil {
			return 0, fmt.Errorf("putting a string in an array: %w", err)
		}
	}
	keep = true
	return array, nil
}

// strings is what the value holds when it is a string, or an array of
// strings. So the firewall gives back what tuntap set: an array of variants
// that hold one string each. A string, and an array of strings, are read
// too, as the documentation of the firewall says the property holds them
// ("an array of strings"), for a rule that somebody made by hand; neither
// was seen in a run. Nothing is no adapter: a rule for every one of them.
// Anything else is an error that says the kind.
func (v *variant) strings() ([]string, error) {
	switch v.kind {
	case vtEmpty:
		return nil, nil
	case vtBSTR:
		return []string{bstrToString(bstr(pointerOf(v.value)))}, nil
	case vtArray | vtBSTR:
		return stringsOfArray(pointerOf(v.value))
	case vtArray | vtVariant:
		return stringsOfVariantArray(pointerOf(v.value))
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

// stringsOfVariantArray is the strings in an array of variants that hold
// one each.
func stringsOfVariantArray(array unsafe.Pointer) ([]string, error) {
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
		var element variant
		if err := callProc(safeArrayGetElement, uintptr(array),
			uintptr(unsafe.Pointer(&i)), uintptr(unsafe.Pointer(&element))); err != nil {
			return out, fmt.Errorf("reading an element of an array: %w", err)
		}
		texts, err := (&element).strings()
		element.free()
		if err != nil {
			return out, err
		}
		out = append(out, texts...)
	}
	return out, nil
}

// free lets what the value holds go, and makes the variant empty. It is
// VariantClear, for a variant that COM filled or that tuntap made.
func (v *variant) free() {
	syscall.SyscallN(variantClear.Addr(), uintptr(unsafe.Pointer(v)))
}
