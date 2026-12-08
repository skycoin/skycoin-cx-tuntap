//go:build windows

package svc

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The least that a program needs of COM (the Component Object Model of
// Windows), to speak to the firewall (firewall_windows.go). golang.org/x/sys
// gives CoInitializeEx; the rest is here.
//
// A COM object is a pointer to a table of its functions. Which function is
// where says the definition of its interface, in the Windows SDK.

// The functions of the two DLLs of COM. They are system DLLs, and are
// loaded from System32 only (NewLazySystemDLL): nothing in the folder of
// the program can put another one in their place.
var (
	coCreateInstance  = windows.NewLazySystemDLL("ole32.dll").NewProc("CoCreateInstance")
	oleaut32          = windows.NewLazySystemDLL("oleaut32.dll")
	sysAllocStringLen = oleaut32.NewProc("SysAllocStringLen")
	sysStringLen      = oleaut32.NewProc("SysStringLen")
	sysFreeString     = oleaut32.NewProc("SysFreeString")

	// For a VARIANT (variant_windows.go): what it holds is let go, an
	// array is made, and an array is read.
	variantClear        = oleaut32.NewProc("VariantClear")
	safeArrayCreate     = oleaut32.NewProc("SafeArrayCreateVector")
	safeArrayPutElement = oleaut32.NewProc("SafeArrayPutElement")
	safeArrayDestroy    = oleaut32.NewProc("SafeArrayDestroy")
	safeArrayGetLBound  = oleaut32.NewProc("SafeArrayGetLBound")
	safeArrayGetUBound  = oleaut32.NewProc("SafeArrayGetUBound")
	safeArrayGetElement = oleaut32.NewProc("SafeArrayGetElement")
)

// withCOM calls fn on a thread of its own, with COM made ready for it.
// COM is made ready for one thread, and the objects of the firewall belong
// to it. The goroutine stays on that thread, and has ended when withCOM
// returns (rule C3).
func withCOM(fn func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		// An answer of 1 (S_FALSE) says that COM was ready for the
		// thread already.
		if err := windows.CoInitializeEx(0, windows.COINIT_APARTMENTTHREADED); err != nil &&
			err != windows.Errno(1) {
			done <- fmt.Errorf("making COM ready: %w", err)
			return
		}
		defer windows.CoUninitialize()
		done <- fn()
	}()
	return <-done
}

// comObject is a COM object: a pointer to the table of its functions, in
// the order of its interface. After the seven of IUnknown and IDispatch,
// the functions of the interface follow. Which is where says the
// interface: the constants of it name them (see firewall_windows.go).
type comObject struct{ vtbl *[48]uintptr }

// call is the function at of the object, with args. The answer is an
// error when the call did not go well.
func (o *comObject) call(at int, args ...uintptr) error {
	this := []uintptr{uintptr(unsafe.Pointer(o))}
	hr, _, _ := syscall.SyscallN(o.vtbl[at], append(this, args...)...)
	if hr == 0 {
		return nil
	}
	return comError(hr)
}

// callProc is a function of a DLL of COM (oleaut32), with args. These say
// in their answer whether the call went well, as an object of COM does.
func callProc(proc *windows.LazyProc, args ...uintptr) error {
	hr, _, _ := syscall.SyscallN(proc.Addr(), args...)
	if hr == 0 {
		return nil
	}
	return comError(hr)
}

// The functions of IDispatch, after the three of IUnknown.
const (
	getIDsOfNames = 5 // IDispatch::GetIDsOfNames
	invoke        = 6 // IDispatch::Invoke

	// dispatchPropertyPut is INVOKE_PROPERTYPUT: a property is given its
	// value. A value that goes to the property itself is named
	// dispidPropertyPut (oaidl.h).
	dispatchPropertyPut = 4
	dispidPropertyPut   = -4
)

// dispParams is DISPPARAMS of IDispatch::Invoke: the arguments, and which
// parameter each of the last ones is.
type dispParams struct {
	args   *variant // the last argument first
	named  *int32   // the DISPIDs of the parameters that args are named by
	nArgs  uint32
	nNamed uint32
}

// putVariant gives the property with the name the value, which is a VARIANT,
// through IDispatch::Invoke. The interfaces of a rule of the firewall are
// the one property of tuntap that is one (INetFwRule::put_Interfaces). In
// the table of that interface the value goes by value, and every system
// passes that in its own way; through IDispatch it goes by pointer, the
// same on every system.
func (o *comObject) putVariant(name string, v *variant) error {
	text, err := newBSTR(name)
	if err != nil {
		return err
	}
	defer freeBSTR(text)
	var (
		iid    windows.GUID // IID_NULL
		names  = [...]bstr{text}
		id     int32
		named  = [...]int32{dispidPropertyPut}
		badArg uint32
	)
	if err := o.call(getIDsOfNames, uintptr(unsafe.Pointer(&iid)),
		uintptr(unsafe.Pointer(&names[0])), 1, 0,
		uintptr(unsafe.Pointer(&id))); err != nil {
		return fmt.Errorf("asking the firewall for the property %q: %w", name, err)
	}
	params := dispParams{args: v, named: &named[0], nArgs: 1, nNamed: 1}
	if err := o.call(invoke, uintptr(uint32(id)), uintptr(unsafe.Pointer(&iid)),
		0, dispatchPropertyPut, uintptr(unsafe.Pointer(&params)), 0, 0,
		uintptr(unsafe.Pointer(&badArg))); err != nil {
		return err
	}
	return nil
}

// set gives the property at, which is a string, its value.
func (o *comObject) set(at int, value string) error {
	b, err := newBSTR(value)
	if err != nil {
		return err
	}
	defer freeBSTR(b)
	return o.call(at, uintptr(unsafe.Pointer(b)))
}

// string is the property at, which is a string. The caller frees it.
func (o *comObject) string(at int) (bstr, error) {
	var b *uint16
	if err := o.call(at, uintptr(unsafe.Pointer(&b))); err != nil {
		return nil, err
	}
	return b, nil
}

// go lets the object go (IUnknown::Release). It is not used after that.
func (o *comObject) release() {
	syscall.SyscallN(o.vtbl[unknownRelease], uintptr(unsafe.Pointer(o)))
}

// createObject is what CoCreateInstance gives: an object of the class, as
// the interface says. The caller lets it go.
func createObject(class, iface *windows.GUID) (*comObject, error) {
	var obj *comObject
	hr, _, _ := syscall.SyscallN(coCreateInstance.Addr(),
		uintptr(unsafe.Pointer(class)), 0, windows.CLSCTX_INPROC_SERVER,
		uintptr(unsafe.Pointer(iface)), uintptr(unsafe.Pointer(&obj)))
	if hr != 0 {
		return nil, comError(hr)
	}
	if obj == nil {
		return nil, errors.New("COM gave no object and said nothing")
	}
	return obj, nil
}

// bstr is a string as COM passes it (a BSTR): UTF-16, with its length
// before it. sysStringLen and sysFreeString know the way.
type bstr *uint16

// newBSTR is the string as COM passes it. The caller frees it.
func newBSTR(s string) (bstr, error) {
	u, err := syscall.UTF16FromString(s)
	if err != nil {
		return nil, err
	}
	// The end of the string is not counted: a BSTR carries its length.
	p, _, _ := syscall.SyscallN(sysAllocStringLen.Addr(),
		uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1))
	if p == 0 {
		return nil, errors.New("COM gave no memory for a string")
	}
	return bstr(pointerOf(p)), nil
}

// pointerOf is the pointer that a call of COM gave as a number. The
// memory is that of COM and not of the Go runtime, so the number is the
// pointer, and the garbage collector has no part in it. It goes through a
// slot of pointer size: that is how it is said in a way go vet follows.
func pointerOf(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

func freeBSTR(b bstr) {
	if b != nil {
		syscall.SyscallN(sysFreeString.Addr(), uintptr(unsafe.Pointer(b)))
	}
}

// bstrToString is the string in a BSTR.
func bstrToString(b bstr) string {
	if b == nil {
		return ""
	}
	n, _, _ := syscall.SyscallN(sysStringLen.Addr(), uintptr(unsafe.Pointer(b)))
	return windows.UTF16ToString(unsafe.Slice(b, int(n)))
}

// comError is the answer of a COM call that did not go well, in words.
// Most of them carry a Windows error: those say what it says, and are
// that error.
func comError(hr uintptr) error {
	code := uint32(hr)
	if code&0xffff0000 == 0x80070000 { // a Windows error, as COM carries it
		return fmt.Errorf("%#08x: %w", code, windows.Errno(code&0xffff))
	}
	return fmt.Errorf("%#08x", code)
}
