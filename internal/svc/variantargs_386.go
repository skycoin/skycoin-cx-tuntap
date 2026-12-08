//go:build windows && 386

package svc

import "unsafe"

// variantArgs is the variant as an argument that goes by value, as a system
// of Windows with 32 bits of x86 passes one: the value is on the stack, as
// it lies in the memory, the word of the lowest address first.
// syscall.SyscallN puts its arguments on the stack in that order.
//
// Written as the convention says, and never run: no such system was at
// hand. When it is wrong, the firewall does not take the adapters of the
// rule, and the service says so as a warning (engine.go of the engine).
func variantArgs(v *variant) []uintptr {
	words := unsafe.Slice((*uintptr)(unsafe.Pointer(v)), variantSize/unsafe.Sizeof(uintptr(0)))
	out := make([]uintptr, len(words))
	copy(out, words)
	return out
}
