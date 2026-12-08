//go:build windows && (amd64 || arm64)

package svc

import "unsafe"

// variantArgs is the variant as an argument that goes by value, as the
// systems of Windows with 64 bits pass one: a value as large as a VARIANT
// does not go in a register. It goes as a pointer to a copy that the caller
// made, which is the variant here (variant_windows.go).
//
// Run on amd64 (docs/reviews/R3.md). On arm64 it is as the convention of
// Windows says, and was not run.
func variantArgs(v *variant) []uintptr {
	return []uintptr{uintptr(unsafe.Pointer(v))}
}
