//go:build windows && (amd64 || arm64)

package svc

import "unsafe"

// variantArgs is the variant as an argument that goes by value, as the
// systems of Windows with 64 bits pass one: a value of more than 8 bytes
// goes as a pointer to a copy that the caller made (variant_windows.go).
func variantArgs(v *variant) []uintptr {
	return []uintptr{uintptr(unsafe.Pointer(v))}
}
