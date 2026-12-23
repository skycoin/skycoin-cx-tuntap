//go:build !darwin

package filter

// kernelLoopsBack says whether the kernel itself loops what the machine
// sends to its own address on the adapter back. Windows and Linux do:
// nothing comes out of the adapter, and the filter has nothing to write
// back (loop.go). loop_darwin.go says where the kernel does not.
const kernelLoopsBack = true
