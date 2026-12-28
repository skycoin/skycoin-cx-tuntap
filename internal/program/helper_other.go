//go:build !linux || android

package program

import "io"

// windowHelper is of Linux alone, where the window has not the rights itself.
func windowHelper([]string, io.Writer) (int, bool) { return 0, false }
