//go:build !darwin

package svc

import "io"

// runGuard: on Windows the system takes away what a server that died left
// (its session of the firewall, its adapter). Linux comes with M9.
func runGuard(io.Reader, io.Writer) error { return ErrUnsupported }
