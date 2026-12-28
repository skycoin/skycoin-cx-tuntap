//go:build windows || android

package svc

import "io"

// runGuard: on Windows the system takes away what a server that died left (its
// session of the firewall, its adapter), and Android has no service.
func runGuard(io.Reader, io.Writer) error { return ErrUnsupported }
