// Package examples holds the example programs of CX. On Windows and macOS
// tools/build puts them next to tuntap. The app of Android has no such
// folder: the ones that it brings are in its Go program (mobile/programs.go).
package examples

import "embed"

// CX has the programs, under "cx/".
//
//go:embed cx/*.cx
var CX embed.FS
