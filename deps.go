//go:build deps

// This file is left out of every build: the "deps" tag is never set.
//
// It only makes "go mod tidy" and "go mod vendor" keep the modules that
// our code imports from M1 on (rule B2). Go drops a module that no
// package imports, and until M1 no package imports these.
//
// Remove a line when real code imports that package.
package deps

import (
	_ "golang.org/x/sys/windows"
	_ "golang.zx2c4.com/wireguard/tun"
)
