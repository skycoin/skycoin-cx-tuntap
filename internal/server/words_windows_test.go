//go:build windows

package server

// What uninstall says that stays on Windows alone.
var staysSaid = []string{
	"a private.key where a program of before left one",
	"the driver of Wintun stays in the driver store of Windows",
	"another program may use it",
	"pnputil /enum-drivers",
	"wintun.inf",
	"pnputil /delete-driver oem<N>.inf",
}
