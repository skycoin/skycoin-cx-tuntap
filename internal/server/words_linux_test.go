//go:build !android

package server

import "github.com/skycoin/skycoin-cx-tuntap/internal/svc"

// What uninstall says that stays on Linux alone: the folder of the programs, and
// how both folders go. No driver stays.
var staysSaid = []string{svc.ProgramFolder, "delete the two folders"}
