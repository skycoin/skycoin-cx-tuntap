// Command tuntap-android is the Go program in the Android app
// (docs/design/M8-android.md). It is in the APK as libtuntap.so, and the app
// starts it as a process of its own (package mobile). On the other systems
// there is no such command: the program there is cmd/tuntap.
package main

import (
	"fmt"
	"os"

	"github.com/skycoin/skycoin-cx-tuntap/mobile"
)

func main() {
	if len(os.Args) > 2 && os.Args[1] == mobile.CXCommand {
		fmt.Fprintln(os.Stderr, "tuntap:", mobile.RunCX(os.Args[2:]))
		os.Exit(1)
	}
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "the app starts this program with its private folder")
		os.Exit(2)
	}
	if err := mobile.Run(os.Args[1], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "tuntap:", err)
		os.Exit(1)
	}
}
