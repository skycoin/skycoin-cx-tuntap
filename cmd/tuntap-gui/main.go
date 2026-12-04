// Command tuntap-gui is the web UI, served on localhost. It forwards
// requests to the server's local API.
//
// For now it only prints its version.
package main

import (
	"fmt"
	"os"

	"github.com/skycoin/tuntap/internal/version"
)

func main() {
	if _, err := fmt.Println("tuntap-gui", version.Version); err != nil {
		fmt.Fprintln(os.Stderr, "tuntap-gui:", err)
		os.Exit(1)
	}
}
