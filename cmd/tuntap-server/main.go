// Command tuntap-server is the service. It owns the TUN adapter, the
// transport and the CX manager, and runs as administrator or root.
//
// For now it only prints its version.
package main

import (
	"fmt"
	"os"

	"github.com/skycoin/tuntap/internal/version"
)

func main() {
	if _, err := fmt.Println("tuntap-server", version.Version); err != nil {
		fmt.Fprintln(os.Stderr, "tuntap-server:", err)
		os.Exit(1)
	}
}
