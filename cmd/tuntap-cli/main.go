// Command tuntap-cli is the command-line client of the server's local API.
// It never touches the adapter or the state folder itself.
//
// For now it only prints its version.
package main

import (
	"fmt"
	"os"

	"github.com/skycoin/tuntap/internal/version"
)

func main() {
	if _, err := fmt.Println("tuntap-cli", version.Version); err != nil {
		fmt.Fprintln(os.Stderr, "tuntap-cli:", err)
		os.Exit(1)
	}
}
