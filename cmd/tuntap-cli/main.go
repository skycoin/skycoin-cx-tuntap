// Command tuntap-cli is the command-line client of the server's local API.
// It never touches the adapter or the state folder itself.
//
// \ttuntap-cli status [-json]        show the state of the tunnel
// \ttuntap-cli up                    bring the adapter up
// \ttuntap-cli down                  take the adapter down
// \ttuntap-cli key [-base64]         print the public key of this machine
// \ttuntap-cli peer list [-json]     list the peers
// \ttuntap-cli peer add <public-key> <address> [<endpoint>]
// \ttuntap-cli peer remove <public-key>
// \ttuntap-cli allow list [-json]    list the rules that let traffic pass
// \ttuntap-cli allow add <rule>
// \ttuntap-cli allow remove <rule>
// \ttuntap-cli deny list [-json]     list the rules that drop traffic
// \ttuntap-cli deny add <rule>
// \ttuntap-cli deny remove <rule>
// \ttuntap-cli conns [-json]         show what passed and what was dropped
// \ttuntap-cli cx list [-json]       list the CX instances and their state
// \ttuntap-cli cx files [-json]      list the .cx files that an instance can run
// \ttuntap-cli cx add [-autostart] [-restart <policy>] [-memory <size>]
// \t                 [-enable <libraries>] <name> <file.cx> [arguments]
// \ttuntap-cli cx start | stop | restart <name>
// \ttuntap-cli cx logs [-lines N] [-json] <name>
// \ttuntap-cli cx run [-memory <size>] [-enable <libraries>] <file.cx> [arguments]
// \ttuntap-cli cx remove <name>
// \ttuntap-cli version               print the version
//
// The commands are in internal/cli: the command line of tuntap-gui runs
// the same code. This program needs administrator rights, like everything
// that opens the local socket of the server (playbook, section 5.4).
package main

import (
	"os"

	"github.com/skycoin/tuntap/internal/cli"
)

func main() {
	os.Exit(cli.Command(os.Args[1:], os.Stdout, os.Stderr))
}
