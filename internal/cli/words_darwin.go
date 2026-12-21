//go:build darwin

package cli

// What a command says of an error that every administrator meets once, in
// the words of macOS (words_*.go). explain (cli.go) says them. The rights
// are those of root, which "sudo" gives; the service is a daemon of
// launchd, which "tuntap service start" starts.
const (
	// startHint says how the service is started.
	startHint = `Start it with "sudo tuntap service start".`
	// rightsHint says how a command gets the rights of root.
	rightsHint = `Only root can control tuntap on macOS: start the command with "sudo".`
	// unsupportedHint says what is not on macOS: the window of tuntap,
	// as its engine needs cgo there and the programs of tuntap are built
	// without it, and with it "sign-in". Whether that changes is open
	// with the owner (playbook, section 10).
	unsupportedHint = "tuntap does not do that on macOS: the window of " +
		"tuntap does not run there, for its engine needs cgo and the " +
		"programs of tuntap are built without it."
)
