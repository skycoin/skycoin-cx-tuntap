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
	// unsupportedHint says what is not on macOS yet. The window is (it
	// needs the tag purego, as tools/build gives it); what is not is
	// anything else that says ErrUnsupported on this system.
	unsupportedHint = "tuntap does not do that on macOS yet."
)
