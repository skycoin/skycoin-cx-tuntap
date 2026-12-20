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
	// unsupportedHint says what is not on macOS yet: the window of
	// tuntap, which comes after M7 (its engine needs cgo), as "sign-in"
	// needs it.
	unsupportedHint = "tuntap does not do that on macOS yet: the window " +
		"of tuntap comes after M7, and Linux with M9."
)
