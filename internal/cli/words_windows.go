//go:build windows

package cli

// What a command says of an error that every administrator meets once, in
// the words of Windows (words_*.go). explain (cli.go) says them.
const (
	// startHint says how the service is started.
	startHint = `Start it with "net start tuntap".`
	// rightsHint says how a command gets the rights of an administrator.
	rightsHint = `Only an administrator can control tuntap: start the command prompt with "Run as administrator".`
	// unsupportedHint says what is not on this system yet.
	unsupportedHint = "tuntap does not run on this system yet: " +
		"macOS comes with M7 and Linux with M9."
)
