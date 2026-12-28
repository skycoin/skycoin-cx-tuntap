//go:build !android

package cli

// What a command says of an error that every administrator meets once, in the
// words of Linux (words_*.go). explain (cli.go) says them. The rights are those
// of root, which "sudo" gives; the service is one of systemd.
const (
	// startHint says how the service is started.
	startHint = `Start it with "sudo tuntap service start".`
	// rightsHint says how a command gets the rights of root.
	rightsHint = `Only root can control tuntap on Linux: start the command with "sudo".`
	// unsupportedHint says what is not on Linux yet.
	unsupportedHint = "tuntap does not do that on Linux yet."
)
