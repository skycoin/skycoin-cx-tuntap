//go:build !windows && !darwin

package cli

// What a command says of an error that every administrator meets once, on
// a system that is neither Windows nor macOS (words_*.go). Linux comes
// with M9.
const (
	// startHint says how the service is started.
	startHint = "Start the service of the system."
	// rightsHint says who controls tuntap.
	rightsHint = "Only an administrator can control tuntap."
	// unsupportedHint says what is not on this system yet.
	unsupportedHint = "tuntap does not run on this system yet: Linux comes with M9."
)
