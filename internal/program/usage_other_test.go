//go:build !windows && !darwin

package program

// What the usage says on this system alone.
var (
	usageSays = []string{"does not run on this system yet"}
	usageOnce = []string{"does not run on this system yet"}
)
