//go:build darwin

package program

// What the usage says on macOS alone: that there is no window until after
// M7, and how the rights of root are had.
var (
	usageSays = []string{"is run from the terminal on macOS",
		"the window of tuntap comes to the", "launchd starts the program"}
	usageOnce = []string{"is run from the terminal on macOS"}
)
