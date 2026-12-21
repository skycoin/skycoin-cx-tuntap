//go:build darwin

package program

// What the usage says on macOS alone: the window, which is started with
// sudo from the terminal, and the service of launchd. The window is said
// once: the usage of the commands does not say it again.
var (
	usageSays = []string{"tuntap hidden", "the window of tuntap, in the tray",
		`"sudo tuntap"`, "launchd starts the program"}
	usageOnce = []string{"Under its tabs is the command line"}
)
