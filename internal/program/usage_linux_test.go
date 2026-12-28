//go:build !android

package program

// What the usage says on Linux alone: the window, the rights, and the service of systemd.
var (
	usageSays = []string{`"sudo tuntap status"`, "systemd starts the program"}
	usageOnce = []string{"It runs as you"}
)
