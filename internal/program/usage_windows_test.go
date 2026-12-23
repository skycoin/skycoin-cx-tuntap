//go:build windows

package program

// What the usage says on Windows alone: the window, and the note of cmd
// and of PowerShell, once.
var (
	usageSays = []string{"tuntap hidden", "the window of tuntap, in the tray",
		"administrator rights", "start /wait tuntap"}
	usageOnce = []string{"In cmd, a program without a console"}
)
