//go:build linux && !android

package svc

import (
	"fmt"
	"os/exec"
)

// openBrowser starts xdg-open directly without a shell and releases the
// process handle so no goroutine waits behind when tuntap-gui exits (rule C3).
func openBrowser(rawURL string) error {
	bin, err := exec.LookPath("xdg-open")
	if err != nil {
		return fmt.Errorf("opening the browser: %w", err)
	}
	cmd := exec.Command(bin, rawURL)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("opening the browser: %w", err)
	}
	if err := cmd.Process.Release(); err != nil {
		return fmt.Errorf("releasing the browser launcher: %w", err)
	}
	return nil
}
