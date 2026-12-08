//go:build darwin

package svc

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

// openBrowser launches the default browser on macOS via /usr/bin/open, which
// delegates to LaunchServices and exits immediately.
func openBrowser(rawURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/open", rawURL)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("opening the browser: %w", err)
	}
	return nil
}
