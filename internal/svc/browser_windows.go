//go:build windows

package svc

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// openBrowser asks Windows ShellExecuteW to open rawURL in the registered
// http handler without starting cmd.exe or any shell.
func openBrowser(rawURL string) error {
	verb, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return fmt.Errorf("opening the browser: %w", err)
	}
	target, err := windows.UTF16PtrFromString(rawURL)
	if err != nil {
		return fmt.Errorf("opening the browser: %w", err)
	}
	if err := windows.ShellExecute(0, verb, target, nil, nil, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("opening the browser: %w", err)
	}
	return nil
}
