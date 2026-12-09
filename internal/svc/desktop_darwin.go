//go:build darwin

package svc

// The GUI comes to macOS with M7. Until then every part of it that needs
// the system fails with ErrUnsupported.

func startTheService() error { return ErrUnsupported }

func openFolder(string) error { return ErrUnsupported }

func openConfig() error { return ErrUnsupported }

func signInInstalled() (bool, error) { return false, ErrUnsupported }

func setSignIn(bool) error { return ErrUnsupported }

func guiFolder() (string, error) { return "", ErrUnsupported }
