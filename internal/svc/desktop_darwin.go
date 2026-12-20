//go:build darwin

package svc

// The window of tuntap comes to macOS after M7: its engine needs cgo, and
// M7 has none (playbook, section 2, B3). Until then every part of what
// the window needs from the system fails with ErrUnsupported. Starting the
// service is not one of them: "tuntap service start" asks it too, and it
// is in svc_darwin.go.

func openFolder(string) error { return ErrUnsupported }

func openConfig() error { return ErrUnsupported }

func signInInstalled() (bool, error) { return false, ErrUnsupported }

func setSignIn(bool) error { return ErrUnsupported }

func guiFolder() (string, error) { return "", ErrUnsupported }
