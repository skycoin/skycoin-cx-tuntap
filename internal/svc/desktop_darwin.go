//go:build darwin

package svc

// The window of tuntap does not run on macOS: its engine needs cgo there,
// and the programs of tuntap are built without it (playbook, section 2,
// B3). Whether that changes is open with the owner (section 10). Until
// then every part of what the window needs from the system fails with
// ErrUnsupported. Starting the service is not one of them: "tuntap
// service start" asks it too, and it is in svc_darwin.go.

func openFolder(string) error { return ErrUnsupported }

func openConfig() error { return ErrUnsupported }

func signInInstalled() (bool, error) { return false, ErrUnsupported }

func setSignIn(bool) error { return ErrUnsupported }

func guiFolder() (string, error) { return "", ErrUnsupported }
