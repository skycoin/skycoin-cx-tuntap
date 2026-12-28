package svc

// The window of the desktop is not on Android: the app has its own page.

func openFolder(string) error { return ErrUnsupported }

func openConfig() error { return ErrUnsupported }

func signInInstalled() (bool, error) { return false, ErrUnsupported }

func setSignIn(bool) error { return ErrUnsupported }

func guiFolder() (string, error) { return "", ErrUnsupported }
