//go:build !android

package svc

import "errors"

// errNoWindow says that the window of tuntap is not on Linux yet.
var errNoWindow = errors.New("the window of tuntap is not on Linux yet")

func openFolder(string) error { return errNoWindow }

func openConfig() error { return errNoWindow }

func signInInstalled() (bool, error) { return false, errNoWindow }

func setSignIn(bool) error { return errNoWindow }

func guiFolder() (string, error) { return "", errNoWindow }
