package device

import "github.com/skycoin/skycoin-cx-tuntap/internal/tun"

// The adapter of Android is made by the system and handed to the program
// (package mobile). Nothing is opened here.

func open(string, int) (tun.Device, error) { return nil, ErrUnsupported }

func remove(string) error { return ErrUnsupported }

func permanent(error) bool { return false }
