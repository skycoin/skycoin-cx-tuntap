//go:build linux

package svc

// A hub needs no firewall rule on this system yet: the service comes with
// M9, and with it what the firewall of Linux needs.

// AllowHub does nothing (see Firewall).
func (Firewall) AllowHub(uint16) error { return nil }

// RemoveRule does nothing: there is no rule to take away (see Firewall).
func (Firewall) RemoveRule() error { return nil }
