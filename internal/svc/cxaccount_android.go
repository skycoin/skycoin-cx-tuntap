package svc

import "syscall"

// readyCXFolder: an app of Android has one account for all it starts
// (docs/design/M8-android.md, section 3).
func readyCXFolder(string) (*syscall.Credential, string, error) { return nil, "", nil }
