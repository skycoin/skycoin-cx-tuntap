package svc

import (
	"os/exec"
	"syscall"
)

// readyCXFolder: an app of Android has one account for all it starts
// (docs/design/M8-android.md, section 3).
func readyCXFolder(string) (*syscall.Credential, string, error) { return nil, "", nil }

// startCX starts cmd. What leaves its process group is not looked for: by the
// account it cannot be told from the app itself. It ends with the app.
func startCX(cmd *exec.Cmd) error { return cmd.Start() }

func cxGroupEnded(int) error { return nil }

func endCXStrays() error { return nil }
