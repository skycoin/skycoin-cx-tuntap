// Package state keeps the state folder, the config file, the logs and the
// private key of this machine.
//
// One folder holds everything that the server must keep (playbook,
// section 5.5). Only administrators or root can read it. A file is written
// under a temporary name and then renamed, so that a crash cannot leave a
// half-written file. config.json has a version number. The private key
// (playbook, M2) is in private.key: the server makes it at the first start
// with package key, and never replaces it. Each CX instance (playbook, M4)
// has its log in the folder cx, with the size limit of the log of the
// server.
//
// The code is different on each operating system and is only in files
// named *_windows.go, *_darwin.go, *_linux.go and *_android.go (rule C1).
// In M1 only Windows has an implementation.
package state
