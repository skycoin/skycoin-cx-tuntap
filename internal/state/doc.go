// Package state keeps the state folder, the config file and the logs.
//
// One folder holds everything that the server must keep (playbook,
// section 5.5). Only administrators or root can read it. A file is written
// under a temporary name and then renamed, so that a crash cannot leave a
// half-written file. config.json has a version number: a file of an older
// version is read, and what it says of the tunnel between machines, which
// went with M-Fixing, part 6, is left out (config.go). The folder holds no
// key: a private.key that a program of before left there stays where it
// is, and nothing reads it. Each CX instance (playbook, M4) has its log in
// the folder cx, with the size limit of the log of the server.
//
// The code is different on each operating system and is only in files
// named *_windows.go, *_darwin.go, *_linux.go and *_android.go (rule C1).
// In M1 only Windows has an implementation.
package state
