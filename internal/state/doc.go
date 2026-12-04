// Package state keeps the state folder, the config file and the private
// key.
//
// The folder can be read only by administrators or root. A file is written
// under a temporary name and then renamed, so that a crash cannot leave a
// half-written file (playbook, section 5.5).
package state
