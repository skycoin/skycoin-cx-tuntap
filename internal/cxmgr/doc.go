// Package cxmgr supervises CX program instances: one child process per
// instance, outside the packet path.
//
// It imports nothing from the packet path (device, filter, transport), and
// the packet path imports nothing from here (rule C2). A test reads the
// imports of both.
//
// The manager is the same code on every system. What is different is how a
// process is started and ended, and the manager gets that from a System
// (svc.CXProcesses): the job object on Windows, and a process group with
// SIGTERM and SIGKILL on macOS and Linux.
//
// The design is in docs/design/M4-cx-manager.md.
package cxmgr
