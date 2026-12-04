// Package cxmgr supervises CX program instances: one child process per
// instance, outside the packet path.
//
// It imports nothing from the packet path (device, filter, transport), and
// the packet path imports nothing from here (rule C2).
package cxmgr
