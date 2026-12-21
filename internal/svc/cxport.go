package svc

import (
	"encoding/binary"
	"slices"
)

// Own-port verification for CX instances (M-Fixing, part 4, section 5.1).
//
// The platform files (cxport_windows.go, cxport_darwin.go) query the OS for
// socket tables and the processes of an instance (rule C1). This file holds
// the pure parsing and matching rules so they can be tested on every OS.

// loopbackV4 is 127.0.0.1 in network byte order: the only address on which
// a CX program's own listener or UDP socket is accepted. Wildcard listeners
// (0.0.0.0) are refused so another process cannot shadow 127.0.0.1:<port>
// and the port is never exposed beyond the loopback.
var loopbackV4 = [4]byte{127, 0, 0, 1}

// The states of a socket of TCP in a row, as Windows numbers them
// (MIB_TCP_STATE, tcpmib.h). On macOS the states of the kernel are put in
// these numbers (cxport_darwin.go).
const (
	tcpListen      uint32 = 2
	tcpEstablished uint32 = 5
	tcpFinWait1    uint32 = 6
	tcpFinWait2    uint32 = 7
	tcpCloseWait   uint32 = 8
	tcpClosing     uint32 = 9
	tcpLastAck     uint32 = 10
)

// Sizes of Windows MIB_TCPROW_OWNER_PID and MIB_UDPROW_OWNER_PID (in bytes).
const (
	mibTCPRowOwnerPIDSize = 24
	mibUDPRowOwnerPIDSize = 12
)

// tcpRow is one decoded row of MIB_TCPTABLE_OWNER_PID.
type tcpRow struct {
	state      uint32
	localAddr  [4]byte
	localPort  uint16
	remoteAddr [4]byte
	remotePort uint16
	pid        uint32
}

// udpRow is one decoded row of MIB_UDPTABLE_OWNER_PID.
type udpRow struct {
	localAddr [4]byte
	localPort uint16
	pid       uint32
}

// parseTCPTableOwnerPID decodes a Windows MIB_TCPTABLE_OWNER_PID buffer.
// Returns nil, false if the buffer is truncated or malformed.
func parseTCPTableOwnerPID(buf []byte) ([]tcpRow, bool) {
	if len(buf) < 4 {
		return nil, false
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	if count < 0 || (len(buf)-4)/mibTCPRowOwnerPIDSize < count {
		return nil, false
	}
	rows := make([]tcpRow, count)
	for i := range count {
		off := 4 + i*mibTCPRowOwnerPIDSize
		r := buf[off : off+mibTCPRowOwnerPIDSize]
		rows[i] = tcpRow{
			state:      binary.LittleEndian.Uint32(r[0:4]),
			localAddr:  [4]byte(r[4:8]),
			localPort:  binary.BigEndian.Uint16(r[8:10]),
			remoteAddr: [4]byte(r[12:16]),
			remotePort: binary.BigEndian.Uint16(r[16:18]),
			pid:        binary.LittleEndian.Uint32(r[20:24]),
		}
	}
	return rows, true
}

// parseUDPTableOwnerPID decodes a Windows MIB_UDPTABLE_OWNER_PID buffer.
// Returns nil, false if the buffer is truncated or malformed.
func parseUDPTableOwnerPID(buf []byte) ([]udpRow, bool) {
	if len(buf) < 4 {
		return nil, false
	}
	count := int(binary.LittleEndian.Uint32(buf[0:4]))
	if count < 0 || (len(buf)-4)/mibUDPRowOwnerPIDSize < count {
		return nil, false
	}
	rows := make([]udpRow, count)
	for i := range count {
		off := 4 + i*mibUDPRowOwnerPIDSize
		r := buf[off : off+mibUDPRowOwnerPIDSize]
		rows[i] = udpRow{
			localAddr: [4]byte(r[0:4]),
			localPort: binary.BigEndian.Uint16(r[4:6]),
			pid:       binary.LittleEndian.Uint32(r[8:12]),
		}
	}
	return rows, true
}

// ownsLoopbackTCPListener reports whether rows contain at least one LISTEN
// socket on 127.0.0.1:<port>, and every LISTEN socket on 127.0.0.1:<port>
// is owned by a non-zero PID in jobPIDs. Wildcard listeners (0.0.0.0) are
// ignored and never satisfy the check.
func ownsLoopbackTCPListener(rows []tcpRow, port uint16, jobPIDs []uint32) bool {
	if port == 0 || len(jobPIDs) == 0 {
		return false
	}
	matched := false
	for _, r := range rows {
		if r.state != tcpListen || r.localPort != port || r.localAddr != loopbackV4 {
			continue
		}
		if r.pid == 0 || !slices.Contains(jobPIDs, r.pid) {
			return false
		}
		matched = true
	}
	return matched
}

// ownsLoopbackTCPPeer reports whether the established loopback TCP peer
// socket (local 127.0.0.1:<ownPort>, remote 127.0.0.1:<clientPort>) is present
// and owned by a non-zero PID in jobPIDs. Every matching row must belong to
// jobPIDs.
func ownsLoopbackTCPPeer(rows []tcpRow, ownPort, clientPort uint16, jobPIDs []uint32) bool {
	if ownPort == 0 || clientPort == 0 || len(jobPIDs) == 0 {
		return false
	}
	matched := false
	for _, r := range rows {
		if !isConnectedTCPState(r.state) {
			continue
		}
		if r.localAddr != loopbackV4 || r.localPort != ownPort ||
			r.remoteAddr != loopbackV4 || r.remotePort != clientPort {
			continue
		}
		if r.pid == 0 || !slices.Contains(jobPIDs, r.pid) {
			return false
		}
		matched = true
	}
	return matched
}

// isConnectedTCPState reports whether state is an active connected TCP state
// (not LISTEN, SYN_SENT, CLOSED, TIME_WAIT or DELETE_TCB).
func isConnectedTCPState(state uint32) bool {
	switch state {
	case tcpEstablished, tcpFinWait1, tcpFinWait2,
		tcpCloseWait, tcpClosing, tcpLastAck:
		return true
	}
	return false
}

// ownsLoopbackUDPSocket reports whether rows contain at least one UDP socket
// bound to 127.0.0.1:<port>, and every UDP socket bound to 127.0.0.1:<port>
// is owned by a non-zero PID in jobPIDs. Wildcard binds (0.0.0.0) are never
// accepted.
func ownsLoopbackUDPSocket(rows []udpRow, port uint16, jobPIDs []uint32) bool {
	if port == 0 || len(jobPIDs) == 0 {
		return false
	}
	matched := false
	for _, r := range rows {
		if r.localPort != port || r.localAddr != loopbackV4 {
			continue
		}
		if r.pid == 0 || !slices.Contains(jobPIDs, r.pid) {
			return false
		}
		matched = true
	}
	return matched
}
