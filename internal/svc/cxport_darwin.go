//go:build darwin

package svc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

// Port ownership of a CX process on macOS (M-Fixing, part 4, section
// 5.1; cxport_unix.go). The kernel is asked, through proc_info, for the
// sockets of every process, and the table is read as Windows reads its own.
//
// The table has the processes this one may read: as root, which the
// service is, every process; as another account, its own alone. What the
// table does not have is asked of with a socket of our own (shared).

// What proc_info is asked with (bsd/sys/proc_info.h): the call, and the
// flavour of the answer.
const (
	procInfoCallListPIDs  = 1 // PROC_INFO_CALL_LISTPIDS
	procInfoCallPIDInfo   = 2 // PROC_INFO_CALL_PIDINFO
	procInfoCallPIDFDInfo = 3 // PROC_INFO_CALL_PIDFDINFO

	procPIDListFDs      = 1 // PROC_PIDLISTFDS
	procPIDFDSocketInfo = 3 // PROC_PIDFDSOCKETINFO
	procPIDTaskInfo     = 4 // PROC_PIDTASKINFO

	// taskInfoSize is sizeof(struct proc_taskinfo). The kernel answers
	// with that much or not at all.
	taskInfoSize = 96

	procFDTypeSocket = 2 // PROX_FDTYPE_SOCKET
	procAllProcs     = 1 // PROC_ALL_PROCS
	procPGRPOnly     = 2 // PROC_PGRP_ONLY
)

// The layout of struct socket_fdinfo as the kernel writes it on a machine
// of 64 bits (sys/proc_info.h, where a program of C can read the same
// numbers with offsetof): what is read here, and nothing more. A test
// reads sockets of its own and finds their ports and addresses at these
// places.
const (
	socketInfoSize = 792 // sizeof(struct socket_fdinfo)
	soiProtocol    = 180 // the protocol of the socket: 6 is TCP, 17 UDP
	soiFamily      = 184 // 2 is a socket of IPv4
	iniFport       = 264 // the foreign port, in the order of the network
	iniLport       = 268 // the local port, in the order of the network
	iniVflag       = 288 // 1 is an address of IPv4
	iniFaddr4      = 308 // the foreign address of IPv4, 4 bytes
	iniLaddr4      = 324 // the local address of IPv4, 4 bytes
	tcpState       = 344 // of a socket of TCP
)

// The states of a socket of TCP as the kernel numbers them (netinet/tcp_fsm.h),
// in the numbers of a row (cxport.go). A socket that is closed is in no
// table, and 0 is never read.
const (
	tcpsClosed      = 0
	tcpsListen      = 1
	tcpsSynSent     = 2
	tcpsSynReceived = 3
	tcpsEstablished = 4
)

// stateOfRow is the number of a row for the state of the kernel. One that
// is not a connection, nor a listener, is 0: no row keeps it.
var stateOfRow = [11]uint32{
	tcpsClosed:      0,
	tcpsListen:      tcpListen,
	tcpsSynSent:     0,
	tcpsSynReceived: 4, // MIB_TCP_STATE_SYN_RCVD
	tcpsEstablished: tcpEstablished,
	5:               tcpCloseWait,
	6:               tcpFinWait1,
	7:               tcpFinWait2,
	8:               tcpClosing,
	9:               tcpLastAck,
	10:              0, // TIME_WAIT: the connection is over
}

// socketTable is every socket of IPv4 of every process this account may
// read, as two tables: of TCP and of UDP. A process that ended meanwhile,
// or whose descriptors cannot be read, is passed over.
func socketTable([]uint32) (tcp []tcpRow, udp []udpRow, err error) {
	pids, err := allPIDs()
	if err != nil {
		return nil, nil, err
	}
	for _, pid := range pids {
		rows, udpRows := socketsOf(pid)
		tcp = append(tcp, rows...)
		udp = append(udp, udpRows...)
	}
	return tcp, udp, nil
}

// connectionsOf is every socket of TCP of the processes pids. Only theirs are
// read: one of them is what is looked for, and the whole table is not needed.
func connectionsOf(pids []uint32) ([]tcpRow, error) {
	var tcp []tcpRow
	for _, pid := range pids {
		rows, _ := socketsOf(pid)
		tcp = append(tcp, rows...)
	}
	return tcp, nil
}

// askToShare makes the socket fd of the probe (shared) one that shares its
// port.
func askToShare(fd int, _ string) error {
	return syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEPORT, 1)
}

// allPIDs is every process in the system, as the kernel lists it.
func allPIDs() ([]uint32, error) {
	return listPIDs(procAllProcs, 0)
}

// listGroupEvery is at how many looks at the memory of a CX process its group
// is listed anew (cxProcess.limit). The kernel gives one group for little.
const listGroupEvery = 1

// groupPIDs is every process in the group pgid, as the kernel lists it.
func groupPIDs(pgid int) ([]uint32, error) {
	return listPIDs(procPGRPOnly, uintptr(pgid))
}

// listPIDs asks the kernel for a list of processes: call is what tells it
// which, and arg is the argument of that (the group, for a group).
func listPIDs(call, arg uintptr) ([]uint32, error) {
	buf := make([]byte, 4096)
	for range 8 {
		n, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO,
			procInfoCallListPIDs, call, arg, 0,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if errno != 0 {
			return nil, fmt.Errorf("asking for the processes of the system: %w", errno)
		}
		// The list ends with a zero, which is no process. A buffer too
		// small gives back more than its size: what is needed.
		if int(n) < len(buf) {
			return pidsIn(buf[:n]), nil
		}
		buf = make([]byte, max(2*len(buf), int(n)+1))
	}
	return nil, errors.New("the list of the processes of the system kept growing")
}

// pidsIn reads a list of processes as the kernel writes it.
func pidsIn(list []byte) []uint32 {
	var pids []uint32
	for ; len(list) >= 4; list = list[4:] {
		if pid := binary.NativeEndian.Uint32(list); pid != 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

// socketsOf is every socket of IPv4 of the process pid, of TCP and of UDP.
// None when the kernel gives none: the process ended, or its descriptors
// are not this account's to read.
func socketsOf(pid uint32) ([]tcpRow, []udpRow) {
	fds, ok := descriptorsOf(pid)
	if !ok {
		return nil, nil
	}
	var info [socketInfoSize]byte
	var tcp []tcpRow
	var udp []udpRow
	for _, fd := range fds {
		n, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO,
			procInfoCallPIDFDInfo, uintptr(pid), procPIDFDSocketInfo, fd,
			uintptr(unsafe.Pointer(&info)), uintptr(len(info)))
		if errno != 0 || n < uintptr(len(info)) {
			continue // a descriptor that went, or is no socket now
		}
		tcpRow, udpRow := socketIn(&info, pid)
		if tcpRow != nil {
			tcp = append(tcp, *tcpRow)
		}
		if udpRow != nil {
			udp = append(udp, *udpRow)
		}
	}
	return tcp, udp
}

// socketIn reads one socket of the process pid as the kernel writes it: a
// row of TCP, or one of UDP, or none for a socket that is in no table.
func socketIn(info *[socketInfoSize]byte, pid uint32) (*tcpRow, *udpRow) {
	if info[iniVflag] != 1 || int32(binary.NativeEndian.Uint32(info[soiFamily:])) != syscall.AF_INET {
		return nil, nil // only sockets of IPv4 are in the tables
	}
	row := tcpRow{
		localAddr:  [4]byte(info[iniLaddr4 : iniLaddr4+4]),
		remoteAddr: [4]byte(info[iniFaddr4 : iniFaddr4+4]),
		// The kernel has a port in the order of the network, as a
		// number, in its low part; a row has it as Windows gives it.
		localPort:  binary.BigEndian.Uint16(info[iniLport:]),
		remotePort: binary.BigEndian.Uint16(info[iniFport:]),
		pid:        pid,
	}
	switch int32(binary.NativeEndian.Uint32(info[soiProtocol:])) {
	case syscall.IPPROTO_TCP:
		state := binary.NativeEndian.Uint32(info[tcpState:])
		if state < uint32(len(stateOfRow)) && stateOfRow[state] != 0 {
			row.state = stateOfRow[state]
			return &row, nil
		}
	case syscall.IPPROTO_UDP:
		return nil, &udpRow{localAddr: row.localAddr, localPort: row.localPort, pid: pid}
	}
	return nil, nil
}

// descriptorsOf is every descriptor of the process pid that is a socket.
// false when the kernel gives none: the process ended, or its descriptors
// are not this account's to read.
func descriptorsOf(pid uint32) ([]uintptr, bool) {
	buf := make([]byte, 4096)
	for range 8 {
		n, _, errno := syscall.Syscall6(syscall.SYS_PROC_INFO,
			procInfoCallPIDInfo, uintptr(pid), procPIDListFDs, 0,
			uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		if errno != 0 {
			return nil, false // ended, or not this account's
		}
		// The kernel gives the size it needs when the buffer is small.
		if int(n) < len(buf) || len(buf) > 1<<20 {
			return socketsIn(buf[:min(int(n), len(buf))]), true
		}
		buf = make([]byte, max(2*len(buf), int(n)+1))
	}
	return nil, false
}

// socketsIn reads the descriptors of a process as the kernel writes them
// (struct proc_fdinfo: the descriptor, and its kind), and gives those that
// are sockets.
func socketsIn(list []byte) []uintptr {
	var fds []uintptr
	for ; len(list) >= 8; list = list[8:] {
		if binary.NativeEndian.Uint32(list[4:]) == procFDTypeSocket {
			fds = append(fds, uintptr(binary.NativeEndian.Uint32(list)))
		}
	}
	return fds
}
