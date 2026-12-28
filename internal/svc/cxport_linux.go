//go:build !android

package svc

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// Port ownership of a CX process on Linux (M-Fixing, part 4, section 5.1;
// cxport_unix.go). The kernel lists every socket of the machine in
// /proc/net/tcp and /proc/net/udp, whoever has it, with the number of its
// inode; and the sockets of a process are among its descriptors, in
// /proc/<pid>/fd, by the same number. A socket that is none of the tree's is
// in the table with no owner, and the rules take it for one of another
// program (cxport.go).
//
// The sockets of IPv6 are in tables of their own, and are not read: a program
// that listens there for addresses of IPv4 too keeps the port from ours, or
// shares it, and that is seen (shared).

// The states of a socket of TCP as the kernel numbers them
// (include/net/tcp_states.h), in the numbers of a row (cxport.go). One that is
// neither a connection nor a listener is 0: no row keeps it.
var stateOfRow = [13]uint32{
	1:  tcpEstablished,
	4:  tcpFinWait1,
	5:  tcpFinWait2,
	8:  tcpCloseWait,
	9:  tcpLastAck,
	10: tcpListen,
	11: tcpClosing,
}

// procFolder is /proc. A test points it at a folder of its own.
var procFolder = "/proc"

// socketTable is every socket of IPv4 of the machine, as two tables: of TCP
// and of UDP. A socket of one of the processes pids has that one as its owner,
// and any other has 0.
func socketTable(pids []uint32) (tcp []tcpRow, udp []udpRow, err error) {
	owners := socketsOf(pids)
	if tcp, err = tcpTable(owners); err != nil {
		return nil, nil, err
	}
	err = readTable("udp", func(row socketRow) {
		udp = append(udp, udpRow{localAddr: row.localAddr, localPort: row.localPort, pid: owners[row.inode]})
	})
	return tcp, udp, err
}

// connectionsOf is every socket of TCP of the machine, with the owners among
// pids.
func connectionsOf(pids []uint32) ([]tcpRow, error) { return tcpTable(socketsOf(pids)) }

func tcpTable(owners map[string]uint32) ([]tcpRow, error) {
	var tcp []tcpRow
	err := readTable("tcp", func(row socketRow) {
		if row.state < uint64(len(stateOfRow)) && stateOfRow[row.state] != 0 {
			tcp = append(tcp, tcpRow{state: stateOfRow[row.state], localAddr: row.localAddr, localPort: row.localPort,
				remoteAddr: row.remoteAddr, remotePort: row.remotePort, pid: owners[row.inode]})
		}
	})
	return tcp, err
}

// socketsOf is which of the processes pids has a socket, by the inode of the
// socket. A process that ended meanwhile has none.
func socketsOf(pids []uint32) map[string]uint32 {
	owners := map[string]uint32{}
	for _, pid := range pids {
		folder := procFolder + "/" + strconv.FormatUint(uint64(pid), 10) + "/fd"
		entries, err := os.ReadDir(folder)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			// A descriptor that was closed meanwhile is none.
			what, err := os.Readlink(folder + "/" + entry.Name())
			if err != nil {
				continue
			}
			if inode, ok := strings.CutPrefix(what, "socket:["); ok {
				owners[strings.TrimSuffix(inode, "]")] = pid
			}
		}
	}
	return owners
}

// socketRow is a line of /proc/net/tcp or /proc/net/udp.
type socketRow struct {
	localAddr, remoteAddr [4]byte
	localPort, remotePort uint16
	state                 uint64
	// inode is the number of the socket. "0" is one that no program has:
	// the end of a connection that was not accepted yet, or one that is over.
	inode string
}

// readTable gives each socket of the table to give. A line that cannot be
// read is an error: a socket that is passed over could be the one that
// shares the port.
func readTable(name string, give func(socketRow)) (err error) {
	file, err := os.Open(procFolder + "/net/" + name)
	if err != nil {
		return fmt.Errorf("asking for the sockets of the machine: %w", err)
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	lines := bufio.NewScanner(file)
	lines.Scan() // the names of the columns
	for lines.Scan() {
		row, ok := socketIn(lines.Text())
		if !ok {
			return fmt.Errorf("the kernel says %q of a socket, and that cannot be read", lines.Text())
		}
		give(row)
	}
	return lines.Err()
}

// socketIn reads a line of the table: the number of the line, the local
// address and port, the remote ones, the state, and as the tenth the inode.
func socketIn(line string) (row socketRow, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return socketRow{}, false
	}
	var local, remote bool
	row.localAddr, row.localPort, local = endIn(fields[1])
	row.remoteAddr, row.remotePort, remote = endIn(fields[2])
	state, err := strconv.ParseUint(fields[3], 16, 8)
	row.state, row.inode = state, fields[9]
	return row, local && remote && err == nil
}

// endIn reads an address and its port as the kernel writes them,
// "0100007F:1F90": the address as the number it is in the memory of this
// machine, and the port as a number.
func endIn(text string) (address [4]byte, port uint16, ok bool) {
	a, p, _ := strings.Cut(text, ":")
	number, err := hex.DecodeString(a)
	n, perr := strconv.ParseUint(p, 16, 16)
	if err != nil || perr != nil || len(number) != 4 {
		return address, 0, false
	}
	binary.NativeEndian.PutUint32(address[:], binary.BigEndian.Uint32(number))
	return address, uint16(n), true
}

// askToShare makes the socket fd of the probe (shared) one that shares its
// port. The kernel lets two sockets share a port only when one account has
// both: so the socket is given to the account of the CX processes. Two sockets
// of UDP share with SO_REUSEADDR too, whoever has them.
func askToShare(fd int, proto string) error {
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
		return err
	}
	if proto == "udp" {
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			return err
		}
	}
	cxUserOnce.Lock()
	user := cxUserHave
	cxUserOnce.Unlock()
	if user == nil || euid() != 0 {
		return nil // the processes run as the account of the server
	}
	return syscall.Fchown(fd, int(user.uid), -1)
}
