//go:build windows

package svc

import (
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

var (
	modiphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modiphlpapi.NewProc("GetExtendedTcpTable")
	procGetExtendedUdpTable = modiphlpapi.NewProc("GetExtendedUdpTable")
)

// Windows TCP_TABLE_CLASS and UDP_TABLE_CLASS values (iprtrmib.h).
const (
	tcpTableOwnerPIDListener    = 3
	tcpTableOwnerPIDConnections = 4
	udpTableOwnerPID            = 1
)

// maxJobPIDs bounds how many PIDs jobPIDs allocates room for.
const maxJobPIDs = 8192

// cxTree implements cxmgr.PortOwner on Windows.
var _ cxmgr.PortOwner = (*cxTree)(nil)

// OwnsListener reports whether 127.0.0.1:<port> for proto ("tcp" or "udp")
// is bound exclusively by one or more processes in this instance's Windows
// job object (M-Fixing, part 4, section 5.1).
func (t *cxTree) OwnsListener(proto string, port uint16) (bool, error) {
	if port == 0 {
		return false, nil
	}
	pids, err := t.jobPIDs()
	if err != nil || len(pids) == 0 {
		return false, err
	}
	switch proto {
	case "tcp":
		rows, err := queryTCPTable(tcpTableOwnerPIDListener)
		if err != nil {
			return false, err
		}
		return ownsLoopbackTCPListener(rows, port, pids), nil
	case "udp":
		rows, err := queryUDPTable()
		if err != nil {
			return false, err
		}
		return ownsLoopbackUDPSocket(rows, port, pids), nil
	default:
		return false, fmt.Errorf("checking port ownership: unknown protocol %q", proto)
	}
}

// OwnsTCPPeer reports whether the established loopback TCP peer socket
// (local 127.0.0.1:<ownPort>, remote 127.0.0.1:<clientPort>) is owned by a
// process in this instance's Windows job object (M-Fixing, part 4, section
// 5.1). Called after Dial returns and before any data is copied.
func (t *cxTree) OwnsTCPPeer(ownPort, clientPort uint16) (bool, error) {
	if ownPort == 0 || clientPort == 0 {
		return false, nil
	}
	pids, err := t.jobPIDs()
	if err != nil || len(pids) == 0 {
		return false, err
	}
	rows, err := queryTCPTable(tcpTableOwnerPIDConnections)
	if err != nil {
		return false, err
	}
	return ownsLoopbackTCPPeer(rows, ownPort, clientPort, pids), nil
}

// jobPIDs returns the process IDs currently assigned to t.job. It holds t.mu
// across QueryInformationJobObject so wait() cannot close the job handle
// concurrently. Returns nil, nil once the job has been closed.
func (t *cxTree) jobPIDs() ([]uint32, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.job == 0 {
		return nil, nil
	}
	return queryJobPIDs(t.job)
}

// queryJobPIDs queries JobObjectBasicProcessIdList for job.
func queryJobPIDs(job windows.Handle) ([]uint32, error) {
	// JOBOBJECT_BASIC_PROCESS_ID_LIST has two uint32 fields (8 bytes)
	// followed by ULONG_PTR ProcessIdList[...]. Allocate as []uintptr so
	// pointer alignment holds on both 32-bit and 64-bit Windows.
	ptrSize := unsafe.Sizeof(uintptr(0))
	headerWords := int(8 / ptrSize)
	capPIDs := 64
	for range 5 {
		words := make([]uintptr, headerWords+capPIDs)
		sizeBytes := uint32(len(words)) * uint32(ptrSize)
		var retLen uint32
		err := windows.QueryInformationJobObject(job,
			windows.JobObjectBasicProcessIdList,
			uintptr(unsafe.Pointer(&words[0])), sizeBytes, &retLen)
		header := (*[2]uint32)(unsafe.Pointer(&words[0]))
		if errors.Is(err, windows.ERROR_MORE_DATA) {
			need := int(header[0]) + 16
			if need > maxJobPIDs {
				need = maxJobPIDs
			}
			if need <= capPIDs {
				return nil, fmt.Errorf("reading the processes of the job object: %w", err)
			}
			capPIDs = need
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading the processes of the job object: %w", err)
		}
		count := int(header[1])
		if count > len(words)-headerWords {
			count = len(words) - headerWords
		}
		out := make([]uint32, 0, count)
		for i := range count {
			if pid := uint32(words[headerWords+i]); pid != 0 {
				out = append(out, pid)
			}
		}
		return out, nil
	}
	return nil, errors.New("reading the processes of the job object: list kept growing")
}

// queryTCPTable calls GetExtendedTcpTable for AF_INET with tableClass.
func queryTCPTable(tableClass uint32) ([]tcpRow, error) {
	buf, err := queryExtendedTable(procGetExtendedTcpTable, tableClass)
	if err != nil {
		return nil, fmt.Errorf("reading the TCP table of Windows: %w", err)
	}
	rows, ok := parseTCPTableOwnerPID(buf)
	if !ok {
		return nil, errors.New("reading the TCP table of Windows: truncated table")
	}
	return rows, nil
}

// queryUDPTable calls GetExtendedUdpTable for AF_INET with UDP_TABLE_OWNER_PID.
func queryUDPTable() ([]udpRow, error) {
	buf, err := queryExtendedTable(procGetExtendedUdpTable, udpTableOwnerPID)
	if err != nil {
		return nil, fmt.Errorf("reading the UDP table of Windows: %w", err)
	}
	rows, ok := parseUDPTableOwnerPID(buf)
	if !ok {
		return nil, errors.New("reading the UDP table of Windows: truncated table")
	}
	return rows, nil
}

// queryExtendedTable invokes GetExtendedTcpTable or GetExtendedUdpTable,
// growing the buffer as needed when ERROR_INSUFFICIENT_BUFFER is returned.
func queryExtendedTable(proc *windows.LazyProc, tableClass uint32) ([]byte, error) {
	var size uint32
	r, _, _ := proc.Call(0, uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, uintptr(tableClass), 0)
	if r != 0 && syscall.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER {
		return nil, syscall.Errno(r)
	}
	if size < 4 {
		size = 4096
	}
	for range 8 {
		buf := make([]byte, size)
		sz := size
		r, _, _ := proc.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&sz)),
			0, windows.AF_INET, uintptr(tableClass), 0,
		)
		if r == 0 {
			if sz > uint32(len(buf)) {
				sz = uint32(len(buf))
			}
			return buf[:sz], nil
		}
		if syscall.Errno(r) != windows.ERROR_INSUFFICIENT_BUFFER {
			return nil, syscall.Errno(r)
		}
		if sz <= size {
			sz = size + 4096
		} else {
			sz += 4096
		}
		if sz > 64<<20 {
			return nil, errors.New("table larger than 64 MiB")
		}
		size = sz
	}
	return nil, errors.New("table kept growing")
}
