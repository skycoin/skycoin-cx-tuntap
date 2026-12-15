package svc

import (
	"encoding/binary"
	"errors"
	"runtime"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

func buildTCPTable(rows []tcpRow) []byte {
	buf := make([]byte, 4+len(rows)*mibTCPRowOwnerPIDSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(rows)))
	for i, r := range rows {
		off := 4 + i*mibTCPRowOwnerPIDSize
		binary.LittleEndian.PutUint32(buf[off:off+4], r.state)
		copy(buf[off+4:off+8], r.localAddr[:])
		binary.BigEndian.PutUint16(buf[off+8:off+10], r.localPort)
		copy(buf[off+12:off+16], r.remoteAddr[:])
		binary.BigEndian.PutUint16(buf[off+16:off+18], r.remotePort)
		binary.LittleEndian.PutUint32(buf[off+20:off+24], r.pid)
	}
	return buf
}

func buildUDPTable(rows []udpRow) []byte {
	buf := make([]byte, 4+len(rows)*mibUDPRowOwnerPIDSize)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(len(rows)))
	for i, r := range rows {
		off := 4 + i*mibUDPRowOwnerPIDSize
		copy(buf[off:off+4], r.localAddr[:])
		binary.BigEndian.PutUint16(buf[off+4:off+6], r.localPort)
		binary.LittleEndian.PutUint32(buf[off+8:off+12], r.pid)
	}
	return buf
}

func TestParseAndMatchTCPListener(t *testing.T) {
	wild := [4]byte{0, 0, 0, 0}
	lan := [4]byte{192, 168, 1, 10}
	job := []uint32{100, 101}

	rows := []tcpRow{
		{state: mibTCPStateListen, localAddr: loopbackV4, localPort: 7007, pid: 100},
		{state: mibTCPStateListen, localAddr: wild, localPort: 7008, pid: 100},
		{state: mibTCPStateListen, localAddr: lan, localPort: 7009, pid: 100},
		{state: mibTCPStateListen, localAddr: loopbackV4, localPort: 7010, pid: 200},
		// Mixed ownership on 7011 (SO_REUSEADDR hijack by another process): must fail.
		{state: mibTCPStateListen, localAddr: loopbackV4, localPort: 7011, pid: 100},
		{state: mibTCPStateListen, localAddr: loopbackV4, localPort: 7011, pid: 200},
		// Non-LISTEN state on 7012 must not satisfy listener check.
		{state: mibTCPStateEstab, localAddr: loopbackV4, localPort: 7012, pid: 100},
		// Child process in same job on 7013.
		{state: mibTCPStateListen, localAddr: loopbackV4, localPort: 7013, pid: 101},
	}
	parsed, ok := parseTCPTableOwnerPID(buildTCPTable(rows))
	if !ok || len(parsed) != len(rows) {
		t.Fatalf("parseTCPTableOwnerPID returned %d rows, ok=%v; want %d", len(parsed), ok, len(rows))
	}

	for _, tc := range []struct {
		name string
		port uint16
		want bool
	}{
		{"own loopback listener", 7007, true},
		{"wildcard 0.0.0.0 refused", 7008, false},
		{"LAN interface refused", 7009, false},
		{"other process refused", 7010, false},
		{"mixed owner refused", 7011, false},
		{"non-LISTEN row refused", 7012, false},
		{"child in same job accepted", 7013, true},
		{"nobody listening", 7999, false},
		{"port 0", 0, false},
	} {
		if got := ownsLoopbackTCPListener(parsed, tc.port, job); got != tc.want {
			t.Errorf("%s (port %d): got %v, want %v", tc.name, tc.port, got, tc.want)
		}
	}
	if ownsLoopbackTCPListener(parsed, 7007, nil) {
		t.Error("empty job PIDs must fail closed")
	}
	if _, ok := parseTCPTableOwnerPID([]byte{1, 0, 0, 0, 0}); ok {
		t.Error("truncated TCP table was accepted")
	}
	if _, ok := parseTCPTableOwnerPID(nil); ok {
		t.Error("nil TCP table was accepted")
	}
}

func TestParseAndMatchTCPPeer(t *testing.T) {
	job := []uint32{100}
	rows := []tcpRow{
		{state: mibTCPStateEstab, localAddr: loopbackV4, localPort: 7007, remoteAddr: loopbackV4, remotePort: 50123, pid: 100},
		{state: mibTCPStateEstab, localAddr: loopbackV4, localPort: 7007, remoteAddr: loopbackV4, remotePort: 50124, pid: 200},
		{state: mibTCPStateCloseWait, localAddr: loopbackV4, localPort: 7007, remoteAddr: loopbackV4, remotePort: 50125, pid: 100},
		{state: 11 /* TIME_WAIT */, localAddr: loopbackV4, localPort: 7007, remoteAddr: loopbackV4, remotePort: 50126, pid: 100},
		{state: mibTCPStateListen, localAddr: loopbackV4, localPort: 7007, remoteAddr: loopbackV4, remotePort: 50127, pid: 100},
	}
	parsed, ok := parseTCPTableOwnerPID(buildTCPTable(rows))
	if !ok {
		t.Fatal("parseTCPTableOwnerPID failed")
	}
	if !ownsLoopbackTCPPeer(parsed, 7007, 50123, job) {
		t.Error("established peer owned by job was refused")
	}
	if ownsLoopbackTCPPeer(parsed, 7007, 50124, job) {
		t.Error("established peer owned by another process was accepted")
	}
	if !ownsLoopbackTCPPeer(parsed, 7007, 50125, job) {
		t.Error("CLOSE_WAIT peer owned by job was refused")
	}
	if ownsLoopbackTCPPeer(parsed, 7007, 50126, job) {
		t.Error("TIME_WAIT row was accepted")
	}
	if ownsLoopbackTCPPeer(parsed, 7007, 50127, job) {
		t.Error("LISTEN row was accepted as peer")
	}
	if ownsLoopbackTCPPeer(parsed, 7007, 59999, job) {
		t.Error("non-existent peer was accepted")
	}
}

func TestParseAndMatchUDPSocket(t *testing.T) {
	wild := [4]byte{0, 0, 0, 0}
	job := []uint32{100}
	rows := []udpRow{
		{localAddr: loopbackV4, localPort: 8001, pid: 100},
		{localAddr: wild, localPort: 8002, pid: 100},
		{localAddr: loopbackV4, localPort: 8003, pid: 200},
		{localAddr: loopbackV4, localPort: 8004, pid: 100},
		{localAddr: loopbackV4, localPort: 8004, pid: 200},
	}
	parsed, ok := parseUDPTableOwnerPID(buildUDPTable(rows))
	if !ok || len(parsed) != len(rows) {
		t.Fatalf("parseUDPTableOwnerPID returned %d rows, ok=%v", len(parsed), ok)
	}
	if !ownsLoopbackUDPSocket(parsed, 8001, job) {
		t.Error("own loopback UDP socket was refused")
	}
	if ownsLoopbackUDPSocket(parsed, 8002, job) {
		t.Error("wildcard 0.0.0.0 UDP socket was accepted")
	}
	if ownsLoopbackUDPSocket(parsed, 8003, job) {
		t.Error("another process's UDP socket was accepted")
	}
	if ownsLoopbackUDPSocket(parsed, 8004, job) {
		t.Error("mixed-owner UDP socket was accepted")
	}
	if ownsLoopbackUDPSocket(parsed, 8999, job) {
		t.Error("unbound UDP port was accepted")
	}
	if _, ok := parseUDPTableOwnerPID([]byte{1, 0, 0, 0, 1, 2}); ok {
		t.Error("truncated UDP table was accepted")
	}
}

func TestNonWindowsPortOwnerFailsClosed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has real port ownership checks")
	}
	var tree cxTree
	if ok, err := tree.OwnsListener("tcp", 7007); ok || !errors.Is(err, cxmgr.ErrPortCheckUnsupported) {
		t.Errorf("OwnsListener returned (%v, %v); want (false, ErrPortCheckUnsupported)", ok, err)
	}
	if ok, err := tree.OwnsTCPPeer(7007, 50000); ok || !errors.Is(err, cxmgr.ErrPortCheckUnsupported) {
		t.Errorf("OwnsTCPPeer returned (%v, %v); want (false, ErrPortCheckUnsupported)", ok, err)
	}
}
