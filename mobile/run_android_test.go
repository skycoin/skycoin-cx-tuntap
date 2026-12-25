package mobile

import (
	"bufio"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// The tests of this file run on Android alone, with "go test -c" and adb. They
// make no adapter and touch no traffic.

// With a config.json that cannot be read the program runs, and the page is
// told what is wrong. A shell of Android may make no socket in a folder, so
// this one runs in the account of the app (run-as, with an app of "-debug").
func TestRunWithABrokenConfig(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, stateFolder), 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, stateFolder, state.ConfigFile)
	if err := os.WriteFile(file, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	r, w := io.Pipe()
	ended := make(chan error, 1)
	go func() {
		err := Run(dir, w)
		w.Close()
		ended <- err
	}()
	out := bufio.NewScanner(r)
	for out.Scan() && out.Text() != Ready {
	}
	go func() { _, _ = io.Copy(io.Discard, r) }()
	app, err := net.Dial("unix", filepath.Join(dir, linkSocket))
	if err != nil {
		t.Fatal(err, <-ended)
	}
	defer app.Close()
	if err := app.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewReader(app)
	read := func() (m struct {
		Settings *settings
		Answer   *struct {
			Body struct {
				Badconfig bool
				Status    struct{ State, Error string }
			}
		}
	}) {
		t.Helper()
		line, err := lines.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatalf("%s: %v", line, err)
		}
		return m
	}
	if m := read(); m.Settings == nil || len(m.Settings.Routes) == 0 {
		t.Errorf("the settings are %+v", m)
	}
	call := `{"call":{"id":1,"name":"snapshot","args":{"conns":false,"logs":[]}}}` + "\n"
	if _, err := app.Write([]byte(call)); err != nil {
		t.Fatal(err)
	}
	if m := read(); m.Answer == nil || !m.Answer.Body.Badconfig || m.Answer.Body.Status.Error == "" {
		t.Errorf("the page is told %+v", m)
	}
	app.Close()
	if err := <-ended; err != nil {
		t.Errorf("the program ended with %v", err)
	}
}

// Real ping sockets, to the phone itself.
func TestPingSockets(t *testing.T) {
	c, err := listenEcho("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	b := make([]byte, 64)
	for id := range maxPings + 10 {
		message := []byte{8, 0, 0, 0, 0x80, 0, 0, 1}
		message[4], message[5] = byte(0x80+id>>8), byte(id)
		sum := checksum(message)
		message[2], message[3] = byte(sum>>8), byte(sum)
		if _, err := c.WriteTo(message, &net.IPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
			t.Fatal(err)
		}
		n, from, err := c.ReadFrom(b)
		if err != nil || n != len(message) || b[0] != 0 || b[4] != message[4] || b[5] != message[5] {
			t.Fatalf("the answer to %d is %x from %v, %v", id, b[:n], from, err)
		}
	}
	if n := len(c.(*pings).sockets); n != maxPings {
		t.Errorf("%d sockets are open, want %d", n, maxPings)
	}
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	return ^uint16(sum + sum>>16)
}
