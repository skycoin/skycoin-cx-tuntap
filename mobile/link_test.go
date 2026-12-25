//go:build !windows

package mobile

import (
	"bufio"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// linked is a link, and the end of it that the app has.
func linked(t *testing.T) (*link, *net.UnixConn) {
	t.Helper()
	// A pair needs no path: a shell of Android may make no socket in a folder.
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	var ends [2]*net.UnixConn
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "link")
		c, err := net.FileConn(f) // it takes a copy of the descriptor
		if err := errors.Join(err, f.Close()); err != nil {
			t.Fatal(err)
		}
		ends[i] = c.(*net.UnixConn)
	}
	conn, app := ends[0], ends[1]
	l := &link{conn: conn}
	t.Cleanup(func() {
		app.Close()
		for range 2 { // asked again, it does nothing
			if err := l.close(); err != nil {
				t.Errorf("closing the link: %v", err)
			}
		}
		l.drop()
	})
	return l, app
}

// The adapter comes with its own message, whatever stands around it in one
// read, and what is written into it at the one end is read at the other.
func TestLinkGivesTheAdapter(t *testing.T) {
	l, app := linked(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	lines := `{"network":{"addresses":["192.168.1.7/24"],"names":["192.168.1.1"],"way6":true}}` + "\n" +
		`{"blocks":true}` + "\n" + `{"on":true}` + "\n" + `{"on":fal`
	if _, _, err := app.WriteMsgUnix([]byte(lines), unix.UnixRights(int(w.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Write([]byte("se}\n")); err != nil {
		t.Fatal(err)
	}

	m, err := l.read()
	if err != nil || m.Network == nil || !m.Network.Way6 || m.adapter != none {
		t.Fatalf("the network: %+v, %v", m, err)
	}
	if m, err = l.read(); err != nil || m.Blocks == nil || !*m.Blocks {
		t.Fatalf("the setting: %+v, %v", m, err)
	}
	m, err = l.read()
	if err != nil || m.On == nil || !*m.On || m.adapter == none {
		t.Fatalf("on: %+v, %v", m, err)
	}
	if flags, err := unix.FcntlInt(uintptr(m.adapter), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("a program that is started would get the adapter: %#x, %v", flags, err)
	}
	if _, err := unix.Write(m.adapter, []byte("packet")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Close(m.adapter); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 16)
	if n, err := r.Read(b); err != nil || string(b[:n]) != "packet" {
		t.Errorf("read %q, %v", b[:n], err)
	}
	if m, err = l.read(); err != nil || m.On == nil || *m.On || m.adapter != none {
		t.Fatalf("off: %+v, %v", m, err)
	}
	app.Close()
	if _, err := l.read(); !errors.Is(err, io.EOF) {
		t.Errorf("after the app went away: %v", err)
	}
}

// The app reads the settings as Program.java and TuntapService.java do: one
// line, and these names in it.
func TestLinkSaysTheSettings(t *testing.T) {
	l, app := linked(t)
	made := settingsOf(firstConfig())
	if err := l.write(toApp{Settings: &made}); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(app).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	want := `{"settings":{"addresses":["10.10.0.2/32","fd74:756e:7461:70::2/128"],` +
		`"routes":["0.0.0.0/0","10.10.0.0/24","::/0","fd74:756e:7461:70::/64"],` +
		`"names":["192.0.2.53","192.0.2.54"],"mtu":1420}}` + "\n"
	if line != want {
		t.Errorf("the app reads %s\nwant %s", line, want)
	}
}

// A descriptor that no message took is closed with the link.
func TestLinkDropsWhatNobodyTook(t *testing.T) {
	l, app := linked(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if _, _, err := app.WriteMsgUnix([]byte(`{"blocks":false}`+"\n"), unix.UnixRights(int(w.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := l.read(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	l.drop()
	// Every end that writes is closed now, so the pipe is at its end.
	if n, err := r.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Errorf("read %d, %v: the descriptor is still open", n, err)
	}
}

// More descriptors than the app has adapters end the link, and none of them
// stays open.
func TestLinkRefusesTooManyDescriptors(t *testing.T) {
	for _, many := range []int{maxFDs + 1, 8, 64, 250} {
		l, app := linked(t)
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		fds := slices.Repeat([]int{int(w.Fd())}, many)
		if _, _, err := app.WriteMsgUnix([]byte(`{"on":true}`+"\n"), unix.UnixRights(fds...), nil); err != nil {
			t.Fatal(err)
		}
		if m, err := l.read(); err == nil {
			t.Errorf("%d: read %+v", many, m)
		}
		if len(l.fds) != many {
			t.Errorf("%d came, and %d are known", many, len(l.fds))
		}
		l.drop()
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		// The pipe is at its end only when every copy is closed.
		if err := r.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if n, err := r.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Errorf("%d: read %d, %v: a descriptor is still open", many, n, err)
		}
		r.Close()
	}
}

func TestLinkRefuses(t *testing.T) {
	for name, line := range map[string]string{
		"on without an adapter": `{"on":true}` + "\n",
		"no JSON":               "hello\n",
		"no end":                strings.Repeat(" ", maxLine+4097),
	} {
		t.Run(name, func(t *testing.T) {
			l, app := linked(t)
			go func() { _, _ = app.Write([]byte(line)) }()
			if m, err := l.read(); err == nil {
				t.Errorf("read %+v", m)
			}
		})
	}
}
