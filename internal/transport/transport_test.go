package transport

import (
	"errors"
	"strings"
	"testing"
)

// TestAPortErrorIsOneSentence proves that what the system said is in the
// sentence of a PortError, and that the sentence has one full stop. The
// errors of Windows end with one of their own.
func TestAPortErrorIsOneSentence(t *testing.T) {
	cases := []struct {
		name string
		said string
	}{
		{"the words of Windows",
			"listen udp :51820: bind: Only one usage of each socket address " +
				"(protocol/network address/port) is normally permitted."},
		{"the words of macOS and of Linux",
			"listen udp :51820: bind: address already in use"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			said := errors.New(c.said)
			err := error(&PortError{Port: 51820, Err: said})
			words := strings.TrimSuffix(c.said, ".")
			want := "cannot listen on the UDP port 51820: " + words +
				". Another program may have the port; give the hub another " +
				"port in config.json"
			if got := err.Error(); got != want {
				t.Fatalf("the error says\n  %q\nand want is\n  %q", got, want)
			}
			if strings.Contains(err.Error(), "..") {
				t.Fatalf("the error has two full stops in a row: %q", err)
			}
			// What the system said stays reachable.
			if !errors.Is(err, said) {
				t.Fatalf("errors.Is does not find what the system said in %q", err)
			}
		})
	}
}

// TestAPortErrorNamesItsProtocol: the port of WireGuard is a UDP port and
// the port of the transport on SSH a TCP port, and the sentence says
// which: an administrator looks for the other program by it.
func TestAPortErrorNamesItsProtocol(t *testing.T) {
	said := errors.New("listen tcp :51820: bind: address already in use")
	err := error(&PortError{Port: 51820, TCP: true, Err: said})
	want := "cannot listen on the TCP port 51820: listen tcp :51820: bind: " +
		"address already in use. Another program may have the port; give " +
		"the hub another port in config.json"
	if got := err.Error(); got != want {
		t.Fatalf("the error says\n  %q\nand want is\n  %q", got, want)
	}
	if !errors.Is(err, said) {
		t.Fatalf("errors.Is does not find what the system said in %q", err)
	}
	if udp := (&PortError{Port: 51820, Err: said}).Error(); !strings.Contains(udp, "the UDP port 51820") {
		t.Errorf("without TCP the error says %q; want the UDP port", udp)
	}
}
