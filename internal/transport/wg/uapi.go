package wg

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	wgdevice "golang.zx2c4.com/wireguard/device"

	"github.com/skycoin/tuntap/internal/key"
	"github.com/skycoin/tuntap/internal/transport"
)

// logger is what WireGuard logs with. It says nothing at its verbose
// level: that is chatter, and it names a peer for every packet. Its errors
// go to the log of the transport, with the private key taken out if a line
// ever had it in. A line that comes again and again is said now and then
// (lineRepeats).
//
// WireGuard logs from its own goroutines, and one of them can log after
// Close returned (see Close). So the logger has the forms of the key for
// itself, and reads nothing of the transport that changes after the start.
func (t *Transport) logger() *wgdevice.Logger {
	forms := t.secrets
	repeats := newRepeats()
	return &wgdevice.Logger{
		Verbosef: wgdevice.DiscardLogf,
		Errorf: func(format string, args ...any) {
			line := redact(fmt.Sprintf(format, args...), forms)
			// Set from every line, said or not: the last error is the
			// nearest to a reason there is when the transport stops.
			t.lastErr.set(errors.New(line))
			say, came := repeats.note(line)
			if !say {
				return
			}
			if came > 0 {
				t.opts.Logf("wireguard: %s (and %d more times since it was "+
					"said last)", line, came)
				return
			}
			t.opts.Logf("wireguard: %s", line)
		},
	}
}

// readUAPI reads what the "get" of the configuration protocol of WireGuard
// says: the port, and of each peer the endpoint, the time of the last
// handshake and the counters. The peers come back by their public keys.
//
// The same text holds the private key, and the preshared key of each peer
// (there is none). Those lines are passed over here: nothing of them is
// kept, and no error of this function quotes a line.
func readUAPI(data []byte) (uint16, []transport.PeerStatus, error) {
	var (
		port  uint16
		peers = []transport.PeerStatus{}
		cur   *transport.PeerStatus // the peer that the lines are about
		secs  int64                 // of its last handshake
	)
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		name, value, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			return 0, nil, errors.New("WireGuard answered a line that is " +
				"not of its configuration protocol")
		}
		var err error
		switch name {
		case "public_key":
			var k key.Key
			if k, err = key.Parse(value); err == nil {
				peers = append(peers,
					transport.PeerStatus{PublicKey: k.String()})
				cur = &peers[len(peers)-1]
				secs = 0
			}
		case "listen_port":
			var p uint64
			if p, err = strconv.ParseUint(value, 10, 16); err == nil {
				port = uint16(p)
			}
		case "private_key", "preshared_key", "fwmark", "protocol_version",
			"allowed_ip", "persistent_keepalive_interval":
			// Nothing of these is for a status.
		case "endpoint", "last_handshake_time_sec",
			"last_handshake_time_nsec", "tx_bytes", "rx_bytes":
			if cur == nil {
				return 0, nil, fmt.Errorf("WireGuard said %s before it "+
					"named a peer", name)
			}
			err = readPeerLine(cur, name, value, &secs)
		default:
			// A line that a newer WireGuard sends. It is passed over: one
			// of these days it may say something that is nobody's business.
		}
		if err != nil {
			return 0, nil, fmt.Errorf("WireGuard answered %s with something "+
				"that is not of its protocol", name)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, nil, fmt.Errorf("reading what WireGuard answered: %w", err)
	}
	slices.SortFunc(peers, func(a, b transport.PeerStatus) int {
		return strings.Compare(a.PublicKey, b.PublicKey)
	})
	return port, peers, nil
}

// readPeerLine takes what a line of the protocol says about the peer. The
// time of the last handshake comes in two lines: its seconds and the rest,
// so secs passes the seconds from one line to the other.
func readPeerLine(p *transport.PeerStatus, name, value string, secs *int64,
) error {
	switch name {
	case "endpoint":
		p.Endpoint = value
		return nil
	case "last_handshake_time_sec":
		n, err := strconv.ParseInt(value, 10, 64)
		if err == nil {
			*secs = n
			p.LastHandshake = handshakeTime(n, 0)
		}
		return err
	case "last_handshake_time_nsec":
		n, err := strconv.ParseInt(value, 10, 64)
		if err == nil {
			p.LastHandshake = handshakeTime(*secs, n)
		}
		return err
	case "tx_bytes":
		var err error
		p.TxBytes, err = strconv.ParseUint(value, 10, 64)
		return err
	case "rx_bytes":
		var err error
		p.RxBytes, err = strconv.ParseUint(value, 10, 64)
		return err
	}
	return errors.New("not a line about a peer")
}

// handshakeTime is the time of a handshake that WireGuard counts from the
// epoch. Zero seconds and zero nanoseconds say that there was none: the
// time is the zero time, and not the epoch.
func handshakeTime(secs, nsecs int64) time.Time {
	if secs == 0 && nsecs == 0 {
		return time.Time{}
	}
	return time.Unix(secs, nsecs).UTC()
}

// secretForms is the key in every form in which a program may print it:
// hex in either case, and base64 with and without its padding. With the
// clamped form as well, which WireGuard holds: a key that an administrator
// put in the file by hand may not have it.
func secretForms(k key.Key) []string {
	clamped := k
	clamped[0] &= 248
	clamped[31] = (clamped[31] & 127) | 64
	var forms []string
	for _, form := range []key.Key{k, clamped} {
		inHex, b64 := form.String(), form.Base64()
		for _, s := range []string{inHex, strings.ToUpper(inHex), b64,
			strings.TrimSuffix(b64, "=")} {
			if !slices.Contains(forms, s) {
				forms = append(forms, s)
			}
		}
	}
	return forms
}

// redact takes every form of the private key out of a line. WireGuard
// logs no key; this is for the day it does.
func redact(line string, secrets []string) string {
	for _, s := range secrets {
		line = strings.ReplaceAll(line, s, "(private key)")
	}
	return line
}

// withoutSecrets gives err back with the private key taken out of its
// text, when a line of it ever had the key in: an error of WireGuard can
// quote a line of the configuration protocol. An error that is clean is
// given back as it is, what it wraps included.
func (t *Transport) withoutSecrets(err error) error {
	text := err.Error()
	if clean := redact(text, t.secrets); clean != text {
		return errors.New(clean)
	}
	return err
}
