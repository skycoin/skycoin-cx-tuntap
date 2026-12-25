//go:build !windows

package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"

	"golang.org/x/sys/unix"
)

// The link between the app and the program: one connection over a Unix
// socket, and one message of JSON in a line. The app starts the program,
// connects, and reads the settings; it closes the connection to end the
// program.
//
//	app      {"network": {...}}   the network that the phone uses now,
//	                              and {} when it has none
//	         {"blocks": true}     "Block connections without VPN" is on
//	         {"on": true}         here is the adapter: its file descriptor
//	                              comes with this line
//	         {"on": false}        the user turned tuntap off
//	         {"app": {...}}       the answer to "who" (apps.go)
//	         {"call": {...}}      the page asks for something (page.go)
//	program  {"settings": {...}}  what the adapter is made with, once
//	         {"up": true}         the answer to "on", with "error" when the
//	                              adapter did not come up, and with
//	                              "decides", the program that decides
//	         {"decides": "..."}   another program decides now, or none
//	         {"who": {...}}       whose is this connection
//	         {"answer": {...}}    the answer to "call"
type fromApp struct {
	Network *Network `json:"network"`
	Blocks  *bool    `json:"blocks"`
	On      *bool    `json:"on"`
	App     *named   `json:"app"`
	Call    *call    `json:"call"`

	// adapter is the descriptor that came with "on": true, and none (-1)
	// in every other message. The one who reads the message has it to
	// close. It is no os.File: that one would change whether a read of it
	// waits, which is one setting for all the copies of a descriptor.
	adapter int
}

type toApp struct {
	Settings *settings `json:"settings,omitempty"`
	Up       *bool     `json:"up,omitempty"`
	Error    string    `json:"error,omitempty"`
	Decides  *string   `json:"decides,omitempty"`
	Who      *who      `json:"who,omitempty"`
	Answer   *answer   `json:"answer,omitempty"`
}

// answer is what the page is told, to the call with the same ID.
type answer struct {
	ID   uint64 `json:"id"`
	Body any    `json:"body"`
}

// none is no descriptor.
const none = -1

// maxLine is the longest message that is read.
const maxLine = 64 << 10

const (
	// mostSent is how many descriptors the kernel lets one message have
	// (SCM_MAX_FD). There is room for all of them, for one that finds none
	// may stay open with nobody who knows its number.
	mostSent = 253
	// maxFDs is how many may wait for their message. The app sends one with
	// each "on".
	maxFDs = 4
)

type link struct {
	conn *net.UnixConn
	// kept is what was read after the last line, and fds the descriptors
	// that no message took yet. Only the reader has them.
	kept []byte
	fds  []int

	writing sync.Mutex
}

// read waits for the next message of the app.
func (l *link) read() (fromApp, error) {
	for {
		if end := bytes.IndexByte(l.kept, '\n'); end >= 0 {
			m := fromApp{adapter: none}
			err := json.Unmarshal(l.kept[:end], &m)
			l.kept = l.kept[end+1:]
			if err != nil {
				return m, fmt.Errorf("a message of the app: %w", err)
			}
			if m.On != nil && *m.On {
				if len(l.fds) == 0 {
					return m, errors.New("the app sent no adapter with its message")
				}
				m.adapter = l.fds[0]
				l.fds = l.fds[1:]
			}
			return m, nil
		}
		if len(l.kept) > maxLine {
			return fromApp{}, errors.New("a message of the app is too long")
		}
		if err := l.more(); err != nil {
			return fromApp{}, err
		}
	}
}

// more reads what the app sent next, with the descriptors in it.
func (l *link) more() error {
	b, oob := make([]byte, 4096), make([]byte, unix.CmsgSpace(mostSent*4))
	n, oobn, flags, _, err := l.conn.ReadMsgUnix(b, oob)
	if err != nil {
		return err
	}
	l.kept = append(l.kept, b[:n]...)
	controls, err := unix.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		return err
	}
	for _, control := range controls {
		fds, err := unix.ParseUnixRights(&control)
		if err != nil {
			return err
		}
		// No CX process gets them: package net takes them with
		// MSG_CMSG_CLOEXEC.
		l.fds = append(l.fds, fds...)
	}
	if flags&unix.MSG_CTRUNC != 0 || len(l.fds) > maxFDs {
		return errors.New("the app sent more descriptors than it has adapters")
	}
	return nil
}

func (l *link) write(m toApp) error {
	line, err := json.Marshal(m)
	if err != nil {
		return err
	}
	l.writing.Lock()
	defer l.writing.Unlock()
	_, err = l.conn.Write(append(line, '\n'))
	return err
}

// close ends the link, and with it the reading. Asked again, it does
// nothing.
func (l *link) close() error {
	if err := l.conn.Close(); !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// drop closes the descriptors that no message took. The reader has ended.
func (l *link) drop() {
	for _, fd := range l.fds {
		_ = unix.Close(fd)
	}
	l.fds = nil
}
