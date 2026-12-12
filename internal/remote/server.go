package remote

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/skycoin/tuntap/internal/key"
)

// Host is what the machine that is asked gives the server: its peers, its
// key, and what does the commands.
type Host interface {
	// PeerKey returns the public key of the peer of config.json that has
	// the address in the tunnel; false when no peer has it.
	PeerKey(from netip.Addr) (key.Key, bool)
	// Private returns the private key of this machine. The server keeps
	// it for one computation and clears its copy.
	Private() (key.Private, error)
	// Do does what the peer with the address asked for, when the peer
	// may ask it. The proof of the request held. ErrRefused is the
	// answer when the peer may not; every other error is told to the
	// peer as it is, so it says nothing that a peer should not read.
	Do(from netip.Addr, req Request) (Result, error)
}

// Server takes what peers ask. It serves the listeners it is given, and
// holds all of them to the limits together.
type Server struct {
	host Host
	logf func(format string, args ...any)
	// timeout is Timeout; the tests make it short.
	timeout time.Duration

	mu     sync.Mutex
	conns  map[net.Conn]netip.Addr
	closed bool
	// unsaid counts the refusals that the log did not get a line for,
	// since saidAt: a peer cannot fill the log.
	unsaid int
	saidAt time.Time
	// handlers counts the goroutines of the connections (rule C3).
	handlers sync.WaitGroup
}

// NewServer returns a server for the host. logf is where it says what it
// refused.
func NewServer(host Host, logf func(format string, args ...any)) *Server {
	return &Server{host: host, logf: logf, timeout: Timeout,
		conns: make(map[net.Conn]netip.Addr)}
}

// Serve takes the connections of ln until ln is closed, which is no
// error, or fails. Each connection has a goroutine of the server, which
// Close waits for.
func (s *Server) Serve(ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		from, ok := addrOf(conn.RemoteAddr())
		if !ok || !s.admit(conn, from) {
			// No line is written here: nothing waits for a machine that
			// does not read.
			if err := conn.Close(); err != nil {
				s.logf("cx remote: closing a connection that was not taken: %v", err)
			}
			continue
		}
		go s.handle(conn, from)
	}
}

// admit takes the connection when the limits let it, and counts its
// goroutine.
func (s *Server) admit(conn net.Conn, from netip.Addr) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	ofOne := 0
	for _, addr := range s.conns {
		if addr == from {
			ofOne++
		}
	}
	if len(s.conns) >= MaxConns || ofOne >= MaxConnsOfOne {
		s.refusedLocked(from, "too many connections at once")
		return false
	}
	s.conns[conn] = from
	s.handlers.Add(1)
	return true
}

// Close closes every connection and waits until their goroutines ended.
// The listeners are closed by the one who made them, before this. A
// server that was closed takes no connection any more.
func (s *Server) Close() {
	s.mu.Lock()
	s.closed = true
	for conn := range s.conns {
		// The goroutine of the connection closes it too, and says what
		// that gave; here it only ends what the goroutine waits in.
		_ = conn.SetDeadline(time.Now())
	}
	s.mu.Unlock()
	s.handlers.Wait()
}

// handle is the goroutine of one connection: one request, and its
// answer.
func (s *Server) handle(conn net.Conn, from netip.Addr) {
	defer s.handlers.Done()
	defer func() {
		// The place is free before the connection is closed, in this
		// order: the asker waits for the close (ended, in ask.go), and
		// its next request finds the place free.
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			s.logf("cx remote: closing the connection of %s: %v", from, err)
		}
	}()
	if why := s.serve(conn, from); why != "" {
		s.refused(from, why)
		// The one answer to everything that is not done. A peer that is
		// gone does not get it, and that is all there is to say.
		_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
		_ = writeRaw(conn, refusedLine)
	}
}

// serve reads the request of the connection, checks it, and answers. It
// returns why the request is refused, for the log of this machine; ""
// when it was answered, or when the connection ended.
func (s *Server) serve(conn net.Conn, from netip.Addr) (why string) {
	if err := s.limit(conn); err != nil {
		return "the connection takes no time limit: " + err.Error()
	}
	r := bufio.NewReaderSize(conn, MaxRequest+2)

	// 1. The address is that of a peer, and the key is the key of that
	// peer.
	line, err := readLine(r, MaxRequest)
	if err != nil {
		return "its first line could not be read: " + err.Error()
	}
	var hello helloLine
	if err := decode(line, &hello); err != nil || hello.Protocol != protocol {
		return "its first line is not that of the remote start"
	}
	askerNumber, err := bytesOf(hello.Number, numberSize)
	if err != nil {
		return "it gave no number"
	}
	asker, err := key.Parse(hello.Key)
	if err != nil {
		return "it gave no public key"
	}
	peer, ok := s.host.PeerKey(from)
	if !ok {
		return "its address is that of no peer"
	}
	if peer != asker {
		return "its public key is not the key of the peer with its address"
	}

	// 2. A number of this machine, for this connection and no other: a
	// request that was sent before has another number in its proof.
	number := make([]byte, numberSize)
	if _, err := rand.Read(number); err != nil {
		return "no number could be made: " + err.Error()
	}
	if err := writeLine(conn, numberLine{Number: hex.EncodeToString(number)}); err != nil {
		return ""
	}

	// 3. The request, with the proof that the server of the peer sent it.
	line, err = readLine(r, MaxRequest)
	if err != nil {
		return "its request could not be read: " + err.Error()
	}
	var asked requestLine
	if err := decode(line, &asked); err != nil {
		return "its request is not one"
	}
	req := Request{Command: asked.Command, Name: asked.Name, Lines: asked.Lines}
	if err := validRequest(req); err != nil {
		return "its request cannot be done: " + err.Error()
	}
	proof, err := bytesOf(asked.Proof, proofSize)
	if err != nil {
		return "its request has no proof"
	}
	private, err := s.host.Private()
	if err != nil {
		return "the private key of this machine cannot be read: " + err.Error()
	}
	k, err := proofKey(private, asker, asker, private.Public())
	private.Clear()
	if err != nil {
		return err.Error()
	}
	defer clear(k)
	if !hmac.Equal(proof, proveRequest(k, askerNumber, number, req)) {
		return "the proof of its request does not hold"
	}

	// 4. The instance is one that is open to the peer: the host says.
	result, err := s.host.Do(from, req)
	if errors.Is(err, ErrRefused) {
		var r *refusal
		if errors.As(err, &r) {
			return r.why
		}
		return "it may not ask this"
	}
	answer := answerLine{Instances: result.Instances, Lines: result.Lines}
	if err != nil {
		answer = answerLine{Error: oneLine(err.Error())}
	}
	data := marshalAnswer(answer)
	// The command may have taken its time: the answer has a time of its
	// own.
	if err := s.limit(conn); err != nil {
		return ""
	}
	if err := writeRaw(conn, data); err != nil {
		s.logf("cx remote: the answer to %s could not be sent: %v", from, err)
		return ""
	}
	if err := writeLine(conn, proofLine{Proof: hex.EncodeToString(
		proveAnswer(k, askerNumber, number, data))}); err != nil {
		s.logf("cx remote: the answer to %s could not be sent: %v", from, err)
	}
	return ""
}

// limit gives the connection its time from now. A server that is closing
// gives it none: Close ended what the connection waited in, and a time
// that is set after that would let it wait again.
func (s *Server) limit(conn net.Conn) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return conn.SetDeadline(time.Now())
	}
	return conn.SetDeadline(time.Now().Add(s.timeout))
}

// marshalAnswer is the line of the answer, held to MaxAnswer: a log that
// is too long loses its first lines.
func marshalAnswer(answer answerLine) []byte {
	if len(answer.Lines) > MaxLines {
		answer.Lines = answer.Lines[len(answer.Lines)-MaxLines:]
	}
	for {
		data, err := json.Marshal(answer)
		if err != nil {
			// Strings and numbers: it does not happen.
			return []byte(`{"error":"the answer could not be made"}`)
		}
		if len(data) <= MaxAnswer || len(answer.Lines) == 0 {
			return data
		}
		answer.Lines = answer.Lines[(len(answer.Lines)+1)/2:]
	}
}

// oneLine is what an error says, as one line of at most maxError bytes.
func oneLine(said string) string {
	said = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, said)), " ")
	if len(said) > maxError {
		said = strings.ToValidUTF8(said[:maxError], "")
	}
	return said
}

// refused says in the log that a request was refused, and why: once a
// second at most, with the count of those that were not said.
func (s *Server) refused(from netip.Addr, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refusedLocked(from, why)
}

func (s *Server) refusedLocked(from netip.Addr, why string) {
	now := time.Now()
	if now.Sub(s.saidAt) < time.Second {
		s.unsaid++
		return
	}
	more := ""
	if s.unsaid > 0 {
		more = fmt.Sprintf(" (%d more were refused before it, and are not said one by one)", s.unsaid)
	}
	s.unsaid, s.saidAt = 0, now
	s.logf("cx remote: %s is refused: %s%s", from, why, more)
}

// addrOf is the address that a connection comes from.
func addrOf(a net.Addr) (netip.Addr, bool) {
	if a == nil {
		return netip.Addr{}, false
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}, false
	}
	return ap.Addr().Unmap().WithZone(""), true
}
