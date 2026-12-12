package remote

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Port is the TCP port that a machine is asked at when its config.json
// names no other ("cx.remote_port").
const Port = 51821

// protocol is the first word of the machine that asks. A machine that
// knows another protocol refuses.
const protocol = "cx-remote/1"

// The commands that can be asked for.
const (
	CommandList    = "list"
	CommandStart   = "start"
	CommandStop    = "stop"
	CommandRestart = "restart"
	CommandLogs    = "logs"
)

// Commands are all of them.
var Commands = []string{CommandList, CommandStart, CommandStop, CommandRestart, CommandLogs}

// The limits (docs/design/CX-and-the-tunnel.md, section 6).
const (
	// MaxRequest is the most bytes of a line that the machine that is
	// asked reads.
	MaxRequest = 4096
	// MaxLines is the most lines of a log that an answer has, and Lines
	// how many it has when the request names no number.
	MaxLines = 200
	Lines    = 50
	// MaxAnswer is the most bytes of an answer. A log that is longer
	// loses its first lines.
	MaxAnswer = 256 << 10
	// MaxConns is how many connections are served at once, and
	// MaxConnsOfOne how many of one address.
	MaxConns      = 8
	MaxConnsOfOne = 2
	// Timeout is how long a connection has to say what it asks, and
	// AnswerTimeout how long the asker waits for the answer after that:
	// a restart is a stop and a start.
	Timeout       = 10 * time.Second
	AnswerTimeout = 30 * time.Second
	// maxName is the most bytes of the name of an instance in a request;
	// no instance has a longer one.
	maxName = 64
	// maxError is the most bytes of an error in an answer.
	maxError = 512
)

// ErrRefused is the one answer to everything that a machine does not do
// for the one who asks. It does not say why: a peer does not learn which
// instances there are.
var ErrRefused = errors.New("refused")

// Refuse is ErrRefused with why, for the log of the machine that
// refuses. The peer is not told why.
func Refuse(format string, args ...any) error {
	return &refusal{why: fmt.Sprintf(format, args...)}
}

type refusal struct{ why string }

func (r *refusal) Error() string { return "refused: " + r.why }
func (r *refusal) Unwrap() error { return ErrRefused }

// Request is what is asked for.
type Request struct {
	// Command is one of Commands.
	Command string
	// Name is the name of the instance; "" for the list.
	Name string
	// Lines is how many lines of the log are asked for; 0 is Lines.
	Lines int
}

// Instance is what a peer is told of an instance that is open to it: how
// it is, and nothing of what it runs.
type Instance struct {
	Name  string `json:"name"`
	State string `json:"state"`
	// StartedAt and EndedAt are when the process was started and ended
	// last, in RFC 3339; "" when it was not.
	StartedAt string `json:"started_at,omitempty"`
	EndedAt   string `json:"ended_at,omitempty"`
	// Exited says that the process ended by itself, with Code or by
	// Signal.
	Exited bool   `json:"exited,omitempty"`
	Code   int    `json:"code,omitempty"`
	Signal string `json:"signal,omitempty"`
	// Problem says that the process could not be started, or that
	// something else is wrong with the instance. What it is, the log of
	// the server of that machine says: it can name files of the machine.
	Problem bool `json:"problem,omitempty"`
}

// Result is the answer to a request that was done.
type Result struct {
	// Instances are the instances that are open to the one who asked,
	// for the list; for start, stop and restart the one instance as it is
	// after.
	Instances []Instance `json:"instances"`
	// Lines are the last lines of the log, for logs.
	Lines []string `json:"lines"`
}

// The lines of the connection.
type (
	helloLine struct {
		Protocol string `json:"tuntap"`
		Key      string `json:"key"`
		Number   string `json:"number"`
	}
	numberLine struct {
		Number  string `json:"number,omitempty"`
		Refused bool   `json:"refused,omitempty"`
	}
	requestLine struct {
		Command string `json:"command"`
		Name    string `json:"name"`
		Lines   int    `json:"lines"`
		Proof   string `json:"proof"`
	}
	answerLine struct {
		Refused   bool       `json:"refused,omitempty"`
		Error     string     `json:"error,omitempty"`
		Instances []Instance `json:"instances,omitempty"`
		Lines     []string   `json:"lines,omitempty"`
	}
	proofLine struct {
		Proof string `json:"proof"`
	}
)

// refusedLine is the one line of a refusal.
var refusedLine = []byte(`{"refused":true}`)

// errTooLong says that a line is longer than the reader takes.
var errTooLong = errors.New("the line is longer than is taken")

// readLine reads one line of at most limit bytes, without its end. A
// line that is longer is an error, and so is the end of the connection
// before the end of the line.
func readLine(r *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		part, err := r.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > limit+1 {
			return nil, errTooLong
		}
		switch {
		case err == nil:
			return bytes.TrimRight(line, "\r\n"), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, err
		}
	}
}

// decode reads a line as v: one JSON value with the fields of v and no
// other.
func decode(line []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("more than one value")
	}
	return nil
}

// writeLine writes v as one line.
func writeLine(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return writeRaw(w, data)
}

// writeRaw writes the line as it is.
func writeRaw(w io.Writer, line []byte) error {
	_, err := w.Write(append(bytes.Clone(line), '\n'))
	return err
}

// bytesOf reads the hex of exactly size bytes.
func bytesOf(text string, size int) ([]byte, error) {
	if len(text) != 2*size {
		return nil, fmt.Errorf("it has %d characters, and not %d", len(text), 2*size)
	}
	return hex.DecodeString(text)
}

// validRequest says what is wrong with a request, before anything is
// done with it.
func validRequest(req Request) error {
	known := false
	for _, command := range Commands {
		known = known || command == req.Command
	}
	switch {
	case !known:
		return fmt.Errorf("%q is no command of the remote start", req.Command)
	case req.Command == CommandList && req.Name != "":
		return errors.New("the list takes no name")
	case req.Command != CommandList && req.Name == "":
		return fmt.Errorf("%s takes the name of an instance", req.Command)
	case len(req.Name) > maxName:
		return errors.New("the name is longer than the name of an instance")
	case req.Lines < 0 || req.Lines > MaxLines:
		return fmt.Errorf("an answer has at most %d lines of a log", MaxLines)
	case req.Lines != 0 && req.Command != CommandLogs:
		return fmt.Errorf("%s takes no number of lines", req.Command)
	}
	return nil
}
