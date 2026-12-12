package remote

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/skycoin/tuntap/internal/key"
)

// ErrNoProof says that an answer came without the proof that the server
// of the other machine made it: another program answered at its port.
var ErrNoProof = errors.New("the answer has no proof that the server of that machine made it")

// AnswerError is what the other machine said went wrong with a command
// that it took: as that an instance runs already.
type AnswerError struct {
	Said string
}

func (e *AnswerError) Error() string { return e.Said }

// Ask asks the machine at the other end of conn for req, and returns its
// answer. own is the private key of this machine, and asked the public
// key of the machine that is asked, as config.json has it of the peer.
// The caller closes conn.
//
// ErrRefused is the answer of a machine that does not do it; it does not
// say why. An *AnswerError is what went wrong with a command that the
// machine took.
func Ask(conn net.Conn, own key.Private, asked key.Key, req Request) (Result, error) {
	if err := validRequest(req); err != nil {
		return Result{}, err
	}
	if err := conn.SetDeadline(time.Now().Add(Timeout)); err != nil {
		return Result{}, gone(err)
	}
	number := make([]byte, numberSize)
	if _, err := rand.Read(number); err != nil {
		return Result{}, fmt.Errorf("making a number: %w", err)
	}
	if err := writeLine(conn, helloLine{Protocol: protocol, Key: own.Public().String(),
		Number: hex.EncodeToString(number)}); err != nil {
		return Result{}, gone(err)
	}
	r := bufio.NewReaderSize(conn, MaxRequest+2)
	line, err := readLine(r, MaxRequest)
	if err != nil {
		return Result{}, gone(err)
	}
	var first numberLine
	if err := decode(line, &first); err != nil {
		return Result{}, fmt.Errorf("the machine answered what is no line of the remote start: %w", err)
	}
	if first.Refused {
		return Result{}, ErrRefused
	}
	askedNumber, err := bytesOf(first.Number, numberSize)
	if err != nil {
		return Result{}, fmt.Errorf("the machine gave no number: %w", err)
	}

	k, err := proofKey(own, asked, own.Public(), asked)
	if err != nil {
		return Result{}, err
	}
	defer clear(k)
	if err := writeLine(conn, requestLine{Command: req.Command, Name: req.Name, Lines: req.Lines,
		Proof: hex.EncodeToString(proveRequest(k, number, askedNumber, req))}); err != nil {
		return Result{}, gone(err)
	}

	// The command may take its time, as a stop does.
	if err := conn.SetDeadline(time.Now().Add(AnswerTimeout)); err != nil {
		return Result{}, gone(err)
	}
	big := bufio.NewReaderSize(r, 64<<10)
	line, err = readLine(big, MaxAnswer+1024)
	if err != nil {
		return Result{}, gone(err)
	}
	if bytes.Equal(line, refusedLine) {
		return Result{}, ErrRefused
	}
	// Everything else is taken only with the proof.
	proved, err := readLine(big, MaxRequest)
	if err != nil {
		return Result{}, ErrNoProof
	}
	var p proofLine
	if err := decode(proved, &p); err != nil {
		return Result{}, ErrNoProof
	}
	proof, err := bytesOf(p.Proof, proofSize)
	if err != nil || !hmac.Equal(proof, proveAnswer(k, number, askedNumber, line)) {
		return Result{}, ErrNoProof
	}
	var answer answerLine
	if err := decode(line, &answer); err != nil {
		return Result{}, fmt.Errorf("the answer of the machine is no answer of the remote start: %w", err)
	}
	if answer.Error != "" {
		return Result{}, &AnswerError{Said: oneLine(answer.Error)}
	}
	if len(answer.Lines) > MaxLines {
		answer.Lines = answer.Lines[len(answer.Lines)-MaxLines:]
	}
	return Result{Instances: answer.Instances, Lines: answer.Lines}, nil
}

// gone says that the machine did not answer.
func gone(err error) error {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return fmt.Errorf("the machine did not answer in time: %w", err)
	}
	return fmt.Errorf("the machine closed the connection before it answered "+
		"(it serves %d connections at once, and %d of one machine): %w",
		MaxConns, MaxConnsOfOne, err)
}
