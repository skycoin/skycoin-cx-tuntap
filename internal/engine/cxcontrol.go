package engine

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// The control of the CX programs (docs/design/CX-and-the-tunnel.md,
// section 5).
//
// A CX program whose instance has a control may ask the server for a few
// things, with a line of its output. The CX manager finds the line and
// holds it to its limits; here the words of the instance are checked, and
// what was asked is done: by the same functions that do it for the CLI.
// Nothing else can be asked: not the kill switch, not a CX instance, not a
// file.
//
// A program is not an administrator, and two things are held back from it
// (the security review of 2026-12-13, CXT-06 and CXT-08):
//
//   - Its "down" does not take the network lock off. While the kill switch
//     holds the lock, it stays, and the adapter is to come up again; with the
//     kill switch off, "down" is what it is for everybody (Engine.down).

// controlTimeout is how long a command of a program may take. The server
// that stops ends it sooner.
const controlTimeout = 30 * time.Second

// controlCommand is one command that a program may ask.
type controlCommand struct {
	// words are the words of the command, as "allow add".
	words []string
	// need is the word that the control of the instance must have.
	need string
	// least and most say how many arguments the command takes, and takes
	// what they are, for the error.
	least, most int
	takes       string

	// do does it, and returns what the answer says after "ok": "" when
	// there is nothing to say.
	do func(e *Engine, ctx context.Context, args []string) (string, error)
}

// asking is the key of who asks, in the context of a command.
type asking struct{}

type askingInfo struct {
	instance string
	procID   uint64
}

// byProgram says in the context of a command that the CX program of the
// instance asks it, and no administrator through the API.
func byProgram(ctx context.Context, instance string, procID uint64) context.Context {
	return context.WithValue(ctx, asking{}, askingInfo{instance: instance, procID: procID})
}

// caller returns the CX instance name and process ID from ctx, if any.
func caller(ctx context.Context) (string, uint64, bool) {
	info, ok := ctx.Value(asking{}).(askingInfo)
	return info.instance, info.procID, ok
}

// asker is who asked for what ctx is the context of, for the log.
func asker(ctx context.Context) string {
	if instance, _, ok := caller(ctx); ok {
		return "by the CX program of the instance " + strconv.Quote(instance)
	}
	return "through the API"
}

// What a program is answered when the lock stays after its "down", and when
// a command fails for a reason that is not the program's to read.
const (
	saidLockStays = "the adapter is down, and the network lock stays, as the kill switch " +
		"says: nothing leaves this machine until the adapter is up again"
	saidFailed = "the server could not do it; the log of the server says why"
)

// controlCommands are the commands, all of them.
var controlCommands = []controlCommand{
	{words: []string{"status"}, need: cxmgr.ControlStatus,
		do: func(e *Engine, _ context.Context, _ []string) (string, error) {
			return e.controlStatus(), nil
		}},
	{words: []string{"allow", "list"}, need: cxmgr.ControlStatus,
		do: func(e *Engine, _ context.Context, _ []string) (string, error) {
			return counted(e.Rules(api.ListAllow)), nil
		}},
	{words: []string{"deny", "list"}, need: cxmgr.ControlStatus,
		do: func(e *Engine, _ context.Context, _ []string) (string, error) {
			return counted(e.Rules(api.ListDeny)), nil
		}},
	// A rule is one to three words, as the playbook writes it:
	// "10.0.0.0/8 tcp 443" (docs/design/M-Fixing.md, section 3).
	{words: []string{"allow", "add"}, need: cxmgr.ControlLists, least: 1, most: 3,
		takes: "a rule",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			return "", e.AddRule(ctx, api.ListAllow, strings.Join(args, " "))
		}},
	{words: []string{"allow", "remove"}, need: cxmgr.ControlLists, least: 1, most: 3,
		takes: "a rule",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			return "", e.RemoveRule(ctx, api.ListAllow, strings.Join(args, " "))
		}},
	{words: []string{"deny", "add"}, need: cxmgr.ControlLists, least: 1, most: 3,
		takes: "a rule",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			return "", e.AddRule(ctx, api.ListDeny, strings.Join(args, " "))
		}},
	{words: []string{"deny", "remove"}, need: cxmgr.ControlLists, least: 1, most: 3,
		takes: "a rule",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			return "", e.RemoveRule(ctx, api.ListDeny, strings.Join(args, " "))
		}},
	{words: []string{"up"}, need: cxmgr.ControlTunnel,
		do: func(e *Engine, ctx context.Context, _ []string) (string, error) {
			return "", e.Up(ctx)
		}},
	{words: []string{"down"}, need: cxmgr.ControlTunnel,
		do: func(e *Engine, ctx context.Context, _ []string) (string, error) {
			// Not Down: a program does not take the adapter down for good.
			stays, err := e.down(ctx, false)
			if err != nil || !stays {
				return "", err
			}
			return saidLockStays, nil
		}},
	// Open ports at tuntap's address (M-Fixing, part 4, section 5.3).
	{words: []string{"port", "open"}, need: cxmgr.ControlPorts, least: 3, most: 3,
		takes: "tcp or udp, the port and the own port",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			inst, pid, _ := caller(ctx)
			return e.portOpen(inst, pid, args)
		}},
	{words: []string{"port", "close"}, need: cxmgr.ControlPorts, least: 2, most: 2,
		takes: "tcp or udp and the port",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			inst, pid, _ := caller(ctx)
			return e.portClose(inst, pid, args)
		}},
	{words: []string{"port", "list"}, need: cxmgr.ControlPorts,
		do: func(e *Engine, ctx context.Context, _ []string) (string, error) {
			inst, pid, _ := caller(ctx)
			return e.portList(inst, pid), nil
		}},
}

// control does what a CX program asked, and returns the answer: one line.
// "ok", with what was asked for after it; "refused" and why, when the
// instance may not ask this; "error" and why, when it is no command or
// the command failed. The CX manager calls it, one command of a process
// after another.
func (e *Engine) control(c cxmgr.Command) string {
	words := strings.Fields(c.Text)
	cmd, args, found := findControl(words)
	said := strconv.Quote(strings.Join(words, " "))
	switch {
	case !found:
		return answerLine("error", said+" is no command that a program may ask. "+
			"They are: "+controlNames())
	case !slices.Contains(c.May, cmd.need):
		// The words are checked here, in the server: the program cannot
		// give itself one.
		return answerLine("refused", "the instance may not ask "+
			strconv.Quote(strings.Join(cmd.words, " "))+": its control has not the word "+
			cmd.need)
	case len(args) < cmd.least || len(args) > cmd.most:
		takes := "takes nothing after it"
		if cmd.takes != "" {
			takes = "takes " + cmd.takes
		}
		return answerLine("error", strconv.Quote(strings.Join(cmd.words, " "))+" "+takes+
			", and got "+strconv.Itoa(len(args))+" words")
	}

	e.mu.Lock()
	ctx := e.runCtx
	e.mu.Unlock()
	if ctx == nil {
		ctx = context.Background() // the server does not run: a test
	}
	ctx, cancel := context.WithTimeout(byProgram(ctx, c.Instance, c.ProcID), controlTimeout)
	defer cancel()
	data, err := cmd.do(e, ctx, args)
	if err != nil {
		var asked *api.Error
		if errors.As(err, &asked) && asked.Code == http.StatusForbidden {
			return answerLine("refused", asked.Message)
		}
		return answerLine("error", e.saidOf(c.Instance, cmd, err))
	}
	return answerLine("ok", data)
}

// saidOf is what a program is told of a command that failed. What the
// engine refuses for what was asked (a rule that is none, or that the list
// has already) is an error of the API, made of what the program sent and
// of what "status" and the lists show: the program reads it. Every other
// error can name a file of this machine, as the path of config.json does
// when a save fails: the log of the server gets it, and the program a
// sentence that names nothing (CXT-03).
func (e *Engine) saidOf(instance string, cmd controlCommand, err error) string {
	var asked *api.Error
	if errors.As(err, &asked) {
		switch asked.Code {
		case http.StatusBadRequest, http.StatusConflict, http.StatusNotFound:
			return asked.Message
		}
	}
	e.log.Printf("cx %s: %s, asked by its program, failed: %v", instance,
		strconv.Quote(strings.Join(cmd.words, " ")), err)
	return saidFailed
}

// findControl finds the command that the words begin with, and what
// comes after it.
func findControl(words []string) (cmd controlCommand, args []string, found bool) {
	for _, c := range controlCommands {
		if len(words) >= len(c.words) && slices.Equal(words[:len(c.words)], c.words) {
			return c, words[len(c.words):], true
		}
	}
	return controlCommand{}, nil, false
}

// controlNames names every command, for the one that asked for none.
func controlNames() string {
	names := make([]string, len(controlCommands))
	for n, c := range controlCommands {
		names[n] = strings.Join(c.words, " ")
	}
	return strings.Join(names, ", ")
}

// answerLine is an answer as a program reads it: the word, and what there
// is to say after it, as one line of plain text that is not longer than
// an answer may be.
func answerLine(word, said string) string {
	// A control character, also the end of a line, is a space, and many
	// spaces are one.
	said = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, said)), " ")
	if said == "" {
		return word
	}
	line := word + " " + said
	if len(line) > cxmgr.MaxAnswer {
		line = strings.ToValidUTF8(line[:cxmgr.MaxAnswer], "")
	}
	return line
}

// counted is a list as an answer says it: how many there are, and then
// each of them. A list that is too long for one answer is cut, by whole
// items: the count says how many there are in all.
func counted(items []string) string {
	said := strconv.Itoa(len(items))
	for _, item := range items {
		if len("ok ")+len(said)+1+len(item) > cxmgr.MaxAnswer {
			break
		}
		said += " " + item
	}
	return said
}

// controlStatus is the answer to "status": whether the adapter is up, and
// its address.
func (e *Engine) controlStatus() string {
	cfg := e.config()
	now := e.look([]string{cxmgr.EventTunnel})
	state := api.StateDown
	if now.up {
		state = api.StateUp
	}
	address := "none"
	if cfg.Address.IsValid() {
		address = cfg.Address.String()
	}
	return strings.Join([]string{
		"state=" + string(state),
		"address=" + address,
	}, " ")
}
