package engine

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/cxmgr"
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

// controlCommands are the commands, all of them.
var controlCommands = []controlCommand{
	{words: []string{"status"}, need: cxmgr.ControlStatus,
		do: func(e *Engine, _ context.Context, _ []string) (string, error) {
			return e.controlStatus(), nil
		}},
	{words: []string{"peer", "list"}, need: cxmgr.ControlStatus,
		do: func(e *Engine, _ context.Context, _ []string) (string, error) {
			return e.controlPeers(), nil
		}},
	{words: []string{"allow", "list"}, need: cxmgr.ControlStatus,
		do: func(e *Engine, _ context.Context, _ []string) (string, error) {
			return counted(e.Rules(api.ListAllow)), nil
		}},
	{words: []string{"deny", "list"}, need: cxmgr.ControlStatus,
		do: func(e *Engine, _ context.Context, _ []string) (string, error) {
			return counted(e.Rules(api.ListDeny)), nil
		}},
	{words: []string{"allow", "add"}, need: cxmgr.ControlLists, least: 1, most: 1, takes: "a rule",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			return "", e.AddRule(ctx, api.ListAllow, args[0])
		}},
	{words: []string{"allow", "remove"}, need: cxmgr.ControlLists, least: 1, most: 1, takes: "a rule",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			return "", e.RemoveRule(ctx, api.ListAllow, args[0])
		}},
	{words: []string{"deny", "add"}, need: cxmgr.ControlLists, least: 1, most: 1, takes: "a rule",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			return "", e.AddRule(ctx, api.ListDeny, args[0])
		}},
	{words: []string{"deny", "remove"}, need: cxmgr.ControlLists, least: 1, most: 1, takes: "a rule",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			return "", e.RemoveRule(ctx, api.ListDeny, args[0])
		}},
	{words: []string{"peer", "add"}, need: cxmgr.ControlPeers, least: 2, most: 3,
		takes: "a public key, an address, and an endpoint or none",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			peer := api.PeerConfig{PublicKey: args[0], Address: args[1]}
			if len(args) > 2 {
				peer.Endpoint = args[2]
			}
			return "", e.AddPeer(ctx, peer)
		}},
	{words: []string{"peer", "remove"}, need: cxmgr.ControlPeers, least: 1, most: 1, takes: "a public key",
		do: func(e *Engine, ctx context.Context, args []string) (string, error) {
			return "", e.RemovePeer(ctx, args[0])
		}},
	{words: []string{"up"}, need: cxmgr.ControlTunnel,
		do: func(e *Engine, ctx context.Context, _ []string) (string, error) {
			return "", e.Up(ctx)
		}},
	{words: []string{"down"}, need: cxmgr.ControlTunnel,
		do: func(e *Engine, ctx context.Context, _ []string) (string, error) {
			return "", e.Down(ctx)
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
	ctx, cancel := context.WithTimeout(ctx, controlTimeout)
	defer cancel()
	data, err := cmd.do(e, ctx, args)
	if err != nil {
		return answerLine("error", err.Error())
	}
	return answerLine("ok", data)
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

// controlStatus is the answer to "status": the tunnel, this machine, and
// how many peers there are and are online.
func (e *Engine) controlStatus() string {
	cfg := e.config()
	now := e.look([]string{cxmgr.EventTunnel, cxmgr.EventPeers})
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
		"role=" + string(cfg.Role),
		"address=" + address,
		"peers=" + strconv.Itoa(len(cfg.Peers)),
		"online=" + strconv.Itoa(len(now.online)),
	}, " ")
}

// controlPeers is the answer to "peer list": how many peers there are,
// and for each its public key, its address in the tunnel, and whether it
// is online, with commas between them.
func (e *Engine) controlPeers() string {
	cfg := e.config()
	now := e.look([]string{cxmgr.EventTunnel, cxmgr.EventPeers})
	items := make([]string, 0, len(cfg.Peers))
	for _, p := range cfg.Peers {
		online := "offline"
		if slices.Contains(now.online, p.Address) {
			online = "online"
		}
		items = append(items, p.PublicKey+","+p.Address.String()+","+online)
	}
	return counted(items)
}
