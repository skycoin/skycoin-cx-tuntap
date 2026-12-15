package cxmgr

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Tests of M-Fixing, part 4 in cxmgr: the new control words, answer word
// gating, AnswerFeedback, NotifyProcess, OnEnd with procID, PortOwner
// checking, and fuzzing of answer lines with forward and process.

func TestPart4ControlWordsValidation(t *testing.T) {
	base := func(name string, ctrl ...string) Instance {
		return Instance{Name: name, File: "a.cx", Control: ctrl}.Filled()
	}
	for _, good := range []Instance{
		base("p1", ControlPorts),
		base("p2", ControlStatus, ControlPorts),
		base("d1", ControlDecide, ControlForward),
		base("d2", ControlDecide, ControlProcess),
		base("d3", ControlDecide, ControlForward, ControlProcess, ControlPorts),
	} {
		if err := good.Validate(); err != nil {
			t.Errorf("valid instance %+v refused: %v", good, err)
		}
	}
	for _, bad := range []struct {
		inst Instance
		want string
	}{
		{base("f1", ControlForward), `"forward" without "decide"`},
		{base("pr1", ControlProcess), `"process" without "decide"`},
		{base("allow", ControlPorts), `"allow"`},
		{base("deny", ControlPorts), `"deny"`},
		{base("default", ControlPorts), `"default"`},
	} {
		if err := bad.inst.Validate(); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("invalid instance %+v gave %v; want error containing %q", bad.inst, err, bad.want)
		}
	}
}

func TestAnswerWordGatingForForwardAndProcess(t *testing.T) {
	cases := []struct {
		name      string
		ctrl      []string
		answer    string
		wantPass  bool
		wantSay   string
		wantInput string
	}{
		{
			name:      "decide alone refuses forward",
			ctrl:      []string{ControlDecide},
			answer:    "forward 192.0.2.7 8443",
			wantPass:  false,
			wantInput: "refused answer 1 the instance has not the word forward",
		},
		{
			name:      "decide alone refuses process",
			ctrl:      []string{ControlDecide},
			answer:    "process 7007",
			wantPass:  false,
			wantInput: "refused answer 1 the instance has not the word process",
		},
		{
			name:      "decide+forward refuses process",
			ctrl:      []string{ControlDecide, ControlForward},
			answer:    "process 7007",
			wantPass:  false,
			wantInput: "refused answer 1 the instance has not the word process",
		},
		{
			name:     "decide+forward allows forward",
			ctrl:     []string{ControlDecide, ControlForward},
			answer:   "forward 192.0.2.7 8443",
			wantPass: true,
			wantSay:  "forward 192.0.2.7 8443",
		},
		{
			name:      "decide+process refuses forward",
			ctrl:      []string{ControlDecide, ControlProcess},
			answer:    "forward 192.0.2.7 8443",
			wantPass:  false,
			wantInput: "refused answer 1 the instance has not the word forward",
		},
		{
			name:     "decide+process allows process",
			ctrl:     []string{ControlDecide, ControlProcess},
			answer:   "process 7007",
			wantPass: true,
			wantSay:  "process 7007",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tm := newTestManager(t)
			tm.m.opts.System = procSystem{how: "read"}
			tm.add(tm.instance("dec", "dec.cx", func(i *Instance) {
				i.Control = tc.ctrl
			}))
			if _, err := tm.m.Start("dec"); err != nil {
				t.Fatal(err)
			}
			name, procID, num, answers := tm.m.Ask("out tcp 10.10.0.2 50000 10.10.0.9 80")
			if name != "dec" || procID == 0 || num != 1 {
				t.Fatalf("Ask returned (%q, %d, %d)", name, procID, num)
			}
			answered(tm, "dec", num, tc.answer, false)
			got := <-answers
			if tc.wantPass {
				if got != tc.wantSay {
					t.Errorf("answer = %q; want %q", got, tc.wantSay)
				}
			} else {
				if got != "refused" {
					t.Errorf("answer = %q; want refused", got)
				}
				waitFor(t, "program to read refusal line", func() bool {
					lines, err := tm.m.Logs("dec", 100)
					return err == nil && slices.Contains(lines, "read: "+tc.wantInput)
				})
			}
		})
	}
}

func TestNotifyProcessAndAnswerFeedback(t *testing.T) {
	tm := newTestManager(t)
	tm.m.opts.System = procSystem{how: "read"}
	tm.add(tm.instance("dec", "dec.cx", func(i *Instance) {
		i.Control = []string{ControlDecide, ControlProcess}
	}))
	if _, err := tm.m.Start("dec"); err != nil {
		t.Fatal(err)
	}
	name, procID, num, _ := tm.m.Ask("out tcp 10.10.0.2 50000 10.10.0.9 80")
	tm.m.NotifyProcess(name, procID, num, 54321)
	tm.m.AnswerFeedback(name, procID, "refused", num, "bad\nport\t0")

	waitFor(t, "program to read process notice and sanitized refusal", func() bool {
		lines, err := tm.m.Logs("dec", 100)
		return err == nil &&
			slices.Contains(lines, "read: process 1 54321") &&
			slices.Contains(lines, "read: refused answer 1 bad port 0")
	})

	// Filling the questions queue directly drops non-blockingly and does not
	// count as lost events.
	in := newInput()
	for range queueQuestions {
		if !in.question("process 1 54322") {
			t.Fatal("question did not fit before queueQuestions")
		}
	}
	if in.question("process 1 54323") {
		t.Error("question beyond queueQuestions was accepted")
	}
	if in.lost != 0 {
		t.Errorf("dropped process notices were counted as %d lost events", in.lost)
	}
}

type fakeOwnedTree struct {
	*fakeTree
	mu        sync.Mutex
	listeners map[string]bool
	peers     map[uint32]bool
}

func (f *fakeOwnedTree) OwnsListener(proto string, port uint16) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.listeners[fmt.Sprintf("%s:%d", proto, port)], nil
}

func (f *fakeOwnedTree) OwnsTCPPeer(ownPort, clientPort uint16) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.peers[uint32(ownPort)<<16|uint32(clientPort)], nil
}

func TestOnEndAndPortOwner(t *testing.T) {
	tm := newTestManager(t)
	var mu sync.Mutex
	var ended []string
	tm.m.opts.OnEnd = func(name string, procID uint64) {
		mu.Lock()
		ended = append(ended, fmt.Sprintf("%s:%d", name, procID))
		mu.Unlock()
	}

	// Plain fakeTree does not implement PortOwner -> fails closed with ErrPortCheckUnsupported.
	tm.add(tm.instance("plain", "plain.cx", func(i *Instance) {
		i.Control = []string{ControlPorts}
	}))
	if _, err := tm.m.Start("plain"); err != nil {
		t.Fatal(err)
	}
	if ok, err := tm.m.OwnsListener("plain", 0, "tcp", 7007); ok || !errors.Is(err, ErrPortCheckUnsupported) {
		t.Errorf("OwnsListener without PortOwner = (%v, %v); want (false, ErrPortCheckUnsupported)", ok, err)
	}
	if _, err := tm.m.Stop("plain"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	gotEnded := slices.Clone(ended)
	mu.Unlock()
	if len(gotEnded) != 1 || !strings.HasPrefix(gotEnded[0], "plain:") {
		t.Errorf("OnEnd saw %v; want [plain:<id>]", gotEnded)
	}

	// Custom System whose Tree implements PortOwner.
	ft := &fakeOwnedTree{
		fakeTree:  &fakeTree{pid: 9000, polite: true, end: make(chan Exit, 1)},
		listeners: map[string]bool{"tcp:7007": true},
		peers:     map[uint32]bool{uint32(7007)<<16 | 50123: true},
	}
	tm.m.opts.System = systemFunc(func(Run) (Tree, error) { return ft, nil })
	tm.add(tm.instance("owned", "owned.cx", func(i *Instance) {
		i.Control = []string{ControlPorts}
	}))
	if _, err := tm.m.Start("owned"); err != nil {
		t.Fatal(err)
	}
	if ok, err := tm.m.OwnsListener("owned", 0, "tcp", 7007); err != nil || !ok {
		t.Errorf("OwnsListener(7007) = (%v, %v); want (true, nil)", ok, err)
	}
	if ok, err := tm.m.OwnsListener("owned", 0, "tcp", 7008); err != nil || ok {
		t.Errorf("OwnsListener(7008) = (%v, %v); want (false, nil)", ok, err)
	}
	if ok, err := tm.m.OwnsTCPPeer("owned", 0, 7007, 50123); err != nil || !ok {
		t.Errorf("OwnsTCPPeer(7007, 50123) = (%v, %v); want (true, nil)", ok, err)
	}
	if ok, err := tm.m.OwnsTCPPeer("owned", 0, 7007, 50999); err != nil || ok {
		t.Errorf("OwnsTCPPeer(7007, 50999) = (%v, %v); want (false, nil)", ok, err)
	}
	if _, err := tm.m.Stop("owned"); err != nil {
		t.Fatal(err)
	}
}

type systemFunc func(Run) (Tree, error)

func (f systemFunc) Start(r Run) (Tree, error) { return f(r) }

// FuzzAnswerLinePart4 fuzzes @tuntap answer lines with forward and process
// control words enabled, ensuring no panic, no blocking, bounded queues, and
// at most one delivery per pending question.
func FuzzAnswerLinePart4(f *testing.F) {
	f.Add("@tuntap answer 1 forward 192.0.2.7 8443\n")
	f.Add("@tuntap answer 1 forward ::1 8080\n")
	f.Add("@tuntap answer 1 forward 127.0.0.1 0\n")
	f.Add("@tuntap answer 1 process 7007\n")
	f.Add("@tuntap answer 1 process 0\n")
	f.Add("@tuntap answer 1 process 7007 extra\n")
	f.Add("@tuntap answer 1 forward \x00 80\n")
	f.Add("@tuntap answer 1 accept\r\n")

	f.Fuzz(func(t *testing.T, output string) {
		var log bytes.Buffer
		tm := newTestManager(t)
		in := newInput()
		inst, err := newInstance(Instance{
			Name: "one", File: "one.cx",
			Control: []string{ControlDecide, ControlForward, ControlProcess},
		}.Filled())
		if err != nil {
			t.Fatal(err)
		}
		ch := make(chan string, 1)
		inst.proc = &process{id: 1, input: in}
		inst.pending = map[uint64]chan string{1: ch}
		tm.m.mu.Lock()
		tm.m.instances["one"] = inst
		tm.m.mu.Unlock()
		a := &answering{m: tm.m, name: "one", in: in, logf: func(format string, args ...any) {
			log.WriteString(fmt.Sprintf(format, args...))
		}}
		w := &asks{log: io.Discard, answers: a,
			asker: newAsker("one", 1, []string{ControlDecide, ControlForward, ControlProcess}, in, a.logf)}
		for n := 0; n < len(output); {
			end := n + 1 + n%5
			if end > len(output) {
				end = len(output)
			}
			_, _ = w.Write([]byte(output[n:end]))
			n = end
		}
		if len(in.answers) > answerLines {
			t.Fatalf("%d lines in answers queue", len(in.answers))
		}
		select {
		case <-ch:
		default:
		}
		tm.m.mu.Lock()
		inst.proc = nil
		tm.m.mu.Unlock()
	})
}
