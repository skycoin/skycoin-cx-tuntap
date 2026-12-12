package cli

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
)

func TestCXListEmptyAndAsText(t *testing.T) {
	srv := &fakeServer{}
	startCLI(t, srv)
	stdout, stderr, code := runCLI(t, "cx", "list")
	if code != 0 || stderr != "" {
		t.Fatalf("empty list: exit %d, stderr %q", code, stderr)
	}
	if stdout != "CX instances: (none)\n" {
		t.Fatalf("empty list printed %q", stdout)
	}

	srv.cxList = []api.CXStatus{
		{
			Name:      "worker",
			File:      "work.cx",
			Args:      []string{"--mode", "fast"},
			Autostart: true,
			Restart:   "always",
			Memory:    512 << 20,
			Enable:    []string{"file", "cipher.HashStateNew"},
			Events:    []string{"tunnel", "conns"},
			Control:   []string{"status", "lists"},
			Remote:    []string{"10.10.0.2", "fd00::2"},
			State:     api.CXStateRunning,
			PID:       4242,
			StartedAt: "2026-01-02T03:04:05Z",
			Restarts:  1,
		},
		{
			Name:    "once",
			File:    "once.cx",
			Run:     true,
			Restart: "never",
			Memory:  defaultMemory,
			State:   api.CXStateExited,
			Exit:    &api.CXExit{Code: 3},
			EndedAt: "2026-01-02T03:04:05Z",
		},
		{
			Name:      "broken",
			File:      "bad.cx",
			Restart:   "on-failure",
			Memory:    defaultMemory,
			State:     api.CXStateExited,
			Exit:      &api.CXExit{Code: -1, Signal: "killed"},
			EndedAt:   "2026-01-02T03:04:05Z",
			Restarts:  2,
			RestartAt: time.Now().Add(5 * time.Second).UTC().Format(time.RFC3339),
			Error:     "bad\x1b[31merror",
			Warning:   "no job object",
		},
	}
	stdout, stderr, code = runCLI(t, "cx", "list")
	if code != 0 || stderr != "" {
		t.Fatalf("list: exit %d, stderr %q", code, stderr)
	}
	for _, want := range []string{
		"CX instances: 3\n",
		"Name", "State", "Process", "Since", "Autostart", "Restart", "File",
		"worker", "running", "pid 4242", "yes", "always", "work.cx --mode fast",
		"memory 512.0 MB",
		"libraries file, cipher.HashStateNew",
		"events tunnel, conns",
		"control status, lists",
		"open to 10.10.0.2, fd00::2",
		"started again 1 time after it ended by itself",
		"once", "exited", "code 3", "once.cx (run)",
		"broken", "signal killed",
		"started again 2 times after it ended by itself",
		"started again in ",
		`error: bad\x1b[31merror`,
		"warning: no job object",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("cx list did not include %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "\x1b") {
		t.Errorf("cx list let an escape sequence through:\n%q", stdout)
	}
	// Default memory (256 MiB) is left out of details.
	if strings.Contains(stdout, "256") {
		t.Errorf("cx list printed the default memory:\n%s", stdout)
	}
}

func TestCXListAsJSON(t *testing.T) {
	want := []api.CXStatus{{
		Name: "a", File: "a.cx", Restart: "never", Memory: defaultMemory,
		State: api.CXStateStopped,
	}}
	startCLI(t, &fakeServer{cxList: want})
	stdout, stderr, code := runCLI(t, "cx", "list", "-json")
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	var got []api.CXStatus
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("JSON: %v\n%s", err, stdout)
	}
	if len(got) != 1 || got[0].Name != "a" || got[0].State != api.CXStateStopped {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestCXStartStopRestart(t *testing.T) {
	tests := []struct {
		sub    string
		status api.CXStatus
		method string
		want   []string
	}{
		{
			sub: "start",
			status: api.CXStatus{
				Name: "worker", State: api.CXStateRunning, PID: 1234,
				Warning: "low priority not set",
			},
			method: "POST /v1/cx/worker/start",
			want:   []string{"worker is running, with process 1234\n", "  warning: low priority not set\n"},
		},
		{
			sub:    "stop",
			status: api.CXStatus{Name: "worker", State: api.CXStateStopped},
			method: "POST /v1/cx/worker/stop",
			want:   []string{"worker is stopped\n"},
		},
		{
			sub: "restart",
			status: api.CXStatus{
				Name: "worker", State: api.CXStateExited,
				Exit: &api.CXExit{Code: 1},
			},
			method: "POST /v1/cx/worker/restart",
			want:   []string{"worker is exited, code 1\n"},
		},
	}
	for _, tt := range tests {
		srv := &fakeServer{cxStatus: tt.status}
		startCLI(t, srv)
		stdout, stderr, code := runCLI(t, "cx", tt.sub, "worker")
		if code != 0 || stderr != "" {
			t.Fatalf("cx %s: exit %d, stderr %q", tt.sub, code, stderr)
		}
		if !slices.Equal(srv.requests, []string{tt.method}) {
			t.Errorf("cx %s sent %q, want [%q]", tt.sub, srv.requests, tt.method)
		}
		for _, w := range tt.want {
			if !strings.Contains(stdout, w) {
				t.Errorf("cx %s printed %q, want %q", tt.sub, stdout, w)
			}
		}
	}
}

func TestCXAddAndRunSendTheirBodies(t *testing.T) {
	srv := &fakeServer{cxStatus: api.CXStatus{Name: "job", State: api.CXStateStopped}}
	startCLI(t, srv)
	stdout, stderr, code := runCLI(t, "cx", "add",
		"-autostart", "-restart", "on-failure", "-memory", "512MiB",
		"-enable", "file, cipher.HashStateNew", "-events", "tunnel,peers",
		"-control", "status, lists", "-remote", "10.10.0.2, fd00::2",
		"job", "prog.cx", "--flag-for-prog", "arg 2")
	if code != 0 || stderr != "" {
		t.Fatalf("cx add: exit %d, stderr %q", code, stderr)
	}
	if stdout != "job is stopped\n" {
		t.Errorf("cx add printed %q", stdout)
	}
	if len(srv.requests) != 1 || !strings.HasPrefix(srv.requests[0], "POST /v1/cx ") {
		t.Fatalf("cx add requests: %q", srv.requests)
	}
	var cfg api.CXConfig
	if err := json.Unmarshal([]byte(strings.TrimPrefix(srv.requests[0], "POST /v1/cx ")), &cfg); err != nil {
		t.Fatalf("cx add body: %v", err)
	}
	if cfg.Name != "job" || cfg.File != "prog.cx" || !cfg.Autostart ||
		cfg.Restart != "on-failure" || cfg.Memory != 512<<20 ||
		!slices.Equal(cfg.Enable, []string{"file", "cipher.HashStateNew"}) ||
		!slices.Equal(cfg.Events, []string{"tunnel", "peers"}) ||
		!slices.Equal(cfg.Control, []string{"status", "lists"}) ||
		!slices.Equal(cfg.Remote, []string{"10.10.0.2", "fd00::2"}) ||
		!slices.Equal(cfg.Args, []string{"--flag-for-prog", "arg 2"}) {
		t.Errorf("cx add sent %+v", cfg)
	}

	srv.requests = nil
	srv.cxStatus = api.CXStatus{Name: "prog", State: api.CXStateRunning, PID: 77}
	stdout, stderr, code = runCLI(t, "cx", "run", "-memory", "64M", "-enable", "net",
		"-events", "conns", "-control", "tunnel", "prog.cx", "-x", "1")
	if code != 0 || stderr != "" {
		t.Fatalf("cx run: exit %d, stderr %q", code, stderr)
	}
	if stdout != "prog is running, with process 77\n" {
		t.Errorf("cx run printed %q", stdout)
	}
	if len(srv.requests) != 1 || !strings.HasPrefix(srv.requests[0], "POST /v1/cx/run ") {
		t.Fatalf("cx run requests: %q", srv.requests)
	}
	var runReq api.CXRun
	if err := json.Unmarshal([]byte(strings.TrimPrefix(srv.requests[0], "POST /v1/cx/run ")), &runReq); err != nil {
		t.Fatalf("cx run body: %v", err)
	}
	if runReq.File != "prog.cx" || runReq.Memory != 64<<20 ||
		!slices.Equal(runReq.Enable, []string{"net"}) ||
		!slices.Equal(runReq.Events, []string{"conns"}) ||
		!slices.Equal(runReq.Control, []string{"tunnel"}) ||
		!slices.Equal(runReq.Args, []string{"-x", "1"}) {
		t.Errorf("cx run sent %+v", runReq)
	}
}

func TestCXRemoveDeletesAndPrintsRemainingList(t *testing.T) {
	srv := &fakeServer{
		cxList: []api.CXStatus{{Name: "left", File: "left.cx", Restart: "never", State: api.CXStateStopped}},
	}
	startCLI(t, srv)
	stdout, stderr, code := runCLI(t, "cx", "remove", "gone")
	if code != 0 || stderr != "" {
		t.Fatalf("cx remove: exit %d, stderr %q", code, stderr)
	}
	wantReq := []string{"DELETE /v1/cx/gone", "GET /v1/cx"}
	if !slices.Equal(srv.requests, wantReq) {
		t.Errorf("cx remove sent %q, want %q", srv.requests, wantReq)
	}
	if !strings.Contains(stdout, "CX instances: 1") || !strings.Contains(stdout, "left") {
		t.Errorf("cx remove printed:\n%s", stdout)
	}
}

func TestCXLogsTextJSONAndEmpty(t *testing.T) {
	srv := &fakeServer{}
	startCLI(t, srv)
	stdout, stderr, code := runCLI(t, "cx", "logs", "quiet")
	if code != 0 || stderr != "" {
		t.Fatalf("empty logs: exit %d, stderr %q", code, stderr)
	}
	if stdout != "(nothing printed)\n" {
		t.Errorf("empty logs printed %q", stdout)
	}
	if !slices.Equal(srv.requests, []string{"GET /v1/cx/quiet/logs?lines=50"}) {
		t.Errorf("requests: %q", srv.requests)
	}

	srv.requests = nil
	srv.cxLogs = []string{"hello", "bad\x1b[2Jline\u202e"}
	stdout, stderr, code = runCLI(t, "cx", "logs", "-lines", "100", "noisy")
	if code != 0 || stderr != "" {
		t.Fatalf("text logs: exit %d, stderr %q", code, stderr)
	}
	if !slices.Equal(srv.requests, []string{"GET /v1/cx/noisy/logs?lines=100"}) {
		t.Errorf("requests: %q", srv.requests)
	}
	if stdout != "hello\nbad\\x1b[2Jline\\u202e\n" {
		t.Errorf("text logs printed %q", stdout)
	}

	srv.requests = nil
	stdout, stderr, code = runCLI(t, "cx", "logs", "-json", "noisy")
	if code != 0 || stderr != "" {
		t.Fatalf("json logs: exit %d, stderr %q", code, stderr)
	}
	var got []string
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("json logs: %v", err)
	}
	if !slices.Equal(got, srv.cxLogs) {
		t.Errorf("json logs got %q, want %q", got, srv.cxLogs)
	}
}

func TestCXUsageAndServerErrors(t *testing.T) {
	srv := &fakeServer{cxErr: errors.New("instance runs"), cxCode: http.StatusConflict}
	startCLI(t, srv)

	badUsage := [][]string{
		{"cx"},
		{"cx", "bogus"},
		{"cx", "list", "extra"},
		{"cx", "start"},
		{"cx", "stop", "a", "b"},
		{"cx", "restart"},
		{"cx", "remove"},
		{"cx", "logs"},
		{"cx", "logs", "a", "b"},
		{"cx", "add", "onlyname"},
		{"cx", "add", "-memory", "notanumber", "a", "a.cx"},
		{"cx", "run"},
		{"cx", "run", "-memory", "10XB", "a.cx"},
	}
	for _, args := range badUsage {
		_, stderr, code := runCLI(t, args...)
		if code != 2 || stderr == "" {
			t.Errorf("%q: exit %d, stderr %q; want exit 2 with usage", args, code, stderr)
		}
	}

	_, stderr, code := runCLI(t, "cx", "remove", "busy")
	if code != 1 || !strings.Contains(stderr, "instance runs") {
		t.Errorf("server error: exit %d, stderr %q; want exit 1 with message", code, stderr)
	}
}

// TestCXFiles: the files are asked of their own path, not of the
// instances, as text one line each and as JSON the list itself. The name is
// printed as text that a terminal shows and nothing more.
func TestCXFiles(t *testing.T) {
	srv := &fakeServer{cxFiles: []string{"hello.cx", "net/server.cx", "bad\x1b[31m.cx"}}
	startCLI(t, srv)

	stdout, stderr, code := runCLI(t, "cx", "files")
	if code != 0 || stderr != "" {
		t.Fatalf("cx files: exit %d, stderr %q", code, stderr)
	}
	want := "hello.cx\nnet/server.cx\nbad\\x1b[31m.cx\n"
	if stdout != want {
		t.Errorf("cx files printed %q, want %q", stdout, want)
	}
	if want := "GET " + api.CXFilesPath; len(srv.requests) != 1 ||
		srv.requests[0] != want {
		t.Errorf("the server was asked %v, want [%s]", srv.requests, want)
	}

	stdout, stderr, code = runCLI(t, "cx", "files", "-json")
	if code != 0 || stderr != "" {
		t.Fatalf("cx files -json: exit %d, stderr %q", code, stderr)
	}
	var got []string
	if err := json.Unmarshal([]byte(stdout), &got); err != nil || !slices.Equal(got, srv.cxFiles) {
		t.Errorf("cx files -json printed %q (%v)", stdout, err)
	}

	// No file is "(none)", and the answer is an empty list.
	srv.cxFiles = []string{}
	stdout, _, code = runCLI(t, "cx", "files")
	if code != 0 || stdout != "(none)\n" {
		t.Errorf("no files: exit %d, %q", code, stdout)
	}

	// An error of the server is said, with exit 1.
	srv.cxErr, srv.cxCode = errors.New("reading the folder: the disk is not there"),
		http.StatusServiceUnavailable
	_, stderr, code = runCLI(t, "cx", "files")
	if code != 1 || !strings.Contains(stderr, "reading the folder: the disk is not there") {
		t.Errorf("server error: exit %d, stderr %q; want exit 1 with message", code, stderr)
	}

	// The files take no argument, and "files" after cx is not a name.
	srv.cxErr = nil
	_, stderr, code = runCLI(t, "cx", "files", "extra")
	if code != 2 || !strings.Contains(stderr, "takes no argument") {
		t.Errorf("cx files extra: exit %d, stderr %q; want exit 2", code, stderr)
	}
	_, stderr, code = runCLI(t, "cx", "stop", "files")
	if code != 0 || stderr != "" {
		t.Errorf("cx stop files: exit %d, stderr %q", code, stderr)
	} else if last := srv.requests[len(srv.requests)-1]; last != "POST "+api.CXPath+"/files/stop" {
		t.Errorf("the server was asked %q for an instance named files", last)
	}
}

func TestMemoryBytesParsesUnitsAndRefusesBadSizes(t *testing.T) {
	good := []struct {
		in   string
		want uint64
	}{
		{"0", 0},
		{"1024", 1024},
		{"10B", 10},
		{"4K", 4 << 10},
		{"4kb", 4 << 10},
		{"4KiB", 4 << 10},
		{"256M", 256 << 20},
		{"256MB", 256 << 20},
		{"256MiB", 256 << 20},
		{"2G", 2 << 30},
		{"2GiB", 2 << 30},
		{"1T", 1 << 40},
		{"1TiB", 1 << 40},
	}
	for _, tt := range good {
		got, err := memoryBytes(tt.in)
		if err != nil || got != tt.want {
			t.Errorf("memoryBytes(%q) = %d, %v; want %d, nil", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"", "MiB", "-5M", "10PB", "999999999999999999999999999999", "20000000T"} {
		if got, err := memoryBytes(bad); err == nil {
			t.Errorf("memoryBytes(%q) = %d, nil; want error", bad, got)
		}
	}
}

// TestCXOpenAndCloseSendThePeers: who may start an instance from another
// machine, and the answer says who may now.
func TestCXOpenAndCloseSendThePeers(t *testing.T) {
	srv := &fakeServer{cxStatus: api.CXStatus{Name: "worker", State: api.CXStateStopped,
		Remote: []string{"10.10.0.2", "10.10.0.3"}}}
	startCLI(t, srv)
	stdout, stderr, code := runCLI(t, "cx", "open", "worker", "10.10.0.2", "10.10.0.3")
	if code != 0 || stderr != "" {
		t.Fatalf("cx open: exit %d, stderr %q", code, stderr)
	}
	if stdout != "worker is stopped\n  open to 10.10.0.2, 10.10.0.3\n" {
		t.Errorf("cx open printed %q", stdout)
	}
	srv.cxStatus.Remote = []string{"any"}
	if stdout, _, code := runCLI(t, "cx", "open", "worker", "any"); code != 0 ||
		stdout != "worker is stopped\n  open to every peer\n" {
		t.Errorf("cx open any: exit %d, printed %q", code, stdout)
	}
	srv.cxStatus.Remote = []string{}
	if stdout, _, code := runCLI(t, "cx", "close", "worker"); code != 0 || stdout != "worker is stopped\n" {
		t.Errorf("cx close: exit %d, printed %q", code, stdout)
	}
	if _, _, code := runCLI(t, "cx", "close", "worker", "10.10.0.3"); code != 0 {
		t.Errorf("cx close of one peer: exit %d", code)
	}
	want := []string{
		`POST /v1/cx/worker/open {"addresses":["10.10.0.2","10.10.0.3"]}`,
		`POST /v1/cx/worker/open {"addresses":["any"]}`,
		`POST /v1/cx/worker/close {"addresses":[]}`,
		`POST /v1/cx/worker/close {"addresses":["10.10.0.3"]}`,
	}
	if !slices.Equal(srv.requests, want) {
		t.Errorf("the requests are\n %q\nwant\n %q", srv.requests, want)
	}

	// What is no command of it asks nothing.
	srv.requests = nil
	for _, args := range [][]string{{"cx", "open"}, {"cx", "open", "worker"}, {"cx", "close"}} {
		_, stderr, code := runCLI(t, args...)
		if code != 2 || !strings.Contains(stderr, "takes the name of an instance") {
			t.Errorf("%q: exit %d, stderr %q", args, code, firstLine(stderr))
		}
	}
	if len(srv.requests) != 0 {
		t.Errorf("a command that is none asked the server: %q", srv.requests)
	}
	// What the server refuses is said.
	srv.cxErr, srv.cxCode = errors.New(`"once" is a run of "cx run", and a run is open to no other machine`),
		http.StatusConflict
	if _, stderr, code := runCLI(t, "cx", "open", "once", "any"); code != 1 ||
		!strings.Contains(stderr, "a run is open to no other machine") {
		t.Errorf("a run: exit %d, stderr %q", code, stderr)
	}
}

// firstLine is the first line of what a command said.
func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

// TestCXRemoteAsksAnotherMachineAndPrintsWhatItSaid: the command, the
// body it sends, and each answer as text.
func TestCXRemoteAsksAnotherMachineAndPrintsWhatItSaid(t *testing.T) {
	srv := &fakeServer{cxRemote: api.CXRemoteAnswer{Address: "10.10.0.1", Command: "list",
		Instances: []api.CXRemoteInstance{
			{Name: "worker", State: api.CXStateRunning, StartedAt: time.Now().Add(-5 * time.Second).UTC().Format(time.RFC3339)},
			{Name: "job", State: api.CXStateExited, Exit: &api.CXExit{Code: 3},
				EndedAt: time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)},
			{Name: "bad\x1b[31m", State: api.CXStateStopped, Problem: true},
		}}}
	startCLI(t, srv)
	stdout, stderr, code := runCLI(t, "cx", "remote", "10.10.0.1", "list")
	if code != 0 || stderr != "" {
		t.Fatalf("cx remote list: exit %d, stderr %q", code, stderr)
	}
	for _, want := range []string{
		"CX instances of 10.10.0.1 that are open to this machine: 3\n",
		"Name", "State", "Ended", "Since",
		"worker", "running", "5s ago",
		"job", "exited", "code 3", "1m",
		`bad\x1b[31m`, "something is wrong with it: the log of the server of that machine says what",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("cx remote list printed\n%s\nwant %q in it", stdout, want)
		}
	}
	if strings.Contains(stdout, "\x1b") || strings.Contains(stdout, "pid") {
		t.Errorf("cx remote list printed an escape sequence of the other machine, or a process id:\n%q", stdout)
	}

	srv.cxRemote = api.CXRemoteAnswer{Address: "10.10.0.1", Command: "list", Instances: []api.CXRemoteInstance{}}
	if stdout, _, _ := runCLI(t, "cx", "remote", "10.10.0.1", "list"); stdout !=
		"CX instances of 10.10.0.1 that are open to this machine: (none)\n" {
		t.Errorf("an empty list printed %q", stdout)
	}

	srv.cxRemote = api.CXRemoteAnswer{Address: "10.10.0.1", Command: "start",
		Instances: []api.CXRemoteInstance{{Name: "worker", State: api.CXStateRunning}}}
	if stdout, _, code := runCLI(t, "cx", "remote", "10.10.0.1", "start", "worker"); code != 0 ||
		stdout != "worker on 10.10.0.1 is running\n" {
		t.Errorf("cx remote start: exit %d, printed %q", code, stdout)
	}
	srv.cxRemote = api.CXRemoteAnswer{Address: "10.10.0.1", Command: "restart",
		Instances: []api.CXRemoteInstance{{Name: "worker", State: api.CXStateExited,
			Exit: &api.CXExit{Code: -1, Signal: "killed"}, Problem: true}}}
	if stdout, _, _ := runCLI(t, "cx", "remote", "10.10.0.1", "restart", "worker"); stdout !=
		"worker on 10.10.0.1 is exited, signal killed\n  something is wrong with it: the log of the "+
			"server of that machine says what\n" {
		t.Errorf("cx remote restart printed %q", stdout)
	}
	srv.cxRemote = api.CXRemoteAnswer{Address: "10.10.0.1", Command: "stop",
		Instances: []api.CXRemoteInstance{{Name: "worker", State: api.CXStateStopped}}}
	if stdout, _, _ := runCLI(t, "cx", "remote", "-port", "40000", "10.10.0.1", "stop", "worker"); stdout !=
		"worker on 10.10.0.1 is stopped\n" {
		t.Errorf("cx remote stop printed %q", stdout)
	}
	srv.cxRemote = api.CXRemoteAnswer{Address: "10.10.0.1", Command: "logs",
		Lines: []string{"hello", "red \x1b[31mtext"}}
	if stdout, _, _ := runCLI(t, "cx", "remote", "-lines", "20", "10.10.0.1", "logs", "worker"); stdout !=
		"hello\nred \\x1b[31mtext\n" {
		t.Errorf("cx remote logs printed %q", stdout)
	}
	srv.cxRemote = api.CXRemoteAnswer{Address: "10.10.0.1", Command: "logs", Lines: []string{}}
	if stdout, _, _ := runCLI(t, "cx", "remote", "10.10.0.1", "logs", "worker"); stdout != "(nothing printed)\n" {
		t.Errorf("an empty log printed %q", stdout)
	}
	stdout, _, code = runCLI(t, "cx", "remote", "-json", "10.10.0.1", "logs", "worker")
	var asJSON api.CXRemoteAnswer
	if err := json.Unmarshal([]byte(stdout), &asJSON); err != nil || code != 0 || asJSON.Command != "logs" {
		t.Errorf("-json printed %q (%v)", stdout, err)
	}

	want := []string{
		`POST /v1/cx-remote {"address":"10.10.0.1","command":"list"}`,
		`POST /v1/cx-remote {"address":"10.10.0.1","command":"list"}`,
		`POST /v1/cx-remote {"address":"10.10.0.1","command":"start","name":"worker"}`,
		`POST /v1/cx-remote {"address":"10.10.0.1","command":"restart","name":"worker"}`,
		`POST /v1/cx-remote {"address":"10.10.0.1","port":40000,"command":"stop","name":"worker"}`,
		`POST /v1/cx-remote {"address":"10.10.0.1","command":"logs","name":"worker","lines":20}`,
		`POST /v1/cx-remote {"address":"10.10.0.1","command":"logs","name":"worker"}`,
		`POST /v1/cx-remote {"address":"10.10.0.1","command":"logs","name":"worker"}`,
	}
	if !slices.Equal(srv.requests, want) {
		t.Errorf("the requests are\n %q\nwant\n %q", srv.requests, want)
	}

	// What is no command of it asks nothing, and says what it takes.
	srv.requests = nil
	for _, tt := range []struct {
		args []string
		want string
	}{
		{[]string{"cx", "remote"}, "cx remote takes the address of the other machine in the tunnel"},
		{[]string{"cx", "remote", "10.10.0.1"}, "cx remote takes the address of the other machine"},
		{[]string{"cx", "remote", "10.10.0.1", "list", "worker"}, "cx remote 10.10.0.1 list takes nothing after it"},
		{[]string{"cx", "remote", "10.10.0.1", "start"}, "cx remote 10.10.0.1 start takes the name of one instance"},
		{[]string{"cx", "remote", "10.10.0.1", "stop", "a", "b"}, "takes the name of one instance of that machine, and got 2"},
		{[]string{"cx", "remote", "10.10.0.1", "remove", "worker"}, `"remove" is not what another machine can be asked`},
		{[]string{"cx", "remote", "10.10.0.1", "run", "x.cx"}, `"run" is not what another machine can be asked`},
		{[]string{"cx", "remote", "-lines", "5", "10.10.0.1", "start", "worker"}, "-lines is for the log"},
	} {
		_, stderr, code := runCLI(t, tt.args...)
		if code != 2 || !strings.Contains(stderr, tt.want) {
			t.Errorf("%q: exit %d, stderr %q; want %q", tt.args, code, firstLine(stderr), tt.want)
		}
	}
	if len(srv.requests) != 0 {
		t.Errorf("a command that is none asked the server: %q", srv.requests)
	}
	// A refusal of the other machine is the error of the command.
	srv.cxErr, srv.cxCode = errors.New("10.10.0.1 refused. A machine does this for a peer that one "+
		"of its saved instances is open to"), http.StatusConflict
	if stdout, stderr, code := runCLI(t, "cx", "remote", "10.10.0.1", "start", "worker"); code != 1 ||
		stdout != "" || !strings.Contains(stderr, "10.10.0.1 refused.") {
		t.Errorf("a refusal: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}
