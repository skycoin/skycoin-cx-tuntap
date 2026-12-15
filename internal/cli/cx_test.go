package cli

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/api"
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
		"-enable", "file, cipher.HashStateNew", "-events", "tunnel,conns",
		"-control", "status, lists",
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
		!slices.Equal(cfg.Events, []string{"tunnel", "conns"}) ||
		!slices.Equal(cfg.Control, []string{"status", "lists"}) ||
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
