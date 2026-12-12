package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// The paths of the CX manager (playbook, M4):
//
//	GET    /v1/cx                  the instances
//	POST   /v1/cx                  register one, and save it in config.json
//	POST   /v1/cx/run              start a program once
//	POST   /v1/cx/<name>/start     start the process of an instance
//	POST   /v1/cx/<name>/stop      ask it to end, and end it after the timeout
//	POST   /v1/cx/<name>/restart   stop the instance and start it again
//	GET    /v1/cx/<name>/logs      the last lines of what it printed
//	DELETE /v1/cx/<name>           take the instance away
//
// and, since M5, the files that an instance can run:
//
//	GET    /v1/cx-files            the .cx files in the folder of the CX programs

// sameCXConfig says whether two instances as "cx add" sends them are the
// same, field for field; sameCXRun for two programs as "cx run" sends them.
func sameCXConfig(a, b CXConfig) bool {
	return a.Name == b.Name && a.File == b.File && a.Autostart == b.Autostart &&
		a.Restart == b.Restart && a.Memory == b.Memory &&
		slices.Equal(a.Args, b.Args) && slices.Equal(a.Enable, b.Enable) &&
		slices.Equal(a.Events, b.Events) && slices.Equal(a.Control, b.Control) &&
		slices.Equal(a.Remote, b.Remote)
}

func sameCXRun(a, b CXRun) bool {
	return a.File == b.File && a.Memory == b.Memory &&
		slices.Equal(a.Args, b.Args) && slices.Equal(a.Enable, b.Enable) &&
		slices.Equal(a.Events, b.Events) && slices.Equal(a.Control, b.Control)
}

// aCXStatus is an instance as the engine says of one that runs.
func aCXStatus() CXStatus {
	return CXStatus{
		Name: "worker", File: "jobs/worker.cx", Args: []string{"-v", "3"},
		Autostart: true, Restart: "on-failure", Memory: 512 << 20,
		Enable: []string{"file"}, State: CXStateRunning, PID: 4242,
		StartedAt: "2026-12-08T08:00:00Z", Restarts: 2,
	}
}

// decodeCXStatus reads one instance out of an answer.
func decodeCXStatus(t *testing.T, rec *httptest.ResponseRecorder) CXStatus {
	t.Helper()
	var st CXStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("the answer is not an instance: %v (%s)", err, rec.Body.String())
	}
	return st
}

// decodeCXList reads the instances out of an answer.
func decodeCXList(t *testing.T, rec *httptest.ResponseRecorder) []CXStatus {
	t.Helper()
	var list []CXStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatalf("the answer is no list of instances: %v (%s)", err, rec.Body.String())
	}
	return list
}

func TestCXListAnswersWithTheInstances(t *testing.T) {
	b := &fakeBackend{cx: []CXStatus{aCXStatus(), {Name: "second", State: CXStateExited}}}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodGet, CXPath, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("the list answered %d: %s", rec.Code, rec.Body.String())
	}
	list := decodeCXList(t, rec)
	if len(list) != 2 || list[0].Name != "worker" || list[0].PID != 4242 ||
		list[1].Name != "second" || list[1].State != CXStateExited {
		t.Errorf("the list is %+v", list)
	}
	if calls := b.called(); strings.Join(calls, " ") != "cx list" {
		t.Errorf("the backend got %v", calls)
	}
}

func TestNoCXInstancesAreAnEmptyList(t *testing.T) {
	s := NewServer(&fakeBackend{}, t.Logf)
	rec := serve(t, s, http.MethodGet, CXPath, "", false)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Errorf("the list answered %d: %q, want 200 and []", rec.Code, rec.Body.String())
	}
}

// TestCXStatusJSONIsWhatTheDocumentSays: the names of the fields, and
// what is left out when there is none.
func TestCXStatusJSONIsWhatTheDocumentSays(t *testing.T) {
	st := aCXStatus()
	st.Exit, st.EndedAt, st.RestartAt = &CXExit{Code: -1, Signal: "killed"},
		"2026-12-08T08:01:00Z", "2026-12-08T08:01:01Z"
	st.Warning, st.Error, st.Run = "the process is in no job object of its own", "it could not be started", true
	s := NewServer(&fakeBackend{cx: []CXStatus{st}}, t.Logf)

	rec := serve(t, s, http.MethodGet, CXPath, "", false)
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 1 {
		t.Fatalf("the answer is %q (%v)", rec.Body.String(), err)
	}
	got := make([]string, 0, len(list[0]))
	for name := range list[0] {
		got = append(got, name)
	}
	slices.Sort(got)
	want := []string{"args", "autostart", "control", "enable", "ended_at", "error", "events", "exit",
		"file", "memory", "name", "pid", "remote", "restart", "restart_at", "restarts",
		"run", "started_at", "state", "warning"}
	if !slices.Equal(got, want) {
		t.Errorf("the fields are %q, want %q", got, want)
	}
	exit, _ := json.Marshal(list[0]["exit"])
	if string(exit) != `{"code":-1,"signal":"killed"}` ||
		list[0]["memory"] != float64(512<<20) || list[0]["pid"] != float64(4242) {
		t.Errorf("the answer says %v", list[0])
	}

	// What there is none of is left out: an instance that never ran.
	s2 := NewServer(&fakeBackend{cx: []CXStatus{{Name: "quiet", File: "q.cx",
		Restart: "never", Memory: 256 << 20, State: CXStateStopped}}}, t.Logf)
	rec = serve(t, s2, http.MethodGet, CXPath, "", false)
	if strings.TrimSpace(rec.Body.String()) != `[{"name":"quiet","file":"q.cx","args":null,`+
		`"autostart":false,"restart":"never","memory":268435456,"enable":null,"events":null,`+
		`"control":null,"remote":null,"state":"stopped","pid":0}]` {
		t.Errorf("the answer is %s", rec.Body.String())
	}
}

func TestCXAddGivesTheInstanceOfTheBodyToTheBackend(t *testing.T) {
	b := &fakeBackend{cx: []CXStatus{aCXStatus()}}
	s := NewServer(b, t.Logf)
	body := `{"name": "worker", "file": "jobs/worker.cx", "args": ["-v", "3"], "autostart": true,
	  "restart": "on-failure", "memory": 536870912, "enable": ["file"], "events": ["tunnel", "peers"],
	  "control": ["status"], "remote": ["10.10.0.2"]}`

	rec := serve(t, s, http.MethodPost, CXPath, body, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("the register answered %d: %s", rec.Code, rec.Body.String())
	}
	if st := decodeCXStatus(t, rec); st.Name != "worker" || st.State != CXStateRunning {
		t.Errorf("the answer is %+v, want the instance as it is after", st)
	}
	want := CXConfig{Name: "worker", File: "jobs/worker.cx", Args: []string{"-v", "3"},
		Autostart: true, Restart: "on-failure", Memory: 512 << 20, Enable: []string{"file"},
		Events: []string{"tunnel", "peers"}, Control: []string{"status"},
		Remote: []string{"10.10.0.2"}}
	if len(b.cxAdded) != 1 || !sameCXConfig(b.cxAdded[0], want) {
		t.Errorf("the backend was asked for %+v, want %+v", b.cxAdded, want)
	}
	if calls := b.called(); strings.Join(calls, " ") != "cx add worker" {
		t.Errorf("the backend got %v", calls)
	}

	// What is left out comes as it is: the backend gives it its value.
	serve(t, s, http.MethodPost, CXPath, `{"name": "plain", "file": "p.cx"}`, false)
	if len(b.cxAdded) != 2 ||
		!sameCXConfig(b.cxAdded[1], CXConfig{Name: "plain", File: "p.cx"}) {
		t.Errorf("the backend was asked for %+v", b.cxAdded)
	}
}

// TestCXAddRefusesABodyThatIsNoInstance: nothing comes to the backend
// before the body is read and found to be one instance.
func TestCXAddRefusesABodyThatIsNoInstance(t *testing.T) {
	good := `{"name": "worker", "file": "worker.cx"}`
	tests := []struct{ name, body, want string }{
		{"nothing", "", "empty"},
		{"not JSON", "name=worker", "not what it takes"},
		{"a list", "[" + good + "]", "not what it takes"},
		{"a field that is not known", `{"cxname": "worker"}`, "not what it takes"},
		{"a field of the wrong kind", `{"name": 22}`, "not what it takes"},
		{"two values", good + " " + good, "more than one value"},
		{"larger than a body may be", strings.Repeat(" ", MaxRequestBytes+10) + good,
			"not what it takes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &fakeBackend{}
			s := NewServer(b, t.Logf)
			rec := serve(t, s, http.MethodPost, CXPath, tt.body, false)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("the register answered %d, want 400: %s", rec.Code, rec.Body.String())
			}
			if e := decodeError(t, rec); !strings.Contains(e.Message, tt.want) {
				t.Errorf("the error is %q; it must say %q", e.Message, tt.want)
			}
			if calls := b.called(); len(calls) != 0 {
				t.Errorf("the backend got %v; a body that is no instance must not come to it",
					calls)
			}
		})
	}
}

func TestCXRunGivesTheProgramOfTheBodyToTheBackend(t *testing.T) {
	b := &fakeBackend{cx: []CXStatus{{Name: "hello", File: "hello.cx", Run: true,
		State: CXStateRunning, PID: 7}}}
	s := NewServer(b, t.Logf)
	body := `{"file": "hello.cx", "args": ["one"], "memory": 134217728, "enable": ["file"], "events": ["conns"], "control": ["lists", "tunnel"]}`

	rec := serve(t, s, http.MethodPost, CXRunPath, body, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("the run answered %d: %s", rec.Code, rec.Body.String())
	}
	if st := decodeCXStatus(t, rec); !st.Run || st.State != CXStateRunning || st.PID != 7 {
		t.Errorf("the answer is %+v, want the run as it is after", st)
	}
	want := CXRun{File: "hello.cx", Args: []string{"one"}, Memory: 128 << 20,
		Enable: []string{"file"}, Events: []string{"conns"}, Control: []string{"lists", "tunnel"}}
	if len(b.cxRuns) != 1 || !sameCXRun(b.cxRuns[0], want) {
		t.Errorf("the backend was asked for %+v, want %+v", b.cxRuns, want)
	}
	if calls := b.called(); strings.Join(calls, " ") != "cx run hello.cx" {
		t.Errorf("the backend got %v", calls)
	}

	// A body that is no program comes to the backend as little.
	b = &fakeBackend{}
	s = NewServer(b, t.Logf)
	for _, body := range []string{"", `[{"file": "hello.cx"}]`, `{"file": "hello.cx"} {}`,
		`{"program": "hello.cx"}`} {
		if rec := serve(t, s, http.MethodPost, CXRunPath, body, false); rec.Code != http.StatusBadRequest {
			t.Errorf("the body %q answered %d, want 400", body, rec.Code)
		}
	}
	if calls := b.called(); len(calls) != 0 {
		t.Errorf("the backend got %v", calls)
	}
}

func TestCXStartStopAndRestartTakeTheNameFromThePath(t *testing.T) {
	b := &fakeBackend{cx: []CXStatus{aCXStatus()}}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodPost, CXNamePath+"worker/start", "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("start answered %d: %s", rec.Code, rec.Body.String())
	}
	if st := decodeCXStatus(t, rec); st.Name != "worker" || st.State != CXStateRunning {
		t.Errorf("the answer is %+v, want the instance as it is after", st)
	}
	for _, action := range []string{"stop", "restart"} {
		if rec := serve(t, s, http.MethodPost, CXNamePath+"worker/"+action, "", false); rec.Code != http.StatusOK {
			t.Errorf("%s answered %d: %s", action, rec.Code, rec.Body.String())
		}
	}
	if calls := b.called(); !slices.Equal(calls, []string{"cx start worker",
		"cx stop worker", "cx restart worker"}) {
		t.Errorf("the backend got %v", calls)
	}

	// A change takes no body, as "up" does.
	b = &fakeBackend{cx: []CXStatus{aCXStatus()}}
	s = NewServer(b, t.Logf)
	rec = serve(t, s, http.MethodPost, CXNamePath+"worker/stop", `{"name": "other"}`, false)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("start with a body answered %d, want 400", rec.Code)
	}
	if calls := b.called(); len(calls) != 0 {
		t.Errorf("the backend got %v", calls)
	}
}

func TestCXLogsTakesTheNameFromThePathAndTheLinesFromTheQuery(t *testing.T) {
	b := &fakeBackend{cxLog: []string{"first", "second"}}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodGet, CXNamePath+"worker/logs", "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("logs answered %d: %s", rec.Code, rec.Body.String())
	}
	var log []string
	if err := json.Unmarshal(rec.Body.Bytes(), &log); err != nil || !slices.Equal(log, b.cxLog) {
		t.Errorf("the answer is %q (%v)", rec.Body.String(), err)
	}
	rec = serve(t, s, http.MethodGet, CXNamePath+"worker/logs?lines=5", "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("logs with lines answered %d: %s", rec.Code, rec.Body.String())
	}
	if calls := b.called(); !slices.Equal(calls, []string{"cx logs worker 50",
		"cx logs worker 5"}) {
		t.Errorf("the backend got %v", calls)
	}

	// What is no number from 1 to 1000 is refused, before the backend.
	b = &fakeBackend{}
	s = NewServer(b, t.Logf)
	for _, lines := range []string{"0", "-1", "1001", "x", "1.5"} {
		rec := serve(t, s, http.MethodGet, CXNamePath+"worker/logs?lines="+lines, "", false)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("lines=%q answered %d, want 400", lines, rec.Code)
		}
	}
	if calls := b.called(); len(calls) != 0 {
		t.Errorf("the backend got %v", calls)
	}

	// No line is an empty list.
	s = NewServer(&fakeBackend{}, t.Logf)
	rec = serve(t, s, http.MethodGet, CXNamePath+"quiet/logs", "", false)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Errorf("logs of an instance that never ran answered %d: %q, want 200 and []",
			rec.Code, rec.Body.String())
	}
}

func TestCXRemoveTakesTheNameFromThePathAndAnswersWithTheInstances(t *testing.T) {
	b := &fakeBackend{cx: []CXStatus{{Name: "second", State: CXStateStopped}}}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodDelete, CXNamePath+"worker", "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("the remove answered %d: %s", rec.Code, rec.Body.String())
	}
	list := decodeCXList(t, rec)
	if len(list) != 1 || list[0].Name != "second" {
		t.Errorf("the answer is %+v, want the instances that follow", list)
	}
	if !slices.Equal(b.cxRemoved, []string{"worker"}) {
		t.Errorf("the backend was asked to remove %v", b.cxRemoved)
	}
	if calls := b.called(); strings.Join(calls, " ") != "cx remove worker cx list" {
		t.Errorf("the backend got %v", calls)
	}

	// It takes no body.
	b = &fakeBackend{}
	s = NewServer(b, t.Logf)
	rec = serve(t, s, http.MethodDelete, CXNamePath+"worker", `{"name": "worker"}`, false)
	if rec.Code != http.StatusBadRequest || len(b.called()) != 0 {
		t.Errorf("the remove with a body answered %d, and the backend got %v", rec.Code,
			b.called())
	}
}

// TestANameThatIsNoNameLeadsNowhere: the path is decoded before the
// handler reads the name, so a "/" in it, also one that was sent as %2F,
// cuts the name: what follows is no action, and no path. Nothing comes to
// the backend, which says of any other name whether it is one.
func TestANameThatIsNoNameLeadsNowhere(t *testing.T) {
	b := &fakeBackend{}
	s := NewServer(b, t.Logf)
	for _, path := range []string{
		CXNamePath, CXNamePath + "/", CXNamePath + "/start",
		CXNamePath + "..%2Fx/start", CXNamePath + "..%2Fworker", CXNamePath + "%2Fstart",
		CXNamePath + "worker/start/now",
	} {
		for _, method := range []string{http.MethodPost, http.MethodDelete, http.MethodGet} {
			if rec := serve(t, s, method, path, "", false); rec.Code != http.StatusNotFound {
				t.Errorf("%s %s answered %d, want 404: %s", method, path, rec.Code,
					rec.Body.String())
			}
		}
	}
	if calls := b.called(); len(calls) != 0 {
		t.Errorf("the backend got %v", calls)
	}
}

func TestTheCXPathsTakeTheMethodsTheyTake(t *testing.T) {
	s := NewServer(&fakeBackend{cx: []CXStatus{aCXStatus()}}, t.Logf)
	tests := []struct {
		method, path string
		allow        string
	}{
		{http.MethodPut, CXPath, "GET, POST"},
		{http.MethodDelete, CXPath, "GET, POST"},
		{http.MethodGet, CXRunPath, "POST"},
		{http.MethodDelete, CXRunPath, "POST"},
		{http.MethodGet, CXNamePath + "worker", "DELETE"},
		{http.MethodPut, CXNamePath + "worker", "DELETE"},
		{http.MethodGet, CXNamePath + "worker/start", "POST"},
		{http.MethodDelete, CXNamePath + "worker/stop", "POST"},
		{http.MethodPost, CXNamePath + "worker/logs", "GET"},
		{http.MethodDelete, CXNamePath + "worker/logs", "GET"},
		{http.MethodGet, CXNamePath + "worker/open", "POST"},
		{http.MethodPut, CXNamePath + "worker/close", "POST"},
		{http.MethodGet, CXRemotePath, "POST"},
		{http.MethodDelete, CXRemotePath, "POST"},
	}
	for _, tt := range tests {
		rec := serve(t, s, tt.method, tt.path, "", false)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != tt.allow {
			t.Errorf("%s %s answered %d with Allow %q, want 405 and %q", tt.method, tt.path,
				rec.Code, rec.Header().Get("Allow"), tt.allow)
		}
	}
	// What is no action is no path.
	for _, path := range []string{CXNamePath + "worker/kill", "/v1/cxes",
		"/v1/cx/worker/start/now", CXPath + "/run/x"} {
		if rec := serve(t, s, http.MethodPost, path, "", false); rec.Code != http.StatusNotFound {
			t.Errorf("POST %s answered %d, want 404", path, rec.Code)
		}
	}
}

func TestWhatACXRequestGotWrongKeepsItsCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code int
	}{
		{"what cannot be used", Invalid(`the name has letters that are not in lower case`),
			http.StatusBadRequest},
		{"a name that is there", Conflict(`there is an instance with the name "worker" already`),
			http.StatusConflict},
		{"a name that is not there", NotFound(`there is no instance with the name "nope"`),
			http.StatusNotFound},
		{"a fault of the server", errors.New("the disk is full"),
			http.StatusInternalServerError},
	}
	paths := []struct{ method, path, body string }{
		{http.MethodPost, CXPath, `{"name": "worker", "file": "worker.cx"}`},
		{http.MethodPost, CXRunPath, `{"file": "worker.cx"}`},
		{http.MethodPost, CXNamePath + "worker/start", ""},
		{http.MethodPost, CXNamePath + "worker/stop", ""},
		{http.MethodPost, CXNamePath + "worker/restart", ""},
		{http.MethodGet, CXNamePath + "worker/logs", ""},
		{http.MethodDelete, CXNamePath + "worker", ""},
	}
	for _, tt := range tests {
		for _, p := range paths {
			s := NewServer(&fakeBackend{cxErr: tt.err}, t.Logf)
			rec := serve(t, s, p.method, p.path, p.body, false)
			if rec.Code != tt.code {
				t.Errorf("%s %s answered %d for %q, want %d: %s", p.method, p.path, rec.Code,
					tt.name, tt.code, rec.Body.String())
				continue
			}
			if e := decodeError(t, rec); !strings.Contains(e.Message, tt.err.Error()) {
				t.Errorf("%s %s: the error is %q, want the reason %q", p.method, p.path,
					e.Message, tt.err.Error())
			}
		}
	}
}

// TestCXLogsCapsAControlByteFloodToFitTheClient proves S4-08: 1000 lines of
// 4096 control bytes expand 6x in JSON (~24 MiB), which used to exceed the
// client's 4 MiB limit. The server keeps the newest lines within
// CXMaxAnswerBytes so both the CLI and the web GUI succeed.
func TestCXLogsCapsAControlByteFloodToFitTheClient(t *testing.T) {
	flood := make([]string, CXMaxLines)
	pad := strings.Repeat("\x00", 4088)
	for i := range flood {
		flood[i] = fmt.Sprintf("%08d%s", i, pad)
	}
	b := &fakeBackend{cxLog: flood}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodGet, CXNamePath+"flood/logs?lines=1000", "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("logs answered %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Body.Len() > CXMaxAnswerBytes {
		t.Fatalf("the answer is %d bytes, want at most %d", rec.Body.Len(), CXMaxAnswerBytes)
	}
	var got []string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("the answer is not JSON: %v", err)
	}
	if len(got) == 0 || len(got) >= CXMaxLines {
		t.Fatalf("got %d lines, want a non-empty tail under %d", len(got), CXMaxLines)
	}
	if got[len(got)-1] != flood[len(flood)-1] {
		t.Errorf("the last line was not kept")
	}
	if got[0] != flood[len(flood)-len(got)] {
		t.Errorf("the kept lines are not a contiguous tail of the log")
	}

	// And through the real Client over HTTP: it fits under maxResponseBytes.
	ts := httptest.NewServer(s)
	defer ts.Close()
	c := NewClient(tcpDialer(strings.TrimPrefix(ts.URL, "http://")))
	defer c.Close()
	clientGot, err := c.CXLogs(context.Background(), "flood", CXMaxLines)
	if err != nil {
		t.Fatalf("client.CXLogs failed on a control-byte flood: %v", err)
	}
	if !slices.Equal(clientGot, got) {
		t.Errorf("client got %d lines, want %d", len(clientGot), len(got))
	}
}

func TestCXFilesAnswersWithTheFiles(t *testing.T) {
	b := &fakeBackend{cxFiles: []string{"hello.cx", "net/server.cx"}}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodGet, CXFilesPath, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("the files answered %d: %s", rec.Code, rec.Body.String())
	}
	var files []string
	if err := json.Unmarshal(rec.Body.Bytes(), &files); err != nil || len(files) != 2 ||
		files[0] != "hello.cx" || files[1] != "net/server.cx" {
		t.Errorf("the answer is %q, not the two files (%v)", rec.Body.String(), err)
	}
	if calls := b.called(); strings.Join(calls, " ") != "cx files" {
		t.Errorf("the backend got %v", calls)
	}
}

func TestNoCXFilesAreAnEmptyList(t *testing.T) {
	s := NewServer(&fakeBackend{}, t.Logf)
	rec := serve(t, s, http.MethodGet, CXFilesPath, "", false)
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Errorf("the files answered %d: %q, want 200 and []", rec.Code, rec.Body.String())
	}
}

func TestCXFilesAreOnlyRead(t *testing.T) {
	b := &fakeBackend{cxFiles: []string{"hello.cx"}}
	s := NewServer(b, t.Logf)
	for _, method := range []string{http.MethodPost, http.MethodDelete, http.MethodPut} {
		rec := serve(t, s, method, CXFilesPath, "", false)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
			t.Errorf("%s answered %d with Allow %q, want 405 and GET", method, rec.Code,
				rec.Header().Get("Allow"))
		}
	}
	if calls := b.called(); len(calls) != 0 {
		t.Errorf("the backend was asked %v", calls)
	}
	rec := serve(t, s, http.MethodGet, CXFilesPath, "", false)
	if rec.Code != http.StatusOK {
		t.Errorf("GET answered %d: %s", rec.Code, rec.Body.String())
	}
}

func TestTheErrorOfTheFilesIsTheOneForm(t *testing.T) {
	s := NewServer(&fakeBackend{cxErr: &Error{Code: http.StatusServiceUnavailable,
		Message: "reading the folder: the disk is not there"}}, t.Logf)
	rec := serve(t, s, http.MethodGet, CXFilesPath, "", false)
	if rec.Code != http.StatusServiceUnavailable ||
		strings.TrimSpace(rec.Body.String()) != `{"error":"reading the folder: the disk is not there"}` {
		t.Errorf("the files answered %d: %q", rec.Code, rec.Body.String())
	}
}

// The list of the files is not under /v1/cx, where every name is an
// instance: an instance can be named "files".
func TestAnInstanceNamedFilesIsNotTheListOfFiles(t *testing.T) {
	b := &fakeBackend{cxFiles: []string{"hello.cx"}}
	s := NewServer(b, t.Logf)
	rec := serve(t, s, http.MethodDelete, CXPath+"/files", "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("DELETE /v1/cx/files answered %d: %s", rec.Code, rec.Body.String())
	}
	if calls := b.called(); strings.Join(calls, " ") != "cx remove files cx list" {
		t.Errorf("the backend got %v", calls)
	}
	rec = serve(t, s, http.MethodGet, CXPath+"/files", "", false)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET /v1/cx/files answered %d, want 405", rec.Code)
	}
}

// The files go through the real Client over a connection, and an error of
// the service comes back as an *Error with its code.
func TestCXFilesThroughTheAPI(t *testing.T) {
	b := &fakeBackend{cxFiles: []string{"ticker.cx", "worker.cx"}}
	c := clientServer(t, b)

	files, err := c.CXFiles(context.Background())
	if err != nil || !slices.Equal(files, []string{"ticker.cx", "worker.cx"}) {
		t.Errorf("CXFiles gave %q and %v", files, err)
	}
	if calls := b.called(); strings.Join(calls, " ") != "cx files" {
		t.Errorf("the backend got %v", calls)
	}

	b.cxErr = &Error{Code: http.StatusServiceUnavailable,
		Message: "reading the folder: the disk is not there"}
	_, err = c.CXFiles(context.Background())
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Code != http.StatusServiceUnavailable ||
		apiErr.Message != "reading the folder: the disk is not there" {
		t.Errorf("the error came back as %v, want the *Error of the service", err)
	}
}

// TestCXOpenAndCloseTakeTheNameFromThePathAndThePeersFromTheBody: who may
// start an instance from another machine.
func TestCXOpenAndCloseTakeTheNameFromThePathAndThePeersFromTheBody(t *testing.T) {
	b := &fakeBackend{cx: []CXStatus{aCXStatus()}}
	s := NewServer(b, t.Logf)
	rec := serve(t, s, http.MethodPost, CXNamePath+"worker/open", `{"addresses": ["10.10.0.2", "any"]}`, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("open answered %d: %s", rec.Code, rec.Body.String())
	}
	if st := decodeCXStatus(t, rec); st.Name != "worker" || !slices.Equal(st.Remote, []string{"10.10.0.2", "any"}) {
		t.Errorf("open answered with %+v", st)
	}
	rec = serve(t, s, http.MethodPost, CXNamePath+"worker/close", `{"addresses": []}`, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("close answered %d: %s", rec.Code, rec.Body.String())
	}
	if calls := b.called(); strings.Join(calls, ", ") != "cx open worker, cx close worker" {
		t.Errorf("the backend got %v", calls)
	}
	if len(b.cxAccess) != 2 || !slices.Equal(b.cxAccess[0], []string{"10.10.0.2", "any"}) || len(b.cxAccess[1]) != 0 {
		t.Errorf("the backend was asked for the peers %q", b.cxAccess)
	}
	// What is no body of it is refused before the backend is asked.
	for _, body := range []string{"", `["10.10.0.2"]`, `{"addresses": "10.10.0.2"}`,
		`{"addresses": ["10.10.0.2"], "name": "other"}`, `{"addresses": []} {}`} {
		rec := serve(t, s, http.MethodPost, CXNamePath+"worker/open", body, false)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("open with the body %q answered %d, want 400", body, rec.Code)
		}
	}
	if len(b.cxAccess) != 2 {
		t.Errorf("the backend was asked %d times, want 2", len(b.cxAccess))
	}
	// What the backend says is wrong keeps its code.
	b.cxErr = Conflict("%q is a run", "worker")
	if rec := serve(t, s, http.MethodPost, CXNamePath+"worker/open", `{"addresses": ["any"]}`, false); rec.Code != http.StatusConflict ||
		decodeError(t, rec).Message != `"worker" is a run` {
		t.Errorf("the error of the backend came as %d %s", rec.Code, rec.Body.String())
	}
}

// TestCXRemoteGivesWhatIsAskedToTheBackendAndAnswersWithWhatItSaid: the
// server of this machine asks the other machine; the API passes it on.
func TestCXRemoteGivesWhatIsAskedToTheBackendAndAnswersWithWhatItSaid(t *testing.T) {
	b := &fakeBackend{cxRemoteAnswer: CXRemoteAnswer{Address: "10.10.0.1", Command: "start",
		Instances: []CXRemoteInstance{{Name: "worker", State: CXStateRunning, StartedAt: "2026-12-12T10:00:00Z"}}}}
	s := NewServer(b, t.Logf)
	rec := serve(t, s, http.MethodPost, CXRemotePath,
		`{"address": "10.10.0.1", "command": "start", "name": "worker"}`, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("it answered %d: %s", rec.Code, rec.Body.String())
	}
	if got := strings.TrimSpace(rec.Body.String()); got != `{"address":"10.10.0.1","command":"start",`+
		`"instances":[{"name":"worker","state":"running","started_at":"2026-12-12T10:00:00Z"}],"lines":[]}` {
		t.Errorf("the answer is %s", got)
	}
	if len(b.cxRemoteAsked) != 1 || b.cxRemoteAsked[0] != (CXRemote{Address: "10.10.0.1", Command: "start", Name: "worker"}) {
		t.Errorf("the backend was asked %+v", b.cxRemoteAsked)
	}
	// With everything, and through the client.
	b.cxRemoteAnswer = CXRemoteAnswer{Address: "fd00::1", Command: "logs", Lines: []string{"one", "two"}}
	c := clientServer(t, b)
	got, err := c.CXRemote(context.Background(), CXRemote{Address: "fd00::1", Port: 40000,
		Command: "logs", Name: "worker", Lines: 20})
	if err != nil || got.Address != "fd00::1" || !slices.Equal(got.Lines, []string{"one", "two"}) ||
		got.Instances == nil || len(got.Instances) != 0 {
		t.Errorf("the client got %+v, %v", got, err)
	}
	if last := b.cxRemoteAsked[len(b.cxRemoteAsked)-1]; last != (CXRemote{Address: "fd00::1", Port: 40000,
		Command: "logs", Name: "worker", Lines: 20}) {
		t.Errorf("the backend was asked %+v", last)
	}
	// What the other machine refused comes back with its code and words.
	b.cxErr = Conflict("10.10.0.1 refused")
	_, err = c.CXRemote(context.Background(), CXRemote{Address: "10.10.0.1", Command: "list"})
	var apiErr *Error
	if !errors.As(err, &apiErr) || apiErr.Code != http.StatusConflict || apiErr.Message != "10.10.0.1 refused" {
		t.Errorf("the refusal came back as %v", err)
	}
	b.cxErr = nil
	asked := len(b.cxRemoteAsked)
	for _, body := range []string{"", `"10.10.0.1"`, `{"address": "10.10.0.1", "command": "list", "file": "x.cx"}`,
		`{"address": "10.10.0.1", "command": "list"} {}`, `{"address": 1}`} {
		if rec := serve(t, s, http.MethodPost, CXRemotePath, body, false); rec.Code != http.StatusBadRequest {
			t.Errorf("the body %q answered %d, want 400", body, rec.Code)
		}
	}
	if len(b.cxRemoteAsked) != asked {
		t.Errorf("the backend was asked for a body that is none")
	}
	// The client's open and close.
	if st, err := c.CXOpen(context.Background(), "worker", []string{"10.10.0.2"}); err != nil ||
		!slices.Equal(st.Remote, []string{"10.10.0.2"}) {
		t.Errorf("CXOpen gave %+v, %v", st, err)
	}
	if st, err := c.CXClose(context.Background(), "worker", nil); err != nil || len(st.Remote) != 0 {
		t.Errorf("CXClose gave %+v, %v", st, err)
	}
	if n := len(b.cxAccess); n != 2 || b.cxAccess[1] == nil {
		t.Errorf("the backend was asked for the peers %#v", b.cxAccess)
	}
}
