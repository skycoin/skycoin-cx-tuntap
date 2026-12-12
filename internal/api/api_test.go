package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeBackend is the backend of the tests. It returns what the test says.
type fakeBackend struct {
	mu            sync.Mutex
	status        Status
	upErr         error
	downErr       error
	addErr        error
	removeErr     error
	addRuleErr    error
	removeRuleErr error
	conns         []Conn
	calls         []string
	added         []PeerConfig  // what AddPeer was asked for
	removed       []string      // what RemovePeer was asked for
	rulesAdded    []askedRule   // what AddRule was asked for
	rulesRemoved  []askedRule   // what RemoveRule was asked for
	block         chan struct{} // when not nil, Up waits until it is closed
	killAsked     []bool        // what SetKillSwitch was asked for
	killErr       error

	cx        []CXStatus // what the CX paths answer
	cxErr     error      // what every CX path answers that can fail
	cxLog     []string   // what "cx logs" answers
	cxAdded   []CXConfig // what CXAdd was asked for
	cxRuns    []CXRun    // what CXRun was asked for
	cxRemoved []string   // what CXRemove was asked for
	cxFiles   []string   // what "cx files" answers

	cxAccess       [][]string     // the peers that CXOpen and CXClose were asked for
	cxRemoteAsked  []CXRemote     // what CXRemote was asked for
	cxRemoteAnswer CXRemoteAnswer // what "cx remote" answers
}

// askedRule is a rule that the backend was asked for, and its list.
type askedRule struct {
	list List
	rule string
}

func (b *fakeBackend) Status() Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "status")
	return b.status
}

func (b *fakeBackend) Up(context.Context) error {
	b.mu.Lock()
	b.calls = append(b.calls, "up")
	block := b.block
	err := b.upErr
	b.mu.Unlock()
	if block != nil {
		<-block
	}
	return err
}

func (b *fakeBackend) Down(context.Context) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "down")
	return b.downErr
}

func (b *fakeBackend) SetKillSwitch(_ context.Context, on bool) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "kill-switch")
	b.killAsked = append(b.killAsked, on)
	b.status.KillSwitch = on
	return b.killErr
}

func (b *fakeBackend) AddPeer(_ context.Context, peer PeerConfig) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "add")
	b.added = append(b.added, peer)
	return b.addErr
}

func (b *fakeBackend) RemovePeer(_ context.Context, publicKey string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "remove")
	b.removed = append(b.removed, publicKey)
	return b.removeErr
}

func (b *fakeBackend) Rules(list List) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, string(list)+" rules")
	if list == ListDeny {
		return b.status.Filter.Deny
	}
	return b.status.Filter.Allow
}

func (b *fakeBackend) AddRule(_ context.Context, list List, rule string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, string(list)+" add")
	b.rulesAdded = append(b.rulesAdded, askedRule{list, rule})
	return b.addRuleErr
}

func (b *fakeBackend) RemoveRule(_ context.Context, list List, rule string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, string(list)+" remove")
	b.rulesRemoved = append(b.rulesRemoved, askedRule{list, rule})
	return b.removeRuleErr
}

func (b *fakeBackend) Conns() []Conn {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "conns")
	return b.conns
}

// The CX manager (M4). The tests of its paths are in cx_test.go. What a
// request makes the backend do is kept, as "cx start <name>" in calls.
func (b *fakeBackend) CXList() []CXStatus {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "cx list")
	return b.cx
}

func (b *fakeBackend) CXAdd(_ context.Context, instance CXConfig) (CXStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "cx add "+instance.Name)
	b.cxAdded = append(b.cxAdded, instance)
	if b.cxErr != nil {
		return CXStatus{}, b.cxErr
	}
	return b.cxOf(instance.Name), nil
}

func (b *fakeBackend) CXRun(_ context.Context, run CXRun) (CXStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "cx run "+run.File)
	b.cxRuns = append(b.cxRuns, run)
	if b.cxErr != nil {
		return CXStatus{}, b.cxErr
	}
	return b.cxOf(""), nil
}

func (b *fakeBackend) CXStart(name string) (CXStatus, error) {
	return b.cxChange("start", name)
}

func (b *fakeBackend) CXStop(name string) (CXStatus, error) {
	return b.cxChange("stop", name)
}

func (b *fakeBackend) CXRestart(name string) (CXStatus, error) {
	return b.cxChange("restart", name)
}

func (b *fakeBackend) cxChange(action, name string) (CXStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "cx "+action+" "+name)
	if b.cxErr != nil {
		return CXStatus{}, b.cxErr
	}
	return b.cxOf(name), nil
}

func (b *fakeBackend) CXLogs(name string, lines int) ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, fmt.Sprintf("cx logs %s %d", name, lines))
	if b.cxErr != nil {
		return nil, b.cxErr
	}
	return b.cxLog, nil
}

func (b *fakeBackend) CXRemove(name string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "cx remove "+name)
	b.cxRemoved = append(b.cxRemoved, name)
	return b.cxErr
}

func (b *fakeBackend) CXFiles() ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "cx files")
	if b.cxErr != nil {
		return nil, b.cxErr
	}
	return b.cxFiles, nil
}

func (b *fakeBackend) CXOpen(_ context.Context, name string, addresses []string) (CXStatus, error) {
	return b.cxAccessed("open", name, addresses)
}

func (b *fakeBackend) CXClose(_ context.Context, name string, addresses []string) (CXStatus, error) {
	return b.cxAccessed("close", name, addresses)
}

func (b *fakeBackend) cxAccessed(action, name string, addresses []string) (CXStatus, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "cx "+action+" "+name)
	b.cxAccess = append(b.cxAccess, addresses)
	if b.cxErr != nil {
		return CXStatus{}, b.cxErr
	}
	st := b.cxOf(name)
	st.Remote = addresses
	return st, nil
}

func (b *fakeBackend) CXRemote(_ context.Context, ask CXRemote) (CXRemoteAnswer, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, "cx remote "+ask.Address+" "+ask.Command)
	b.cxRemoteAsked = append(b.cxRemoteAsked, ask)
	if b.cxErr != nil {
		return CXRemoteAnswer{}, b.cxErr
	}
	return b.cxRemoteAnswer, nil
}

// cxOf is the instance with the name as the test says of it.
func (b *fakeBackend) cxOf(name string) CXStatus {
	for _, st := range b.cx {
		if st.Name == name || name == "" {
			return st
		}
	}
	return CXStatus{Name: name, State: CXStateStopped}
}

func (b *fakeBackend) called() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.calls...)
}

func (b *fakeBackend) setUp(err error, block chan struct{}) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.upErr, b.block = err, block
}

// Two public keys, made up: 32 bytes of 11 and 32 bytes of 22. The first
// is the one of the server in the tests, the second the one of its hub.
var (
	ownKey  = strings.Repeat("11", 32)
	hubKey  = strings.Repeat("22", 32)
	hubPeer = PeerStatus{
		PublicKey:     hubKey,
		Address:       "10.10.0.1",
		Endpoint:      "192.0.2.1:51820",
		LastHandshake: "2026-12-07T10:00:00Z",
		TxBytes:       1000,
		RxBytes:       2500,
	}
	// upFilter is what a status says of the filter with every field set.
	upFilter = FilterStatus{
		Default: VerdictDeny,
		Allow:   []string{"10.10.0.0/24"},
		Deny:    []string{"10.20.0.1/32", "fd00::/8"},
	}
)

// upStatus is a status with every field set.
var upStatus = Status{
	Version:   "1.2.3",
	State:     StateUp,
	Adapter:   "tuntap",
	Address:   "10.10.0.2",
	Routes:    []string{"10.10.0.0/24"},
	MTU:       1420,
	Role:      "client",
	PublicKey: ownKey,
	Peers:     []PeerStatus{hubPeer},
	Filter:    upFilter,
	DNS:       []string{},
}

// sameStatus reports whether a and b say the same.
func sameStatus(a, b Status) bool {
	same := a.Version == b.Version && a.State == b.State && a.Busy == b.Busy && a.Adapter == b.Adapter &&
		a.Address == b.Address && a.MTU == b.MTU && a.Error == b.Error &&
		a.Role == b.Role && a.PublicKey == b.PublicKey && a.UDPPort == b.UDPPort &&
		a.Warning == b.Warning && a.Filter.Default == b.Filter.Default &&
		a.FullTunnel == b.FullTunnel && a.KillSwitch == b.KillSwitch &&
		a.Lock == b.Lock && a.LockError == b.LockError
	return same && strings.Join(a.Routes, " ") == strings.Join(b.Routes, " ") &&
		strings.Join(a.DNS, " ") == strings.Join(b.DNS, " ") &&
		samePeers(a.Peers, b.Peers) &&
		strings.Join(a.Filter.Allow, " ") == strings.Join(b.Filter.Allow, " ") &&
		strings.Join(a.Filter.Deny, " ") == strings.Join(b.Filter.Deny, " ")
}

// serve answers one request of the server and returns what was sent.
func serve(t *testing.T, s *Server, method, path, body string, chunked bool) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, "http://tuntap"+path, rd)
	if chunked {
		req.ContentLength = -1
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func decodeError(t *testing.T, rec *httptest.ResponseRecorder) Error {
	t.Helper()
	var e Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("the answer is not JSON: %v (%q)", err, rec.Body.String())
	}
	return e
}

func TestStatusAnswer(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodGet, StatusPath, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("status answered %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
		t.Errorf("Content-Type is %q", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options is %q", got)
	}
	var st Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !sameStatus(st, upStatus) {
		t.Errorf(" got %+v\nwant %+v", st, upStatus)
	}
	if calls := b.called(); len(calls) != 1 || calls[0] != "status" {
		t.Errorf("the backend got %v", calls)
	}
}

func TestStatusJSONIsWhatTheDocumentSays(t *testing.T) {
	// The JSON is the interface with the CLI, the GUI and curl.
	data, err := json.Marshal(upStatus)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"version":"1.2.3","state":"up","busy":false,"adapter":"tuntap","address":"10.10.0.2","routes":["10.10.0.0/24"],"mtu":1420,"error":"",` +
		`"role":"client","public_key":"` + ownKey + `","udp_port":0,"transport":"",` +
		`"peers":[{"public_key":"` + hubKey + `","address":"10.10.0.1","endpoint":"192.0.2.1:51820","last_handshake":"2026-12-07T10:00:00Z","tx_bytes":1000,"rx_bytes":2500,"online":false}],` +
		`"filter":{"default":"deny","allow":["10.10.0.0/24"],"deny":["10.20.0.1/32","fd00::/8"]},` +
		`"warning":"",` +
		// Full-tunnel mode (M6).
		`"full_tunnel":false,"kill_switch":false,"dns":[],"lock":false}`
	if string(data) != want {
		t.Fatalf("the status is sent as:\n%s\nwant:\n%s", data, want)
	}
}

// TestAPeerWithNoHandshakeSaysSo: no handshake and no counters are sent
// as nothing and zero, and not left out.
func TestAPeerWithNoHandshakeSaysSo(t *testing.T) {
	data, err := json.Marshal(PeerStatus{PublicKey: hubKey, Address: "10.10.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"public_key":"` + hubKey + `","address":"10.10.0.1","endpoint":"","last_handshake":"","tx_bytes":0,"rx_bytes":0,"online":false}`
	if string(data) != want {
		t.Fatalf("the peer is sent as:\n%s\nwant:\n%s", data, want)
	}
	// A client of a hub, online: what the lists of the hub say of each of
	// its addresses is sent with it (S6-05). A peer of a client has no
	// such part, as above.
	data, err = json.Marshal(PeerStatus{PublicKey: hubKey, Address: "10.10.0.2", Online: true,
		Use: []PeerUse{
			{Address: "10.10.0.2", Forwarded: false, DeniedBy: "10.10.0.2/32", Hub: false, By: "deny", Rule: "10.10.0.2/32"},
			{Address: "fd00::2", Forwarded: true, Hub: true, By: "allow", Rule: "::/0"},
			{Address: "fd00::9", Forwarded: true, Hub: false, By: "default"}}})
	if err != nil {
		t.Fatal(err)
	}
	want = `{"public_key":"` + hubKey + `","address":"10.10.0.2","endpoint":"","last_handshake":"","tx_bytes":0,"rx_bytes":0,"online":true,` +
		`"use":[{"address":"10.10.0.2","forwarded":false,"denied_by":"10.10.0.2/32","hub":false,"by":"deny","rule":"10.10.0.2/32"},` +
		`{"address":"fd00::2","forwarded":true,"hub":true,"by":"allow","rule":"::/0"},` +
		`{"address":"fd00::9","forwarded":true,"hub":false,"by":"default"}]}`
	if string(data) != want {
		t.Fatalf("the client of a hub is sent as:\n%s\nwant:\n%s", data, want)
	}
}

func TestPeersAnswerWithTheListOfTheStatus(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodGet, PeersPath, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("peers answered %d: %s", rec.Code, rec.Body.String())
	}
	want := `[{"public_key":"` + hubKey + `","address":"10.10.0.1","endpoint":"192.0.2.1:51820","last_handshake":"2026-12-07T10:00:00Z","tx_bytes":1000,"rx_bytes":2500,"online":false}]` + "\n"
	if got := rec.Body.String(); got != want {
		t.Fatalf("the answer is:\n%s\nwant:\n%s", got, want)
	}
}

// TestNoPeersAreAnEmptyList: the answer is a list, and not null, also when
// the backend has none to say.
func TestNoPeersAreAnEmptyList(t *testing.T) {
	s := NewServer(&fakeBackend{}, t.Logf)
	rec := serve(t, s, http.MethodGet, PeersPath, "", false)
	if rec.Code != http.StatusOK || rec.Body.String() != "[]\n" {
		t.Fatalf("peers answered %d: %q, want an empty list", rec.Code, rec.Body.String())
	}
}

func TestAddPeerGivesThePeerOfTheBodyToTheBackend(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)
	body := `{"public_key": "` + hubKey + `", "address": "10.10.0.1", "endpoint": "hub.example.com:51820"}`

	rec := serve(t, s, http.MethodPost, PeersPath, body, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("peer add answered %d: %s", rec.Code, rec.Body.String())
	}
	var st Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !sameStatus(st, upStatus) {
		t.Errorf("after peer add the status is %+v", st)
	}
	want := PeerConfig{PublicKey: hubKey, Address: "10.10.0.1",
		Endpoint: "hub.example.com:51820"}
	if len(b.added) != 1 || b.added[0] != want {
		t.Errorf("the backend was asked for %+v, want %+v", b.added, want)
	}
	if calls := b.called(); strings.Join(calls, " ") != "add status" {
		t.Errorf("the backend got %v", calls)
	}

	// Without an endpoint, as for a peer of a hub.
	serve(t, s, http.MethodPost, PeersPath,
		`{"public_key": "`+hubKey+`", "address": "10.10.0.3"}`, true)
	if len(b.added) != 2 || b.added[1].Endpoint != "" {
		t.Errorf("the backend was asked for %+v", b.added)
	}
}

// TestAddPeerRefusesABodyThatIsNotAPeer: nothing comes to the backend
// before the body is read and found to be one peer.
func TestAddPeerRefusesABodyThatIsNotAPeer(t *testing.T) {
	good := `{"public_key": "` + hubKey + `", "address": "10.10.0.1"}`
	tests := []struct {
		name string
		body string
		want string
	}{
		{"nothing", "", "empty"},
		{"not JSON", "public_key=" + hubKey, "not what it takes"},
		{"a list", "[" + good + "]", "not what it takes"},
		{"a field that is not known", `{"pubkey": "x"}`, "not what it takes"},
		{"a field of the wrong kind", `{"public_key": 22}`, "not what it takes"},
		{"two values", good + " " + good, "more than one value"},
		{"larger than a body may be", strings.Repeat(" ", MaxRequestBytes+10) + good,
			"not what it takes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &fakeBackend{status: upStatus}
			s := NewServer(b, t.Logf)
			rec := serve(t, s, http.MethodPost, PeersPath, tt.body, false)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("peer add answered %d, want 400: %s", rec.Code, rec.Body.String())
			}
			if e := decodeError(t, rec); !strings.Contains(e.Message, tt.want) {
				t.Errorf("the error is %q; it must say %q", e.Message, tt.want)
			}
			if calls := b.called(); len(calls) != 0 {
				t.Errorf("the backend got %v; a body that is no peer must not come to it", calls)
			}
		})
	}
}

// TestAddPeerRefusesABodyThatCannotBeRead: as with "up", a body of which
// nothing can be read is not taken for one.
func TestAddPeerRefusesABodyThatCannotBeRead(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)
	req := httptest.NewRequest(http.MethodPost, "http://tuntap"+PeersPath, nil)
	req.Body = io.NopCloser(failingReader{err: errors.New("the connection broke")})
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "the connection broke") {
		t.Fatalf("peer add with a body that cannot be read answered %d: %s", rec.Code, rec.Body.String())
	}
	if calls := b.called(); len(calls) != 0 {
		t.Errorf("the backend got %v", calls)
	}
}

func TestRemovePeerTakesTheKeyFromThePath(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodDelete, PeerPath+hubKey, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("peer remove answered %d: %s", rec.Code, rec.Body.String())
	}
	var st Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !sameStatus(st, upStatus) {
		t.Errorf("after peer remove the status is %+v", st)
	}
	if len(b.removed) != 1 || b.removed[0] != hubKey {
		t.Errorf("the backend was asked to remove %v, want %s", b.removed, hubKey)
	}
	if calls := b.called(); strings.Join(calls, " ") != "remove status" {
		t.Errorf("the backend got %v", calls)
	}
}

// TestRemovePeerRefusesWhatIsNoPeer: the backend says what is wrong with
// a key it cannot use. A path that is no peer at all is no API path.
func TestRemovePeerRefusesWhatIsNoPeer(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	b.removeErr = Invalid("the public key is no public key")
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodDelete, PeerPath+"nonsense", "", false)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("peer remove with a key that is none answered %d: %s", rec.Code, rec.Body.String())
	}
	for _, path := range []string{PeerPath, PeerPath + "aa/bb", PeerPath + hubKey + "/x"} {
		b.removed = nil
		rec := serve(t, s, http.MethodDelete, path, "", false)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "no API path") {
			t.Errorf("DELETE %s answered %d: %s, want 404 and no API path", path, rec.Code, rec.Body.String())
		}
		if b.removed != nil {
			t.Errorf("DELETE %s came to the backend: %v", path, b.removed)
		}
	}
	// A key in base64 that is no key at all is for the backend to say, as
	// any other: it is one part of the path, with its slash escaped.
	b.removed = nil
	rec = serve(t, s, http.MethodDelete, PeerPath+"aa%2Fbb", "", false)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "no public key") {
		t.Errorf("peer remove with %q in base64 answered %d: %s, want 400 and "+
			"what is wrong with the key", "aa/bb", rec.Code, rec.Body.String())
	}
	if len(b.removed) != 1 || b.removed[0] != "aa/bb" {
		t.Errorf("the backend was asked to remove %v, want aa/bb as it was sent",
			b.removed)
	}
}

// TestPeerRequestsTakeTheMethodsTheyTake
func TestPeerRequestsTakeTheMethodsTheyTake(t *testing.T) {
	s := NewServer(&fakeBackend{status: upStatus}, t.Logf)
	tests := []struct{ method, path, allow string }{
		{http.MethodPut, PeersPath, "GET, POST"},
		{http.MethodDelete, PeersPath, "GET, POST"},
		{http.MethodGet, PeerPath + hubKey, "DELETE"},
		{http.MethodPost, PeerPath + hubKey, "DELETE"},
	}
	for _, tt := range tests {
		rec := serve(t, s, tt.method, tt.path, "", false)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != tt.allow {
			t.Errorf("%s %s answered %d with Allow %q, want 405 and %q",
				tt.method, tt.path, rec.Code, rec.Header().Get("Allow"), tt.allow)
		}
		// The Allow header has the methods as they are written, with a
		// comma; the message says them in a sentence.
		for _, method := range strings.Split(tt.allow, ", ") {
			if e := decodeError(t, rec); !strings.Contains(e.Message, method) {
				t.Errorf("%s %s: the error is %q; it must say that %s is allowed",
					tt.method, tt.path, e.Message, method)
			}
		}
	}
}

// TestWhatTheRequestGotWrongKeepsItsCode: a backend error that says the
// request cannot be used, conflicts with what is there, or names what is
// not there, is sent with its code and its whole message.
func TestWhatTheRequestGotWrongKeepsItsCode(t *testing.T) {
	tests := []struct {
		name string
		err  error
		code int
	}{
		{"what cannot be used", Invalid("%q is no address", "x"), http.StatusBadRequest},
		{"what is there already", Conflict("there is a peer with the key already"), http.StatusConflict},
		{"what is not there", NotFound("there is no such peer"), http.StatusNotFound},
		{"wrapped on the way", fmt.Errorf("peer add: %w", Conflict("there it is already")), http.StatusConflict},
	}
	requests := []struct{ method, path, body string }{
		{http.MethodPost, PeersPath, `{"public_key": "` + hubKey + `", "address": "10.10.0.1"}`},
		{http.MethodDelete, PeerPath + hubKey, ""},
		{http.MethodPost, DenyPath, `{"rule": "10.10.0.3"}`},
		{http.MethodDelete, AllowPath + "/10.10.0.3", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b := &fakeBackend{status: upStatus}
			b.addErr, b.removeErr = tt.err, tt.err
			b.addRuleErr, b.removeRuleErr = tt.err, tt.err
			s := NewServer(b, t.Logf)
			for _, req := range requests {
				rec := serve(t, s, req.method, req.path, req.body, false)
				if rec.Code != tt.code {
					t.Errorf("%s %s answered %d, want %d", req.method, req.path, rec.Code, tt.code)
				}
				// The code is not sent: the client adds it from the
				// answer.
				if e := decodeError(t, rec); e.Message != tt.err.Error() || e.Code != 0 {
					t.Errorf("the answer is %+v, want the message %q and no code",
						e, tt.err.Error())
				}
			}
		})
	}
}

func TestUpAndDownAnswerWithTheStatusThatFollows(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodPost, UpPath, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("up answered %d: %s", rec.Code, rec.Body.String())
	}
	var st Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !sameStatus(st, upStatus) {
		t.Errorf("after up the status is %+v", st)
	}

	rec = serve(t, s, http.MethodPost, DownPath, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("down answered %d: %s", rec.Code, rec.Body.String())
	}
	if calls := b.called(); strings.Join(calls, " ") != "up status down status" {
		t.Errorf("the backend got %v", calls)
	}
}

// TestKillSwitchIsTurnedAsTheBodySays goes through the server, and not
// only through a stand-in for it.
func TestKillSwitchIsTurnedAsTheBodySays(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodPut, KillSwitchPath, `{"on":true}`, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("kill-switch on answered %d: %s", rec.Code, rec.Body.String())
	}
	var st Status
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.KillSwitch {
		t.Errorf("after kill-switch on the status says the kill switch is off: %+v", st)
	}

	rec = serve(t, s, http.MethodPut, KillSwitchPath, `{"on":false}`, false)
	if rec.Code != http.StatusOK {
		t.Fatalf("kill-switch off answered %d: %s", rec.Code, rec.Body.String())
	}
	if asked := b.killAsked; len(asked) != 2 || asked[0] != true || asked[1] != false {
		t.Errorf("the backend was asked for %v, and not for on and then off", asked)
	}
}

// TestKillSwitchRefusesWhatIsNoSwitch goes through the server too: the
// first test of the kill switch had a stand-in for it, and so did not see
// that the request was refused.
func TestKillSwitchRefusesWhatIsNoSwitch(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	for _, tc := range []struct {
		name, method, body string
		code               int
	}{
		{"another method", http.MethodPost, "", http.StatusMethodNotAllowed},
		{"no body", http.MethodPut, "", http.StatusBadRequest},
		{"a field that is not known", http.MethodPut, `{"kill":true}`,
			http.StatusBadRequest},
	} {
		rec := serve(t, s, tc.method, KillSwitchPath, tc.body, false)
		if rec.Code != tc.code {
			t.Errorf("%s: answered %d, and not %d: %s", tc.name, rec.Code,
				tc.code, rec.Body.String())
		}
	}
	if asked := b.killAsked; len(asked) != 0 {
		t.Errorf("the backend was asked for %v", asked)
	}
}

func TestErrorOfTheBackendIsSentInOneForm(t *testing.T) {
	b := &fakeBackend{}
	b.setUp(errors.New("creating the adapter: the driver is missing"), nil)
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodPost, UpPath, "", false)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("up answered %d, want 500", rec.Code)
	}
	if got := rec.Body.String(); got != `{"error":"creating the adapter: the driver is missing"}`+"\n" {
		t.Fatalf("the answer is %q", got)
	}
}

func TestEveryErrorHasTheOneForm(t *testing.T) {
	b := &fakeBackend{}
	b.downErr = errors.New("taking the adapter down failed")
	s := NewServer(b, t.Logf)

	paths := []struct{ method, path string }{
		{http.MethodGet, "/v1/nothing"},
		{http.MethodGet, "/"},
		{http.MethodGet, "/status"},
		{http.MethodPut, StatusPath},
		{http.MethodGet, UpPath},
		{http.MethodDelete, DownPath},
		{http.MethodPost, DownPath}, // fails in the backend
		{http.MethodPut, PeersPath},
		{http.MethodGet, PeerPath},   // no peer in the path
		{http.MethodPost, PeersPath}, // with no peer in the body
		{http.MethodPut, AllowPath},
		{http.MethodDelete, DenyPath},
		{http.MethodGet, AllowPath + "/10.10.0.3"}, // a rule is taken, not asked for
		{http.MethodDelete, DenyPath},              // no rule in the path
		{http.MethodPost, AllowPath},               // with no rule in the body
		{http.MethodPost, ConnsPath},
	}
	for _, p := range paths {
		rec := serve(t, s, p.method, p.path, "", false)
		if rec.Code < 400 {
			t.Errorf("%s %s answered %d, want an error", p.method, p.path, rec.Code)
		}
		if got := rec.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
			t.Errorf("%s %s: Content-Type of the error is %q", p.method, p.path, got)
		}
		var raw map[string]json.RawMessage
		if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
			t.Errorf("%s %s: the error is not JSON: %v (%q)", p.method, p.path, err, rec.Body.String())
			continue
		}
		if len(raw) != 1 || raw["error"] == nil {
			t.Errorf("%s %s: the error has the fields %v, want only \"error\"", p.method, p.path, raw)
		}
		if e := decodeError(t, rec); e.Message == "" {
			t.Errorf("%s %s: the error has no message", p.method, p.path)
		}
	}
}

func TestMethodNotAllowedSaysWhatIsAllowed(t *testing.T) {
	s := NewServer(&fakeBackend{status: upStatus}, t.Logf)

	rec := serve(t, s, http.MethodGet, UpPath, "", false)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET %s answered %d", UpPath, rec.Code)
	}
	if got := rec.Header().Get("Allow"); got != http.MethodPost {
		t.Errorf("Allow is %q, want POST", got)
	}
	if e := decodeError(t, rec); !strings.Contains(e.Message, "POST") {
		t.Errorf("the error is %q; it must say which method is allowed", e.Message)
	}

	rec = serve(t, s, http.MethodPost, StatusPath, "", false)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodGet {
		t.Errorf("POST %s answered %d with Allow %q", StatusPath, rec.Code, rec.Header().Get("Allow"))
	}
}

func TestUpAndDownTakeNoBody(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	// A body of which the length is known, and one of which it is not.
	for _, chunked := range []bool{false, true} {
		rec := serve(t, s, http.MethodPost, UpPath, `{"mtu": 9000}`, chunked)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("up with a body (chunked %v) answered %d: %s", chunked, rec.Code, rec.Body.String())
		}
	}
	rec := serve(t, s, http.MethodPost, UpPath, "", true) // no body, length not known
	if rec.Code != http.StatusOK {
		t.Errorf("up without a body (length not known) answered %d: %s", rec.Code, rec.Body.String())
	}
	if calls := b.called(); strings.Join(calls, " ") != "up status" {
		t.Errorf("the backend got %v: a request with a body must not come to it", calls)
	}
}

func TestRequestBodiesHaveALimit(t *testing.T) {
	// The handler of "status" does not read the body, so after the
	// request the test can read it and find the limit.
	s := NewServer(&fakeBackend{status: upStatus}, t.Logf)
	req := httptest.NewRequest(http.MethodGet, "http://tuntap"+StatusPath, nil)
	req = withBody(req, make([]byte, MaxRequestBytes+10))
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status answered %d", rec.Code)
	}

	_, err := io.ReadAll(req.Body) // ServeHTTP replaced it with the limited body
	var tooLarge *http.MaxBytesError
	if !errors.As(err, &tooLarge) {
		t.Fatalf("reading a body of more than %d bytes gave %v, want an error that says that the body is too large", MaxRequestBytes, err)
	}
}

// withBody gives req a body of which the length is not known, as a client
// sends it when it does not say how large it is.
func withBody(req *http.Request, body []byte) *http.Request {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = -1
	return req
}

func TestMaxRequestBytesIsWhatTheDocumentationSays(t *testing.T) {
	if MaxRequestBytes != 1<<20 {
		t.Fatalf("MaxRequestBytes is %d, the documentation says 1 MiB", MaxRequestBytes)
	}
}

func TestServeStopsWhenTheContextEnds(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(&fakeBackend{status: upStatus}, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	c := NewClient(tcpDialer(ln.Addr().String()))
	st, err := c.Status(context.Background())
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("status over the connection: %+v, %v", st, err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve gave %v after the context ended", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return when the context ended")
	}
	// The listener is closed.
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), 50*time.Millisecond); err == nil {
		t.Fatal("the listener is still open after Serve returned")
	}
}

func TestServeWaitsForARequestThatRuns(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	release := make(chan struct{})
	b.setUp(nil, release)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(b, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	c := NewClient(tcpDialer(ln.Addr().String()))
	answered := make(chan error, 1)
	go func() {
		_, err := c.Up(context.Background())
		answered <- err
	}()

	// The request runs; the server stops; the request must still get its
	// answer.
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		t.Fatalf("Serve returned (%v) while a request was still running", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("Serve gave %v", err)
	}
	if err := <-answered; err != nil {
		t.Fatalf("the request that ran when the server stopped got %v", err)
	}
}

// stuckBackend is a backend whose "up" is like a call into the adapter:
// it ends when it ends, and pays no attention to its context.
type stuckBackend struct {
	fakeBackend
	started  chan struct{} // closed when "up" was called
	goOn     chan struct{} // closed by the test: then "up" returns
	returned chan struct{} // closed when "up" returned
}

func newStuckBackend() *stuckBackend {
	return &stuckBackend{
		fakeBackend: fakeBackend{status: upStatus},
		started:     make(chan struct{}),
		goOn:        make(chan struct{}),
		returned:    make(chan struct{}),
	}
}

func (b *stuckBackend) Up(context.Context) error {
	b.mu.Lock()
	b.calls = append(b.calls, "up")
	b.mu.Unlock()
	close(b.started)
	<-b.goOn
	close(b.returned)
	return context.Canceled
}

// TestServeWaitsForARequestThatDoesNotStop: a request that pays no
// attention to its context, as one can be that is inside a call into the
// adapter. After shutdownTimeout its connection is closed, so its client
// is not left waiting. The request runs on, and Serve returns only once it
// has returned (rule C3). That is so both when the server stops and when
// the listener fails. Serve says then that a request had to be cut off.
func TestServeWaitsForARequestThatDoesNotStop(t *testing.T) {
	gone := errors.New("the pipe is gone")
	for _, tt := range []struct {
		name string
		// stopTheServer: the context of Serve ends with the request
		// running. Otherwise the listener fails then.
		stopTheServer bool
		// what the error of Serve must say besides the cut-off request.
		wantErr string
	}{
		{name: "when the server stops", stopTheServer: true},
		{name: "when the listener fails", wantErr: gone.Error()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newStuckBackend()
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			s := NewServer(b, t.Logf)
			s.shutdownTimeout = 50 * time.Millisecond
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			if tt.stopTheServer {
				go func() { done <- s.Serve(ctx, ln) }()
			} else {
				go func() {
					done <- s.Serve(context.Background(), &failAfterFirst{
						Listener: ln, fails: gone, after: b.started})
				}()
			}

			c := NewClient(tcpDialer(ln.Addr().String()))
			answered := make(chan error, 1)
			go func() {
				_, err := c.Up(context.Background())
				answered <- err
			}()
			<-b.started
			if tt.stopTheServer {
				cancel()
			}

			// After shutdownTimeout the connection of the request is
			// closed: its client is not left waiting for it.
			select {
			case err := <-answered:
				if err == nil {
					t.Fatal("the request got an answer although the server stopped")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the client was left waiting for a request that does not stop")
			}
			// The request runs on, and so does Serve. It runs on longer
			// than any time it was given: with a limit, it waited twice
			// shutdownTimeout.
			select {
			case err := <-done:
				t.Fatalf("Serve returned (%v) while the request was still running", err)
			case <-time.After(10 * s.shutdownTimeout):
			}
			close(b.goOn)
			select {
			case err := <-done:
				got := ""
				if err != nil {
					got = err.Error()
				}
				if !strings.Contains(got, "did not end in 50ms when the server stopped") ||
					!strings.Contains(got, tt.wantErr) {
					t.Fatalf("Serve gives %v; it must say that a request was cut off, and %q",
						err, tt.wantErr)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("Serve did not return after the request returned")
			}
			// The request had returned when Serve returned.
			select {
			case <-b.returned:
			default:
				t.Fatal("Serve returned before the request returned")
			}
		})
	}
}

func TestServeReportsAFailedListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(&fakeBackend{}, t.Logf)
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background(), ln) }()

	// The listener goes away, as when the pipe is taken away from the
	// server.
	ln.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Serve returned nil although the listener stopped")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return when the listener stopped")
	}
}

// tcpDialer is a dial function that reaches addr, whatever the request
// says. The API over a real connection is tested with it.
func tcpDialer(addr string) func(context.Context) (net.Conn, error) {
	d := &net.Dialer{}
	return func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, "tcp", addr)
	}
}

// clientServer starts the API of backend on a local connection and returns
// a client for it. The server stops when the test ends.
func clientServer(t *testing.T, backend Backend) *Client {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(backend, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := s.Serve(ctx, ln); err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	c := NewClient(tcpDialer(ln.Addr().String()))
	t.Cleanup(func() {
		cancel()
		<-done
		c.Close()
	})
	return c
}

func TestClientThroughTheAPI(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	c := clientServer(t, b)
	ctx := context.Background()

	st, err := c.Status(ctx)
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("status: %+v, %v", st, err)
	}
	st, err = c.Up(ctx)
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("up: %+v, %v", st, err)
	}
	st, err = c.Down(ctx)
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("down: %+v, %v", st, err)
	}
	if calls := b.called(); strings.Join(calls, " ") != "status up status down status" {
		t.Errorf("the backend got %v", calls)
	}
}

// TestPeersThroughTheAPI: the client asks for the list, adds a peer and
// removes one, over a connection.
func TestPeersThroughTheAPI(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	c := clientServer(t, b)
	ctx := context.Background()

	peers, err := c.Peers(ctx)
	if err != nil || !samePeers(peers, []PeerStatus{hubPeer}) {
		t.Fatalf("peers: %+v, %v", peers, err)
	}
	peer := PeerConfig{PublicKey: hubKey, Address: "10.10.0.1",
		Endpoint: "192.0.2.1:51820"}
	st, err := c.AddPeer(ctx, peer)
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("peer add: %+v, %v", st, err)
	}
	if len(b.added) != 1 || b.added[0] != peer {
		t.Errorf("the backend was asked for %+v, want %+v", b.added, peer)
	}
	st, err = c.RemovePeer(ctx, hubKey)
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("peer remove: %+v, %v", st, err)
	}
	if len(b.removed) != 1 || b.removed[0] != hubKey {
		t.Errorf("the backend was asked to remove %v, want %s", b.removed, hubKey)
	}
	if calls := b.called(); strings.Join(calls, " ") != "status add status remove status" {
		t.Errorf("the backend got %v", calls)
	}
}

// TestAPeerIsRemovedByItsKeyInBase64ThroughTheAPI: "peer remove" takes a
// key as "wg" writes it, 44 characters of base64. About one key in two has
// a slash in it, which the client sends as %2F. The server read the path
// decoded, saw a slash, and answered that there is no such path (R2-09). Now
// the backend gets the key whole, slash or plus.
func TestAPeerIsRemovedByItsKeyInBase64ThroughTheAPI(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	c := clientServer(t, b)
	// Two keys, as "wg" writes them: one whose base64 is all slashes (32
	// bytes of 0xff), and one with pluses (the bytes 0xfb, 0xef, 0xbe).
	allOnes := make([]byte, 32)
	for i := range allOnes {
		allOnes[i] = 0xff
	}
	plus := make([]byte, 32)
	for i := range plus {
		plus[i] = [3]byte{0xfb, 0xef, 0xbe}[i%3]
	}
	for _, tc := range []struct{ key, has string }{
		{string(allOnes), "/"}, {string(plus), "+"}} {
		inBase64 := base64.StdEncoding.EncodeToString([]byte(tc.key))
		if !strings.Contains(inBase64, tc.has) {
			t.Fatalf("the example %q has no %q in base64", tc.key, tc.has)
		}
		b.removed = nil
		if _, err := c.RemovePeer(context.Background(), inBase64); err != nil {
			t.Errorf("peer remove with the key %q in base64 gave %v", inBase64,
				err)
		}
		if len(b.removed) != 1 || b.removed[0] != inBase64 {
			t.Errorf("the backend was asked to remove %v, want %q", b.removed,
				inBase64)
		}
	}
}

// TestTheClientKeepsTheCodeOfWhatTheRequestGotWrong: the CLI tells a
// request that cannot be used (400) from one that is not allowed (409) by
// the code.
func TestTheClientKeepsTheCodeOfWhatTheRequestGotWrong(t *testing.T) {
	b := &fakeBackend{status: Status{State: StateDown}}
	b.addErr = Conflict("there is a peer with the public key already")
	b.removeErr = NotFound("there is no peer with the public key")
	c := clientServer(t, b)

	_, err := c.AddPeer(context.Background(), PeerConfig{PublicKey: hubKey, Address: "10.10.0.1"})
	var e *Error
	if !errors.As(err, &e) || e.Code != http.StatusConflict ||
		e.Message != "there is a peer with the public key already" {
		t.Errorf("peer add gave %v (%T)", err, err)
	}
	_, err = c.RemovePeer(context.Background(), hubKey)
	if !errors.As(err, &e) || e.Code != http.StatusNotFound {
		t.Errorf("peer remove gave %v (%T)", err, err)
	}
}

func TestClientGivesTheErrorOfTheAPI(t *testing.T) {
	b := &fakeBackend{status: Status{State: StateDown}}
	b.setUp(errors.New("creating the adapter: not found"), nil)
	c := clientServer(t, b)

	_, err := c.Up(context.Background())
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("up gave %v (%T), want an *api.Error", err, err)
	}
	if e.Code != http.StatusInternalServerError || e.Message != "creating the adapter: not found" {
		t.Errorf("got %+v", *e)
	}
}

func TestClientKeepsTheErrorOfTheSocket(t *testing.T) {
	// The CLI tells "no server" from "no right" by the error of ipc.
	refused := errors.New("refused")
	c := NewClient(func(context.Context) (net.Conn, error) { return nil, refused })
	defer c.Close()
	_, err := c.Status(context.Background())
	if !errors.Is(err, refused) {
		t.Fatalf("status gave %v, want it to wrap %v", err, refused)
	}
}

func TestClientEndsWithTheContext(t *testing.T) {
	c := clientServer(t, &fakeBackend{status: upStatus})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Status(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("status gave %v, want %v", err, context.Canceled)
	}
}

func TestClientRefusesAnAnswerThatIsNotOfTheAPI(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		fmt.Fprint(w, "<html>bad gateway</html>")
	}))
	defer other.Close()

	c := NewClient(tcpDialer(strings.TrimPrefix(other.URL, "http://")))
	defer c.Close()
	_, err := c.Status(context.Background())
	var e *Error
	if !errors.As(err, &e) {
		t.Fatalf("status gave %v, want an *api.Error", err)
	}
	if e.Code != http.StatusBadGateway || !strings.Contains(e.Message, "not an answer of the API") {
		t.Errorf("got %+v", *e)
	}
}

func TestClientDoesNotFollowARedirect(t *testing.T) {
	away := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("the client followed a redirect")
	}))
	defer away.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, away.URL+r.URL.Path, http.StatusFound)
	}))
	defer redirect.Close()

	c := NewClient(tcpDialer(strings.TrimPrefix(redirect.URL, "http://")))
	defer c.Close()
	_, err := c.Status(context.Background())
	var e *Error
	if !errors.As(err, &e) || e.Code != http.StatusFound {
		t.Fatalf("status gave %v, want the error 302", err)
	}
}

func TestClientIgnoresTheProxyOfTheEnvironment(t *testing.T) {
	// A proxy setting must not send the request anywhere else: there is
	// nothing to reach at this address, so the request would fail.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9")
	t.Setenv("http_proxy", "http://127.0.0.1:9")
	b := &fakeBackend{status: upStatus}
	c := clientServer(t, b)
	st, err := c.Status(context.Background())
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("status with a proxy in the environment: %+v, %v", st, err)
	}
}

// answerTransport answers every request with the same response, without
// going over a connection.
type answerTransport struct{ resp *http.Response }

func (a answerTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return a.resp, nil
}

// brokenBody is the body of an answer that cannot be read, and that cannot
// be closed either. Each gives its own error.
type brokenBody struct {
	readErr  error // nil: the body ends without an error
	closeErr error
	reads    int
	closes   int
}

func (b *brokenBody) Read([]byte) (int, error) {
	b.reads++
	if b.readErr == nil {
		return 0, io.EOF
	}
	return 0, b.readErr
}

func (b *brokenBody) Close() error {
	b.closes++
	return b.closeErr
}

// TestClientKeepsBothErrorsOfTheAnswer: when the answer cannot be read,
// its body is closed all the same. When that fails too, both errors are
// given (rule C4). When only the close fails, its error is given.
func TestClientKeepsBothErrorsOfTheAnswer(t *testing.T) {
	readErr := errors.New("made up: the answer broke off")
	closeErr := errors.New("made up: the body did not close")
	for _, tt := range []struct {
		name     string
		readErr  error
		closeErr error
	}{
		{name: "the answer cannot be read, and the body cannot be closed",
			readErr: readErr, closeErr: closeErr},
		{name: "the answer cannot be read", readErr: readErr},
		{name: "the body cannot be closed", closeErr: closeErr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			body := &brokenBody{readErr: tt.readErr, closeErr: tt.closeErr}
			c := &Client{http: &http.Client{Transport: answerTransport{
				&http.Response{StatusCode: http.StatusOK, Status: "200 OK",
					Body: body}}}}
			_, err := c.Status(context.Background())
			if err == nil {
				t.Fatal("status gave no error")
			}
			for _, want := range []error{tt.readErr, tt.closeErr} {
				if want != nil && !errors.Is(err, want) {
					t.Errorf("status gives %v; it must have in it: %v", err, want)
				}
			}
			if body.closes != 1 {
				t.Errorf("the body was closed %d time(s), want once", body.closes)
			}
		})
	}
}

func TestNewServerLogsToTheStandardLoggerByDefault(t *testing.T) {
	var buf strings.Builder
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	b := &fakeBackend{}
	b.setUp(errors.New("logged failure"), nil)
	serve(t, NewServer(b, nil), http.MethodPost, UpPath, "", false)
	if !strings.Contains(buf.String(), "logged failure") {
		t.Fatalf("the failure was not logged; the log has %q", buf.String())
	}
}

// stoppingBackend is a backend whose "up" ends when its context ends, as
// the engine's does.
type stoppingBackend struct {
	fakeBackend
	started chan struct{} // closed when Up was called
	ended   chan struct{} // closed when Up saw that its context ended
	returns chan struct{} // closed when Up returned
}

func newStoppingBackend() *stoppingBackend {
	return &stoppingBackend{
		started: make(chan struct{}),
		ended:   make(chan struct{}),
		returns: make(chan struct{}),
	}
}

func (b *stoppingBackend) Up(ctx context.Context) error {
	b.fakeBackend.mu.Lock()
	b.fakeBackend.calls = append(b.fakeBackend.calls, "up")
	b.fakeBackend.mu.Unlock()
	close(b.started)
	defer close(b.returns)
	<-ctx.Done()
	close(b.ended)
	return ctx.Err()
}

// failAfterFirst is a listener that gives one connection and then fails
// for good, as a pipe does that is taken away from the server. It fails
// once after is closed: so the test says when.
type failAfterFirst struct {
	net.Listener
	fails   error
	after   <-chan struct{}
	accepts atomic.Int32
}

func (l *failAfterFirst) Accept() (net.Conn, error) {
	if l.accepts.Add(1) > 1 {
		<-l.after
		return nil, l.fails
	}
	return l.Listener.Accept()
}

// checkUpReturned says whether the work of the backend ended, and
// returned, before Serve returned.
func checkUpReturned(t *testing.T, b *stoppingBackend, what string) {
	t.Helper()
	select {
	case <-b.ended:
	default:
		t.Errorf("%s: the work of the backend was not ended", what)
	}
	select {
	case <-b.returns:
	default:
		t.Errorf("%s: Serve returned before the work of the backend returned", what)
	}
}

// TestServeEndsTheWorkOfTheBackendWhenTheServerStops: the context of the
// request is ended, and Serve returns only after the backend returned.
func TestServeEndsTheWorkOfTheBackendWhenTheServerStops(t *testing.T) {
	b := newStoppingBackend()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(b, t.Logf)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, ln) }()

	c := NewClient(tcpDialer(ln.Addr().String()))
	answered := make(chan error, 1)
	go func() {
		_, err := c.Up(context.Background())
		answered <- err
	}()
	<-b.started

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve gave %v when the context ended", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return when the context ended")
	}
	checkUpReturned(t, b, "after the context ended")
	select {
	case err := <-answered:
		if err == nil {
			t.Fatal("the request got an answer although its work was ended")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request was left hanging")
	}
}

// TestServeEndsTheWorkOfTheBackendWhenTheListenerFails: the same when
// the listener fails, and the error of the listener is still given.
func TestServeEndsTheWorkOfTheBackendWhenTheListenerFails(t *testing.T) {
	b := newStoppingBackend()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(b, t.Logf)
	done := make(chan error, 1)
	go func() {
		// The listener fails once the work of the backend has begun.
		done <- s.Serve(context.Background(), &failAfterFirst{
			Listener: ln, fails: errors.New("the pipe is gone"),
			after: b.started})
	}()

	c := NewClient(tcpDialer(ln.Addr().String()))
	answered := make(chan error, 1)
	go func() {
		_, err := c.Up(context.Background())
		answered <- err
	}()

	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "the pipe is gone") {
			t.Fatalf("Serve gave %v, want the error of the listener", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return when the listener failed")
	}
	checkUpReturned(t, b, "after the listener failed")
	select {
	case err := <-answered:
		if err == nil {
			t.Fatal("the request got an answer although its work was ended")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request was left hanging")
	}
}

// TestServeWaitsForARequestThatRunsWhenTheListenerFails: a request that
// runs when the listener fails still gets its answer, and Serve waits for
// it. (The request here ignores its context, so only the wait is tested.)
func TestServeWaitsForARequestThatRunsWhenTheListenerFails(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	release := make(chan struct{})
	b.setUp(nil, release)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(b, t.Logf)
	now := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.Serve(context.Background(), &failAfterFirst{
			Listener: ln, fails: errors.New("the pipe is gone"),
			after: now})
	}()

	c := NewClient(tcpDialer(ln.Addr().String()))
	answered := make(chan error, 1)
	go func() {
		_, err := c.Up(context.Background())
		answered <- err
	}()
	// The listener fails once the request runs.
	waitForCalls(t, b, "up")
	close(now)

	select {
	case err := <-done:
		t.Fatalf("Serve returned (%v) while a request was still running", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(release)
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "the pipe is gone") {
			t.Fatalf("Serve gave %v, want the error of the listener", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after the request ended")
	}
	select {
	case err := <-answered:
		if err != nil {
			t.Fatalf("the request that ran when the listener failed got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the request was left hanging")
	}
}

func waitForCalls(t *testing.T, b *fakeBackend, call string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !slices.Contains(b.called(), call) {
		if time.Now().After(deadline) {
			t.Fatalf("the backend did not get %q: it got %v", call, b.called())
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// failingReader is a body that cannot be read.
type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

// TestABodyThatCannotBeReadIsRefused: a body of unknown length that
// cannot be read is not taken for an empty one. The request is refused
// before the backend is asked.
func TestABodyThatCannotBeReadIsRefused(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)
	req := httptest.NewRequest(http.MethodPost, "http://tuntap"+UpPath, nil)
	req.Body = io.NopCloser(failingReader{err: errors.New("the connection broke")})
	req.ContentLength = -1
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("up with a body that cannot be read answered %d: %s", rec.Code, rec.Body.String())
	}
	if e := decodeError(t, rec); !strings.Contains(e.Message, "cannot be read") || !strings.Contains(e.Message, "the connection broke") {
		t.Errorf("the error is %q; it must say that the body cannot be read, and why", e.Message)
	}
	if calls := b.called(); len(calls) != 0 {
		t.Errorf("the backend got %v; a request whose body cannot be read must not come to it", calls)
	}
}

// failingWriter is a ResponseWriter whose client is gone.
type failingWriter struct{ *httptest.ResponseRecorder }

func (w failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("the client is gone")
}

// TestAnErrorAnswerThatCannotBeSentIsSaid: the error of sending an
// error answer is logged, and not dropped (rule C4).
func TestAnErrorAnswerThatCannotBeSentIsSaid(t *testing.T) {
	var lines []string
	s := NewServer(&fakeBackend{}, func(format string, args ...any) {
		lines = append(lines, fmt.Sprintf(format, args...))
	})
	rec := httptest.NewRecorder()
	s.ServeHTTP(failingWriter{rec},
		httptest.NewRequest(http.MethodGet, "http://tuntap/nothing", nil))
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "sending the error answer") || !strings.Contains(joined, "the client is gone") {
		t.Errorf("nothing says that the error answer could not be sent; the log is:\n%s", joined)
	}
}

// samePeers says whether two lists of peers say the same. A peer has a
// list in it (Use), so the lists are not compared with ==.
func samePeers(a, b []PeerStatus) bool {
	return slices.EqualFunc(a, b, func(x, y PeerStatus) bool { return reflect.DeepEqual(x, y) })
}
