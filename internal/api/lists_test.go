package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// bothLists is each list of the filter, for the tests that run for both.
var bothLists = []List{ListAllow, ListDeny}

// upConns is a connection table as the backend sends it: a connection that
// was allowed, and a message that was denied.
var upConns = []Conn{
	{
		Verdict:   VerdictAllow,
		Direction: DirectionOut,
		Protocol:  "tcp",
		Src:       "10.10.0.2",
		Dst:       "10.10.0.1",
		SrcPort:   51000,
		DstPort:   443,
		FirstSeen: "2026-12-08T10:00:00Z",
		LastSeen:  "2026-12-08T10:00:05Z",
		Packets:   3,
		Bytes:     120,
	},
	{
		Verdict:   VerdictDeny,
		Direction: DirectionIn,
		Protocol:  "icmp",
		Src:       "10.20.0.1",
		Dst:       "10.10.0.2",
		ICMP:      "echo request",
		FirstSeen: "2026-12-08T10:00:01Z",
		LastSeen:  "2026-12-08T10:00:01Z",
		Packets:   1,
		Bytes:     32,
	},
}

func TestListsAnswerWithTheRulesOfTheStatus(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	tests := []struct {
		list List
		want string
	}{
		{ListAllow, `["10.10.0.0/24"]` + "\n"},
		{ListDeny, `["10.20.0.1/32","fd00::/8"]` + "\n"},
	}
	for _, tt := range tests {
		rec := serve(t, s, http.MethodGet, tt.list.path(), "", false)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s answered %d: %s", tt.list, rec.Code, rec.Body.String())
		}
		if got := rec.Body.String(); got != tt.want {
			t.Errorf("the answer of %s is:\n%s\nwant:\n%s", tt.list, got, tt.want)
		}
	}
	if calls := b.called(); strings.Join(calls, " ") != "allow rules deny rules" {
		t.Errorf("the backend got %v", calls)
	}
}

// TestNoRulesAndNoConnsAreAnEmptyList: the answer is a list, and not
// null, also when the backend has none to say.
func TestNoRulesAndNoConnsAreAnEmptyList(t *testing.T) {
	s := NewServer(&fakeBackend{}, t.Logf)
	for _, path := range []string{AllowPath, DenyPath, ConnsPath} {
		rec := serve(t, s, http.MethodGet, path, "", false)
		if rec.Code != http.StatusOK || rec.Body.String() != "[]\n" {
			t.Errorf("GET %s answered %d: %q, want an empty list", path, rec.Code, rec.Body.String())
		}
	}
}

func TestAddRuleGivesTheRuleOfTheBodyToTheBackend(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	for _, list := range bothLists {
		rec := serve(t, s, http.MethodPost, list.path(), `{"rule": "10.30.0.0/16"}`, false)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s add answered %d: %s", list, rec.Code, rec.Body.String())
		}
		var st Status
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if !sameStatus(st, upStatus) {
			t.Errorf("after %s add the status is %+v", list, st)
		}
	}
	want := []askedRule{{ListAllow, "10.30.0.0/16"}, {ListDeny, "10.30.0.0/16"}}
	if !slices.Equal(b.rulesAdded, want) {
		t.Errorf("the backend was asked for %+v, want %+v", b.rulesAdded, want)
	}
	if calls := b.called(); strings.Join(calls, " ") != "allow add status deny add status" {
		t.Errorf("the backend got %v", calls)
	}

	// An address alone, as for one machine, with spaces around it: the
	// server gives the text to the backend as it is.
	serve(t, s, http.MethodPost, AllowPath, `{"rule": " 10.10.0.9 "}`, true)
	if got := b.rulesAdded[len(b.rulesAdded)-1]; got != (askedRule{ListAllow, " 10.10.0.9 "}) {
		t.Errorf("the backend was asked for %+v", got)
	}
}

// TestAddRuleRefusesABodyThatIsNotARule: nothing comes to the backend
// before the body is read and found to be one rule.
func TestAddRuleRefusesABodyThatIsNotARule(t *testing.T) {
	good := `{"rule": "10.10.0.3"}`
	tests := []struct {
		name string
		body string
		want string
	}{
		{"nothing", "", "empty; it must be a rule"},
		{"not JSON", "rule=10.10.0.3", "not what it takes"},
		{"a list", "[" + good + "]", "not what it takes"},
		{"a field that is not known", `{"network": "10.10.0.3"}`, "not what it takes"},
		{"a field of the wrong kind", `{"rule": 22}`, "not what it takes"},
		{"two values", good + " " + good, "more than one value"},
		{"larger than a body may be", strings.Repeat(" ", MaxRequestBytes+10) + good,
			"not what it takes"},
	}
	for _, list := range bothLists {
		for _, tt := range tests {
			t.Run(string(list)+" "+tt.name, func(t *testing.T) {
				b := &fakeBackend{status: upStatus}
				s := NewServer(b, t.Logf)
				rec := serve(t, s, http.MethodPost, list.path(), tt.body, false)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("%s add answered %d, want 400: %s", list, rec.Code, rec.Body.String())
				}
				if e := decodeError(t, rec); !strings.Contains(e.Message, tt.want) {
					t.Errorf("the error is %q; it must say %q", e.Message, tt.want)
				}
				if calls := b.called(); len(calls) != 0 {
					t.Errorf("the backend got %v; a body that is no rule must not come to it", calls)
				}
			})
		}
	}
}

// TestAddRuleRefusesABodyThatCannotBeRead: as with "up", a body of
// which nothing can be read is not taken for one.
func TestAddRuleRefusesABodyThatCannotBeRead(t *testing.T) {
	for _, list := range bothLists {
		b := &fakeBackend{status: upStatus}
		s := NewServer(b, t.Logf)
		req := httptest.NewRequest(http.MethodPost, "http://tuntap"+list.path(), nil)
		req.Body = io.NopCloser(failingReader{err: errors.New("the connection broke")})
		req.ContentLength = -1
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "the connection broke") {
			t.Fatalf("%s add with a body that cannot be read answered %d: %s", list, rec.Code, rec.Body.String())
		}
		if calls := b.called(); len(calls) != 0 {
			t.Errorf("the backend got %v", calls)
		}
	}
}

// TestRemoveRuleTakesTheRuleFromThePath: a network has a "/" in it, which
// the client sends as %2F, and which curl sends as it is. An address alone
// has none.
func TestRemoveRuleTakesTheRuleFromThePath(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	s := NewServer(b, t.Logf)

	tests := []struct {
		list List
		path string
		rule string
	}{
		{ListAllow, AllowPath + "/10.10.0.3", "10.10.0.3"},
		{ListDeny, DenyPath + "/10.20.0.0%2F24", "10.20.0.0/24"},
		{ListAllow, AllowPath + "/fd00::%2F8", "fd00::/8"},
		{ListDeny, DenyPath + "/10.20.0.0/24", "10.20.0.0/24"},
		// A rule with a protocol and a port has spaces, which the
		// client escapes as %20 (M-Fixing, part 2).
		{ListDeny, DenyPath + "/0.0.0.0%2F0%20tcp%2080", "0.0.0.0/0 tcp 80"},
		{ListAllow, AllowPath + "/fd00::%2F64%20udp%206881-6999", "fd00::/64 udp 6881-6999"},
	}
	var want []askedRule
	var calls []string
	for _, tt := range tests {
		rec := serve(t, s, http.MethodDelete, tt.path, "", false)
		if rec.Code != http.StatusOK {
			t.Fatalf("DELETE %s answered %d: %s", tt.path, rec.Code, rec.Body.String())
		}
		var st Status
		if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
			t.Fatal(err)
		}
		if !sameStatus(st, upStatus) {
			t.Errorf("after DELETE %s the status is %+v", tt.path, st)
		}
		want = append(want, askedRule{tt.list, tt.rule})
		calls = append(calls, string(tt.list)+" remove", "status")
	}
	if !slices.Equal(b.rulesRemoved, want) {
		t.Errorf("the backend was asked to remove %+v, want %+v", b.rulesRemoved, want)
	}
	if got := b.called(); !slices.Equal(got, calls) {
		t.Errorf("the backend got %v, want %v", got, calls)
	}
}

// TestRemoveRuleRefusesWhatIsNoRule: the backend says what is wrong with a
// rule it cannot use, and that the list has no such rule. A path that
// names no rule is no API path.
func TestRemoveRuleRefusesWhatIsNoRule(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	b.removeRuleErr = Invalid("10.10 is neither an address nor a network")
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodDelete, AllowPath+"/10.10", "", false)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("allow remove with a rule that is none answered %d: %s", rec.Code, rec.Body.String())
	}
	b.removeRuleErr = NotFound("the allow list has no rule 10.10.0.3")
	rec = serve(t, s, http.MethodDelete, AllowPath+"/10.10.0.3", "", false)
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "has no rule 10.10.0.3") {
		t.Errorf("allow remove of a rule that is not there answered %d: %s", rec.Code, rec.Body.String())
	}

	for _, path := range []string{AllowPath + "/", DenyPath + "/"} {
		b.rulesRemoved = nil
		rec := serve(t, s, http.MethodDelete, path, "", false)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "no API path") {
			t.Errorf("DELETE %s answered %d: %s, want 404 and no API path", path, rec.Code, rec.Body.String())
		}
		if b.rulesRemoved != nil {
			t.Errorf("DELETE %s came to the backend: %v", path, b.rulesRemoved)
		}
	}
}

// TestRuleAndConnRequestsTakeTheMethodsTheyTake: the Allow header has the
// methods as they are written, and the message says them in a sentence.
func TestRuleAndConnRequestsTakeTheMethodsTheyTake(t *testing.T) {
	s := NewServer(&fakeBackend{status: upStatus}, t.Logf)
	tests := []struct{ method, path, allow string }{
		{http.MethodPut, AllowPath, "GET, POST"},
		{http.MethodDelete, DenyPath, "GET, POST"},
		{http.MethodGet, AllowPath + "/10.10.0.3", "DELETE"},
		{http.MethodPost, DenyPath + "/10.20.0.0%2F24", "DELETE"},
		{http.MethodPost, ConnsPath, "GET"},
	}
	for _, tt := range tests {
		rec := serve(t, s, tt.method, tt.path, "", false)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != tt.allow {
			t.Errorf("%s %s answered %d with Allow %q, want 405 and %q",
				tt.method, tt.path, rec.Code, rec.Header().Get("Allow"), tt.allow)
		}
		for _, method := range strings.Split(tt.allow, ", ") {
			if e := decodeError(t, rec); !strings.Contains(e.Message, method) {
				t.Errorf("%s %s: the error is %q; it must say that %s is allowed",
					tt.method, tt.path, e.Message, method)
			}
		}
	}
}

// TestAPathThatIsNoAPIPath: the paths of the lists are whole words, and
// nothing is under the path of the connections. The paths that went with
// M-Fixing, part 6 are no API paths either.
func TestAPathThatIsNoAPIPath(t *testing.T) {
	s := NewServer(&fakeBackend{status: upStatus}, t.Logf)
	for _, path := range []string{
		ConnsPath + "/", ConnsPath + "/x",
		"/v1", "/v1/", "/v1/allowed", "/v1/allowlist/10.10.0.3", "/v1/denyy/10.10.0.3",
		AllowPath + "x", DenyPath + "x/1",
		"/v1/peers", "/v1/peers/aa", "/v1/cx-remote",
	} {
		for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
			rec := serve(t, s, method, path, "", false)
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s answered %d, want 404", method, path, rec.Code)
			}
		}
	}
}

func TestConnsAnswerWithTheTable(t *testing.T) {
	b := &fakeBackend{status: upStatus, conns: upConns}
	s := NewServer(b, t.Logf)

	rec := serve(t, s, http.MethodGet, ConnsPath, "", false)
	if rec.Code != http.StatusOK {
		t.Fatalf("conns answered %d: %s", rec.Code, rec.Body.String())
	}
	want := `[{"verdict":"allow","direction":"out","protocol":"tcp","src":"10.10.0.2","dst":"10.10.0.1","src_port":51000,"dst_port":443,"first_seen":"2026-12-08T10:00:00Z","last_seen":"2026-12-08T10:00:05Z","packets":3,"bytes":120},` +
		`{"verdict":"deny","direction":"in","protocol":"icmp","src":"10.20.0.1","dst":"10.10.0.2","icmp":"echo request","first_seen":"2026-12-08T10:00:01Z","last_seen":"2026-12-08T10:00:01Z","packets":1,"bytes":32}]` + "\n"
	if got := rec.Body.String(); got != want {
		t.Fatalf("the answer is:\n%s\nwant:\n%s", got, want)
	}
	if calls := b.called(); strings.Join(calls, " ") != "conns" {
		t.Errorf("the backend got %v", calls)
	}
}

// TestListsAndConnsThroughTheAPI: the client asks for each list, adds a
// rule and removes one, over a connection, and asks for the table.
func TestListsAndConnsThroughTheAPI(t *testing.T) {
	b := &fakeBackend{status: upStatus, conns: upConns}
	c := clientServer(t, b)
	ctx := context.Background()

	rules, err := c.Rules(ctx, ListDeny)
	if err != nil || !slices.Equal(rules, upFilter.Deny) {
		t.Fatalf("deny rules: %+v, %v", rules, err)
	}
	if rules, err = c.Rules(ctx, ListAllow); err != nil || !slices.Equal(rules, upFilter.Allow) {
		t.Fatalf("allow rules: %+v, %v", rules, err)
	}
	st, err := c.AddRule(ctx, ListDeny, "10.30.0.0/16")
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("deny add: %+v, %v", st, err)
	}
	st, err = c.RemoveRule(ctx, ListAllow, "10.10.0.0/24")
	if err != nil || !sameStatus(st, upStatus) {
		t.Fatalf("allow remove: %+v, %v", st, err)
	}
	if want := []askedRule{{ListDeny, "10.30.0.0/16"}}; !slices.Equal(b.rulesAdded, want) {
		t.Errorf("the backend was asked for %+v, want %+v", b.rulesAdded, want)
	}
	if want := []askedRule{{ListAllow, "10.10.0.0/24"}}; !slices.Equal(b.rulesRemoved, want) {
		t.Errorf("the backend was asked to remove %+v, want %+v", b.rulesRemoved, want)
	}
	conns, err := c.Conns(ctx)
	if err != nil || !slices.Equal(conns, upConns) {
		t.Fatalf("conns: %+v, %v", conns, err)
	}
	if calls := b.called(); strings.Join(calls, " ") !=
		"deny rules allow rules deny add status allow remove status conns" {
		t.Errorf("the backend got %v", calls)
	}
}

// TestAnEmptyListAndAnEmptyTableThroughTheAPI: "[]" is an empty list for
// the client, and not nil.
func TestAnEmptyListAndAnEmptyTableThroughTheAPI(t *testing.T) {
	c := clientServer(t, &fakeBackend{})
	ctx := context.Background()

	rules, err := c.Rules(ctx, ListAllow)
	if err != nil || rules == nil || len(rules) != 0 {
		t.Errorf("rules of an empty list: %#v, %v", rules, err)
	}
	conns, err := c.Conns(ctx)
	if err != nil || conns == nil || len(conns) != 0 {
		t.Errorf("an empty table: %#v, %v", conns, err)
	}
}

// TestTheClientRefusesANameThatIsNoList: the name of a list comes from
// whoever calls the client, and one that is no list is not taken for the
// allow list.
func TestTheClientRefusesANameThatIsNoList(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	c := clientServer(t, b)
	ctx := context.Background()

	tests := []struct {
		name string
		call func() error
		want string
	}{
		{"rules", func() error {
			_, err := c.Rules(ctx, "permit")
			return err
		}, `there is no list "permit"`},
		{"add to no list", func() error {
			_, err := c.AddRule(ctx, "", "10.10.0.3")
			return err
		}, `there is no list ""`},
		{"remove from ALLOW", func() error {
			_, err := c.RemoveRule(ctx, "ALLOW", "10.10.0.3")
			return err
		}, `there is no list "ALLOW"`},
	}
	for _, tt := range tests {
		err := tt.call()
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: the error is %v; it must say %s", tt.name, err, tt.want)
		}
	}
	if calls := b.called(); len(calls) != 0 {
		t.Errorf("the backend got %v", calls)
	}
}

// TestARuleWithAProtocolAndAPortThroughTheAPI: the client sends the rule
// as its text, and takes it away by a path in which its spaces are
// escaped, as its "/" is (M-Fixing, part 2).
func TestARuleWithAProtocolAndAPortThroughTheAPI(t *testing.T) {
	b := &fakeBackend{status: upStatus}
	c := clientServer(t, b)
	ctx := context.Background()
	for _, rule := range []string{"0.0.0.0/0 tcp 80", "fd00::/64 udp 6881-6999", "10.0.0.0/8 icmp"} {
		if st, err := c.AddRule(ctx, ListDeny, rule); err != nil || !sameStatus(st, upStatus) {
			t.Fatalf("deny add %q: %+v, %v", rule, st, err)
		}
		if st, err := c.RemoveRule(ctx, ListDeny, rule); err != nil || !sameStatus(st, upStatus) {
			t.Fatalf("deny remove %q: %+v, %v", rule, st, err)
		}
	}
	want := []askedRule{{ListDeny, "0.0.0.0/0 tcp 80"}, {ListDeny, "fd00::/64 udp 6881-6999"},
		{ListDeny, "10.0.0.0/8 icmp"}}
	if !slices.Equal(b.rulesAdded, want) {
		t.Errorf("the backend was asked for %+v, want %+v", b.rulesAdded, want)
	}
	if !slices.Equal(b.rulesRemoved, want) {
		t.Errorf("the backend was asked to remove %+v, want %+v", b.rulesRemoved, want)
	}
}
