package desktop

import (
	"encoding/json"
	"io/fs"
	"reflect"
	"strings"
	"testing"

	"github.com/skycoin/tuntap/internal/api"
)

// The lists of a hub, as the window shows them (S6-05).

// TestTheWorldSaysWhatTheListsOfAHubMakeOfAClient: the page shows which
// clients use the hub and which are online now. It reads both from the
// world: so the world carries, with each peer, what the service says of
// it, and under the names that the page reads.
func TestTheWorldSaysWhatTheListsOfAHubMakeOfAClient(t *testing.T) {
	denied := []api.PeerUse{{Address: "10.10.0.3", DeniedBy: "10.10.0.3/32", By: "deny", Rule: "10.10.0.3/32"}}
	used := []api.PeerUse{{Address: "10.10.0.2", Forwarded: true, Hub: true, By: "allow", Rule: "0.0.0.0/0"}}
	got := statusOf(api.Status{Role: "hub", Peers: []api.PeerStatus{
		{PublicKey: "a", Address: "10.10.0.2", Online: true, Use: used},
		{PublicKey: "b", Address: "10.10.0.3", Use: denied},
	}})
	if len(got.Peers) != 2 {
		t.Fatalf("the world has %d peers; want 2", len(got.Peers))
	}
	if !got.Peers[0].Online || !reflect.DeepEqual(got.Peers[0].Use, used) {
		t.Errorf("of the client that is online the world says %+v; want online, and %+v", got.Peers[0], used)
	}
	if got.Peers[1].Online || !reflect.DeepEqual(got.Peers[1].Use, denied) {
		t.Errorf("of the client that the deny list names the world says %+v; want not online, and %+v", got.Peers[1], denied)
	}
	data, err := json.Marshal(got.Peers)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"online":true`, `"online":false`,
		`"use":[{"address":"10.10.0.3","forwarded":false,"denied_by":"10.10.0.3/32","hub":false,"by":"deny","rule":"10.10.0.3/32"}]`,
		`"use":[{"address":"10.10.0.2","forwarded":true,"hub":true,"by":"allow","rule":"0.0.0.0/0"}]`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("the peers go to the page as\n%s\nwant in it %s", data, want)
		}
	}

	// The peer of a client: nothing of lists.
	got = statusOf(api.Status{Role: "client", Peers: []api.PeerStatus{{PublicKey: "h", Address: "10.10.0.1", Online: true}}})
	if data, _ := json.Marshal(got.Peers); strings.Contains(string(data), `"use"`) {
		t.Errorf("the peer of a client goes to the page as %s; want nothing of lists", data)
	}
}

// TestThePageShowsOnAHubBothThingsThatTheListsSay: the Lists tab of a hub
// says what the clients may reach through the hub and which may use it,
// with who is online now; and the row of a client in the Peers tab says
// when the deny list names it. The page reads it from what the service
// says of the client (use), and does not work it out again from the rules.
func TestThePageShowsOnAHubBothThingsThatTheListsSay(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)
	part := func(from, to string) string {
		start := strings.Index(text, from)
		if start < 0 {
			t.Fatalf("app.js has no %q", from)
		}
		end := strings.Index(text[start:], to)
		if end < 0 {
			t.Fatalf("app.js has no %q after %q", to, from)
		}
		return text[start : start+end]
	}

	use := part("function hubUse(p) {", "\n  }\n")
	for _, want := range []string{"p.use", "u.forwarded", "u.denied_by", "u.hub", "u.rule", "u.by", "return null",
		"'May use the hub'", "'Forwarded nothing'", "'Forwarded in part'"} {
		if !strings.Contains(use, want) {
			t.Errorf("hubUse does not read %s:\n%s", want, use)
		}
	}

	lists := part("function paneLists() {", "\n    }\n")
	for _, want := range []string{
		"s.role === 'hub'", "hubUse(p)", "isLive(p)", "online now", "'online'", "'offline'",
		"What the clients may reach through the hub", "which clients may use the hub",
		"a client that the deny list names is forwarded nothing", "No client yet.",
		// The row has the short word, and the line under it, which is not
		// cut, the whole: the rule that names the client.
		"esc(use.short)", "esc(use.text)", "esc(use.reach)",
	} {
		if !strings.Contains(lists, want) {
			t.Errorf("the Lists tab does not have %q", want)
		}
	}
	if hub, form := strings.Index(lists, "const clients = !hub ? ''"), strings.Index(lists, "${clients}"); hub < 0 || form < hub {
		t.Errorf("the Lists tab shows the clients of a hub on every machine, or on none")
	}

	row := part("function peerRow(p) {", "\n    }\n")
	if !strings.Contains(row, "s.role === 'hub' ? hubUse(p) : null") || !strings.Contains(row, "use.short") ||
		!strings.Contains(row, "${denied}${where}") {
		t.Errorf("the row of a peer does not say when the deny list of a hub names the client:\n%s", row)
	}
}
