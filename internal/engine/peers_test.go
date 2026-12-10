package engine

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/skycoin/tuntap/internal/api"
	"github.com/skycoin/tuntap/internal/state"
	"github.com/skycoin/tuntap/internal/transport"
)

// TestAPeerIsAddedAndRemovedThroughTheAPI: a peer that is added goes to
// the transport at once and to config.json, so that it is there after a
// restart. A peer that is removed goes from both. The key may come in
// base64; the file keeps hex.
func TestAPeerIsAddedAndRemovedThroughTheAPI(t *testing.T) {
	te := newTestEngine(t, hubConfig(true))
	client := runEngine(t, te)
	ctx := context.Background()
	waitFor(t, "the adapter", func() bool {
		return te.e.Status().State == api.StateUp
	})

	if peers, err := client.Peers(ctx); err != nil || len(peers) != 0 {
		t.Fatalf("the peers at first are %+v, %v; want none", peers, err)
	}
	// The "up" gave the transport its first list.
	base := te.lastTransport().setCount()

	// Added.
	st, err := client.AddPeer(ctx, api.PeerConfig{
		PublicKey: aKey(1), Address: "10.10.0.2"})
	if err != nil {
		t.Fatalf("peer add gave %v", err)
	}
	want := []api.PeerStatus{{PublicKey: aKey(1), Address: "10.10.0.2"}}
	if !slices.Equal(st.Peers, want) {
		t.Errorf("after peer add the status says %+v, want %+v", st.Peers, want)
	}
	tr := te.lastTransport()
	wantSet := []transport.Peer{{PublicKey: aKey(1),
		Address:    netip.MustParseAddr("10.10.0.2"),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix("10.10.0.2/32")}}}
	if tr.setCount() != base+1 || !sameTransportPeers(tr.lastSet(), wantSet) {
		t.Errorf("the transport got %d lists, the last %+v; want one more than "+
			"at up (%d), with %+v", tr.setCount(), tr.lastSet(), base, wantSet)
	}
	if got := peersOf(t, te.store); len(got) != 1 ||
		got[0].PublicKey != aKey(1) || got[0].Address.String() != "10.10.0.2" ||
		got[0].Endpoint != "" {
		t.Errorf("config.json keeps %+v, want the peer %s at 10.10.0.2", got, aKey(1))
	}

	// In base64, with an endpoint. The key is 32 bytes of 0xff: as "wg"
	// writes it, it is all slashes.
	encoded := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0xff}, 32))
	st, err = client.AddPeer(ctx, api.PeerConfig{
		PublicKey: encoded, Address: "10.10.0.3",
		Endpoint: "192.0.2.9:51820"})
	if err != nil {
		t.Fatalf("peer add with a key in base64 gave %v", err)
	}
	want = append(want, api.PeerStatus{PublicKey: aKey(255),
		Address: "10.10.0.3", Endpoint: "192.0.2.9:51820"})
	if !slices.Equal(st.Peers, want) {
		t.Errorf("after the second peer add the status says %+v, want %+v", st.Peers, want)
	}
	if got := peersOf(t, te.store); len(got) != 2 || got[1].PublicKey != aKey(255) {
		t.Errorf("config.json keeps %+v; the key must be in hex", got)
	}
	// The list says what the status says.
	if peers, err := client.Peers(ctx); err != nil || !slices.Equal(peers, want) {
		t.Errorf("the list of the peers is %+v, %v, want %+v", peers, err, want)
	}

	// Removed.
	st, err = client.RemovePeer(ctx, aKey(1))
	if err != nil {
		t.Fatalf("peer remove gave %v", err)
	}
	if !slices.Equal(st.Peers, want[1:]) {
		t.Errorf("after peer remove the status says %+v, want %+v", st.Peers, want[1:])
	}
	wantSet[0] = transport.Peer{PublicKey: aKey(255),
		Address:  netip.MustParseAddr("10.10.0.3"),
		Endpoint: "192.0.2.9:51820",
		AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.10.0.3/32")},
		Keepalive: 25 * time.Second}
	if !sameTransportPeers(tr.lastSet(), wantSet) {
		t.Errorf("after peer remove the transport has %+v, want %+v", tr.lastSet(), wantSet)
	}
	if got := peersOf(t, te.store); len(got) != 1 || got[0].PublicKey != aKey(255) {
		t.Errorf("config.json keeps %+v, want only the peer %s", got, aKey(255))
	}

	// Removed by its key as "wg" writes it, all slashes. The server took the
	// key from the path decoded, saw a slash, and said that there is no such
	// path (R2-09).
	st, err = client.RemovePeer(ctx, encoded)
	if err != nil {
		t.Fatalf("peer remove with the key in base64 gave %v", err)
	}
	if len(st.Peers) != 0 || len(tr.lastSet()) != 0 || len(peersOf(t, te.store)) != 0 {
		t.Errorf("after the second peer remove the status says %+v, the transport "+
			"has %+v and config.json %+v; want no peer", st.Peers, tr.lastSet(),
			peersOf(t, te.store))
	}
}

// TestAPeerWithTwoAddressesGoesToTheTransportWithBoth (R6-02): a peer
// may have a second address, of the other family. The transport gets it
// as a network of one address more, and the status and config.json say
// it under the key of its family.
func TestAPeerWithTwoAddressesGoesToTheTransportWithBoth(t *testing.T) {
	cfg := hubConfig(true) // with a network of IPv6 too, or the peers below are refused
	cfg.SecondAddress = netip.MustParseAddr("fd00::1")
	cfg.Routes = append(slices.Clone(cfg.Routes), netip.MustParsePrefix("fd00::/64"))
	te := newTestEngine(t, cfg)
	client := runEngine(t, te)
	ctx := context.Background()
	waitFor(t, "the adapter", func() bool {
		return te.e.Status().State == api.StateUp
	})

	// Of IPv4, with its second of IPv6.
	st, err := client.AddPeer(ctx, api.PeerConfig{
		PublicKey: aKey(1), Address: "10.10.0.2", Address6: "fd00::2"})
	if err != nil {
		t.Fatalf("peer add with a second address gave %v", err)
	}
	// Of IPv6, with its second of IPv4.
	if st, err = client.AddPeer(ctx, api.PeerConfig{
		PublicKey: aKey(2), Address: "fd00::3", Address4: "10.10.0.3"}); err != nil {
		t.Fatalf("peer add with a second address of IPv4 gave %v", err)
	}
	want := []api.PeerStatus{
		{PublicKey: aKey(1), Address: "10.10.0.2", Address6: "fd00::2"},
		{PublicKey: aKey(2), Address: "fd00::3", Address4: "10.10.0.3"}}
	if !slices.Equal(st.Peers, want) {
		t.Errorf("the status says %+v; want %+v", st.Peers, want)
	}
	wantSet := []transport.Peer{
		{PublicKey: aKey(1), Address: netip.MustParseAddr("10.10.0.2"), AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("10.10.0.2/32"), netip.MustParsePrefix("fd00::2/128")}},
		{PublicKey: aKey(2), Address: netip.MustParseAddr("fd00::3"), AllowedIPs: []netip.Prefix{
			netip.MustParsePrefix("fd00::3/128"), netip.MustParsePrefix("10.10.0.3/32")}}}
	if tr := te.lastTransport(); !sameTransportPeers(tr.lastSet(), wantSet) {
		t.Errorf("the transport has %+v; want %+v", tr.lastSet(), wantSet)
	}
	if got := peersOf(t, te.store); len(got) != 2 ||
		got[0].SecondAddress.String() != "fd00::2" || got[1].SecondAddress.String() != "10.10.0.3" {
		t.Errorf("config.json keeps %+v; want the second addresses too", got)
	}
}

// TestWhatAPeerRequestRefuses: what cannot be used (400), what is there
// already (409) and what is not there (404). Nothing of it comes to the
// transport or to config.json.
func TestWhatAPeerRequestRefuses(t *testing.T) {
	te := newTestEngine(t, hubConfig(true))
	client := runEngine(t, te)
	ctx := context.Background()
	waitFor(t, "the adapter", func() bool {
		return te.e.Status().State == api.StateUp
	})
	if _, err := client.AddPeer(ctx, api.PeerConfig{
		PublicKey: aKey(1), Address: "10.10.0.2"}); err != nil {
		t.Fatal(err)
	}
	// The "up" and the peer that was taken gave the transport its lists.
	base := te.lastTransport().setCount()

	for _, tc := range []struct {
		name string
		peer api.PeerConfig
		code int
		want string
	}{
		{"the public key of a peer that is there",
			api.PeerConfig{PublicKey: aKey(1), Address: "10.10.0.3"},
			http.StatusConflict, "public key"},
		{"the address of a peer that is there",
			api.PeerConfig{PublicKey: aKey(3), Address: "10.10.0.2"},
			http.StatusConflict, "address"},
		{"the address of this machine",
			api.PeerConfig{PublicKey: aKey(3), Address: hubAddress},
			http.StatusBadRequest, "address of this machine"},
		{"a key that is none",
			api.PeerConfig{PublicKey: "not a key", Address: "10.10.0.4"},
			http.StatusBadRequest, "no public key"},
		{"the public key of this machine",
			api.PeerConfig{PublicKey: te.e.Status().PublicKey, Address: "10.10.0.4"},
			http.StatusBadRequest, "public key of this machine"},
		{"an address that is a network",
			api.PeerConfig{PublicKey: aKey(3), Address: "10.10.0.4/24"},
			http.StatusBadRequest, "not an IP address"},
		{"an endpoint without a port",
			api.PeerConfig{PublicKey: aKey(3), Address: "10.10.0.4",
				Endpoint: "192.0.2.9"},
			http.StatusBadRequest, "endpoint"},
		// The second address of a peer (R6-02).
		{"a second address of the family of the first",
			api.PeerConfig{PublicKey: aKey(3), Address: "10.10.0.4", Address4: "10.10.0.5"},
			http.StatusBadRequest, "of the other family"},
		{"a second address under the key of the other family",
			api.PeerConfig{PublicKey: aKey(3), Address: "10.10.0.4", Address6: "10.10.0.5"},
			http.StatusBadRequest, "of the other family"},
		{"both second addresses",
			api.PeerConfig{PublicKey: aKey(3), Address: "10.10.0.4",
				Address4: "10.10.0.5", Address6: "fd00::5"},
			http.StatusBadRequest, "both given"},
		{"a second address that is no address",
			api.PeerConfig{PublicKey: aKey(3), Address: "10.10.0.4", Address6: "no"},
			http.StatusBadRequest, "not an IP address"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := client.AddPeer(ctx, tc.peer)
			if apiCode(err) != tc.code || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("peer add gave %v (code %d), want code %d and %q in it",
					err, apiCode(err), tc.code, tc.want)
			}
		})
	}
	if _, err := client.RemovePeer(ctx, "not a key"); apiCode(err) != http.StatusBadRequest {
		t.Errorf("peer remove with a key that is none gave %v (code %d), want 400", err, apiCode(err))
	}
	_, err := client.RemovePeer(ctx, aKey(9))
	if apiCode(err) != http.StatusNotFound || !strings.Contains(err.Error(), "no peer") {
		t.Errorf("peer remove of a peer that is not there gave %v (code %d), want 404", err, apiCode(err))
	}
	// Nothing of what was refused came to the transport or to the file.
	if n := te.lastTransport().setCount(); n != base {
		t.Errorf("the transport got %d lists, want the %d from before: nothing of "+
			"what was refused must come to it", n, base)
	}
	if got := peersOf(t, te.store); len(got) != 1 {
		t.Errorf("config.json keeps %+v, want the one peer that was taken", got)
	}

	// A client has one peer, the hub. It can lose it, and get one back.
	hubless := newTestEngine(t, clientConfig(true))
	c := runEngine(t, hubless)
	waitFor(t, "the client's adapter", func() bool {
		return hubless.e.Status().State == api.StateUp
	})
	_, err = c.AddPeer(ctx, api.PeerConfig{PublicKey: aKey(1), Address: "10.10.0.3"})
	if apiCode(err) != http.StatusConflict || !strings.Contains(err.Error(), "one peer") {
		t.Errorf("a second peer of a client gave %v (code %d), want 409", err, apiCode(err))
	}
	st, err := c.RemovePeer(ctx, hubKey)
	if err != nil || len(st.Peers) != 0 {
		t.Fatalf("a client losing its hub gave %+v, %v", st, err)
	}
	if got := hubless.lastTransport().lastSet(); len(got) != 0 {
		t.Errorf("the transport of the client still has %+v", got)
	}
	if got := peersOf(t, hubless.store); len(got) != 0 {
		t.Errorf("config.json keeps %+v, want no peer", got)
	}
	st, err = c.AddPeer(ctx, api.PeerConfig{PublicKey: hubKey,
		Address: hubAddress, Endpoint: "192.0.2.1:51820"})
	if err != nil || len(st.Peers) != 1 || st.State != api.StateUp {
		t.Errorf("a client getting a hub back gave %+v, %v", st, err)
	}
}

// TestAPeerIsNotSavedWhenTheTransportRefusesIt: the file and the
// transport keep the same peers. When config.json cannot be saved, the
// transport gets its old peers back. When even that fails, the error says
// both, and "down" and "up" put it right.
func TestAPeerIsNotSavedWhenTheTransportRefusesIt(t *testing.T) {
	te := newTestEngine(t, hubConfig(true))
	ctx := context.Background()
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	tr := te.lastTransport()
	peer := api.PeerConfig{PublicKey: aKey(1), Address: "10.10.0.2"}
	// The "up" gave the transport its first list.
	base := tr.setCount()

	// The transport refuses: nothing is saved.
	tr.peersErr = errors.New(`looking up the endpoint: no such host`)
	err := te.e.AddPeer(ctx, peer)
	if err == nil || !strings.Contains(err.Error(), "giving the peers to the transport") ||
		!strings.Contains(err.Error(), "no such host") {
		t.Fatalf("peer add gave %v", err)
	}
	if got := peersOf(t, te.store); len(got) != 0 || tr.setCount() != base {
		t.Errorf("config.json keeps %+v and the transport got %d lists; the refused "+
			"peer must come to neither (it had %d lists)", got, tr.setCount(), base)
	}

	// config.json cannot be saved: the transport gets the peers of the
	// file back, which are still the ones it should have.
	tr.peersErr = nil
	te.store.setErr = errors.New("the disk is full")
	err = te.e.AddPeer(ctx, peer)
	if err == nil || !strings.Contains(err.Error(), "saving the peers") ||
		!strings.Contains(err.Error(), "disk is full") {
		t.Fatalf("peer add gave %v", err)
	}
	// Two more lists: the one with the peer, and the one without it.
	if got := tr.lastSet(); len(got) != 0 || tr.setCount() != base+2 {
		t.Errorf("the transport has %d lists, the last %+v; the peer that is not "+
			"saved must not stay", tr.setCount(), got)
	}
	if st := te.e.Status(); len(st.Peers) != 0 {
		t.Errorf("the status says %+v, want no peer", st.Peers)
	}

	// And when the transport cannot get them back either, the error says
	// both.
	tr.failSets = map[int]error{base + 4: errors.New("WireGuard went away")}
	err = te.e.AddPeer(ctx, peer)
	for _, want := range []string{"saving the peers", "disk is full",
		"could not get its old peers back", "WireGuard went away"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q: %v", want, err)
		}
	}
	// config.json has no peer, and the transport has one: the status says
	// what the transport has, and does not pass it over.
	if got := peersOf(t, te.store); len(got) != 0 {
		t.Errorf("config.json keeps %+v, want no peer", got)
	}
	if st := te.e.Status(); len(st.Peers) != 1 || st.Peers[0].PublicKey != aKey(1) {
		t.Errorf("the status says %+v, want the peer that the transport kept", st.Peers)
	}
	// "down" and "up" give the transport the peers of the file.
	tr.failSets, te.store.setErr = nil, nil
	if err := te.e.Down(ctx); err != nil {
		t.Fatal(err)
	}
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if got := te.lastTransport().lastSet(); len(got) != 0 {
		t.Errorf("after down and up the transport has %+v, want the peers of the file: none", got)
	}
}

// TestAPeerChangedWhileTheAdapterIsDownChangesOnlyConfigJSON: there is no
// transport to give it to. The next "up" gives the transport what the
// file says.
func TestAPeerChangedWhileTheAdapterIsDownChangesOnlyConfigJSON(t *testing.T) {
	te := newTestEngine(t, hubConfig(false))
	runEngine(t, te) // the server read config.json at its start
	waitFor(t, "the config", func() bool { return te.e.Status().MTU != 0 })
	ctx := context.Background()

	if err := te.e.AddPeer(ctx, api.PeerConfig{
		PublicKey: aKey(1), Address: "10.10.0.2"}); err != nil {
		t.Fatalf("peer add while the adapter is down gave %v", err)
	}
	if len(te.trs) != 0 {
		t.Errorf("%d transports were made although the adapter is down", len(te.trs))
	}
	want := []api.PeerStatus{{PublicKey: aKey(1), Address: "10.10.0.2"}}
	if st := te.e.Status(); st.State != api.StateDown || !slices.Equal(st.Peers, want) {
		t.Errorf("the status is %+v, want down and the peer %+v", st, want[0])
	}
	if got := peersOf(t, te.store); len(got) != 1 || got[0].PublicKey != aKey(1) {
		t.Errorf("config.json keeps %+v", got)
	}

	// "up" gives the transport what the file says.
	if err := te.e.Up(ctx); err != nil {
		t.Fatal(err)
	}
	if got := te.lastTransport().lastSet(); len(got) != 1 || got[0].PublicKey != aKey(1) {
		t.Errorf("at up the transport got %+v, want the peer of the file", got)
	}

	// Removed while up: both lose it.
	if err := te.e.RemovePeer(ctx, aKey(1)); err != nil {
		t.Fatal(err)
	}
	if got := te.lastTransport().lastSet(); len(got) != 0 || len(peersOf(t, te.store)) != 0 {
		t.Errorf("after peer remove the transport has %+v and the file %+v", got, peersOf(t, te.store))
	}
	if st := te.e.Status(); st.State != api.StateUp || st.Peers == nil || len(st.Peers) != 0 {
		t.Errorf("after peer remove the status is %+v, want up and no peer", st)
	}
}

// TestTheStatusSaysWhatTheTransportKnowsOfAPeer: where the peer is
// reached now, when the last handshake was, and the counters. A peer that
// the transport said nothing of says so, and not the time of 1970.
func TestTheStatusSaysWhatTheTransportKnowsOfAPeer(t *testing.T) {
	te := newTestEngine(t, hubConfig(false, state.Peer{
		PublicKey: aKey(1), Address: netip.MustParseAddr("10.10.0.2")}))
	if err := te.e.Up(context.Background()); err != nil {
		t.Fatal(err)
	}
	tr := te.lastTransport()
	at := time.Date(2026, 12, 7, 10, 0, 0, 500000000, time.FixedZone("plus one", 3600))
	tr.mu.Lock()
	tr.handshake = map[string]transport.PeerStatus{aKey(1): {
		Endpoint: "192.0.2.9:51820", LastHandshake: at,
		TxBytes: 1000, RxBytes: 2500}}
	tr.mu.Unlock()

	want := []api.PeerStatus{{PublicKey: aKey(1), Address: "10.10.0.2",
		Endpoint: "192.0.2.9:51820", LastHandshake: "2026-12-07T09:00:00Z",
		TxBytes: 1000, RxBytes: 2500}}
	if got := te.e.Status().Peers; !slices.Equal(got, want) {
		t.Errorf("the status says %+v, want %+v: the time in UTC, to the second", got, want)
	}

	// Before any handshake.
	tr.mu.Lock()
	tr.handshake = nil
	tr.mu.Unlock()
	want = []api.PeerStatus{{PublicKey: aKey(1), Address: "10.10.0.2"}}
	if got := te.e.Status().Peers; !slices.Equal(got, want) {
		t.Errorf("before a handshake the status says %+v, want %+v", got, want)
	}
}
