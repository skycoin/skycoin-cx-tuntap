package api

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// The paths of the API (playbook, section 5.4). In M1: status, up, down.
// In M2: peers, and a peer by its public key. In M3: the two lists, a
// rule of a list, and the connections.
const (
	StatusPath = "/v1/status"
	UpPath     = "/v1/up"
	DownPath   = "/v1/down"
	PeersPath  = "/v1/peers"
	// PeerPath is the path of the peer with the public key, which goes
	// after it.
	PeerPath = PeersPath + "/"
	// AllowPath and DenyPath are the paths of the two lists of the filter.
	AllowPath = "/v1/allow"
	DenyPath  = "/v1/deny"
	// ConnsPath is the path of the connection table.
	ConnsPath = "/v1/conns"
)

// State is what Status.State says about the adapter.
const (
	StateUp   = "up"
	StateDown = "down"
)

// List is one of the two lists of the filter: the allow list or the deny
// list. The name is the one of the path of the API and of config.json.
type List string

const (
	ListAllow List = "allow"
	ListDeny  List = "deny"
)

// path is the path of the list.
func (l List) path() string {
	if l == ListDeny {
		return DenyPath
	}
	return AllowPath
}

// What Conn.Verdict, Conn.Direction and FilterStatus.Default say.
const (
	VerdictAllow = "allow"
	VerdictDeny  = "deny"
	DirectionIn  = "in"
	DirectionOut = "out"
)

// MaxRequestBytes is the largest body that a request may have. Every
// request body has a limit (playbook, section 5.4); a larger one ends the
// request with an error.
const MaxRequestBytes = 1 << 20

// Status is what "status" says: the state of the server and of the tunnel.
type Status struct {
	Version string `json:"version"`
	State   string `json:"state"`
	// Busy is true while the server changes the adapter: while it
	// brings the adapter up or down, for example through the minutes
	// that Windows needs after a boot, or while a peer goes to the
	// transport.
	Busy    bool     `json:"busy"`
	Adapter string   `json:"adapter"`
	Address string   `json:"address"`
	Routes  []string `json:"routes"`
	MTU     int      `json:"mtu"`
	// Error is the last error of "up" or "down", or the error that the
	// server retries while Busy. It is "" when there is none.
	Error string `json:"error"`
	// Role is the role of this machine in the tunnel: "client" or "hub".
	// "" when config.json could not be read.
	Role string `json:"role"`
	// PublicKey is the public key of this machine, as 64 hex characters.
	// The hub needs it of a client, and a client of its hub. "" when the
	// private key could not be read. The private key is nowhere in the
	// API.
	PublicKey string `json:"public_key"`
	// UDPPort is the UDP port the transport listens on: for a hub the
	// one config.json names, for a client one that the system chose. 0
	// while the adapter is down.
	UDPPort int `json:"udp_port"`
	// Peers are the peers of this machine, each with what the transport
	// knows of it.
	Peers []PeerStatus `json:"peers"`
	// Filter is what the filter does: the default, and both lists. While
	// the adapter is up it is what the adapter was made with.
	Filter FilterStatus `json:"filter"`
	// Warning is what went wrong without keeping the adapter from coming
	// up, for example a firewall rule that could not be made. "" when there
	// is none.
	Warning string `json:"warning"`
}

// PeerStatus is one peer as "status" and "peers" say it.
type PeerStatus struct {
	// PublicKey is the public key of the peer, as 64 hex characters.
	PublicKey string `json:"public_key"`
	// Address is the address of the peer in the tunnel.
	Address string `json:"address"`
	// Endpoint is where the peer is reached now: the one in config.json,
	// or the one the transport learned from the packets of the peer. ""
	// when none is known.
	Endpoint string `json:"endpoint"`
	// LastHandshake is when the last handshake with the peer ended, in
	// RFC 3339. "" when there was none since the adapter came up.
	LastHandshake string `json:"last_handshake"`
	// TxBytes went to the peer, and RxBytes came from it: whole packets of
	// the transport.
	TxBytes uint64 `json:"tx_bytes"`
	RxBytes uint64 `json:"rx_bytes"`
}

// FilterStatus is what "status" says of the filter (playbook, M3).
type FilterStatus struct {
	// Default is the verdict for an address that is in neither list:
	// "allow" or "deny". "" when config.json could not be read.
	Default string `json:"default"`
	// Allow and Deny are the rules of each list, each as it is kept: a
	// network, so "10.10.0.1/32" for one machine and "10.10.0.0/24" for a
	// range. Sorted.
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
}

// RuleConfig is what "allow add" and "deny add" send: the rule as an
// administrator writes it, "10.10.0.1" for one machine or "10.10.0.0/24"
// for a range.
type RuleConfig struct {
	Rule string `json:"rule"`
}

// Conn is one entry of the connection table, as "conns" sends it (playbook,
// M3). An entry is one direction of one connection, with the verdict that
// its packets got.
type Conn struct {
	// Verdict is what the lists did with the packets: "allow" or "deny".
	Verdict string `json:"verdict"`
	// Direction is the way the packets went: "out" when they left the
	// machine, "in" when they arrived.
	Direction string `json:"direction"`
	// Protocol is "tcp", "udp", "icmp", "icmpv6", or the number of any
	// other protocol.
	Protocol string `json:"protocol"`
	// Src is where the packets said they come from, and Dst where they
	// went to.
	Src string `json:"src"`
	Dst string `json:"dst"`
	// SrcPort and DstPort are the ports of TCP and of UDP. They are left
	// out for every other protocol, and for a fragment that is not the
	// first one.
	SrcPort uint16 `json:"src_port,omitempty"`
	DstPort uint16 `json:"dst_port,omitempty"`
	// Fragment says that the packets are fragments of a datagram and not
	// the first ones.
	Fragment bool `json:"fragment,omitempty"`
	// ICMP is the type of the message of ICMP and of ICMPv6, for example
	// "echo request". It is left out for every other protocol.
	ICMP string `json:"icmp,omitempty"`
	// FirstSeen is when a packet of the connection was seen first, and
	// LastSeen when one was seen last, in RFC 3339.
	FirstSeen string `json:"first_seen"`
	LastSeen  string `json:"last_seen"`
	// Packets is how many were seen, and Bytes their length in all.
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// PeerConfig is what "peer add" sends: a peer as config.json keeps it.
type PeerConfig struct {
	// PublicKey is the public key of the peer, as 64 hex characters.
	PublicKey string `json:"public_key"`
	// Address is the address of the peer in the tunnel: one address.
	Address string `json:"address"`
	// Endpoint is where the peer is reached: "address:port" or
	// "name:port". It can be left out for a peer of a hub, which sends
	// first.
	Endpoint string `json:"endpoint,omitempty"`
}

// Backend is what the handlers call. The engine is the backend.
type Backend interface {
	Status() Status
	Up(ctx context.Context) error
	Down(ctx context.Context) error
	// AddPeer adds a peer while the adapter is up, and saves it in
	// config.json. The error is Invalid, Conflict or NotFound for what the
	// request got wrong; any other error is a fault of the server.
	AddPeer(ctx context.Context, peer PeerConfig) error
	// RemovePeer removes the peer with the public key, which is 64 hex
	// characters.
	RemovePeer(ctx context.Context, publicKey string) error
	// Rules returns one list, as the texts of its rules: what the status
	// says of the list.
	Rules(list List) []string
	// AddRule adds the rule to the list while the adapter is up, and
	// saves it in config.json. The rule is as an administrator writes
	// it. The error is Invalid for a rule that cannot be used, and
	// Conflict for one that the list has already.
	AddRule(ctx context.Context, list List, rule string) error
	// RemoveRule takes the rule from the list and from config.json. The
	// error is Invalid for a rule that cannot be used, and NotFound when
	// the list has no such rule.
	RemoveRule(ctx context.Context, list List, rule string) error
	// Conns returns the connection table, the entry seen last first. It
	// is empty while the adapter is down.
	Conns() []Conn
}

// Error is the error of a request, in the one form of the API:
// {"error": "..."}. The server sends it; the client gives it back.
type Error struct {
	// Code is the HTTP status code of the answer. It is not sent.
	Code    int    `json:"-"`
	Message string `json:"error"`
}

func (e *Error) Error() string { return e.Message }

// fail returns the error of a request, which the server sends with the
// status code. An answer of the API is one line, so what the error wraps
// is not kept; the message says it all.
func fail(code int, format string, args ...any) error {
	return &Error{Code: code, Message: fmt.Errorf(format, args...).Error()}
}

// Invalid is the error of a request that asks for what cannot be used:
// the server answers 400. For example a peer whose address is not an
// address.
func Invalid(format string, args ...any) error {
	return fail(http.StatusBadRequest, format, args...)
}

// Conflict is the error of a request that asks for what is there already:
// the server answers 409. For example a peer with the public key of one
// that this machine has.
func Conflict(format string, args ...any) error {
	return fail(http.StatusConflict, format, args...)
}

// NotFound is the error of a request that names what is not there: the
// server answers 404.
func NotFound(format string, args ...any) error {
	return fail(http.StatusNotFound, format, args...)
}

// ShutdownTimeout is how long the server gives the requests that run when
// it stops to end by themselves. After that their connections are closed,
// and the server waits until they have returned (Server.Serve). While the
// server runs, a request has no time limit: "up" can take minutes after a
// boot.
const ShutdownTimeout = 10 * time.Second
