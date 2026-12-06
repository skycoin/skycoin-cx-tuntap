package api

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// The paths of the API (playbook, section 5.4). In M1: status, up, down.
// In M2: peers, and a peer by its public key.
const (
	StatusPath = "/v1/status"
	UpPath     = "/v1/up"
	DownPath   = "/v1/down"
	PeersPath  = "/v1/peers"
	// PeerPath is the path of the peer with the public key, which goes
	// after it.
	PeerPath = PeersPath + "/"
)

// State is what Status.State says about the adapter.
const (
	StateUp   = "up"
	StateDown = "down"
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
