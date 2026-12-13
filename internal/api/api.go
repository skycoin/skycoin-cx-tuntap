package api

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

// The paths of the API (playbook, section 5.4). In M1: status, up, down.
// In M2: peers, and a peer by its public key. In M3: the two lists, a
// rule of a list, and the connections. In M4: the CX instances, one by
// its name, and a program run once.
const (
	StatusPath = "/v1/status"
	UpPath     = "/v1/up"
	DownPath   = "/v1/down"
	// KillSwitchPath is where the kill switch is turned (M6): PUT with
	// {"on": true} or {"on": false}.
	KillSwitchPath = "/v1/kill-switch"
	PeersPath      = "/v1/peers"
	// PeerPath is the path of the peer with the public key, which goes
	// after it.
	PeerPath = PeersPath + "/"
	// AllowPath and DenyPath are the paths of the two lists of the filter.
	AllowPath = "/v1/allow"
	DenyPath  = "/v1/deny"
	// ConnsPath is the path of the connection table.
	ConnsPath = "/v1/conns"
	// CXPath is the path of the CX instances: the list, and registering
	// one.
	CXPath = "/v1/cx"
	// CXRunPath is the path that runs a program once.
	CXRunPath = CXPath + "/run"
	// CXNamePath is the path of the instance with the name, which goes
	// after it, and after that start, stop, restart, logs, open or close.
	CXNamePath = CXPath + "/"
	// CXFilesPath is the path of the list of the .cx files that an
	// instance can run. It is not under /v1/cx: "files" can be the name
	// of an instance.
	CXFilesPath = "/v1/cx-files"
	// CXRemotePath is the path that asks another machine of the tunnel
	// for one of its CX instances (docs/design/CX-and-the-tunnel.md,
	// section 6). It is not under /v1/cx either.
	CXRemotePath = "/v1/cx-remote"
)

// CXRemoteMaxLines is the most lines of a log that another machine
// sends, and what "cx remote ... logs" can ask for.
const CXRemoteMaxLines = 200

// What CXStatus.State says of an instance (docs/design/M4-cx-manager.md,
// section 4).
const (
	CXStateStopped  = "stopped"
	CXStateRunning  = "running"
	CXStateStopping = "stopping"
	CXStateExited   = "exited"
)

// CXLines is how many lines of a log "cx logs" shows when the request
// names no number, and CXMaxLines the most that a request can ask for.
const (
	CXLines    = 50
	CXMaxLines = 1000
)

// CXMaxAnswerBytes is the most that the answer of "cx logs" may hold.
// The server keeps that many bytes of the last lines, so that lines of
// control characters, which JSON escapes with six bytes each, cannot make
// the answer larger than what the client reads (S4-08).
const CXMaxAnswerBytes = 2 << 20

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
	Busy    bool   `json:"busy"`
	Adapter string `json:"adapter"`
	// Address is the address of this machine in the tunnel, and Address6
	// or Address4 its second address when it has one: of the family of
	// the key, and of the other family than Address (R6-02).
	Address  string   `json:"address"`
	Address6 string   `json:"address6,omitempty"`
	Address4 string   `json:"address4,omitempty"`
	Routes   []string `json:"routes"`
	MTU      int      `json:"mtu"`
	// Error is the last error of "up" or "down", or the error that the
	// server retries while Busy. It is "" when there is none.
	Error string `json:"error"`
	// Role is the role of this machine in the tunnel: "client" or "hub".
	// "" when config.json could not be read. With the transport "none"
	// it is what the file says, and nothing is done with it.
	Role string `json:"role"`
	// PublicKey is the public key of this machine, as 64 hex characters.
	// The hub needs it of a client, and a client of its hub. "" when the
	// private key could not be read, and with the transport "none": then
	// no key is read, and none is made. The private key is nowhere in the
	// API.
	PublicKey string `json:"public_key"`
	// UDPPort is the UDP port the transport listens on: for a hub the
	// one config.json names, for a client one that the system chose. 0
	// while the adapter is down, with the transport on SSH, which has no
	// UDP port, and with the transport "none", which opens no port.
	UDPPort int `json:"udp_port"`
	// Transport is how the packets go between this machine and its
	// peers: "wireguard" or "ssh". "none" when the adapter of this
	// machine ends in the program and there is no tunnel between
	// machines (M-Fixing). "" when config.json could not be read.
	Transport string `json:"transport"`
	// TCPPort is the TCP port the transport on SSH listens on: the one
	// of a hub. It is left out when there is none: with WireGuard, for a
	// client (which only dials its hub), and while the adapter is down.
	TCPPort int `json:"tcp_port,omitempty"`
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
	// FullTunnel says whether all traffic goes through the tunnel (M6):
	// the routes have a default route.
	FullTunnel bool `json:"full_tunnel"`
	// KillSwitch is on when the network lock stays as it is when the
	// tunnel goes down by itself, or the server dies (M6): nothing leaves
	// the machine until the tunnel is up again.
	KillSwitch bool `json:"kill_switch"`
	// DNS are the DNS servers that the adapter uses while the tunnel is
	// up. They are reached through the tunnel.
	DNS []string `json:"dns"`
	// Lock says whether the network lock is on (M6), and LockError what
	// went wrong with it: "" when nothing did. It says too when config.json
	// and the rules are apart (the kill switch).
	Lock      bool   `json:"lock"`
	LockError string `json:"lock_error,omitempty"`
}

// Switch is what turns a setting on or off in the body of a request.
type Switch struct {
	On bool `json:"on"`
}

// PeerStatus is one peer as "status" and "peers" say it.
type PeerStatus struct {
	// PublicKey is the public key of the peer, as 64 hex characters.
	PublicKey string `json:"public_key"`
	// Address is the address of the peer in the tunnel, and Address6 or
	// Address4 its second address when it has one, of the other family
	// than Address (R6-02).
	Address  string `json:"address"`
	Address6 string `json:"address6,omitempty"`
	Address4 string `json:"address4,omitempty"`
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
	// Online says whether the peer is there now: it made a handshake in
	// the last three minutes (OnlineFor).
	Online bool `json:"online"`
	// Use is what the lists of this hub say of the peer, which is its
	// client, for each address of the client in the tunnel (S6-05). Only
	// a hub sends it.
	Use []PeerUse `json:"use,omitempty"`
}

// OnlineFor is for how long after a handshake a peer counts as online. A
// peer that is there makes a new handshake every two minutes while
// packets go, and every 25 seconds a packet goes to keep the way open.
const OnlineFor = 3 * time.Minute

// PeerUse is what the lists of a hub say of one address of a client. On a
// hub the lists say two things. They say what the clients reach through
// the hub: a packet that the hub forwards is asked of them by its far
// end, as on every machine. And they say which clients use the hub: a
// client whose address the deny list names is forwarded nothing. What a
// client reaches of the hub itself is asked by the address of the
// client, as of every peer.
//
// Both are asked by the address alone, so only a rule without a protocol
// says something here (M-Fixing, part 2). A rule with a protocol or a port
// says something of each packet, and "conns" shows that.
type PeerUse struct {
	// Address is the address of the client in the tunnel.
	Address string `json:"address"`
	// Forwarded says whether the hub forwards for the address: no rule of
	// the deny list names it without a protocol. DeniedBy is the rule that
	// does.
	Forwarded bool   `json:"forwarded"`
	DeniedBy  string `json:"denied_by,omitempty"`
	// Hub says whether the address reaches the hub itself. By says what
	// in the lists says so, "deny", "allow" or "default", and Rule the
	// rule, when it is one.
	Hub  bool   `json:"hub"`
	By   string `json:"by"`
	Rule string `json:"rule,omitempty"`
}

// FilterStatus is what "status" says of the filter (playbook, M3).
type FilterStatus struct {
	// Default is the verdict for an address that is in neither list:
	// "allow" or "deny". "" when config.json could not be read.
	Default string `json:"default"`
	// Allow and Deny are the rules of each list, each as it is kept: a
	// network, so "10.10.0.1/32" for one machine and "10.10.0.0/24" for a
	// range, and from M-Fixing, part 2, with a protocol and a port when
	// they are given: "10.0.0.0/8 tcp 443". Sorted.
	Allow []string `json:"allow"`
	Deny  []string `json:"deny"`
}

// RuleConfig is what "allow add" and "deny add" send: the rule as an
// administrator writes it, "10.10.0.1" for one machine, "10.10.0.0/24"
// for a range, and with a protocol and a port when they are wanted,
// "10.0.0.0/8 tcp 443".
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
	// A peer with two has its second in Address6 when this one is of
	// IPv4, and in Address4 when it is of IPv6: at most one of the two
	// (R6-02).
	Address  string `json:"address"`
	Address6 string `json:"address6,omitempty"`
	Address4 string `json:"address4,omitempty"`
	// Endpoint is where the peer is reached: "address:port" or
	// "name:port". It can be left out for a peer of a hub, which sends
	// first.
	Endpoint string `json:"endpoint,omitempty"`
}

// CXStatus is one CX instance as "cx list" sends it (playbook, M4).
type CXStatus struct {
	// Name is the name of the instance, and File its program: the .cx
	// file, named from the folder of the CX programs.
	Name string `json:"name"`
	File string `json:"file"`
	// Args are the arguments of the program.
	Args []string `json:"args"`
	// Autostart says that the server starts the instance at its start.
	Autostart bool `json:"autostart"`
	// Restart is what the server does when the process ended by itself:
	// "never", "on-failure" or "always".
	Restart string `json:"restart"`
	// Memory is the most the process may use, in bytes.
	Memory uint64 `json:"memory"`
	// Enable names what the program may call of the system libraries of
	// cx: a library, as "file", or one operation of one, as
	// "cipher.HashStateNew", as "--enable" of cx takes them.
	Enable []string `json:"enable"`
	// Events names what the process is told of the tunnel, as lines on
	// its standard input: "tunnel", "peers" and "conns"
	// (docs/design/CX-and-the-tunnel.md, section 4).
	Events []string `json:"events"`
	// Control names what the program may ask of the server with a line
	// of its output: "status", "lists", "peers" and "tunnel"
	// (docs/design/CX-and-the-tunnel.md, section 5).
	Control []string `json:"control"`
	// Remote names the peers that may start and stop the instance from
	// their machine, by their addresses in the tunnel, or is "any" for
	// every peer (docs/design/CX-and-the-tunnel.md, section 6).
	Remote []string `json:"remote"`
	// Run says that the instance is a run: started with "cx run", and not
	// in config.json. Left out when it is not.
	Run bool `json:"run,omitempty"`
	// State is how the instance is: "stopped", "running", "stopping" or
	// "exited".
	State string `json:"state"`
	// PID is the process id of the process while it runs, and 0 when it
	// does not.
	PID int `json:"pid"`
	// Exit is how the process ended, when it ended by itself. Left out
	// when it did not.
	Exit *CXExit `json:"exit,omitempty"`
	// Error is why the process could not be started the last time it was
	// tried, or what else went wrong. "" when nothing did.
	Error string `json:"error,omitempty"`
	// Warning is what is not as it should be while the process runs, for
	// example that its memory limit is not set. "" when all is as asked.
	Warning string `json:"warning,omitempty"`
	// StartedAt is when the process was started last, EndedAt when it
	// ended last, and RestartAt when it is started again while that
	// waits: in RFC 3339, and left out when there is none.
	StartedAt string `json:"started_at,omitempty"`
	EndedAt   string `json:"ended_at,omitempty"`
	RestartAt string `json:"restart_at,omitempty"`
	// Restarts is how many times the server started the process again
	// after it ended by itself.
	Restarts int `json:"restarts,omitempty"`
}

// CXExit is how the process of an instance ended by itself.
type CXExit struct {
	// Code is the code the process ended with. It is -1 when a signal
	// ended it on macOS and Linux; on Windows it is the signed 32-bit
	// exit code (so TerminateProcess with -1 is -1).
	Code int `json:"code"`
	// Signal is the signal that ended the process, as "terminated" or
	// "killed". "" when no signal did.
	Signal string `json:"signal,omitempty"`
}

// CXConfig is what "cx add" sends: an instance as config.json keeps it.
// What is left out gets its value: no autostart, "never", 256 MiB, no
// library, no event, no control, and open to no other machine.
type CXConfig struct {
	Name string   `json:"name"`
	File string   `json:"file"`
	Args []string `json:"args"`
	// Autostart, Restart, Memory, Enable, Events, Control and Remote can
	// be left out.
	Autostart bool     `json:"autostart"`
	Restart   string   `json:"restart"`
	Memory    uint64   `json:"memory"`
	Enable    []string `json:"enable"`
	Events    []string `json:"events"`
	Control   []string `json:"control"`
	Remote    []string `json:"remote"`
}

// CXRun is what "cx run" sends: a program to run once, with what the
// instance may have besides its name.
type CXRun struct {
	File string   `json:"file"`
	Args []string `json:"args"`
	// Memory, Enable, Events and Control can be left out, as for
	// CXConfig.
	Memory  uint64   `json:"memory"`
	Enable  []string `json:"enable"`
	Events  []string `json:"events"`
	Control []string `json:"control"`
}

// CXAccess is what "cx open" and "cx close" send: the peers that an
// instance is opened or closed to, by their addresses in the tunnel, or
// the one word "any" for every peer. To close, none is everybody too.
type CXAccess struct {
	Addresses []string `json:"addresses"`
}

// CXRemote is what "cx remote" sends: what the server of this machine
// asks the server of another machine of the tunnel.
type CXRemote struct {
	// Address is the address of the other machine in the tunnel. It is
	// that of a peer of this machine.
	Address string `json:"address"`
	// Port is the port that the other machine is asked at. Left out, it
	// is the "cx.remote_port" of this machine, which is 51821 when
	// config.json names none.
	Port int `json:"port,omitempty"`
	// Command is "list", "start", "stop", "restart" or "logs".
	Command string `json:"command"`
	// Name is the name of the instance on the other machine; none for
	// the list.
	Name string `json:"name,omitempty"`
	// Lines is how many lines of the log are asked for, CXRemoteMaxLines
	// at most. Left out, the other machine sends 50.
	Lines int `json:"lines,omitempty"`
}

// CXRemoteAnswer is what the other machine answered.
type CXRemoteAnswer struct {
	// Address is the address that was asked.
	Address string `json:"address"`
	// Command is what was asked for.
	Command string `json:"command"`
	// Instances are the instances of the other machine that are open to
	// this one, for the list; for start, stop and restart the one
	// instance as it is after. A list, also when there is none.
	Instances []CXRemoteInstance `json:"instances"`
	// Lines are the last lines of what the instance printed, for logs.
	Lines []string `json:"lines"`
}

// CXRemoteInstance is what another machine tells of one of its
// instances: how it is, and nothing of what it runs.
type CXRemoteInstance struct {
	Name  string `json:"name"`
	State string `json:"state"`
	// StartedAt and EndedAt are as in CXStatus.
	StartedAt string `json:"started_at,omitempty"`
	EndedAt   string `json:"ended_at,omitempty"`
	// Exit is how the process ended by itself; left out when it did not.
	Exit *CXExit `json:"exit,omitempty"`
	// Problem says that the process could not be started, or that
	// something else is wrong with the instance; the log of the server
	// of that machine says what.
	Problem bool `json:"problem,omitempty"`
}

// Backend is what the handlers call. The engine is the backend.
type Backend interface {
	Status() Status
	Up(ctx context.Context) error
	Down(ctx context.Context) error
	// SetKillSwitch turns the kill switch on or off (M6).
	SetKillSwitch(ctx context.Context, on bool) error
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
	// CXList returns the CX instances, by name. It is a list, also when
	// there is none.
	CXList() []CXStatus
	// CXAdd registers an instance and saves it in config.json. The error
	// is Invalid for what cannot be used, and Conflict for a name that an
	// instance has already, or when the manager has as many instances as
	// it takes.
	CXAdd(ctx context.Context, instance CXConfig) (CXStatus, error)
	// CXRun starts a program once, and answers with the instance. The
	// error is Invalid for what cannot be used, and Conflict for a name
	// that an instance has already, or when the manager has as many
	// instances as it takes (the runs count).
	CXRun(ctx context.Context, run CXRun) (CXStatus, error)
	// CXStart starts the process of the instance, and answers with the
	// instance as it is after. The error is NotFound when the server has
	// no such instance, and Conflict when it runs already.
	CXStart(name string) (CXStatus, error)
	// CXStop asks the process of the instance to end, waits for it, and
	// answers with the instance as it is after. The error is NotFound
	// when the server has no such instance.
	CXStop(name string) (CXStatus, error)
	// CXRestart stops the instance and starts it again.
	CXRestart(name string) (CXStatus, error)
	// CXLogs returns the last lines of what the instance printed, the
	// last line last, at most lines of them. The error is NotFound when
	// the server has no such instance.
	CXLogs(name string, lines int) ([]string, error)
	// CXRemove takes the instance out of config.json and away from the
	// server. The error is Conflict while it runs, and NotFound when the
	// server has no such instance.
	CXRemove(name string) error
	// CXFiles lists the .cx files that an instance can run, from the
	// folder of the CX programs. It is a list, also when there is none.
	CXFiles() ([]string, error)
	// CXOpen opens the instance to the peers with the addresses, or to
	// every peer with "any", and saves it in config.json: they may start
	// and stop it from their machine. CXClose closes it to them again,
	// and to everybody with no address or with "any". Both answer with
	// the instance as it is after. The error is Invalid for what is no
	// address, Conflict for a run, and NotFound for a name that no
	// instance has.
	CXOpen(ctx context.Context, name string, addresses []string) (CXStatus, error)
	CXClose(ctx context.Context, name string, addresses []string) (CXStatus, error)
	// CXRemote asks another machine of the tunnel for one of its CX
	// instances, and returns what it answered. The error is Invalid for
	// what cannot be asked, NotFound when the address is that of no
	// peer, and Conflict when the tunnel is down, when the other machine
	// refused, and for what the other machine said went wrong.
	CXRemote(ctx context.Context, ask CXRemote) (CXRemoteAnswer, error)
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
