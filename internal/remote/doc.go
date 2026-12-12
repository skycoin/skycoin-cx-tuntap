// Package remote is how one machine of the tunnel asks another to start
// or stop a CX instance (docs/design/CX-and-the-tunnel.md, section 6).
//
// The server of the machine that is asked listens on its address in the
// tunnel (Server). The server of the machine that asks connects to it
// (Ask). What goes over the connection is lines of JSON:
//
//	asker  {"tuntap":"cx-remote/1","key":"<public key>","number":"<32 bytes>"}
//	asked  {"number":"<32 bytes>"}
//	asker  {"command":"start","name":"worker","lines":0,"proof":"<32 bytes>"}
//	asked  {"instances":[...],"lines":[...]}   or   {"error":"..."}
//	asked  {"proof":"<32 bytes>"}
//
// and {"refused":true} in place of any line of the machine that is asked.
//
// That a connection comes from an address of the tunnel says which
// machine sent it, and no more: every program of that machine can open a
// connection through the tunnel. The proof says that it is the server of
// that machine, which alone has its private key. It is an HMAC-SHA256
// with a key that only the two servers can make: the secret that their
// keys of WireGuard share (X25519), through HKDF-SHA256 with the salt of
// this program, the name of this use and the two public keys, the one of
// the asker first (key.Derive). So the key of "A asks B" is not the key
// of "B asks A", and it is good for nothing else. Each side gives a number that is used once, and each
// proof is over both: a request cannot be sent a second time, and an
// answer is the answer to this request.
//
// The package has no code of an operating system (rule C1) and nothing of
// the packet path (rule C2). The engine gives it what it needs of the
// machine (Host).
package remote
