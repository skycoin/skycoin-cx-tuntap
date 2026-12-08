// Package webui serves the embedded web GUI of tuntap-gui on 127.0.0.1 and
// forwards only the read-only status/filter/connection views and CX
// start/stop/restart/logs calls to tuntap-server over its local socket.
//
// Plain HTML, CSS and JavaScript are embedded via go:embed: no framework, no
// outside files, and no mock.js in the binary (rule B4). Every request checks
// the Host header (127.0.0.1 or localhost on the server's port), requires a
// random per-run token kept in an HttpOnly SameSite=Strict cookie after the
// initial redirect, checks Origin on every state-changing request, and sets
// strict Content-Security-Policy, X-Content-Type-Options, Referrer-Policy and
// Cache-Control headers (playbook, M5 and S5).
package webui
