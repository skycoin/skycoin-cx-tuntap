// Package api is the control API: HTTP + JSON over the local socket.
//
// It holds the handlers of the server, the client that the CLI and the
// GUI use, and the types that both share. All paths start with /v1. Every
// error has one JSON form: {"error": "..."}.
package api
