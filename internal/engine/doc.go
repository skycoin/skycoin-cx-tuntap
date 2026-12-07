// Package engine starts and stops all parts of the server in order.
//
// The order is: the config, the adapter with its address and routes, the
// transport of the adapter, and the API on the local socket. They stop in
// the other order: first the API, so that no request comes while the
// adapter goes away, then the transport with the adapter. The CX manager
// (M4) and the network lock (M6) have their place in this order when they
// come.
//
// The peers of this machine are in peers.go: they go to the transport and
// to config.json together.
package engine
