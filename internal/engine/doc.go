// Package engine starts and stops all parts of the server in order.
//
// The order is: the config, the adapter with its address and routes, and
// the API on the local socket. They stop in the other order: first the API,
// so that no request comes while the adapter goes away, then the adapter.
// The transport (M2), the CX manager (M4) and the network lock (M6) have
// their place in this order when they come.
package engine
