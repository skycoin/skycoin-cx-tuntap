// Package engine starts and stops all parts of the server in order.
//
// The order is: the config, the adapter with its address and routes, what
// stands behind the adapter (the stack of the program itself, stack.go),
// and the API on the local socket. They stop in the other order: first
// the API, so that no request comes while the adapter goes away, then
// what stands behind it with the adapter. The CX manager (M4) and the
// network lock (M6) have their place in this order.
//
// There is no tunnel between machines (M-Fixing, part 6): what enters the
// adapter comes to the program, and nothing goes to another machine.
package engine
