//go:build darwin

package filter

// What the machine sends to its own address on the adapter, on macOS
// (loop.go).
//
// The kernel of Windows and of Linux loops such a packet back itself, and
// the adapter never sees it. The kernel of macOS does not. It has one way
// to do it, the route that ARP makes for the address of a card (a clone by
// lo0, with the flag "local"), and a utun has no ARP: it is a link from
// the machine to itself. So the packet comes out of the adapter like any
// other. Tailscale met the same with the utun of NetworkExtension
// (wgengine/userspace.go, handleLocalPackets), and does what is done here.
//
// Nothing had the packet on the other side: the stack behind the adapter
// carries nothing to the address of the machine (forward, adapterPacketOK),
// for on Windows nothing comes there. On 21 December 2026 a ping of
// 10.10.0.2, the address of the machine on the adapter, was not answered,
// and a program of the machine could not connect to its own address (the
// echo pair of M-Fixing, part 4, on one machine).

// kernelLoopsBack says whether the kernel itself loops what the machine
// sends to its own address on the adapter back. macOS does not: the filter
// does it (LoopBack).
const kernelLoopsBack = false
