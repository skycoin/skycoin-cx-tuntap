// Package mobile is the Go program of the Android app (M8,
// docs/design/M8-android.md). The app starts it as a process of its own,
// and it runs the engine of the other systems.
//
// What Android does not let a program ask of the system comes from the app,
// over a Unix socket in the app's private folder (link.go): the adapter, as
// a file descriptor, and the network that the phone uses now. The rest of
// the package gives it to the engine in the places where the other systems
// have files of their own:
//
//	adapter_android.go  the adapter, as the engine opens it
//	network.go          the addresses and the networks of the phone
//	names.go            the addresses that the phone asks for names
//	ping.go             the sockets that the pings go out on
//	lock.go             what Android has on of the network lock
//	run_android.go      the program itself
package mobile
