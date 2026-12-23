package svc

import "fmt"

// accountNote is what a process says of its account while the server is
// not root, as the tests are: nothing on Linux, where a CX process has the
// account of the server until M9 gives it one of its own.
func accountNote() string { return "" }

// standInAccount is account.cx. On Linux a CX process has the account of
// the server until M9 gives it one of its own.
func standInAccount([]string) int {
	fmt.Println("no account of its own on this system yet")
	return 0
}
