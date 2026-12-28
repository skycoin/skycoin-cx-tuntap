package svc

import "fmt"

// accountNote is what a process says of its account: nothing on Android, where
// an app has one account for all it starts.
func accountNote() string { return "" }

// standInAccount is account.cx.
func standInAccount([]string) int {
	fmt.Println("no account of its own on this system")
	return 0
}
