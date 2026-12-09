package desktop

import (
	"reflect"
	"testing"
)

// TestThePageCanReachOnlyOneMethod (S5): Wails binds every exported method
// of the service it is given, so the page is given pageBridge and not
// Bridge. If another method is added to pageBridge, it becomes a way into
// the program for the page without asking for the word of the run, and the
// page should not have a second one.
func TestThePageCanReachOnlyOneMethod(t *testing.T) {
	typ := reflect.TypeOf(&pageBridge{})
	if got := typ.NumMethod(); got != 1 {
		t.Fatalf("the page reaches %d methods of the program, want 1 (Call)", got)
	}
	method := typ.Method(0)
	if method.Name != "Call" {
		t.Errorf("the page reaches %s, want Call", method.Name)
	}
	want := typ.Elem().PkgPath() + "." + typ.Elem().Name() + "." + method.Name
	if want != BridgeName {
		t.Errorf("the page calls %q, but the bound name is %q", want, BridgeName)
	}
}

// TestTheBridgeKeepsTheProgramsOwnMethods: what the page must not reach
// is on Bridge, which is not what Wails is given. This is the reason
// pageBridge exists, and the test says so if that changes.
func TestTheBridgeKeepsTheProgramsOwnMethods(t *testing.T) {
	typ := reflect.TypeOf(&Bridge{})
	for _, name := range []string{"Token", "AskSignIn", "PushNow", "Poll"} {
		if _, ok := typ.MethodByName(name); !ok {
			t.Errorf("Bridge has no %s, which the test of the one method expects", name)
		}
	}
}
