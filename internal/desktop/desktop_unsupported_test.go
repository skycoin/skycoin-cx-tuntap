//go:build !windows || (windows && 386)

package desktop

import (
	"strings"
	"testing"
)

// TestWhereTheGUIDDoesNotRunItSaysSo: started where there is no GUII yet,
// the program says it, and ends with the code 1. (On 64-bit Windows it
// opens the window instead, so the test is not built there.)
func TestWhereTheGUIDoesNotRunItSaysSo(t *testing.T) {
	var out, errOut strings.Builder
	code := Main(Options{Args: nil, Stdout: &out, Stderr: &errOut})
	if code != 1 {
		t.Errorf("a start without an argument gave the code %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), ErrUnsupported.Error()) || out.Len() != 0 {
		t.Errorf("the program wrote %q and %q, want that it says %q",
			out.String(), errOut.String(), ErrUnsupported)
	}
}
