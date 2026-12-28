//go:build !((windows && (amd64 || arm64)) || (darwin && purego) || (linux && !android))

package desktop

import (
	"strings"
	"testing"
)

// TestWhereTheGUIDoesNotRunItSaysSo: started where there is no window
// yet, the program says it, and ends with the code 1. (Where the window
// runs it opens the window instead, so the test is not built there.)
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
