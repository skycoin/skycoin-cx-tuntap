//go:build windows && (amd64 || arm64)

package desktop

import (
	"errors"
	"testing"
)

// TestTheWebEngineIsLookedFor: on a machine with the WebView2 Runtime
// the check says nothing, and on one without it says ErrNoWebView2, and
// never anything else. (The machines of the tests have it, or they cannot
// show the window: then this says so.)
func TestTheWebEngineIsLookedFor(t *testing.T) {
	err := webview2Ready()
	if err != nil && !errors.Is(err, ErrNoWebView2) {
		t.Fatalf("looking for the WebView2 Runtime gave %v", err)
	}
	if errors.Is(err, ErrNoWebView2) {
		t.Logf("this machine has no WebView2 Runtime: the window cannot be shown here")
	}
}
