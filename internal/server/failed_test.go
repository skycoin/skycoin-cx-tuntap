package server

import (
	"errors"
	"strings"
	"testing"
)

// TestAStopThatWasAskedForEndsWithZero: the commands "service" and "run"
// give what the server returned to failed. No error is the code 0 and no
// word: launchd starts a service that ended with another code again, so
// "launchctl stop" did not stop it.
func TestAStopThatWasAskedForEndsWithZero(t *testing.T) {
	var said strings.Builder
	if code := failed(&said, nil); code != 0 || said.String() != "" {
		t.Errorf("failed(nil) = %d and says %q; want 0 and nothing", code, said.String())
	}
	if code := failed(&said, errors.New("it failed")); code != 1 ||
		!strings.Contains(said.String(), "it failed") {
		t.Errorf("failed of an error = %d and says %q; want 1 and the error", code, said.String())
	}
}
