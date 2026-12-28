//go:build linux && !android && !purego

package desktop

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
)

// TestWithoutItsWindowTheProgramSaysWhichFileIsMissing: tuntap starts the program
// of the window next to it, and says which one when it is not there.
func TestWithoutItsWindowTheProgramSaysWhichFileIsMissing(t *testing.T) {
	program := filepath.Join(t.TempDir(), svc.WindowProgram)
	err := launch(program, nil)
	if !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), program) {
		t.Errorf("%v; want that %s is not there", err, program)
	}
}
