// Package tempfile takes away the files of a moment that a process which
// was killed left. A file of tuntap is written whole at once: under a name
// that os.CreateTemp made, and renamed then. Killed in between, the file of
// that name stays, and nothing reads it again.
package tempfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Clean removes the files in dir whose name is before, a number and after:
// what os.CreateTemp makes of the pattern before*after. A name with anything
// but a number there is not ours, and stays. A folder that is not there has
// no such file.
func Clean(dir, before, after string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, entry := range entries {
		number, ok := strings.CutPrefix(entry.Name(), before)
		if !ok {
			continue
		}
		number, ok = strings.CutSuffix(number, after)
		if !ok || number == "" || strings.Trim(number, "0123456789") != "" || !entry.Type().IsRegular() {
			continue
		}
		if err := os.Remove(filepath.Join(dir, entry.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
