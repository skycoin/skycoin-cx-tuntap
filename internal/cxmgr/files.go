package cxmgr

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
)

// MaxFiles is the most files that ProgramFiles lists. The folder is one
// that only administrators change, so nothing fills it; the bound keeps
// the answer of the API small.
const MaxFiles = 1024

// ErrTooManyFiles says that the folder of the CX programs holds more files
// than are listed.
var ErrTooManyFiles = errors.New("the folder of the CX programs holds more .cx files than are listed")

// ProgramFiles lists the files that an instance can run: every file that
// ends in ".cx" in the folder of the CX programs and in the folders under
// it, named from that folder with "/" between the folders, as config.json
// names them. It looks at the disk each time it is asked, so a file that
// an administrator put there is listed without a new start of the server.
// A link is not a file of the folder and is left out, where it leads or
// not, and a name that checkFile refuses is left out.
//
// The error is ErrTooManyFiles, or one that says what could not be read.
func (m *Manager) ProgramFiles() ([]string, error) {
	root, err := os.OpenRoot(m.opts.Programs)
	if err != nil {
		return nil, fmt.Errorf("opening the folder of the CX programs: %w", err)
	}
	defer func() {
		// The error of the close is said and not dropped (rule C4).
		if err := root.Close(); err != nil {
			m.log.Printf("cx: closing the folder of the CX programs: %v", err)
		}
	}()
	files := []string{}
	tooMany := errors.New("stop")
	err = fs.WalkDir(opened{root}, ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return nil // a file went while the folder was read
		case err != nil:
			return err
		case !d.Type().IsRegular():
			// A link is not a regular file: the walk does not go where it
			// leads, in the folder or out.
			return nil
		case !strings.HasSuffix(name, ".cx") || checkFile(name) != nil:
			return nil
		}
		if len(files) == MaxFiles {
			return tooMany
		}
		files = append(files, name)
		return nil
	})
	switch {
	case errors.Is(err, tooMany):
		return nil, ErrTooManyFiles
	case err != nil:
		return nil, fmt.Errorf("reading the folder of the CX programs: %w", err)
	}
	return files, nil
}

// opened is a folder that os.OpenRoot opened, as the file system that
// fs.WalkDir reads: every name is looked up under the folder and nowhere
// else.
type opened struct{ root *os.Root }

func (o opened) Open(name string) (fs.File, error) { return o.root.Open(name) }
