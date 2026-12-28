package program

import (
	"fmt"
	"io"
)

// The usage on Android (usage_*.go), where the program is an app: it is here so
// that the package builds.

func usageHead(w io.Writer) { fmt.Fprintf(w, "%s is an app on Android.\n\n", Name) }

func usageNote(io.Writer) {}
