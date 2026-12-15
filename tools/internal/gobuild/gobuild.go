// Package gobuild has what tools/build and tools/check both need to
// follow the build rules of the playbook (section 2): the go command,
// its version against go.mod (rule B1), and the environment of rule B3.
package gobuild

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// buildVars are the environment variables of rule B3, and GOWORK=off.
// The tools start every program with them, so that:
//
//	GOFLAGS=-mod=vendor   only vendor/ is used
//	GOPROXY=off           any download attempt fails
//	GOTOOLCHAIN=local     another Go version is never fetched
//	CGO_ENABLED=0         server, CLI and GUI have no cgo
//	GOWORK=off            a go.work file in a folder above the
//	                      repository is ignored. With one, and a
//	                      vendor/ next to it, Go would take the
//	                      dependencies from that vendor/ and not from
//	                      ours (finding S0-01).
var buildVars = []string{
	"GOFLAGS=-mod=vendor",
	"GOPROXY=off",
	"GOTOOLCHAIN=local",
	"CGO_ENABLED=0",
	"GOWORK=off",
}

// Systems are the operating systems that tools/build builds for, and so
// the systems whose code must pass the checks of tools/check.
var Systems = []string{"windows", "darwin", "linux"}

// Target is a system and an architecture that the program is built for.
type Target struct {
	OS, Arch string
}

// Targets are the targets of the playbook: Windows first, then macOS and
// Linux. "386" is what Go calls x86. Android is built another way.
var Targets = []Target{
	{"windows", "amd64"},
	{"windows", "arm64"},
	{"windows", "386"},
	{"darwin", "amd64"},
	{"darwin", "arm64"},
	{"linux", "amd64"},
	{"linux", "arm64"},
}

// CrossArch is the architecture that tools/check uses for a system other
// than this one. The checks on this system cover its own architecture.
const CrossArch = "amd64"

// Env returns the environment of this process with the variables of
// rule B3 and GOWORK=off set (see buildVars), followed by extra ones in
// the form "NAME=value". Each variable is set once: a value that is
// already there is replaced.
func Env(extra ...string) []string {
	vars := append(append([]string{}, buildVars...), extra...)
	return withVars(os.Environ(), vars)
}

// withVars returns env with each "NAME=value" of vars set.
func withVars(env []string, vars []string) []string {
	out := make([]string, 0, len(env)+len(vars))
	for _, kv := range env {
		if !hasName(kv, vars) {
			out = append(out, kv)
		}
	}
	return append(out, vars...)
}

// hasName reports whether the variable kv is one of the variables vars.
// Names are compared without case, as Windows does.
func hasName(kv string, vars []string) bool {
	name, _, _ := strings.Cut(kv, "=")
	for _, v := range vars {
		other, _, _ := strings.Cut(v, "=")
		if other != "" && strings.EqualFold(name, other) {
			return true
		}
	}
	return false
}

// Go returns the path of the go command.
func Go() (string, error) {
	path, err := exec.LookPath("go")
	if err != nil {
		return "", errors.New("the go command was not found in PATH. Install the Go version that go.mod names; docs/BUILD.md says which")
	}
	return path, nil
}

// Run starts the go command in dir with args, under the environment of
// rule B3 and with extra variables ("NAME=value"). Its output goes to
// the output of our process.
func Run(goBin, dir string, args []string, extra ...string) error {
	cmd := command(goBin, dir, args, extra...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd.Run()
}

// Output is Run, but it returns what the command prints to stdout. A
// dir of "" is the working directory of our process.
func Output(goBin, dir string, args ...string) ([]byte, error) {
	return OutputFor(goBin, dir, args)
}

// OutputFor is Output with extra variables ("NAME=value"), as Run has them.
func OutputFor(goBin, dir string, args []string, extra ...string) ([]byte, error) {
	cmd := command(goBin, dir, args, extra...)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go %s: %w: %s", strings.Join(args, " "), err, Stderr(err))
	}
	return out, nil
}

// Command is the go command in dir with args, under the environment of rule
// B3 and with extra variables ("NAME=value"), not started yet.
func Command(goBin, dir string, args []string, extra ...string) *exec.Cmd {
	return command(goBin, dir, args, extra...)
}

func command(goBin, dir string, args []string, extra ...string) *exec.Cmd {
	cmd := exec.Command(goBin, args...)
	cmd.Dir = dir
	cmd.Env = Env(extra...)
	return cmd
}

// Stderr returns what a failed command wrote to stderr, or "".
func Stderr(err error) string {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return strings.TrimSpace(string(exit.Stderr))
	}
	return ""
}

// Version returns the version of the go command, for example "go1.27.5".
func Version(goBin string) (string, error) {
	out, err := Output(goBin, "", "env", "GOVERSION")
	if err != nil {
		return "", err
	}
	v := strings.TrimSpace(string(out))
	if !strings.HasPrefix(v, "go") {
		return "", fmt.Errorf("go env GOVERSION gave %q, not a version like \"go1.27.5\"", v)
	}
	return v, nil
}

// WantVersion returns the Go version fixed in goMod, for example
// "go1.27.5". Rule B1 fixes it in the "toolchain" line, so there must be
// one.
func WantVersion(goMod []byte) (string, error) {
	var toolchain string
	for line := range strings.SplitSeq(string(goMod), "\n") {
		if i := strings.Index(line, "//"); i >= 0 {
			line = line[:i]
		}
		if fields := strings.Fields(line); len(fields) >= 2 && fields[0] == "toolchain" {
			toolchain = fields[1]
		}
	}
	if toolchain == "" {
		return "", errors.New("go.mod has no \"toolchain\" line. Rule B1 fixes the Go version there")
	}
	if !strings.HasPrefix(toolchain, "go") {
		return "", fmt.Errorf("the \"toolchain\" line of go.mod is %q, not a version like \"go1.27.5\"", toolchain)
	}
	return toolchain, nil
}

// CheckVersion returns an error if the go command is not the version
// that goMod fixes (rule B1). Otherwise it returns that version.
func CheckVersion(goBin string, goMod []byte) (string, error) {
	want, err := WantVersion(goMod)
	if err != nil {
		return "", err
	}
	have, err := Version(goBin)
	if err != nil {
		return "", err
	}
	if have != want {
		return "", fmt.Errorf("Go %s is installed, but go.mod fixes %s (its \"toolchain\" line, rule B1). Install that version: the build never fetches another one. docs/BUILD.md says how", have, want)
	}
	return want, nil
}

// RepoRoot returns the directory of the repository: the nearest one at
// or above the working directory that has a go.mod.
func RepoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("go.mod was not found at or above the working directory. Run the tool from inside the repository")
		}
		dir = parent
	}
}
