// Command check runs the checks that must pass before a change goes to
// the main branch (rule C6 and playbook, section 4):
//
//	go run ./tools/check
//
//	gofmt -l     on our Go files; it must print nothing
//	go vet ./...
//	staticcheck ./...
//	go test ./...
//
// It stops at the first check that fails. Nothing is downloaded:
// staticcheck is a tool in go.mod and comes from vendor/.
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/skycoin/tuntap/tools/internal/gobuild"
)

// skipDirs are the folders whose Go files gofmt does not check. vendor/
// is not our code, out/ holds no sources, testdata/ may hold files that
// are wrong on purpose, and the others have no Go files of ours.
var skipDirs = map[string]bool{
	".git":        true,
	"out":         true,
	"testdata":    true,
	"third_party": true,
	"vendor":      true,
}

// gofmtBatch is how many files gofmt gets at once. A command line has a
// length limit on every system.
const gofmtBatch = 100

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "tuntap check:", err)
		os.Exit(1)
	}
}

func run() error {
	root, err := gobuild.RepoRoot()
	if err != nil {
		return err
	}
	goBin, err := gobuild.Go()
	if err != nil {
		return err
	}
	goMod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return err
	}
	goVersion, err := gobuild.CheckVersion(goBin, goMod)
	if err != nil {
		return err
	}
	fmt.Println("Go " + goVersion + ", the version that go.mod fixes")

	steps := []struct {
		name string
		run  func() error
	}{
		{"gofmt -l", func() error { return gofmt(goBin, root) }},
		{"go vet ./...", func() error { return gobuild.Run(goBin, root, []string{"vet", "./..."}) }},
		{"go tool staticcheck ./...", func() error { return gobuild.Run(goBin, root, []string{"tool", "staticcheck", "./..."}) }},
		{"go test ./...", func() error { return gobuild.Run(goBin, root, []string{"test", "./..."}) }},
	}
	for _, step := range steps {
		fmt.Println("tuntap check:", step.name)
		if err := step.run(); err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
	}
	fmt.Println("tuntap check: all checks passed")
	return nil
}

// gofmt lists the Go files of the repository that gofmt would change,
// and fails when there is one. gofmt is the one of the go command, so
// that it has the same Go version.
func gofmt(goBin, root string) error {
	out, err := gobuild.Output(goBin, root, "env", "GOROOT")
	if err != nil {
		return err
	}
	gofmtBin := filepath.Join(strings.TrimSpace(string(out)), "bin", "gofmt")
	if runtime.GOOS == "windows" {
		gofmtBin += ".exe"
	}

	files, err := goFiles(root)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("found no Go file to check")
	}
	for start := 0; start < len(files); start += gofmtBatch {
		end := min(start+gofmtBatch, len(files))
		cmd := exec.Command(gofmtBin, append([]string{"-l"}, files[start:end]...)...)
		cmd.Dir = root
		cmd.Env = gobuild.Env()
		out, err := cmd.Output()
		if err != nil {
			return fmt.Errorf("gofmt failed: %w: %s", err, gobuild.Stderr(err))
		}
		if listed := strings.TrimSpace(string(out)); listed != "" {
			return fmt.Errorf("these files are not formatted by gofmt (run gofmt -w on them):\n%s", listed)
		}
	}
	return nil
}

// goFiles returns the Go files of the repository that are ours to
// format, as paths from root, sorted.
func goFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return err
		case d.IsDir():
			if skipDirs[d.Name()] {
				return fs.SkipDir
			}
		case d.Type().IsRegular() && strings.HasSuffix(name, ".go"):
			rel, err := filepath.Rel(root, name)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	return files, err
}
