// Command check runs the checks that must pass before a change goes to
// the main branch (rule C6 and playbook, section 4):
//
//	go run ./tools/check
//
//	gofmt -l     on our Go files; it must print nothing
//	go list -deps ./cmd/tuntap, for every target, and of
//	             ./cmd/tuntap-window and ./cmd/tuntap-android: it names
//	             no package of WireGuard and none of SSH, and tuntap on
//	             Linux none of Wails
//	go vet ./...
//	go tool staticcheck ./...
//	go test ./...
//
// vet and staticcheck run for Android too, on the packages of the program
// in its app. vet and staticcheck also run for every other target system, with GOOS
// set. A file named *_windows.go is not compiled on macOS or Linux
// otherwise, and most of the code for a system is in such files (rule
// C1). vet also runs with the tag "production" on the package of the
// GUI, as tools/build builds it for Windows: the file that says what a
// production build is has that tag, and nothing else compiles it. For
// macOS and for Linux the GUI is built with the tags "production,purego"
// (Wails makes its window there without cgo through purego), so vet and
// staticcheck run with those too. On windows/386 the program has no window, and so
// other files of the package are compiled: vet runs there too. The tests
// run only on this system, once without a
// tag and once with the tags tools/build gives: on macOS the tests of
// the GUI run under "purego" besides, which is the build a developer
// makes by hand.
//
// Some code was taken over from others and is kept as it was written; the
// complaints of vet and staticcheck about it are known by the line, and
// passed over (taken.go).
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

	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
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

	// The systems whose code is not compiled by the checks of this one.
	others := otherSystems(runtime.GOOS, runtime.GOARCH)
	named := strings.Join(others, ", ")

	type step struct {
		name string
		run  func() error
	}
	steps := []step{
		{"gofmt -l", func() error { return gofmt(goBin, root) }},
		{"go list -deps ./cmd/tuntap for every target, ./cmd/tuntap-window and ./cmd/tuntap-android: nothing of WireGuard, nothing of SSH",
			func() error { return dependencies(goBin, root) }},
		{"go vet ./...", func() error { return vet(goBin, root, []string{"./..."}) }},
		{"go vet ./... with GOOS set for " + named,
			func() error { return vetFor(goBin, root, others) }},
		{"go vet with the tag production for windows/amd64, as tools/build builds tuntap",
			func() error {
				return vet(goBin, root,
					[]string{"-tags", "production", "./internal/desktop/", "./cmd/tuntap/"},
					"GOOS=windows", "GOARCH=amd64")
			}},
		{"go vet with the tags production,purego for darwin/amd64, as tools/build builds tuntap",
			func() error {
				return vet(goBin, root,
					[]string{"-tags", "production,purego", "./internal/desktop/", "./cmd/tuntap/"},
					"GOOS=darwin", "GOARCH=amd64")
			}},
		{"go vet with the tags production,purego for linux/amd64, as tools/build builds tuntap-window",
			func() error {
				return vet(goBin, root,
					[]string{"-tags", "production,purego", "./internal/desktop/", "./cmd/tuntap-window/"},
					"GOOS=linux", "GOARCH=amd64")
			}},
		{"go vet for windows/386, where tuntap is built without the window",
			func() error {
				return vet(goBin, root, []string{"./internal/desktop/", "./cmd/tuntap/"},
					"GOOS=windows", "GOARCH=386")
			}},
		{"go vet for android/arm64, of what is in the program of the app",
			func() error { return vet(goBin, root, androidPackages, "GOOS=android", "GOARCH=arm64") }},
		{"go tool staticcheck ./...", func() error {
			return runStaticcheck(exec.Command(goBin, "tool", "staticcheck", "./..."), root)
		}},
		{"staticcheck with GOOS set for " + named,
			func() error { return staticcheckFor(goBin, root, others) }},
		{"staticcheck for android/arm64, of what is in the program of the app",
			func() error { return staticcheckAndroid(goBin, root) }},
		{"staticcheck with GOOS set for darwin and the tags production,purego",
			func() error {
				return staticcheckTagged(goBin, root, "darwin", "production,purego")
			}},
		{"staticcheck with GOOS set for linux and the tags production,purego",
			func() error {
				return staticcheckTagged(goBin, root, "linux", "production,purego")
			}},
		{"go test ./...", func() error { return gobuild.Run(goBin, root, []string{"test", "./..."}) }},
	}
	if runtime.GOOS == "darwin" {
		// The tests of the window's code as tools/build ships it, and as a
		// developer builds it by hand (without "production": the way a
		// developer sees the window without sudo is compiled then alone).
		steps = append(steps,
			step{"go test ./... with the tags production,purego, as tools/build builds tuntap",
				func() error {
					return gobuild.Run(goBin, root, []string{"test", "-tags", "production,purego", "./..."})
				}},
			step{"go test ./internal/desktop/ with the tag purego, as a developer builds it by hand",
				func() error {
					return gobuild.Run(goBin, root, []string{"test", "-tags", "purego", "./internal/desktop/"})
				}})
	}
	if runtime.GOOS == "linux" {
		steps = append(steps, step{"go test ./internal/desktop/ with the tags production,purego, as tools/build builds tuntap-window",
			func() error {
				return gobuild.Run(goBin, root, []string{"test", "-tags", "production,purego", "./internal/desktop/"})
			}})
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

// otherSystems returns the target systems whose code the checks of this
// system do not reach: every system in gobuild.Systems, except this one
// when it has the architecture that the cross checks use.
func otherSystems(hostOS, hostArch string) []string {
	var others []string
	for _, system := range gobuild.Systems {
		if system == hostOS && hostArch == gobuild.CrossArch {
			continue
		}
		others = append(others, system)
	}
	return others
}

// vet runs go vet with args, and with extra variables ("NAME=value").
func vet(goBin, root string, args []string, extra ...string) error {
	_, err := complaints(gobuild.Command(goBin, root, append([]string{"vet"}, args...), extra...))
	return err
}

// vetFor runs go vet with GOOS set for each of the systems.
func vetFor(goBin, root string, systems []string) error {
	for _, system := range systems {
		fmt.Println("tuntap check: go vet ./... with GOOS=" + system)
		if err := vet(goBin, root, []string{"./..."},
			"GOOS="+system, "GOARCH="+gobuild.CrossArch); err != nil {
			return fmt.Errorf("with GOOS=%s: %w", system, err)
		}
	}
	return nil
}

// staticcheckFor runs staticcheck with GOOS set for each of the systems.
func staticcheckFor(goBin, root string, systems []string) error {
	// "go tool" cannot be used for this: with GOOS set it builds
	// staticcheck for that system, where it cannot run here. So the tool
	// is built once, for this system, out of vendor/.
	bin, cleanup, err := buildStaticcheck(goBin, root)
	if err != nil {
		return err
	}
	defer cleanup()
	for _, system := range systems {
		fmt.Println("tuntap check: staticcheck ./... with GOOS=" + system)
		if err := runStaticcheck(exec.Command(bin, "./..."), root,
			"GOOS="+system, "GOARCH="+gobuild.CrossArch); err != nil {
			return fmt.Errorf("with GOOS=%s: %w", system, err)
		}
	}
	return nil
}

// androidPackages are the packages of the program in the app of Android
// that have files for it. The window and the commands of the terminal are
// not in that program, and are not made for Android.
var androidPackages = []string{"./cmd/tuntap-android/", "./mobile/", "./internal/state/",
	"./internal/engine/", "./internal/filter/", "./internal/forward/", "./internal/svc/",
	"./internal/tun/", "./internal/pagedata/"}

// staticcheckAndroid runs staticcheck on them.
func staticcheckAndroid(goBin, root string) error {
	bin, cleanup, err := buildStaticcheck(goBin, root)
	if err != nil {
		return err
	}
	defer cleanup()
	return runStaticcheck(exec.Command(bin, androidPackages...), root,
		"GOOS=android", "GOARCH=arm64")
}

// staticcheckTagged runs staticcheck with GOOS set for macOS and with the
// tags tools/build gives tuntap there: the code of the window that is
// compiled only with them is looked at too.
func staticcheckTagged(goBin, root, osName, tags string) error {
	bin, cleanup, err := buildStaticcheck(goBin, root)
	if err != nil {
		return err
	}
	defer cleanup()
	fmt.Println("tuntap check: staticcheck -tags " + tags + " ./... with GOOS=" + osName)
	if err := runStaticcheck(exec.Command(bin, "-tags", tags, "./..."), root,
		"GOOS="+osName, "GOARCH="+gobuild.CrossArch); err != nil {
		return fmt.Errorf("with GOOS=%s and the tags %s: %w", osName, tags, err)
	}
	return nil
}

func runStaticcheck(cmd *exec.Cmd, root string, env ...string) error {
	cmd.Dir = root
	cmd.Env = gobuild.Env(env...)
	output, err := complaints(cmd)
	if strings.Contains(output, "matched no packages") {
		err = errors.Join(err, errors.New("staticcheck did not analyze any packages"))
	}
	return err
}

// buildStaticcheck builds staticcheck into a new temporary folder. It
// returns the path of the program and a function that removes the folder.
func buildStaticcheck(goBin, root string) (bin string, cleanup func(),
	err error) {
	dir, err := os.MkdirTemp("", "tuntap-check-")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	bin = filepath.Join(dir, "staticcheck")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	staticcheckPath := "honnef.co/go/tools/cmd/staticcheck"
	if err := gobuild.Run(goBin, root,
		[]string{"build", "-o", bin, staticcheckPath}); err != nil {
		cleanup()
		return "", nil, fmt.Errorf("building staticcheck: %w", err)
	}
	return bin, cleanup, nil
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
