// Command build builds the three tuntap programs under the build rules
// of the playbook (section 4):
//
//	go run ./tools/build [-os windows] [-arch amd64]
//
// Without flags it builds for the machine it runs on. The build
//
//   - stops with a clear error if the installed Go is not the version
//     that go.mod fixes (rule B1);
//   - sets the environment of rule B3 for everything it starts;
//   - checks every file in third_party/ against MANIFEST.txt (rule B5);
//   - builds tuntap-server, tuntap-cli and tuntap-gui into
//     out/<os>_<arch>/ with -trimpath;
//   - copies wintun.dll and its licence next to them for Windows.
//
// It downloads nothing.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/skycoin/tuntap/tools/internal/gobuild"
)

// target is one operating system and architecture that we build for.
// wintun is the folder of the Wintun DLL for it. It is empty when the
// target is not Windows.
type target struct {
	osName string
	arch   string
	wintun string
}

// targets are the targets of the playbook: Windows first, then macOS
// and Linux. "386" is what Go calls x86. Android is built another way.
var targets = []target{
	{"windows", "amd64", "amd64"},
	{"windows", "arm64", "arm64"},
	{"windows", "386", "x86"},
	{"darwin", "amd64", ""},
	{"darwin", "arm64", ""},
	{"linux", "amd64", ""},
	{"linux", "arm64", ""},
}

// programs are the three programs of the playbook, in cmd/.
var programs = []string{"tuntap-server", "tuntap-cli", "tuntap-gui"}

// wintunVersion is the version of the Wintun DLL in third_party/. A new
// version changes this and MANIFEST.txt together.
const wintunVersion = "0.14.1"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tuntap build:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	t, err := parseTarget(args)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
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

	entries, err := readManifest(root)
	if err != nil {
		return err
	}
	if err := checkManifest(root, entries); err != nil {
		return fmt.Errorf("%s does not match the files in %s/:\n%w", manifestPath, thirdPartyDir, err)
	}
	fmt.Printf("%s: %d files match\n", manifestPath, len(entries))

	out := filepath.Join(root, "out", t.osName+"_"+t.arch)
	fmt.Println("building", t.osName+"/"+t.arch)
	if err := build(goBin, root, t, out); err != nil {
		return err
	}
	if t.osName == "windows" {
		if err := copyWintun(root, entries, t.wintun, out); err != nil {
			return err
		}
	}
	fmt.Println("done:", relPath(root, out))
	return nil
}

// parseTarget reads the flags and returns the target they name.
func parseTarget(args []string) (target, error) {
	flags := flag.NewFlagSet("build", flag.ContinueOnError)
	osName := flags.String("os", runtime.GOOS, "operating system: windows, darwin or linux")
	arch := flags.String("arch", runtime.GOARCH, "architecture: amd64 or arm64; 386 for windows only")
	if err := flags.Parse(args); err != nil {
		return target{}, err
	}
	if flags.NArg() > 0 {
		return target{}, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	for _, t := range targets {
		if t.osName == *osName && t.arch == *arch {
			return t, nil
		}
	}
	return target{}, fmt.Errorf("%s/%s is not a target of this project. The targets are in tools/build/main.go", *osName, *arch)
}

// build compiles the three programs into out, with the environment of
// rule B3 and -trimpath, so that no path of the build machine is in them.
func build(goBin, root string, t target, out string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	// An output path that ends with a separator is a directory for
	// go build: it names each program after its package.
	args := []string{"build", "-trimpath", "-o", out + string(filepath.Separator)}
	for _, program := range programs {
		args = append(args, "./cmd/"+program)
	}
	return gobuild.Run(goBin, root, args, "GOOS="+t.osName, "GOARCH="+t.arch)
}

// copyWintun puts the Wintun DLL for arch and its licence next to the
// programs and checks the copies against MANIFEST.txt.
func copyWintun(root string, entries []manifestEntry, arch, out string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	base := thirdPartyDir + "/wintun/" + wintunVersion + "/"
	for _, rel := range []string{base + arch + "/wintun.dll", base + "LICENSE.txt"} {
		if err := copyManifestFile(root, out, rel, entries); err != nil {
			return err
		}
	}
	return nil
}

func copyManifestFile(root, out, rel string, entries []manifestEntry) error {
	var want string
	for _, entry := range entries {
		if entry.Path == rel {
			want = entry.SHA256
			break
		}
	}
	if want == "" {
		return fmt.Errorf("%s is not in MANIFEST.txt", rel)
	}
	src := filepath.Join(root, filepath.FromSlash(rel))
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	dst := filepath.Join(out, filepath.Base(src))
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return err
	}
	sum, err := sha256File(dst)
	if err != nil {
		return err
	}
	if sum != want {
		return fmt.Errorf("%s: its SHA-256 is %s, MANIFEST.txt says %s", relPath(root, dst), sum, want)
	}
	return nil
}

// relPath returns name as a path from root, when it is inside root.
func relPath(root, name string) string {
	rel, err := filepath.Rel(root, name)
	if err != nil {
		return name
	}
	return rel
}
