// Command build builds tuntap, the one program, under the build rules of
// the playbook (section 4):
//
//	go run ./tools/build [-os windows] [-arch amd64]
//	go run ./tools/build -os android -sdk <folder> -jdk <folder>
//	go run ./tools/build -resources
//
// The second makes the APK of Android (android.go), or signs one. Without flags it builds for the machine it runs on. The build
//
//   - stops with a clear error if the installed Go is not the version
//     that go.mod fixes (rule B1);
//   - sets the environment of rule B3 for everything it starts;
//   - checks every file in third_party/ against MANIFEST.txt (rule B5);
//   - checks that the resource files of tuntap are the ones this tool
//     makes from its manifest (resources.go);
//   - builds tuntap into out/<os>_<arch>/ with -trimpath. Where the
//     window runs it is a production build, in which the web engine has
//     neither its developer tools nor its context menu: for 64-bit
//     Windows a program of windows, with no console, and for macOS a
//     program of the console with the tag purego, through which Wails
//     makes its window there without cgo (rule B3). For every other
//     target it is a program of the console that has every command and no
//     window in it. For 64-bit Linux the window is a program of its own,
//     tuntap-window, built next to it with the same tags as for macOS;
//   - copies wintun.dll and its licence next to them for Windows;
//   - copies the cx program and its licence next to them for a target
//     that CX is built for (playbook, M4): cx.exe on Windows, and cx on
//     macOS and on Linux with the rights of a program; and the example
//     programs of examples/cx into the folder that the .cx files come from
//     there, cx/examples on Windows and cx-files/examples elsewhere.
//
// "-resources" makes the resource files of tuntap (resources.go) and stops.
// It downloads nothing.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
)

// target is one operating system and architecture that we build for.
// wintun is the folder of the Wintun DLL for it: empty when the target
// is not Windows. cx is the folder of the cx program: empty for a target
// that CX is not built for. window says that the window runs there: in
// tuntap, which is a production build then, on 64-bit Windows, where it is
// a program of windows without a console, and on macOS with the tag purego;
// and in tuntap-window on Linux (windowArgs).
type target struct {
	osName string
	arch   string
	wintun string
	cx     string
	window bool
}

// targets are the targets of the playbook: Windows first, then macOS
// and Linux. "386" is what Go calls x86. Android is
// built another way (android.go).
// CX publishes no cx for windows/386. The folders amd64 and arm64 of
// third_party/cx hold the programs of Windows and of macOS, which have
// different names; the program of Linux has the name of that of macOS, and
// so folders of its own.
// The last field says where the window runs.
var targets = []target{
	{"windows", "amd64", "amd64", "amd64", true},
	{"windows", "arm64", "arm64", "arm64", true},
	{"windows", "386", "x86", "", false},
	{"darwin", "amd64", "", "amd64", true},
	{"darwin", "arm64", "", "arm64", true},
	{"linux", "amd64", "", "linux-amd64", true},
	{"linux", "arm64", "", "linux-arm64", true},
}

// The versions of the files from others in third_party/. A new version
// changes these and MANIFEST.txt together.
const (
	wintunVersion = "0.14.1"
	cxVersion     = "v0.9.0-alpha2"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tuntap build:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	// Making the resources is no build: nothing of a build is checked.
	if len(args) > 0 && args[0] == "-resources" {
		if len(args) > 1 {
			return fmt.Errorf("unexpected argument %q: -resources takes no argument", args[1])
		}
		root, err := gobuild.RepoRoot()
		if err != nil {
			return err
		}
		return resources(root)
	}
	t, sdk, err := parseArgs(args)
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
	out := filepath.Join(root, "out", t.osName+"_"+t.arch)
	if sdk.sign != "" {
		return sdk.signOnly(root, out)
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
	check := checkManifest
	if t.osName == "android" {
		check = sdk.checkFiles
	}
	if err := check(root, entries); err != nil {
		return fmt.Errorf("%s does not match the files in %s/:\n%w", manifestPath, thirdPartyDir, err)
	}
	fmt.Printf("%s: the files match\n", manifestPath)
	if t.window && t.osName == "windows" {
		// The resources (the manifest, the icon) are of the program of
		// windows.
		if err := checkResources(root); err != nil {
			return err
		}
		fmt.Println("the resource files of tuntap are as tools/build makes them")
	}

	fmt.Println("building", t.osName+"/"+t.arch)
	if t.osName == "android" {
		return buildAPK(goBin, root, out, sdk, entries)
	}
	if err := build(goBin, root, t, out); err != nil {
		return err
	}
	if err := copyLicences(root, out); err != nil {
		return err
	}
	if t.osName == "windows" {
		if err := copyWintun(root, entries, t.wintun, out); err != nil {
			return err
		}
	}
	if t.cx != "" {
		if err := copyCX(root, entries, t.cx, t.osName, out); err != nil {
			return err
		}
		if err := copyExamples(root, examplesOutFor(t.osName), out); err != nil {
			return err
		}
	}
	fmt.Println("done:", relPath(root, out))
	return nil
}

// parseTarget reads the flags and returns the target they name.
func parseTarget(args []string) (target, error) {
	t, _, err := parseArgs(args)
	return t, err
}

// parseArgs reads the flags: the target, and what the build of Android
// needs besides (android.go).
func parseArgs(args []string) (target, androidSDK, error) {
	flags := flag.NewFlagSet("build", flag.ContinueOnError)
	osName := flags.String("os", runtime.GOOS, "operating system: windows, darwin, linux or android")
	arch := flags.String("arch", "", "architecture: amd64 or arm64; 386 for windows only; "+
		"arm64 for android only (default: the one of this machine)")
	sdk := androidFlags(flags)
	if err := flags.Parse(args); err != nil {
		return target{}, *sdk, err
	}
	if flags.NArg() > 0 {
		return target{}, *sdk, fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if err := sdk.valid(*osName); err != nil {
		return target{}, *sdk, err
	}
	if *osName == "android" && (*arch == "" || *arch == "arm64") {
		return target{osName: "android", arch: "arm64"}, *sdk, nil
	}
	if *arch == "" {
		*arch = runtime.GOARCH
	}
	for _, t := range targets {
		if t.osName == *osName && t.arch == *arch {
			return t, *sdk, nil
		}
	}
	return target{}, *sdk, fmt.Errorf("%s/%s is not a target of this project. The targets are in tools/build/main.go", *osName, *arch)
}

// build compiles tuntap into out, with the environment of rule B3 and
// -trimpath, so that no path of the build machine is in it.
func build(goBin, root string, t target, out string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	env := []string{"GOOS=" + t.osName, "GOARCH=" + t.arch}
	if err := gobuild.Run(goBin, root, buildArgs(t, out), env...); err != nil {
		return err
	}
	if t.osName != "linux" {
		return nil
	}
	return gobuild.Run(goBin, root, windowArgs(out), env...)
}

// buildArgs is what go build is given for the target. out is the file of
// the program.
//
// Where tuntap has the window in it, it is a production build, in which the
// web engine has neither its developer tools nor its context menu
// (internal/desktop). On macOS the tag purego goes with production:
// through it Wails makes its window there without cgo (rule B3). On 64-bit
// Windows tuntap is a program of windows besides: it has no console, so
// that a double-click opens no black window, and the resource files in the
// folder of the program are linked into it by their names. Anywhere else
// it is a program of the console without a window in it, which must keep
// its console.
func buildArgs(t target, out string) []string {
	args := []string{"build", "-trimpath"}
	if t.window && t.osName != "linux" {
		tags := "production"
		if t.osName == "darwin" {
			tags += ",purego"
		}
		args = append(args, "-tags", tags)
	}
	if t.window && t.osName == "windows" {
		args = append(args, "-ldflags", "-H=windowsgui")
	}
	return append(args, "-o", out, "./cmd/tuntap")
}

// windowArgs is what go build is given for the window on Linux, which is a program
// of its own there (cmd/tuntap-window says why): with the tags that tuntap has on
// macOS.
func windowArgs(out string) []string {
	return []string{"build", "-trimpath", "-tags", "production,purego", "-o", out, "./cmd/tuntap-window"}
}

// licencesOfOthers is the file with the licences of all code of others that is in
// the programs and in cx. It is written by hand, and a test looks for each of them.
const licencesOfOthers = "LICENSES-OTHERS.txt"

// copyLicences puts the licence of tuntap and the ones of others next to the
// programs: whoever gets them gets the texts with them.
func copyLicences(root, out string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for from, to := range map[string]string{"LICENSE": "LICENSE.txt", licencesOfOthers: licencesOfOthers} {
		text, err := os.ReadFile(filepath.Join(root, from))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, to), text, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// copyWintun puts the Wintun DLL for arch and its licence next to the
// programs and checks the copies against MANIFEST.txt.
func copyWintun(root string, entries []manifestEntry, arch, out string) error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	base := thirdPartyDir + "/wintun/" + wintunVersion + "/"
	for _, f := range []copy{{base + arch + "/wintun.dll", "wintun.dll", 0o644},
		{base + "LICENSE.txt", "LICENSE-wintun.txt", 0o644}} {
		if err := copyManifestFile(root, out, f.from, f.name, f.mode, entries); err != nil {
			return err
		}
	}
	return nil
}

// copy is a file of third_party/, the name it gets next to the programs,
// and the rights it gets there.
type copy struct {
	from string // as in MANIFEST.txt
	name string
	mode fs.FileMode
}

// cxName is how the cx program is named on a system: cx.exe on Windows,
// and cx elsewhere, its official name.
func cxName(osName string) string {
	if osName == "windows" {
		return "cx.exe"
	}
	return "cx"
}

// copyCX puts the cx program for arch and its licence next to the
// programs, as copyWintun does. On macOS and on Linux the program keeps the
// rights of a program (0755), as the file in third_party/ has them. A target that
// CX is not built for gets none: the CX manager says then that cx is not
// there.
func copyCX(root string, entries []manifestEntry, arch, osName, out string) error {
	if arch == "" {
		fmt.Printf("%s: CX is not built for this target, so the CX manager does not run on it\n",
			cxName(osName))
		return nil
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	base := thirdPartyDir + "/cx/" + cxVersion + "/"
	// The licence gets a name of its own: LICENSE.txt next to the
	// programs is the one of tuntap.
	mode := fs.FileMode(0o644)
	if osName != "windows" {
		mode = 0o755
	}
	for _, f := range []copy{{base + arch + "/" + cxName(osName), cxName(osName), mode},
		{base + "LICENSE.txt", "LICENSE-cx.txt", 0o644}} {
		if err := copyManifestFile(root, out, f.from, f.name, f.mode, entries); err != nil {
			return err
		}
	}
	return nil
}

const (
	// examplesDir is the folder of the example programs of CX, which are
	// ours.
	examplesDir = "examples/cx"
	// examplesWindows and examplesUnix are where the examples go under
	// the folder of the build: into the folder that the .cx files of an
	// instance come from (svc.CXFiles). On Windows that is "cx", and on
	// macOS and Linux "cx-files", where the program itself is named cx. So "tuntap
	// cx run examples/hello.cx" finds one after the folder of the build
	// was copied to its place.
	examplesWindows = "cx/examples"
	examplesUnix    = "cx-files/examples"
)

// examplesOutFor is where the example programs go under the folder of the
// build on a system.
func examplesOutFor(osName string) string {
	if osName == "windows" {
		return examplesWindows
	}
	return examplesUnix
}

// copyExamples puts the example programs of CX under the folder of the
// build, into where. Only the .cx files go, and what was there from a
// build before goes first: an example that was taken out of the
// repository does not stay in the folder.
func copyExamples(root, where, out string) error {
	dst := filepath.Join(out, filepath.FromSlash(where))
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	names, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(examplesDir), "*.cx"))
	if err != nil {
		return err
	}
	if len(names) == 0 {
		return fmt.Errorf("%s has no .cx file", examplesDir)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	for _, name := range names {
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dst, filepath.Base(name)), data, 0o644); err != nil {
			return err
		}
	}
	fmt.Printf("%s: %d example programs of CX\n", where, len(names))
	return nil
}

// copyManifestFile copies the file rel of third_party/ into out under
// the name, with the rights, and checks the copy against its SHA-256 in
// MANIFEST.txt.
func copyManifestFile(root, out, rel, name string, mode fs.FileMode, entries []manifestEntry) error {
	return copyChecked(filepath.Join(root, filepath.FromSlash(rel)), filepath.Join(out, name), rel, mode, entries)
}

// copyChecked copies the file src to dst with the rights, and checks the copy
// against the SHA-256 that MANIFEST.txt has for the file rel. src may lie outside
// the repository.
func copyChecked(src, dst, rel string, mode fs.FileMode, entries []manifestEntry) error {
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
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, mode); err != nil {
		return err
	}
	sum, err := sha256File(dst)
	if err != nil {
		return err
	}
	if sum != want {
		return fmt.Errorf("%s: its SHA-256 is %s, MANIFEST.txt says %s for %s", src, sum, want, rel)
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
