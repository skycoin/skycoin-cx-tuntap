// Command package makes the files of a release from what tools/build built:
//
//	go run ./tools/package [-os windows] [-arch amd64] [-tag v0.1.0]
//	go run ./tools/package -zip [-os windows] [-arch amd64]
//
// It takes the folder out/<os>_<arch>/ and puts into out/release/
//
//   - a ZIP of the folder, for every system but Android;
//   - the installer of the system: a setup program for Windows (Inno Setup),
//     a package for macOS (pkgbuild and productbuild), a .deb and a .rpm for
//     Linux (dpkg-deb and rpmbuild), and the APK for Android.
//
// What an installer does is little: it puts the files where "tuntap install"
// wants them, and runs that; and "tuntap uninstall" before it takes them away.
// The texts are in packaging/.
//
// The programs need Go alone (docs/BUILD.md). The installers need the tools
// named above besides, each on its system: "-zip" makes the ZIP alone, which
// needs none. The machines of GitHub have them all (.github/workflows/release.yml).
//
// "-tag" is the tag of a release: the command stops when it is not "v" and the
// version of the programs, or that with "-rc" and a number, for a trial. "-as" gives the installers another version than that,
// for a test of an update.
package main

import (
	"archive/zip"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "tuntap package:", err)
		os.Exit(1)
	}
}

// job is one target, and where its files are.
type job struct {
	root    string // the repository
	osName  string // as Go names it
	arch    string
	version string // what the installers say
	from    string // what tools/build made
	out     string // the folder of the release
	testKey bool   // android: the APK has the key for tests
}

func run(args []string) error {
	flags := flag.NewFlagSet("package", flag.ContinueOnError)
	j := job{}
	flags.StringVar(&j.osName, "os", runtime.GOOS, "operating system: windows, darwin, linux or android")
	flags.StringVar(&j.arch, "arch", "", "architecture (default: the one of this machine; arm64 for android)")
	flags.StringVar(&j.version, "as", version.Version, "the version that the installers say, for a test of an update")
	flags.StringVar(&j.out, "out", "", "the folder of the files (default: out/release)")
	flags.BoolVar(&j.testKey, "test-key", false, "android: the APK is signed with the key for tests, and its name says so")
	tag := flags.String("tag", "", "the tag of the release, which must be of this version")
	zipAlone := flags.Bool("zip", false, "make the ZIP alone")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if err := checkTag(*tag, version.Version); err != nil {
		return err
	}
	if j.arch == "" {
		j.arch = runtime.GOARCH
		if j.osName == "android" {
			j.arch = "arm64"
		}
	}
	var err error
	if j.root, err = gobuild.RepoRoot(); err != nil {
		return err
	}
	j.from = filepath.Join(j.root, "out", j.osName+"_"+j.arch)
	if j.out == "" {
		j.out = filepath.Join(j.root, "out", "release")
	}
	if j.out, err = filepath.Abs(j.out); err != nil {
		return err
	}
	if err := os.MkdirAll(j.out, 0o755); err != nil {
		return err
	}
	if j.osName == "android" {
		return j.android()
	}
	files, err := j.files()
	if err != nil {
		return err
	}
	// The installers take the files from a folder with nothing else in it.
	work, err := os.MkdirTemp("", "tuntap-package-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	stage := filepath.Join(work, "files")
	if err := copyFiles(j.from, stage, files); err != nil {
		return err
	}
	if err := j.zip(stage, files); err != nil {
		return err
	}
	if *zipAlone {
		return nil
	}
	switch j.osName {
	case "windows":
		return j.windows(stage)
	case "darwin":
		return j.macOS(stage, work)
	case "linux":
		return errors.Join(j.deb(stage, work, files), j.rpm(stage, work))
	}
	return fmt.Errorf("there is no installer for %s", j.osName)
}

// trial is what the tag of a trial has after the version.
var trial = regexp.MustCompile(`^-rc[1-9][0-9]*$`)

// checkTag says whether the tag is the one of the version, or of a trial of it. No
// tag is right too: it is no release then.
func checkTag(tag, version string) error {
	rest, ours := strings.CutPrefix(tag, "v"+version)
	if tag != "" && (!ours || rest != "" && !trial.MatchString(rest)) {
		return fmt.Errorf("the tag is %s, and the programs say %s: a release of them has the tag v%s "+
			"(internal/version)", tag, version, version)
	}
	return nil
}

// name is how a file of the release is named, without its ending. macOS has the
// name there that people know.
func (j job) name() string {
	osName := j.osName
	if osName == "darwin" {
		osName = "macos"
	}
	return "tuntap-" + j.version + "-" + osName + "-" + j.arch
}

// made says that a file of the release is there.
func (j job) made(file string) error {
	info, err := os.Stat(file)
	if err != nil {
		return fmt.Errorf("the tool said nothing, but made no file: %w", err)
	}
	fmt.Printf("made %s (%d bytes)\n", filepath.Base(file), info.Size())
	return nil
}

// file is a file of tuntap: its name below the folder of the programs, and its
// rights on macOS and on Linux.
type file struct {
	name string
	mode fs.FileMode
}

// files are the files in the folder of the build. It must have every file of the
// target and no other: a release has nothing in it that somebody left there.
func (j job) files() ([]file, error) {
	programs := map[string][]string{
		"windows": {"tuntap.exe", "cx.exe", "wintun.dll", "LICENSE-wintun.txt"},
		"darwin":  {"tuntap", "cx"},
		"linux":   {"tuntap", "tuntap-window", "cx"},
	}[j.osName]
	examples := map[string]string{"windows": "cx/examples/"}[j.osName]
	if examples == "" {
		examples = "cx-files/examples/"
	}
	want := append(slices.Clone(programs), "LICENSE.txt", "LICENSE-cx.txt", "LICENSES-OTHERS.txt")
	hasCX := j.osName != "windows" || j.arch != "386" // CX is not built for that one
	if !hasCX {
		want = []string{"tuntap.exe", "wintun.dll", "LICENSE-wintun.txt", "LICENSE.txt", "LICENSES-OTHERS.txt"}
	}
	var have []file
	number := 0
	err := filepath.WalkDir(j.from, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(j.from, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		mode := fs.FileMode(0o644)
		switch {
		case strings.HasPrefix(rel, examples) && strings.HasSuffix(rel, ".cx") && hasCX:
			number++
		case !slices.Contains(want, rel) || !d.Type().IsRegular():
			return fmt.Errorf("%s is no part of tuntap: delete the folder, and build again", path)
		case j.osName != "windows" && slices.Contains(programs, rel):
			mode = 0o755
		}
		have = append(have, file{rel, mode})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("the folder of the build (go run ./tools/build -os %s -arch %s): %w", j.osName, j.arch, err)
	}
	for _, name := range want {
		if !slices.ContainsFunc(have, func(f file) bool { return f.name == name }) {
			return nil, fmt.Errorf("%s has no %s: build again", j.from, name)
		}
	}
	if number == 0 && hasCX {
		return nil, fmt.Errorf("%s has no example program of CX: build again", j.from)
	}
	return have, nil
}

// noTime is the time of every file in a ZIP, the first that a ZIP can say: two of
// the same files are the same then, whenever they were made.
var noTime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)

// zip makes the archive, with everything in one folder.
func (j job) zip(stage string, files []file) (err error) {
	to := filepath.Join(j.out, j.name()+".zip")
	f, err := os.Create(to)
	if err != nil {
		return err
	}
	w := zip.NewWriter(f)
	for _, file := range files {
		header := &zip.FileHeader{Name: j.name() + "/" + file.name, Method: zip.Deflate, Modified: noTime}
		header.SetMode(file.mode)
		entry, err := w.CreateHeader(header)
		if err != nil {
			return errors.Join(err, f.Close())
		}
		data, err := os.ReadFile(filepath.Join(stage, file.name))
		if err != nil {
			return errors.Join(err, f.Close())
		}
		if _, err := entry.Write(data); err != nil {
			return errors.Join(err, f.Close())
		}
	}
	if err := errors.Join(w.Close(), f.Close()); err != nil {
		return err
	}
	return j.made(to)
}

// android gives the APK of the build its name.
func (j job) android() error {
	name := j.name()
	if j.testKey {
		name += "-test-key"
	}
	to := filepath.Join(j.out, name+".apk")
	if err := copyFile(filepath.Join(j.from, "tuntap.apk"), to, 0o644); err != nil {
		return err
	}
	return j.made(to)
}

// windows makes the setup program (packaging/windows/tuntap.iss).
func (j job) windows(stage string) error {
	iscc, err := exec.LookPath("iscc")
	if err != nil {
		// Its installer does not put it in the PATH.
		iscc = filepath.Join(os.Getenv("ProgramFiles(x86)"), "Inno Setup 6", "ISCC.exe")
		if _, err := os.Stat(iscc); err != nil {
			return fmt.Errorf("the setup program needs Inno Setup 6.6 or newer: %w", err)
		}
	}
	name := j.name() + "-setup"
	if err := tool(iscc, "/Qp", "/DVersion="+j.version, "/DArch="+j.arch, "/DFrom="+stage, "/DOut="+j.out, "/DName="+name,
		filepath.Join(j.root, "packaging", "windows", "tuntap.iss")); err != nil {
		return err
	}
	return j.made(filepath.Join(j.out, name+".exe"))
}

// macProgramFolder and linuxProgramFolder are where the programs go: the one
// place where "tuntap install" takes them (svc.ProgramFolder of the system).
const (
	macProgramFolder   = "/Library/PrivilegedHelperTools/tuntap"
	linuxProgramFolder = "/opt/tuntap"
)

// macOS makes the package: the files with the script that runs after them
// (pkgbuild), in one that says for which Macs it is (productbuild).
func (j job) macOS(stage, work string) error {
	texts := filepath.Join(j.root, "packaging", "macos")
	scripts := filepath.Join(work, "scripts")
	if err := copyFile(filepath.Join(texts, "postinstall"), filepath.Join(scripts, "postinstall"), 0o755); err != nil {
		return err
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "arm64"}[j.arch]
	distribution := filepath.Join(work, "distribution.xml")
	if err := fill(filepath.Join(texts, "distribution.xml"), distribution, map[string]string{
		"VERSION": j.version, "ARCH": arch}); err != nil {
		return err
	}
	part := filepath.Join(work, "tuntap.pkg")
	if err := tool("pkgbuild", "--quiet", "--root", stage, "--identifier", "com.skycoin.tuntap", "--version", j.version,
		"--install-location", macProgramFolder, "--ownership", "recommended", "--scripts", scripts, part); err != nil {
		return err
	}
	to := filepath.Join(j.out, j.name()+".pkg")
	if err := tool("productbuild", "--quiet", "--distribution", distribution, "--package-path", work,
		"--resources", filepath.Join(texts, "resources"), to); err != nil {
		return err
	}
	return j.made(to)
}

// deb makes the package of Debian and Ubuntu.
func (j job) deb(stage, work string, files []file) error {
	tree := filepath.Join(work, "deb")
	texts := filepath.Join(j.root, "packaging", "linux")
	if err := copyFiles(stage, filepath.Join(tree, linuxProgramFolder), files); err != nil {
		return err
	}
	if err := copyFile(filepath.Join(j.root, "LICENSE"), filepath.Join(tree, "usr/share/doc/tuntap/copyright"), 0o644); err != nil {
		return err
	}
	if err := fill(filepath.Join(texts, "control"), filepath.Join(tree, "DEBIAN/control"), map[string]string{
		"VERSION": j.version, "ARCH": j.arch}); err != nil {
		return err
	}
	scripts, err := linuxScripts(texts)
	if err != nil {
		return err
	}
	for name, text := range map[string]string{
		"postinst": "#!/bin/sh\nset -e\n[ \"$1\" = configure ] || exit 0\n" + scripts.installed,
		"prerm":    "#!/bin/sh\nset -e\n[ \"$1\" = remove ] || exit 0\n" + scripts.removed,
		// "apt purge" takes what a remove leaves: the state, and the .cx files.
		"postrm": "#!/bin/sh\nset -e\n[ \"$1\" = purge ] || exit 0\nrm -rf /var/lib/tuntap " + linuxProgramFolder + "\n",
	} {
		if err := writeFile(filepath.Join(tree, "DEBIAN", name), []byte(text), 0o755); err != nil {
			return err
		}
	}
	if err := openFolders(tree); err != nil {
		return err
	}
	to := filepath.Join(j.out, j.name()+".deb")
	if err := tool("dpkg-deb", "--root-owner-group", "-Zxz", "--build", tree, to); err != nil {
		return err
	}
	return j.made(to)
}

// rpm makes the package of Fedora.
func (j job) rpm(stage, work string) error {
	texts := filepath.Join(j.root, "packaging", "linux")
	scripts, err := linuxScripts(texts)
	if err != nil {
		return err
	}
	spec := filepath.Join(work, "tuntap.spec")
	if err := fill(filepath.Join(texts, "tuntap.spec"), spec, map[string]string{
		"VERSION": j.version, "FROM": stage, "INSTALLED": scripts.installed, "REMOVED": scripts.removed}); err != nil {
		return err
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[j.arch]
	top := filepath.Join(work, "rpm")
	// The format is the one that every rpm in use reads.
	if err := tool("rpmbuild", "-bb", "--quiet", "--target", arch+"-linux", "--define", "_topdir "+top,
		"--define", "_dbpath "+filepath.Join(top, "db"), "--define", "_rpmformat 4", spec); err != nil {
		return err
	}
	to := filepath.Join(j.out, j.name()+".rpm")
	if err := copyFile(filepath.Join(top, "RPMS", arch, "tuntap-"+j.version+"-1."+arch+".rpm"), to, 0o644); err != nil {
		return err
	}
	return j.made(to)
}

// scriptsOfLinux are what both packages of Linux do after their files are there,
// and before they go.
type scriptsOfLinux struct{ installed, removed string }

func linuxScripts(texts string) (scriptsOfLinux, error) {
	installed, err := os.ReadFile(filepath.Join(texts, "installed.sh"))
	if err != nil {
		return scriptsOfLinux{}, err
	}
	removed, err := os.ReadFile(filepath.Join(texts, "removed.sh"))
	return scriptsOfLinux{string(installed), string(removed)}, err
}

// fill writes the text of from into to, with a value for each @NAME@. One that is
// left, or that the text does not have, is an error.
func fill(from, to string, values map[string]string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	text := string(data)
	for name, value := range values {
		if !strings.Contains(text, "@"+name+"@") {
			return fmt.Errorf("%s has no @%s@", from, name)
		}
		text = strings.ReplaceAll(text, "@"+name+"@", value)
	}
	return writeFile(to, []byte(text), 0o644)
}

// copyFiles copies the files of tuntap from one folder into another, with their
// rights.
func copyFiles(from, to string, files []file) error {
	for _, file := range files {
		if err := copyFile(filepath.Join(from, file.name), filepath.Join(to, file.name), file.mode); err != nil {
			return err
		}
	}
	return openFolders(to)
}

func copyFile(from, to string, mode fs.FileMode) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return writeFile(to, data, mode)
}

// writeFile writes a file, and makes the folders above it. The file has the
// rights, whatever the umask is: a package has them from here.
func writeFile(to string, data []byte, mode fs.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(to, data, mode); err != nil {
		return err
	}
	return os.Chmod(to, mode)
}

// openFolders gives the folders of a tree the rights 0755, whatever the umask was.
func openFolders(tree string) error {
	return filepath.WalkDir(tree, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return err
		}
		return os.Chmod(path, 0o755)
	})
}

// tool runs a program of the system, and shows what it says.
func tool(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(name), err)
	}
	return nil
}
