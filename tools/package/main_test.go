package main

import (
	"archive/zip"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/svc"
	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// aBuild is a folder as tools/build leaves it, with the files named.
func aBuild(t *testing.T, names ...string) string {
	t.Helper()
	folder := t.TempDir()
	for _, name := range names {
		file := filepath.Join(folder, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return folder
}

var linuxBuild = []string{"tuntap", "tuntap-window", "cx", "LICENSE.txt", "LICENSE-cx.txt",
	"LICENSES-OTHERS.txt", "cx-files/examples/hello.cx"}

func TestAReleaseHasTheFilesOfTheTargetAndNoOther(t *testing.T) {
	j := job{osName: "linux", arch: "amd64", from: aBuild(t, linuxBuild...)}
	files, err := j.files()
	if err != nil || len(files) != len(linuxBuild) {
		t.Fatalf("the files are %v, %v; want %v", files, err, linuxBuild)
	}
	for _, f := range files {
		want := fs.FileMode(0o644)
		if slices.Contains(linuxBuild[:3], f.name) {
			want = 0o755
		}
		if f.mode != want {
			t.Errorf("%s has the rights %v; want %v", f.name, f.mode, want)
		}
	}
	for name, j := range map[string]job{
		"a program that is missing":   {osName: "linux", arch: "amd64", from: aBuild(t, linuxBuild[1:]...)},
		"no example":                  {osName: "linux", arch: "amd64", from: aBuild(t, linuxBuild[:6]...)},
		"a file of somebody":          {osName: "linux", arch: "amd64", from: aBuild(t, append([]string{"release.keystore"}, linuxBuild...)...)},
		"a file between the examples": {osName: "linux", arch: "amd64", from: aBuild(t, append([]string{"cx-files/examples/notes.txt"}, linuxBuild...)...)},
		"no build":                    {osName: "linux", arch: "amd64", from: filepath.Join(t.TempDir(), "none")},
	} {
		if files, err := j.files(); err == nil {
			t.Errorf("%s is no error: %v", name, files)
		}
	}
	// CX is not built for 32-bit Windows, and Windows has no rights in a file.
	j = job{osName: "windows", arch: "386", from: aBuild(t, "tuntap.exe", "wintun.dll", "LICENSE-wintun.txt", "LICENSE.txt",
		"LICENSES-OTHERS.txt")}
	if files, err := j.files(); err != nil || len(files) != 5 {
		t.Errorf("the files of windows/386 are %v, %v", files, err)
	}
}

func TestTheZIPHasOneFolderAndTheRightsOfThePrograms(t *testing.T) {
	j := job{osName: "darwin", arch: "arm64", version: "1.2.3", out: t.TempDir(),
		from: aBuild(t, "tuntap", "cx", "LICENSE.txt", "LICENSE-cx.txt", "LICENSES-OTHERS.txt", "cx-files/examples/hello.cx")}
	files, err := j.files()
	if err != nil {
		t.Fatal(err)
	}
	if err := j.zip(j.from, files); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(j.out, "tuntap-1.2.3-macos-arm64.zip")
	r, err := zip.OpenReader(name)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if len(r.File) != len(files) {
		t.Errorf("the ZIP has %d files; want %d", len(r.File), len(files))
	}
	for _, f := range r.File {
		base, in := strings.CutPrefix(f.Name, "tuntap-1.2.3-macos-arm64/")
		runs := base == "tuntap" || base == "cx"
		if !in || (f.Mode().Perm() == 0o755) != runs || !f.Modified.Equal(noTime) {
			t.Errorf("%s has the rights %v and the time %v", f.Name, f.Mode(), f.Modified)
		}
	}
	first, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := j.zip(j.from, files); err != nil {
		t.Fatal(err)
	}
	if second, err := os.ReadFile(name); err != nil || string(first) != string(second) {
		t.Errorf("a second ZIP of the same files is another one (%v)", err)
	}
}

func TestATagIsOfTheVersion(t *testing.T) {
	for tag, right := range map[string]bool{"": true, "v1.2.3": true, "1.2.3": false, "v1.2.4": false,
		"v1.2.3-rc1": true, "v1.2.3-rc12": true, "v1.2.3-rc": false, "v1.2.3-rc0": false, "v1.2.3-beta1": false, "v1.2.34": false,
		"v1.2.4-rc1": false} {
		if err := checkTag(tag, "1.2.3"); (err == nil) != right {
			t.Errorf("the tag %q gives %v", tag, err)
		}
	}
	if err := run([]string{"-tag", "v0.0.0-none"}); err == nil {
		t.Error("a tag of another version makes a release")
	}
}

func TestTheFoldersOfAPackageAreOpen(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no such rights")
	}
	tree := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tree, "a", "b"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := openFolders(tree); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "a/b"} {
		if info, err := os.Stat(filepath.Join(tree, name)); err != nil || info.Mode().Perm() != 0o755 {
			t.Errorf("%s has not the rights 0755: %v, %v", name, info, err)
		}
	}
}

func TestATextIsFilledWhole(t *testing.T) {
	from, to := filepath.Join(t.TempDir(), "from"), filepath.Join(t.TempDir(), "a", "to")
	if err := os.WriteFile(from, []byte("a @ONE@ and @ONE@"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := fill(from, to, map[string]string{"ONE": "1"}); err != nil {
		t.Fatal(err)
	}
	if text, err := os.ReadFile(to); err != nil || string(text) != "a 1 and 1" {
		t.Errorf("the text is %q, %v", text, err)
	}
	if fill(from, to, map[string]string{"ONE": "1", "TWO": "2"}) == nil {
		t.Error("a value that the text does not have is no error")
	}
}

// TestTheTextsOfTheInstallersNameWhatTheProgramDoes: the folder that "tuntap
// install" takes, the names of the service, and the lock of the window are
// written in packaging/ again.
func TestTheTextsOfTheInstallersNameWhatTheProgramDoes(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		text, err := os.ReadFile(filepath.Join("../..", name))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(text), "\r\n", "\n")
	}
	if want := map[string]string{"darwin": macProgramFolder, "linux": linuxProgramFolder, "windows": "tuntap"}[runtime.GOOS]; svc.ProgramFolder != want {
		t.Errorf("tuntap install takes the programs in %s; the installer puts them in %s", svc.ProgramFolder, want)
	}
	instance := regexp.MustCompile(`const instanceID = "(.+)"`).FindStringSubmatch(read("internal/desktop/app.go"))
	if instance == nil {
		t.Fatal("internal/desktop/app.go names no instance")
	}
	for file, wants := range map[string][]string{
		"packaging/windows/tuntap.iss":             {"DefaultDirName={autopf}\\tuntap\n", "AppMutex=wails-app-" + instance[1] + "-sim\n"},
		"packaging/macos/postinstall":              {"exec " + macProgramFolder + "/tuntap install\n"},
		"packaging/macos/resources/conclusion.txt": {"sudo rm -r " + macProgramFolder + "\n"},
		"packaging/linux/installed.sh":             {"\t" + linuxProgramFolder + "/tuntap install\n"},
		"packaging/linux/removed.sh":               {"\t" + linuxProgramFolder + "/tuntap uninstall\n"},
		"packaging/linux/tuntap.spec":              {"\n" + linuxProgramFolder + "\n"},
	} {
		text := read(file)
		for _, want := range wants {
			if !strings.Contains(text, want) {
				t.Errorf("%s does not say %q", file, want)
			}
		}
	}
	// The name that a person sees is one on every system.
	name := regexp.MustCompile(`const windowTitle = "(.+)"`).FindStringSubmatch(read("internal/desktop/app.go"))
	if name == nil {
		t.Fatal("internal/desktop/app.go names no window")
	}
	for file, want := range map[string]string{
		"packaging/windows/tuntap.iss":       "\nAppName=" + name[1] + "\n",
		"packaging/macos/distribution.xml":   "<title>" + name[1] + " @VERSION@</title>",
		"packaging/linux/control":            "\nDescription: " + name[1] + ", ",
		"packaging/linux/tuntap.spec":        "\nSummary: " + name[1] + ", ",
		"internal/svc/launcher_linux.go":     "\nName=" + name[1] + "\n",
		"internal/svc/desktop_linux.go":      "\nName=" + name[1] + "\n",
		"internal/svc/svc_windows.go":        "\"" + name[1] + "\", // in the list of the services",
		"internal/desktop/assets/index.html": "<title>" + name[1] + "</title>",
		"android/page/index.html":            "<title>" + name[1] + "</title>",
		"android/res/values/strings.xml":     `<string name="app">` + name[1] + "</string>",
		"internal/desktop/assets/app.js":     `<span class="titlebar-name">` + name[1] + "</span>",
	} {
		if !strings.Contains(read(file), want) {
			t.Errorf("%s does not say %q", file, want)
		}
	}
	// The setup knows a version before by its number, and so does its test.
	id := regexp.MustCompile(`AppId=\{(\{[0-9A-F-]+\})`).FindStringSubmatch(read("packaging/windows/tuntap.iss"))
	if id == nil || !strings.Contains(read("packaging/try/windows.ps1"), id[1]+"_is1") {
		t.Errorf("packaging/try/windows.ps1 looks for another program than %v", id)
	}
	if version.Version == "" {
		t.Error("there is no version")
	}
}
