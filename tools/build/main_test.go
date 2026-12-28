package main

import (
	"bytes"
	"debug/pe"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		args      []string
		want      target
		wantError string
	}{
		{
			args: []string{"-os", "windows", "-arch", "amd64"},
			want: target{"windows", "amd64", "amd64", "amd64", true},
		},
		{
			args: []string{"-os", "windows", "-arch", "386"},
			want: target{"windows", "386", "x86", "", false}, // CX and the GUI have no build for 386
		},
		{
			args: []string{"-os", "darwin", "-arch", "arm64"},
			want: target{"darwin", "arm64", "", "arm64", true},
		},
		{
			args:      []string{"-os", "windows", "-arch", "riscv64"},
			wantError: "windows/riscv64 is not a target",
		},
		{
			// Android has one architecture, whatever this machine has.
			args: []string{"-os", "android"},
			want: target{osName: "android", arch: "arm64"},
		},
		{
			args:      []string{"-os", "android", "-arch", "amd64"},
			wantError: "android/amd64 is not a target",
		},
		{
			args:      []string{"extra"},
			wantError: `unexpected argument "extra"`,
		},
		{
			args:      []string{"-os", "linux", "-arch", "386"},
			wantError: "is not a target", // 386 only exists for Windows
		},
	}
	for _, tt := range tests {
		got, err := parseTarget(tt.args)
		if tt.wantError != "" {
			if err == nil || !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("parseTarget(%q) gave %v, want an error that contains %q", tt.args, err, tt.wantError)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseTarget(%q): %v", tt.args, err)
			continue
		}
		if got != tt.want {
			t.Errorf("parseTarget(%q) gave %+v, want %+v", tt.args, got, tt.want)
		}
	}
}

func TestParseTargetDefaultsToThisMachine(t *testing.T) {
	got, err := parseTarget(nil)
	if err != nil {
		if strings.Contains(err.Error(), "is not a target") {
			t.Skipf("%s/%s is not a target", runtime.GOOS, runtime.GOARCH)
		}
		t.Fatal(err)
	}
	if got.osName != runtime.GOOS || got.arch != runtime.GOARCH {
		t.Errorf("parseTarget() gave %s/%s, want the machine it runs on (%s/%s)", got.osName, got.arch, runtime.GOOS, runtime.GOARCH)
	}
}

func TestParseTargetNamesEveryTargetOnce(t *testing.T) {
	seen := map[target]bool{}
	for _, tg := range targets {
		got, err := parseTarget([]string{"-os", tg.osName, "-arch", tg.arch})
		if err != nil {
			t.Errorf("the target %s/%s is in the list but parseTarget refuses it: %v", tg.osName, tg.arch, err)
			continue
		}
		if got != tg {
			t.Errorf("parseTarget gave %+v for %s/%s, want %+v", got, tg.osName, tg.arch, tg)
		}
		if seen[tg] {
			t.Errorf("the target %s/%s is in the list twice", tg.osName, tg.arch)
		}
		seen[tg] = true
	}
	for _, tg := range targets {
		if tg.osName == "windows" && tg.wintun == "" {
			t.Errorf("the Windows target %s/%s has no Wintun folder", tg.osName, tg.arch)
		}
		if tg.osName != "windows" && tg.wintun != "" {
			t.Errorf("the target %s/%s is not Windows but names the Wintun folder %q", tg.osName, tg.arch, tg.wintun)
		}
		if want := tg.arch != "386"; (tg.cx != "") != want {
			t.Errorf("the target %s/%s names the CX folder %q; CX is there for every system of 64 bits, and for no other",
				tg.osName, tg.arch, tg.cx)
		}
		if tg.window != (tg.arch != "386") {
			t.Errorf("the target %s/%s has window = %v; the window runs on every system of 64 bits",
				tg.osName, tg.arch, tg.window)
		}
	}
}

// TestEveryCXFolderIsThere: a target that names a CX folder has its cx
// program in third_party/, as the system names it, and the licence is
// there. The build copies
// what MANIFEST.txt lists, so this needs the real third_party/ and not
// the one of makeRepo.
func TestEveryCXFolderIsThere(t *testing.T) {
	root, err := gobuild.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	entries, err := readManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	base := thirdPartyDir + "/cx/" + cxVersion + "/"
	if !listed(entries, base+"LICENSE.txt") {
		t.Errorf("%sLICENSE.txt is not in MANIFEST.txt", base)
	}
	for _, tg := range append(slices.Clone(targets), target{osName: "android", arch: "arm64", cx: androidCX}) {
		if tg.cx == "" {
			continue
		}
		rel := base + tg.cx + "/" + cxName(tg.osName)
		if !listed(entries, rel) {
			t.Errorf("the target %s/%s names the CX folder %q, and %s is not in MANIFEST.txt", tg.osName, tg.arch, tg.cx, rel)
		}
	}
}

func listed(entries []manifestEntry, rel string) bool {
	for _, entry := range entries {
		if entry.Path == rel {
			return true
		}
	}
	return false
}

func TestCopyWintun(t *testing.T) {
	base := thirdPartyDir + "/wintun/" + wintunVersion
	root := makeRepo(t, map[string]string{
		base + "/x86/wintun.dll": "a 386 driver",
		base + "/LICENSE.txt":    "the Wintun licence",
	})
	entries, err := readManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "out", "windows_386")

	if err := copyWintun(root, entries, "x86", out); err != nil {
		t.Fatalf("copyWintun: %v", err)
	}
	for name, want := range map[string]string{"wintun.dll": "a 386 driver", "LICENSE-wintun.txt": "the Wintun licence"} {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != want {
			t.Errorf("the copy of %s holds %q, want %q", name, data, want)
		}
	}

	// An architecture without a DLL in MANIFEST.txt is an error.
	if err := copyWintun(root, entries, "arm64", out); err == nil || !strings.Contains(err.Error(), "is not in MANIFEST.txt") {
		t.Errorf("copyWintun for arm64 gave %v, want an error that says that the DLL is not in MANIFEST.txt", err)
	}
}

// TestCopyLicences: the licence of tuntap and the ones of others come next to the
// programs, and a repository without one of the files is not built from.
func TestCopyLicences(t *testing.T) {
	root := t.TempDir()
	out := filepath.Join(root, "out", "linux_amd64")
	for _, name := range []string{"LICENSE", licencesOfOthers} {
		if err := copyLicences(root, out); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("without %s: %v; want that it is not there", name, err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte("the text of "+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyLicences(root, out); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"LICENSE.txt": "LICENSE", licencesOfOthers: licencesOfOthers} {
		if text, err := os.ReadFile(filepath.Join(out, name)); err != nil || string(text) != "the text of "+want {
			t.Errorf("next to the programs is %s: %q, %v", name, text, err)
		}
	}
}

// TestCopyCX: the cx program comes next to the programs with its
// licence, under a name of its own since LICENSE.txt there is the one of
// tuntap. On Windows it is cx.exe; on macOS it is cx, with the rights of
// a program. A target that CX is not built for gets none, and that is no
// error.
func TestCopyCX(t *testing.T) {
	base := thirdPartyDir + "/cx/" + cxVersion
	root := makeRepo(t, map[string]string{
		base + "/amd64/cx.exe":  "the cx program",
		base + "/arm64/cx.exe":  "the cx program for arm64",
		base + "/amd64/cx":      "the cx program of macOS",
		base + "/arm64/cx":      "the cx program of macOS for arm64",
		base + "/LICENSE.txt":   "the CX licence",
		base + "/LICENSE-2.txt": "not copied",
	})
	entries, err := readManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "out", "windows_amd64")

	if err := copyCX(root, entries, "amd64", "windows", out); err != nil {
		t.Fatalf("copyCX: %v", err)
	}
	for name, want := range map[string]string{"cx.exe": "the cx program", "LICENSE-cx.txt": "the CX licence"} {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(data) != want {
			t.Errorf("the copy of %s holds %q, want %q", name, data, want)
		}
	}
	if _, err := os.Stat(filepath.Join(out, "LICENSE-2.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the build put a file in %s that it was not asked for", out)
	}

	// macOS: the program has its official name, and the rights of a
	// program, or the CX manager could not start it.
	mac := filepath.Join(root, "out", "darwin_arm64")
	if err := copyCX(root, entries, "arm64", "darwin", mac); err != nil {
		t.Fatalf("copyCX for macOS: %v", err)
	}
	copied, err := os.Stat(filepath.Join(mac, "cx"))
	if err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(filepath.Join(mac, "cx")); string(data) != "the cx program of macOS for arm64" {
		t.Errorf("the copy of cx for macOS holds %q", data)
	}
	// Windows has no rights for a file to run: there the copy is not
	// one that runs.
	if runtime.GOOS != "windows" && copied.Mode().Perm()&0o111 != 0o111 {
		t.Errorf("cx on macOS has the rights %v; want those of a program", copied.Mode())
	}

	if err := copyCX(root, entries, "", "windows", filepath.Join(root, "out", "windows_386")); err != nil {
		t.Errorf("copyCX for a target without CX gave %v, want none", err)
	}
	// An architecture without a cx in MANIFEST.txt is an error.
	if err := copyCX(root, entries, "x86", "windows", out); err == nil || !strings.Contains(err.Error(), "is not in MANIFEST.txt") {
		t.Errorf("copyCX for x86 gave %v, want an error that says that cx is not in MANIFEST.txt", err)
	}
}

// TestCopyExamples: the example programs of CX go, on Windows, into
// cx/examples under the folder of the build, and on macOS into
// cx-files/examples: the folder that the .cx files come from there. Only
// the .cx files go, and what a build before left there goes. A target
// without cx gets none.
func TestCopyExamples(t *testing.T) {
	root := makeRepo(t, map[string]string{thirdPartyDir + "/any.txt": "a file from others"})
	for name, text := range map[string]string{"hello.cx": "package main", "notes.txt": "not a program"} {
		path := filepath.Join(root, filepath.FromSlash(examplesDir), name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for osName, where := range map[string]string{"windows": "cx/examples", "darwin": "cx-files/examples"} {
		if got := examplesOutFor(osName); got != where {
			t.Errorf("the examples go into %s on %s; want %s", got, osName, where)
		}
	}
	out := filepath.Join(root, "out", "windows_amd64")
	old := filepath.Join(out, filepath.FromSlash(examplesWindows), "old.cx")
	if err := os.MkdirAll(filepath.Dir(old), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("of a build before"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := copyExamples(root, examplesWindows, out); err != nil {
		t.Fatalf("copyExamples: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(out, filepath.FromSlash(examplesWindows)))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if len(names) != 1 || names[0] != "hello.cx" {
		t.Errorf("%s holds %q, want hello.cx only", examplesWindows, names)
	}
	data, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(examplesWindows), "hello.cx"))
	if err != nil || string(data) != "package main" {
		t.Errorf("the copy of hello.cx holds %q, %v", data, err)
	}
	// On macOS the same, in the other folder.
	mac := filepath.Join(root, "out", "darwin_arm64")
	if err := copyExamples(root, examplesUnix, mac); err != nil {
		t.Fatalf("copyExamples for macOS: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(mac, filepath.FromSlash(examplesUnix), "hello.cx")); err != nil || string(data) != "package main" {
		t.Errorf("on macOS the copy of hello.cx holds %q, %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(mac, "cx")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("on macOS a folder named cx was made: the program has that name (%v)", err)
	}

	// A repository without an example is an error: the folder of the
	// build would say that there are examples, and have none.
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(examplesDir), "hello.cx")); err != nil {
		t.Fatal(err)
	}
	if err := copyExamples(root, examplesWindows, out); err == nil {
		t.Error("copyExamples with no .cx file gave no error")
	}
}

// TestBuildArgsGivesEachTargetWhatItNeeds: where the window runs, tuntap is
// built as a production build, with the tag purego on macOS, where Wails
// makes its window without cgo; on Windows it is besides a program of
// windows, without a console. On Linux the window is a program of its own, with
// the tags of macOS, and tuntap has none of it. Anywhere else tuntap is built like
// a program of the console, with no tag and no flag.
func TestBuildArgsGivesEachTargetWhatItNeeds(t *testing.T) {
	const out = "out/program"
	for _, tt := range targets {
		args := buildArgs(tt, out)
		if args[0] != "build" || !contains(args, "-trimpath") ||
			!contains(args, "./cmd/tuntap") || !contains(args, out) {
			t.Errorf("%s/%s: tuntap is built with %q", tt.osName, tt.arch, args)
		}
		tag, flags := indexOf(args, "-tags"), indexOf(args, "-ldflags")
		if tt.osName == "linux" {
			want := []string{"build", "-trimpath", "-tags", "production,purego", "-o", out, "./cmd/tuntap-window"}
			if got := windowArgs(out); !slices.Equal(got, want) {
				t.Errorf("the window is built with %q, want %q", got, want)
			}
		}
		if tt.window && tt.osName != "linux" {
			want := "production"
			if tt.osName == "darwin" {
				want = "production,purego"
			}
			if tag < 0 || args[tag+1] != want {
				t.Errorf("%s/%s: tuntap is built with %q, want the tags %q", tt.osName, tt.arch, args, want)
			}
			if tt.osName == "windows" {
				if flags < 0 || args[flags+1] != "-H=windowsgui" {
					t.Errorf("%s/%s: tuntap is built with %q, want a program of windows, without a console", tt.osName, tt.arch, args)
				}
			} else if flags >= 0 {
				t.Errorf("%s/%s: tuntap is built with %q, want a program of the console, which sudo starts", tt.osName, tt.arch, args)
			}
		} else if tag >= 0 || flags >= 0 {
			t.Errorf("%s/%s: tuntap is built with %q, want a program of the console",
				tt.osName, tt.arch, args)
		}
	}
}

func contains(args []string, want string) bool { return indexOf(args, want) >= 0 }

func indexOf(args []string, want string) int {
	for i, arg := range args {
		if arg == want {
			return i
		}
	}
	return -1
}

// TestTheResourceFilesAreWhatTheToolMakes: the object files in the
// folder of tuntap are the ones tools/build makes from the manifest
// and the sign, for both architectures, and nothing more is there. This
// needs the real repository.
func TestTheResourceFilesAreWhatTheToolMakes(t *testing.T) {
	root, err := gobuild.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkResources(root); err != nil {
		t.Fatal(err)
	}
	for _, arch := range guiArches {
		path := filepath.Join(root, guiDir, resourceName(arch))
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() > 512*1024 {
			t.Errorf("%s is %d bytes; the icon has an image that is too large", relPath(root, path), info.Size())
		}
	}

	// A file that is not what the tool makes is said, with the way to
	// make it right.
	files, err := os.ReadDir(filepath.Join(root, guiDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		name := f.Name()
		if strings.HasSuffix(name, ".syso") && !slices.Contains(guiArches,
			strings.TrimSuffix(strings.TrimPrefix(name, "rsrc_windows_"), ".syso")) {
			t.Errorf("%s is a resource file of an architecture that the GUI is not built for", name)
		}
	}
}

// TestWritingTheResourcesMakesWhatCheckingWants: in a repository of the
// test, writeResources makes the files, says that it changed them, and
// checkResources is content; made again, nothing changes; and a file
// that is changed by hand is said.
func TestWritingTheResourcesMakesWhatCheckingWants(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, guiDir), 0o755); err != nil {
		t.Fatal(err)
	}
	real, err := gobuild.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(real, guiDir, "tuntap.manifest"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, guiDir, "tuntap.manifest"), manifest, 0o644); err != nil {
		t.Fatal(err)
	}

	// Without the files the check says so.
	if err := checkResources(repo); err == nil || !strings.Contains(err.Error(), "cannot be read") {
		t.Errorf("without the resource files the check gave %v, want an error", err)
	}
	changed, err := writeResources(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, arch := range guiArches {
		if !changed[arch] {
			t.Errorf("the resource file for %s was not said as changed", arch)
		}
	}
	if err := checkResources(repo); err != nil {
		t.Fatalf("after they were made, the check gave %v", err)
	}
	changed, err = writeResources(repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, arch := range guiArches {
		if changed[arch] {
			t.Errorf("the resource file for %s was written again, though nothing changed", arch)
		}
	}

	// A manifest that was changed, and files that were not made again.
	path := filepath.Join(repo, guiDir, resourceName(guiArches[0]))
	stale, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	stale[len(stale)/2]++
	if err := os.WriteFile(path, stale, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkResources(repo); err == nil ||
		!strings.Contains(err.Error(), "rsrc_windows_"+guiArches[0]) ||
		!strings.Contains(err.Error(), "-resources") {
		t.Errorf("a file that was changed by hand gave %v, want an error that names it and the way to make it", err)
	}
}

// TestTheManifestAsksForTheRightsOfAnAdministrator: the manifest of
// tuntap is what makes Windows ask for the rights of an
// administrator, draw the window for the screen, and nothing may take
// that away. This needs the real repository.
func TestTheManifestAsksForTheRightsOfAnAdministrator(t *testing.T) {
	root, err := gobuild.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := os.ReadFile(filepath.Join(root, guiDir, "tuntap.manifest"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(manifest)
	for _, want := range []string{
		`<requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>`,
		`<dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>`,
		`<supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>`,
		"Microsoft.Windows.Common-Controls",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("tuntap.manifest has no %s", want)
		}
	}
	if strings.Count(text, "<requestedExecutionLevel ") != 1 {
		t.Errorf("tuntap.manifest says %d times how the program is started, want once",
			strings.Count(text, "<requestedExecutionLevel "))
	}
}

// TestTheResourceFileOfTheGUIIsAProgramOfWindows: linked into a program
// with the arguments that tools/build gives tuntap, the committed
// resource file makes a program with no console whose manifest asks for
// the rights of an administrator. The program of the test is empty: it
// is about the resources and the arguments, not about the GUI.
func TestTheResourceFileOfTheGUIIsAProgramOfWindows(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go command is not installed")
	}
	root, err := gobuild.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	pkg := t.TempDir()
	write := func(name string, content []byte) {
		if err := os.WriteFile(filepath.Join(pkg, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", []byte("module res\n\ngo 1.27\n"))
	write("main.go", []byte("package main\n\nfunc main() {}\n"))
	for _, arch := range guiArches {
		obj, err := os.ReadFile(filepath.Join(root, guiDir, resourceName(arch)))
		if err != nil {
			t.Fatal(err)
		}
		write(resourceName(arch), obj)
	}
	// What tools/build gives for tuntap of windows/amd64, for the
	// empty program of this test instead of the package in cmd/.
	window := buildArgs(target{"windows", "amd64", "amd64", "amd64", true}, "")
	out := filepath.Join(pkg, "program.exe")
	at := indexOf(window, "-o")
	args := append(window[:at:at], "-o", out, ".")
	cmd := exec.Command(goBin, args...)
	cmd.Dir = pkg
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0",
		"GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, b)
	}
	f, err := pe.Open(out)
	if err != nil {
		t.Fatalf("the program cannot be read: %v", err)
	}
	defer f.Close()
	oh, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		t.Fatalf("the optional header is %T", f.OptionalHeader)
	}
	if oh.Subsystem != pe.IMAGE_SUBSYSTEM_WINDOWS_GUI {
		t.Errorf("the subsystem of the program is %d, want %d (a program of Windows, with no console)",
			oh.Subsystem, pe.IMAGE_SUBSYSTEM_WINDOWS_GUI)
	}
	var rsrc *pe.Section
	for _, s := range f.Sections {
		if s.Name == ".rsrc" {
			rsrc = s
		}
	}
	if rsrc == nil {
		t.Fatal("the program has no section .rsrc: the resource file was not linked into it")
	}
	data, err := rsrc.Data()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("requireAdministrator")) {
		t.Errorf("the manifest in the program does not ask for the rights of an administrator")
	}
}

// TestTheTargetsAreTheOnesThatAreChecked: tools/check looks at the program of
// every target that tools/build builds, and of no other.
func TestTheTargetsAreTheOnesThatAreChecked(t *testing.T) {
	var ours []gobuild.Target
	for _, tg := range targets {
		ours = append(ours, gobuild.Target{OS: tg.osName, Arch: tg.arch})
	}
	if !slices.Equal(ours, gobuild.Targets) {
		t.Errorf("tools/build has the targets %v, and tools/check looks at %v", ours, gobuild.Targets)
	}
}
