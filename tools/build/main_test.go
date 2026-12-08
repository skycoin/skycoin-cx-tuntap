package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/skycoin/tuntap/tools/internal/gobuild"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		args      []string
		want      target
		wantError string
	}{
		{
			args: []string{"-os", "windows", "-arch", "amd64"},
			want: target{"windows", "amd64", "amd64", "amd64"},
		},
		{
			args: []string{"-os", "windows", "-arch", "386"},
			want: target{"windows", "386", "x86", ""}, // CX has no build for 386
		},
		{
			args: []string{"-os", "darwin", "-arch", "arm64"},
			want: target{"darwin", "arm64", "", ""},
		},
		{
			args:      []string{"-os", "windows", "-arch", "riscv64"},
			wantError: "windows/riscv64 is not a target",
		},
		{
			args:      []string{"-os", "android"},
			wantError: "is not a target",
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
		if tg.osName != "windows" && tg.cx != "" {
			t.Errorf("the target %s/%s is not Windows but names the CX folder %q", tg.osName, tg.arch, tg.cx)
		}
	}
}

// TestEveryCXFolderIsThere: a target that names a CX folder has its
// cx.exe in third_party/, and the licence is there. The build copies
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
	for _, tg := range targets {
		if tg.cx == "" {
			continue
		}
		rel := base + tg.cx + "/cx.exe"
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
	for name, want := range map[string]string{"wintun.dll": "a 386 driver", "LICENSE.txt": "the Wintun licence"} {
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

// TestCopyCX: cx.exe comes next to the programs with its licence, under
// a name of its own since LICENSE.txt there is the one of Wintun. A
// target that CX is not built for gets none, and that is no error.
func TestCopyCX(t *testing.T) {
	base := thirdPartyDir + "/cx/" + cxVersion
	root := makeRepo(t, map[string]string{
		base + "/amd64/cx.exe":  "the cx program",
		base + "/arm64/cx.exe":  "the cx program for arm64",
		base + "/LICENSE.txt":   "the CX licence",
		base + "/LICENSE-2.txt": "not copied",
	})
	entries, err := readManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(root, "out", "windows_amd64")

	if err := copyCX(root, entries, "amd64", out); err != nil {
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

	if err := copyCX(root, entries, "", filepath.Join(root, "out", "windows_386")); err != nil {
		t.Errorf("copyCX for a target without CX gave %v, want none", err)
	}
	// An architecture without a cx.exe in MANIFEST.txt is an error.
	if err := copyCX(root, entries, "x86", out); err == nil || !strings.Contains(err.Error(), "is not in MANIFEST.txt") {
		t.Errorf("copyCX for x86 gave %v, want an error that says that cx.exe is not in MANIFEST.txt", err)
	}
}
