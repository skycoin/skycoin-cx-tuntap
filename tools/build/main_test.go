package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		args      []string
		want      target
		wantError string
	}{
		{
			args: []string{"-os", "windows", "-arch", "amd64"},
			want: target{"windows", "amd64", "amd64"},
		},
		{
			args: []string{"-os", "windows", "-arch", "386"},
			want: target{"windows", "386", "x86"},
		},
		{
			args: []string{"-os", "darwin", "-arch", "arm64"},
			want: target{"darwin", "arm64", ""},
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
	}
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
