package main

import (
	"debug/buildinfo"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
)

// TestTheLicencesOfOthers: LICENSES-OTHERS.txt names every module that is in a
// program, with the text of its licence, and every module that is in cx.
func TestTheLicencesOfOthers(t *testing.T) {
	root, err := gobuild.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	goBin, err := gobuild.Go()
	if err != nil {
		t.Fatal(err)
	}
	read := func(file string) string {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return plain(string(data))
	}
	programs, cx, found := strings.Cut(read(filepath.Join(root, licencesOfOthers)), "\n2. IN CX")
	if !found {
		t.Fatalf("%s has no part 2, for CX", licencesOfOthers)
	}

	modules := map[string]bool{}
	for _, p := range []struct{ osName, arch, tags, dir string }{
		{"windows", "amd64", "production", "./cmd/tuntap"},
		{"windows", "386", "", "./cmd/tuntap"},
		{"darwin", "arm64", "production,purego", "./cmd/tuntap"},
		{"linux", "amd64", "", "./cmd/tuntap"},
		{"linux", "amd64", "production,purego", "./cmd/tuntap-window"},
		{"android", "arm64", "", "./cmd/tuntap-android"},
	} {
		cmd := exec.Command(goBin, "list", "-deps", "-tags", p.tags,
			"-f", "{{with .Module}}{{if not .Main}}{{.Path}}{{end}}{{end}}", p.dir)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOOS="+p.osName, "GOARCH="+p.arch, "CGO_ENABLED=0", "GOFLAGS=-mod=vendor")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list of %s for %s/%s: %v: %s", p.dir, p.osName, p.arch, err, gobuild.Stderr(err))
		}
		for _, module := range strings.Fields(string(out)) {
			modules[module] = true
		}
	}
	if len(modules) < 5 {
		t.Fatalf("go list names %d modules alone: %v", len(modules), modules)
	}
	folders := map[string]string{"internal/tun": "internal/tun", "internal/netcfg/winipcfg": "internal/netcfg/winipcfg",
		"internal/ipc/namedpipe": "internal/ipc/namedpipe"}
	for module := range modules {
		folders[module] = "vendor/" + module
	}
	for name, folder := range folders {
		if !strings.Contains(programs, "\n* "+name) {
			t.Errorf("%s does not name %s, which is in a program", licencesOfOthers, name)
		}
		if text := read(filepath.Join(root, filepath.FromSlash(folder), "LICENSE")); !strings.Contains(programs, text) {
			t.Errorf("%s has not the text of %s/LICENSE", licencesOfOthers, folder)
		}
	}

	files, err := filepath.Glob(filepath.Join(root, "third_party", "cx", cxVersion, "*", "cx*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("the cx programs are %v, %v", files, err)
	}
	for _, file := range files {
		info, err := buildinfo.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, module := range info.Deps {
			if !strings.Contains(cx, "\n* "+module.Path+"\n") {
				t.Errorf("%s does not name %s, which is in %s", licencesOfOthers, module.Path, relPath(root, file))
			}
		}
	}
}

// plain is the text without the spaces at the ends of its lines and of itself.
func plain(text string) string {
	all := strings.Split(text, "\n")
	for i, line := range all {
		all[i] = strings.TrimRight(line, " \t\r")
	}
	return strings.Trim(strings.Join(all, "\n"), "\n")
}
