package gobuild

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestWithVarsSetsEachVariableOnce(t *testing.T) {
	env := []string{"PATH=/bin", "GOFLAGS=-mod=mod", "HOME=/home/a", "goflags=-mod=mod"}
	got := withVars(env, []string{"GOFLAGS=-mod=vendor", "GOOS=windows"})
	want := []string{"PATH=/bin", "HOME=/home/a", "GOFLAGS=-mod=vendor", "GOOS=windows"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("withVars gave\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if len(env) != 4 {
		t.Errorf("withVars changed the environment it was given")
	}
}

func TestEnvSetsTheBuildRules(t *testing.T) {
	t.Setenv("GOFLAGS", "-mod=mod")
	t.Setenv("GOPROXY", "direct")
	t.Setenv("GOWORK", filepath.Join(t.TempDir(), "go.work"))

	env := Env("GOOS=windows")

	want := map[string]string{
		"GOFLAGS":     "-mod=vendor",
		"GOPROXY":     "off",
		"GOTOOLCHAIN": "local",
		"CGO_ENABLED": "0",
		"GOWORK":      "off",
		"GOOS":        "windows",
	}
	for name, value := range want {
		got, n := envValue(env, name)
		if n != 1 || got != value {
			t.Errorf("%s is %q in %d of the environment lines; want %q in exactly 1", name, got, n, value)
		}
	}
}

// envValue returns the value of the variable name in env, and how many
// times it is there.
func envValue(env []string, name string) (string, int) {
	value, n := "", 0
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok && strings.EqualFold(k, name) {
			value, n = v, n+1
		}
	}
	return value, n
}

func TestWantVersion(t *testing.T) {
	tests := []struct {
		name      string
		goMod     string
		want      string
		wantError string
	}{
		{
			name:  "the toolchain line",
			goMod: "module x\n\ngo 1.27\n\ntoolchain go1.27.4\n",
			want:  "go1.27.4",
		},
		{
			name:  "a comment is not a directive",
			goMod: "// toolchain go1.0\nmodule x\n\ngo 1.27\n\ntoolchain go1.27.4 // fixed\n",
			want:  "go1.27.4",
		},
		{
			name:      "no toolchain line",
			goMod:     "module x\n\ngo 1.27\n",
			wantError: "no \"toolchain\" line",
		},
		{
			name:      "not a version",
			goMod:     "module x\n\ntoolchain 1.27.4\n",
			wantError: "not a version",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := WantVersion([]byte(tt.goMod))
			if tt.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("WantVersion gave error %v, want one that contains %q", err, tt.wantError)
				}
				return
			}
			if err != nil {
				t.Fatalf("WantVersion: %v", err)
			}
			if got != tt.want {
				t.Errorf("WantVersion gave %q, want %q", got, tt.want)
			}
		})
	}
}

func TestCheckVersion(t *testing.T) {
	goBin, err := Go()
	if err != nil {
		t.Fatalf("Go: %v", err)
	}
	running := runtime.Version()

	got, err := CheckVersion(goBin, []byte("module x\n\ngo 1.27\n\ntoolchain "+running+"\n"))
	if err != nil {
		t.Fatalf("CheckVersion with the running Go %s: %v", running, err)
	}
	if got != running {
		t.Errorf("CheckVersion gave %q, want %q", got, running)
	}

	_, err = CheckVersion(goBin, []byte("module x\n\ngo 1.27\n\ntoolchain go1.0.0\n"))
	if err == nil || !strings.Contains(err.Error(), "go1.0.0") {
		t.Errorf("CheckVersion with another version in go.mod gave error %v, want one that names go1.0.0", err)
	}
}

// The tests run with the Go that builds the repository. So the go.mod of
// the repository must accept it, as it must on a build machine.
func TestCheckVersionWithTheGoModOfTheRepository(t *testing.T) {
	goMod, err := os.ReadFile(filepath.Join("..", "..", "..", "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	goBin, err := Go()
	if err != nil {
		t.Fatalf("Go: %v", err)
	}
	if _, err := CheckVersion(goBin, goMod); err != nil {
		t.Fatalf("the go.mod of the repository does not accept the Go that runs the tests: %v", err)
	}
}

func TestRepoRoot(t *testing.T) {
	// A repository inside the temporary folder, with the working
	// directory three levels down.
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	deep := filepath.Join(root, "tools", "build", "deeper")
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(deep)
	got, err := RepoRoot()
	if err != nil {
		t.Fatalf("RepoRoot: %v", err)
	}
	if got != root {
		t.Errorf("RepoRoot gave %q, want %q", got, root)
	}
}
