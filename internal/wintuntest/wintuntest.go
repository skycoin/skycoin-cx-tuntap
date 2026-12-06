package wintuntest

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// BringDLL puts wintun.dll next to the test program, when it is not
// there. A test calls it before it makes an adapter.
//
// The Go binding loads wintun.dll only from the folder of the program,
// or from System32. In production that is the folder of
// tuntap-server.exe, which install fills. A test program has none there,
// so it cannot load the driver. The copy goes next to the test program,
// which is in the temporary folder of go test: that is gone after the
// run.
func BringDLL(tb testing.TB) {
	tb.Helper()
	program, err := os.Executable()
	if err != nil {
		tb.Fatal(err)
	}
	target := filepath.Join(filepath.Dir(program), "wintun.dll")
	if _, err := os.Stat(target); err == nil {
		return
	}
	// The names of the folders in third_party/wintun.
	folder := runtime.GOARCH
	if folder == "386" {
		folder = "x86"
	}
	sources, err := filepath.Glob(filepath.Join(moduleRoot(tb),
		"third_party", "wintun", "*", folder, "wintun.dll"))
	if err != nil {
		tb.Fatal(err)
	}
	if len(sources) == 0 {
		tb.Fatalf("there is no wintun.dll for %s in third_party/wintun",
			runtime.GOARCH)
	}
	data, err := os.ReadFile(sources[0])
	if err != nil {
		tb.Fatal(err)
	}
	if err := os.WriteFile(target, data, 0o755); err != nil {
		tb.Fatal(err)
	}
}

// moduleRoot returns the root of the repository: the first folder up
// from the folder of the test that has go.mod.
func moduleRoot(tb testing.TB) string {
	tb.Helper()
	dir, err := os.Getwd()
	if err != nil {
		tb.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			tb.Fatal("go.mod is in no folder above the folder of the test")
		}
		dir = parent
	}
}
