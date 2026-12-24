package main

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The build says what is missing, before it builds anything.
func TestAndroidSaysWhatIsMissing(t *testing.T) {
	dir := t.TempDir()
	for _, test := range []struct {
		sdk  androidSDK
		want string
	}{
		{androidSDK{}, "-sdk and -jdk"},
		{androidSDK{sdk: dir}, "-sdk and -jdk"},
		{androidSDK{sdk: dir, jdk: dir}, "the build-tools " + androidTools},
	} {
		if err := test.sdk.check(); err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%+v: %v, want an error that contains %q", test.sdk, err, test.want)
		}
	}
}

// What was in the APK stays, and the files are added under their names.
func TestJoinAPK(t *testing.T) {
	dir := t.TempDir()
	from, to, extra := filepath.Join(dir, "from"), filepath.Join(dir, "to"), filepath.Join(dir, "extra")
	f, err := os.Create(from)
	if err != nil {
		t.Fatal(err)
	}
	w := zip.NewWriter(f)
	e, err := w.Create("AndroidManifest.xml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Write([]byte("manifest")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(extra, []byte("program"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := joinAPK(from, to, []apkFile{{"lib/arm64-v8a/libtuntap.so", extra}}); err != nil {
		t.Fatal(err)
	}

	r, err := zip.OpenReader(to)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	var got []string
	for _, file := range r.File {
		c, err := file.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(c)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		got = append(got, file.Name+"="+string(b))
	}
	want := []string{"AndroidManifest.xml=manifest", "lib/arm64-v8a/libtuntap.so=program"}
	if !slices.Equal(got, want) {
		t.Errorf("the APK has %q, want %q", got, want)
	}
}
