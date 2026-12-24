package main

import (
	"archive/zip"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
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

// The app serves the files of the page that the build puts into the APK, all
// of them and no others, and the page asks for no others.
func TestThePageHasItsFiles(t *testing.T) {
	root := filepath.Join("..", "..")
	read := func(file string) string {
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(file)))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	names := func(text, pattern string) (found []string) {
		for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(text, -1) {
			found = append(found, m[1])
		}
		slices.Sort(found)
		return found
	}
	var built []string
	for _, file := range pageFiles {
		read(file)
		built = append(built, path.Base(file))
	}
	slices.Sort(built)
	java := read("android/java/com/skycoin/tuntap/Page.java")
	if served := names(java, `"/([a-z.]+)", "text/`); !slices.Equal(served, built) {
		t.Errorf("Page.java serves %q, and the APK has %q", served, built)
	}
	index := read("android/page/index.html")
	if asked := append(names(index, `(?:src|href)="([^"]*)"`), "index.html"); !slices.Equal(asked,
		[]string{"android.css", "android.js", "app.css", "app.js", "main.js", "index.html"}) {
		t.Errorf("index.html asks for %q", asked)
	}
	// The bridge must be there before main.js asks for it.
	if strings.Index(index, "android.js") > strings.Index(index, "main.js") {
		t.Error("index.html runs main.js before android.js")
	}
}
