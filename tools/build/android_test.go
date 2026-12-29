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

// TestTheFlagsOfAndroidGoTogether: a flag that would do nothing is refused, above
// all where a signature is expected.
func TestTheFlagsOfAndroidGoTogether(t *testing.T) {
	for args, want := range map[string]string{
		"-os android -unsigned":                        "",
		"-os android -unsigned -cx x":                  "",
		"-os android -cx x -key k":                     "",
		"-os android -sign a -key k":                   "",
		"-os android -unsigned -key k":                 "-unsigned signs nothing",
		"-os android -unsigned -sign a":                "-unsigned signs nothing",
		"-os android -sign a":                          "needs the keystore",
		"-os android -sign a -key k -cx x":             "-sign builds nothing",
		"-os android -sign a -key k -debug":            "-sign builds nothing",
		"-os linux -arch amd64 -unsigned":              "are for -os android",
		"-os windows -arch amd64 -cx x":                "are for -os android",
		"-os darwin -arch arm64 -sign a -key k -sdk s": "are for -os android",
	} {
		_, _, err := parseArgs(strings.Fields(args))
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%s: %v, want %q", args, err, want)
		}
	}
}

// TestACXFromOutside: the build takes it only with the SHA-256 of MANIFEST.txt, and
// third_party/ may be without the programs then, but not without the licence that
// goes into the APK, and with no file that is changed or not listed.
func TestACXFromOutside(t *testing.T) {
	other := thirdPartyDir + "/wintun/1/amd64/wintun.dll"
	repo := func() (string, []manifestEntry) {
		root := makeRepo(t, map[string]string{androidProgram: "cx", androidLicence: "its licence", other: "a driver"})
		entries, err := readManifest(root)
		if err != nil {
			t.Fatal(err)
		}
		return root, entries
	}
	remove := func(root, rel string) {
		t.Helper()
		if err := os.Remove(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			t.Fatal(err)
		}
	}
	outside := androidSDK{cx: "a cx from outside"}

	root, entries := repo()
	remove(root, androidProgram)
	remove(root, other)
	if err := outside.checkFiles(root, entries); err != nil {
		t.Errorf("without the programs: %v", err)
	}
	if err := (androidSDK{}).checkFiles(root, entries); err == nil {
		t.Error("the check of the other builds passes without the programs")
	}
	writeFile(t, root, other, "another driver")
	if err := outside.checkFiles(root, entries); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("with a file that was changed: %v", err)
	}
	remove(root, other)
	writeFile(t, root, thirdPartyDir+"/extra", "x")
	if err := outside.checkFiles(root, entries); err == nil || !strings.Contains(err.Error(), "not in MANIFEST.txt") {
		t.Errorf("with a file that is not listed: %v", err)
	}
	remove(root, thirdPartyDir+"/extra")
	remove(root, androidLicence)
	if err := outside.checkFiles(root, entries); err == nil || !strings.Contains(err.Error(), "does not exist") {
		t.Errorf("without the licence of cx: %v", err)
	}

	_, entries = repo()
	dir := t.TempDir()
	for name, good := range map[string]bool{"cx": true, "another cx": false} {
		writeFile(t, dir, "from", name)
		err := copyChecked(filepath.Join(dir, "from"), filepath.Join(dir, "to"), androidProgram, 0o755, entries)
		if good != (err == nil) {
			t.Errorf("a file with %q in it: %v", name, err)
		}
	}
}

// TestTheRecipeOfFDroid: it builds with the tools that the build wants, takes every
// program of others out of the tree and no licence, and builds the cx of
// MANIFEST.txt.
func TestTheRecipeOfFDroid(t *testing.T) {
	root := filepath.Join("..", "..")
	data, err := os.ReadFile(filepath.Join(root, "android", "fdroid", "com.skycoin.tuntap.yml"))
	if err != nil {
		t.Fatal(err)
	}
	recipe := string(data)
	for _, want := range []string{
		`"platforms;` + androidPlatform + `"`, `"build-tools;` + androidTools + `"`,
		"openjdk-" + androidJDK + "-jdk-headless", "/usr/lib/jvm/java-" + androidJDK + "-openjdk-amd64",
		"output: out/android_arm64/" + unsignedAPK,
	} {
		if !strings.Contains(recipe, want) {
			t.Errorf("the recipe has no %s", want)
		}
	}

	_, list, _ := strings.Cut(recipe, "\n    rm:\n")
	list, _, _ = strings.Cut(list, "\n    build:")
	gone := map[string]bool{}
	for line := range strings.Lines(list) {
		pattern := strings.TrimPrefix(strings.TrimSpace(line), "- ")
		found, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(pattern)))
		if err != nil || len(found) == 0 {
			t.Errorf("F-Droid stops at the pattern %s, which finds nothing (%v)", pattern, err)
		}
		for _, name := range found {
			rel, err := filepath.Rel(root, name)
			if err != nil {
				t.Fatal(err)
			}
			gone[filepath.ToSlash(rel)] = true
		}
	}
	entries, err := readManifest(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if licence := path.Base(entry.Path) == "LICENSE.txt"; gone[entry.Path] == licence {
			t.Errorf("%s: taken away is %v", entry.Path, gone[entry.Path])
		}
	}
	for _, arch := range guiArches {
		if name := guiDir + "/" + resourceName(arch); !gone[name] {
			t.Errorf("%s is not taken away", name)
		}
	}

	manifest, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(manifestPath)))
	if err != nil {
		t.Fatal(err)
	}
	commit := regexp.MustCompile(`skycoin-cx@([0-9a-f]{40})\n`).FindStringSubmatch(recipe)
	if commit == nil || !strings.Contains(string(manifest), commit[1]) {
		t.Errorf("the recipe takes skycoin-cx at %q, which MANIFEST.txt does not name", commit)
	}
}

// TestAReleaseIsSignedWithItsKey: "-sign" makes no APK with another key. The
// certificate is the one that everybody is told of.
func TestAReleaseIsSignedWithItsKey(t *testing.T) {
	if err := ofRelease(releaseCertificate); err != nil {
		t.Error(err)
	}
	if err := ofRelease(strings.Repeat("0", 64)); err == nil {
		t.Error("the certificate of another key is taken for the one of a release")
	}
	for _, file := range []string{"SECURITY.md", ".github/workflows/release.yml", "android/fdroid/com.skycoin.tuntap.yml"} {
		text, err := os.ReadFile(filepath.Join("..", "..", file))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(text), releaseCertificate) {
			t.Errorf("%s names another certificate than %s", file, releaseCertificate)
		}
	}
}
