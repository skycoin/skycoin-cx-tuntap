package main

import (
	"archive/zip"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
)

// The build of the app of Android (docs/design/M8-android.md, section 5):
// the Go program, cx, the few classes around them, and the APK of all. It calls
// the tools of the Android SDK and of a JDK itself. There is no Gradle and
// no library from outside, so nothing is downloaded.

// The fixed versions of the Android SDK (docs/BUILD.md).
const (
	androidTools    = "36.0.0"     // build-tools
	androidPlatform = "android-36" // platforms
	androidMin      = "29"         // Android 10
	// javaRelease is the version of Java that the classes are written in.
	javaRelease = "17"
	// androidCX is the folder of the cx program for Android in
	// third_party/cx: CX is built for it by us (MANIFEST.txt).
	androidCX = "android-arm64"
)

// pageFiles are the files of the page that the app shows: the page of the
// window of the desktop, and what a phone needs besides
// (android/java/com/skycoin/tuntap/Page.java serves them by these names).
var pageFiles = []string{
	"internal/desktop/assets/app.css",
	"internal/desktop/assets/app.js",
	"internal/desktop/assets/main.js",
	"android/page/android.css",
	"android/page/android.js",
	"android/page/index.html",
}

// androidSDK is what the build of Android is given.
type androidSDK struct {
	sdk, jdk string
	// key is the keystore that signs the APK. With none, the build makes
	// one in out/, which is good for a test on one's own phone and for
	// nothing else.
	key string
	// debug makes an app that "adb shell run-as" can look into.
	debug bool
}

func androidFlags(flags *flag.FlagSet) *androidSDK {
	a := &androidSDK{}
	flags.StringVar(&a.sdk, "sdk", os.Getenv("ANDROID_HOME"),
		"android: the folder of the Android SDK (default: ANDROID_HOME)")
	flags.StringVar(&a.jdk, "jdk", os.Getenv("JAVA_HOME"),
		"android: the folder of the JDK (default: JAVA_HOME)")
	flags.StringVar(&a.key, "key", "",
		"android: the keystore that signs the APK; its password is in TUNTAP_KEY_PASSWORD "+
			"(default: a key for tests, made in out/)")
	flags.BoolVar(&a.debug, "debug", false, "android: an app that can be looked into with run-as")
	return a
}

// tool is a program of the build-tools, and java one of the JDK.
func (a androidSDK) tool(name string) string {
	return filepath.Join(a.sdk, "build-tools", androidTools, exeName(name))
}

func (a androidSDK) java(name string) string {
	return filepath.Join(a.jdk, "bin", exeName(name))
}

// jar is a tool of the SDK that is a program of Java. The scripts of the
// SDK around them would take the java that they find.
func (a androidSDK) jar(name string) string {
	return filepath.Join(a.sdk, "build-tools", androidTools, "lib", name)
}

func (a androidSDK) platform() string {
	return filepath.Join(a.sdk, "platforms", androidPlatform, "android.jar")
}

func exeName(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

// check says what is missing, before anything is built.
func (a androidSDK) check() error {
	if a.sdk == "" || a.jdk == "" {
		return errors.New("the build of android needs the Android SDK and a JDK: give their " +
			"folders with -sdk and -jdk, or in ANDROID_HOME and JAVA_HOME (docs/BUILD.md)")
	}
	for _, file := range []struct{ path, what string }{
		{a.tool("aapt2"), "the build-tools " + androidTools + " of the Android SDK"},
		{a.platform(), "the platform " + androidPlatform + " of the Android SDK"},
		{a.java("javac"), "a JDK"},
	} {
		if _, err := os.Stat(file.path); err != nil {
			return fmt.Errorf("%s is missing: %w", file.what, err)
		}
	}
	return nil
}

// buildAPK makes out/android_arm64/tuntap.apk.
func buildAPK(goBin, root, out string, a androidSDK, entries []manifestEntry) error {
	if err := a.check(); err != nil {
		return err
	}
	// Everything between is made anew: a class that is gone from the
	// sources must not stay in the APK.
	work := filepath.Join(out, "work")
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	for _, dir := range []string{"gen", "classes"} {
		if err := os.MkdirAll(filepath.Join(work, dir), 0o755); err != nil {
			return err
		}
	}

	program := filepath.Join(work, "libtuntap.so")
	if err := gobuild.Run(goBin, root,
		[]string{"build", "-trimpath", "-o", program, "./cmd/tuntap-android"},
		"GOOS=android", "GOARCH=arm64"); err != nil {
		return err
	}

	// cx and its licence, checked against MANIFEST.txt.
	if err := copyCX(root, entries, androidCX, "android", work); err != nil {
		return err
	}

	// The resources and the manifest, and the class R that names them.
	resources, linked := filepath.Join(work, "res.zip"), filepath.Join(work, "linked.apk")
	if err := runTool(a.tool("aapt2"), "compile", "--dir", filepath.Join(root, "android", "res"),
		"-o", resources); err != nil {
		return err
	}
	link := []string{"link", "-o", linked, "-I", a.platform(), "--java", filepath.Join(work, "gen"),
		"--manifest", filepath.Join(root, "android", "AndroidManifest.xml"), resources}
	if a.debug {
		link = append(link, "--debug-mode")
	}
	if err := runTool(a.tool("aapt2"), link...); err != nil {
		return err
	}

	sources, err := filesWith(".java", filepath.Join(root, "android", "java"), filepath.Join(work, "gen"))
	if err != nil {
		return err
	}
	if err := runTool(a.java("javac"), append([]string{"-Xlint:all,-options", "-Werror",
		"-encoding", "UTF-8", "-source", javaRelease, "-target", javaRelease,
		"-classpath", a.platform(), "-d", filepath.Join(work, "classes")}, sources...)...); err != nil {
		return err
	}
	classes, err := filesWith(".class", filepath.Join(work, "classes"))
	if err != nil {
		return err
	}
	if err := runTool(a.java("java"), append([]string{"-cp", a.jar("d8.jar"),
		"com.android.tools.r8.D8", "--release", "--lib", a.platform(), "--min-api", androidMin,
		"--output", work}, classes...)...); err != nil {
		return err
	}

	files := []apkFile{
		{"classes.dex", filepath.Join(work, "classes.dex")},
		// Android unpacks a program only when it has the name of a library.
		{"lib/arm64-v8a/libtuntap.so", program},
		{"lib/arm64-v8a/libcx.so", filepath.Join(work, "cx")},
		{"assets/LICENSE.txt", filepath.Join(root, "LICENSE")},
		{"assets/LICENSE-cx.txt", filepath.Join(work, "LICENSE-cx.txt")},
	}
	for _, file := range pageFiles {
		files = append(files, apkFile{"assets/page/" + path.Base(file),
			filepath.Join(root, filepath.FromSlash(file))})
	}
	joined, aligned := filepath.Join(work, "joined.apk"), filepath.Join(work, "aligned.apk")
	if err := joinAPK(linked, joined, files); err != nil {
		return err
	}
	if err := runTool(a.tool("zipalign"), "-f", "4", joined, aligned); err != nil {
		return err
	}
	apk := filepath.Join(out, "tuntap.apk")
	if err := a.sign(root, out, aligned, apk); err != nil {
		return err
	}
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	fmt.Println("done:", relPath(root, apk))
	return nil
}

// testPassword is of the key for tests. It protects nothing.
const testPassword = "tuntap-test"

// sign signs the APK from into to. The password of a real key is given to
// apksigner in the environment, where no list of the processes shows it.
func (a androidSDK) sign(root, out, from, to string) error {
	key := a.key
	if key == "" {
		key = filepath.Join(out, "test.keystore")
		_, err := os.Stat(key)
		if errors.Is(err, fs.ErrNotExist) {
			err = runTool(a.java("keytool"), "-genkeypair", "-keystore", key,
				"-storepass", testPassword, "-alias", "test", "-keyalg", "RSA", "-keysize", "3072",
				"-validity", "3650", "-dname", "CN=tuntap test")
		}
		if err != nil {
			return err
		}
		if err := os.Setenv("TUNTAP_KEY_PASSWORD", testPassword); err != nil {
			return err
		}
		fmt.Println("signed with the key for tests,", relPath(root, key))
	}
	return runTool(a.java("java"), "-jar", a.jar("apksigner.jar"), "sign", "--ks", key,
		"--ks-pass", "env:TUNTAP_KEY_PASSWORD", "--v4-signing-enabled", "false", "--out", to, from)
}

// filesWith are the files below dirs whose names end with suffix, in order.
func filesWith(suffix string, dirs ...string) ([]string, error) {
	var files []string
	for _, dir := range dirs {
		if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(path, suffix) {
				files = append(files, path)
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	slices.Sort(files)
	return files, nil
}

// apkFile is a file of the disk, and its name in the APK.
type apkFile struct{ name, path string }

// joinAPK copies the APK from to the APK to, and puts files into it.
func joinAPK(from, to string, files []apkFile) (err error) {
	r, err := zip.OpenReader(from)
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := os.Create(to)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, f.Close()) }()
	w := zip.NewWriter(f)
	for _, entry := range r.File {
		if err := w.Copy(entry); err != nil {
			return err
		}
	}
	for _, file := range files {
		if err := addToAPK(w, file); err != nil {
			return err
		}
	}
	return w.Close()
}

func addToAPK(w *zip.Writer, file apkFile) error {
	f, err := os.Open(file.path)
	if err != nil {
		return err
	}
	defer f.Close()
	entry, err := w.Create(file.name)
	if err != nil {
		return err
	}
	_, err = io.Copy(entry, f)
	return err
}

// runTool runs a program of the SDK or of the JDK. What it prints is shown
// when it fails.
func runTool(path string, args ...string) error {
	output, err := exec.Command(path, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w\n%s", filepath.Base(path), err, output)
	}
	return nil
}
