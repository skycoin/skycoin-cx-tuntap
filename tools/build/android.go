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
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
)

// The build of the app of Android (docs/design/M8-android.md, section 5):
// the Go program, cx, the few classes around them, and the APK of all. It calls
// the tools of the Android SDK and of a JDK itself. There is no Gradle and
// no library from outside, so nothing is downloaded.
//
// The same sources give the same bytes, with the same Go, JDK and build-tools,
// in any folder and on any system: F-Droid builds the APK again, and gives out
// ours only when its own is the same (android/fdroid).

// The fixed versions of the Android SDK (docs/BUILD.md).
const (
	androidTools    = "36.0.0"     // build-tools
	androidPlatform = "android-36" // platforms
	androidMin      = "29"         // Android 10
	// androidJDK is the JDK of a release. Any from 17 on makes an app that runs,
	// but each numbers the hidden methods of the classes in its own way, and
	// the APK that F-Droid builds must be ours to the byte.
	androidJDK = "25"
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
	// cx is a cx program that was built outside the repository. It must be the
	// one that MANIFEST.txt names for Android, to the byte.
	cx string
	// unsigned stops the build before the APK is signed (unsignedAPK).
	unsigned bool
	// sign is an unsigned APK that is signed, and nothing is built.
	sign string
}

// The names of the APK in out/android_arm64, signed and not.
const (
	signedAPK   = "tuntap.apk"
	unsignedAPK = "tuntap-unsigned.apk"
)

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
	flags.StringVar(&a.cx, "cx", "",
		"android: a cx that was built outside the repository, which must have the SHA-256 of "+
			"MANIFEST.txt; the programs in third_party/ may be missing then "+
			"(default: the one in third_party/)")
	flags.BoolVar(&a.unsigned, "unsigned", false,
		"android: make "+unsignedAPK+", which is not signed, and stop")
	flags.StringVar(&a.sign, "sign", "",
		"android: sign this APK, which -unsigned made, with the key of -key, and build nothing")
	return a
}

// valid says which flags do not go together.
func (a androidSDK) valid(osName string) error {
	switch {
	case osName != "android" && (a.cx != "" || a.unsigned || a.sign != ""):
		return errors.New("-cx, -unsigned and -sign are for -os android")
	case a.unsigned && (a.key != "" || a.sign != ""):
		return errors.New("-unsigned signs nothing: it goes neither with -key nor with -sign")
	case a.sign != "" && a.key == "":
		return errors.New("-sign needs the keystore, with -key: it makes no key for tests")
	case a.sign != "" && (a.cx != "" || a.debug):
		return errors.New("-sign builds nothing: it goes neither with -cx nor with -debug")
	}
	return nil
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

// checkJDK says whether the JDK is the one of a release. An APK that goes to be
// signed later must come from it, and one for a test may come from another.
func (a androidSDK) checkJDK() error {
	output, err := exec.Command(a.java("javac"), "-version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("javac -version: %w\n%s", err, output)
	}
	version := strings.TrimSpace(string(output))
	if major, _, _ := strings.Cut(strings.TrimPrefix(version, "javac "), "."); major == androidJDK {
		return nil
	}
	if a.unsigned {
		return fmt.Errorf("the JDK is %q, and a release is built with JDK %s: another one gives "+
			"other bytes, and F-Droid would refuse the APK", version, androidJDK)
	}
	fmt.Printf("note: the JDK is %q. A release is built with JDK %s (docs/BUILD.md)\n", version, androidJDK)
	return nil
}

// androidLicence is the licence text that the APK takes from third_party/, and
// androidProgram the cx program for it, by their paths in MANIFEST.txt.
const (
	androidLicence = thirdPartyDir + "/cx/" + cxVersion + "/LICENSE.txt"
	androidProgram = thirdPartyDir + "/cx/" + cxVersion + "/" + androidCX + "/cx"
)

// checkFiles checks third_party/ for the build of Android. It is the check of
// every build, but with a cx from outside: then the tree is one without the
// programs that others built, as F-Droid wants it, and of the listed files only
// the licence that goes into the APK must be there.
func (a androidSDK) checkFiles(root string, entries []manifestEntry) error {
	if a.cx == "" {
		return checkManifest(root, entries)
	}
	n, err := checkManifestFor(root, entries, func(path string) bool { return path == androidLicence })
	if err == nil && n < len(entries) {
		fmt.Printf("%s: %d files are not there, which this build does not need\n", manifestPath, len(entries)-n)
	}
	return err
}

// goArgs is what go build is given for the program of the app. The stamp of Git
// and the build ID are left out: the first is not there in a tree without Git,
// and says "modified" in the one of F-Droid, where files were taken away.
func goArgs(program string) []string {
	return []string{"build", "-trimpath", "-buildvcs=false", "-ldflags=-buildid=", "-o", program, "./cmd/tuntap-android"}
}

// buildAPK makes the APK in out/android_arm64, signed or not.
func buildAPK(goBin, root, out string, a androidSDK, entries []manifestEntry) error {
	if err := a.check(); err != nil {
		return err
	}
	if err := a.checkJDK(); err != nil {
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
	// GOARM64 is the default of Go, whatever the machine has set.
	if err := gobuild.Run(goBin, root, goArgs(program),
		"GOOS=android", "GOARCH=arm64", "GOARM64=v8.0"); err != nil {
		return err
	}

	// cx and its licence, checked against MANIFEST.txt.
	if a.cx == "" {
		a.cx = filepath.Join(root, filepath.FromSlash(androidProgram))
	}
	if err := copyChecked(a.cx, filepath.Join(work, "cx"), androidProgram, 0o755, entries); err != nil {
		return err
	}
	if err := copyManifestFile(root, work, androidLicence, "LICENSE-cx.txt", 0o644, entries); err != nil {
		return err
	}

	// The resources and the manifest, and the class R that names them.
	resources, linked := filepath.Join(work, "res.zip"), filepath.Join(work, "linked.apk")
	if err := runTool(a.tool("aapt2"), "compile", "--dir", filepath.Join(root, "android", "res"),
		"-o", resources); err != nil {
		return err
	}
	link := []string{"link", "-o", linked, "-I", a.platform(), "--java", filepath.Join(work, "gen"),
		"--manifest", filepath.Join(root, "android", "AndroidManifest.xml"),
		"--version-name", version.Version, "--version-code", strconv.Itoa(version.Code), resources}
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
		{"assets/" + licencesOfOthers, filepath.Join(root, licencesOfOthers)},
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
	apk := filepath.Join(out, signedAPK)
	if a.unsigned {
		apk = filepath.Join(out, unsignedAPK)
		if err := os.Rename(aligned, apk); err != nil {
			return err
		}
	} else if _, err := a.signAPK(root, out, aligned, apk); err != nil {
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

// signOnly is "-sign": the APK of -unsigned, signed, in out/android_arm64.
func (a androidSDK) signOnly(root, out string) error {
	if err := a.check(); err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	apk := filepath.Join(out, signedAPK)
	certificate, err := a.signAPK(root, out, a.sign, apk)
	if err == nil {
		err = ofRelease(certificate)
	}
	if err != nil {
		return errors.Join(err, removed(apk))
	}
	fmt.Println("done:", relPath(root, apk))
	return nil
}

// releaseCertificate is the SHA-256 of the certificate of the release key, as
// SECURITY.md has it. Android takes an update from no other.
const releaseCertificate = "0f1c226f2b6072cb15fcc60b5d0d594d47b8f61fe78352c286d93bee06c36887"

// ofRelease refuses an APK that was signed with another key than a release is.
func ofRelease(certificate string) error {
	if certificate != releaseCertificate {
		return fmt.Errorf("the certificate of this key is %s, and the one of a release is %s: "+
			"nobody could update to this APK", certificate, releaseCertificate)
	}
	return nil
}

// removed takes away a file that must not be used, if it is there.
func removed(file string) error {
	if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// signAPK signs the APK from into to, and returns the SHA-256 of the certificate.
// It does so in a way that the signature fits the APK that
// F-Droid builds: apksigner leaves every byte of from as it is and puts a block
// with the signatures v2 and v3 into it. Without --alignment-preserved it would
// write some entries anew, and the signature v1 is files of its own in the APK,
// which Android 7 and newer do not need. That it did so is checked after.
//
// The password of a real key is given to apksigner in the environment, where no
// list of the processes shows it.
func (a androidSDK) signAPK(root, out, from, to string) (certificate string, err error) {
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
			return "", err
		}
		if err := os.Setenv("TUNTAP_KEY_PASSWORD", testPassword); err != nil {
			return "", err
		}
		fmt.Println("signed with the key for tests,", relPath(root, key))
	}
	if err := runTool(a.java("java"), "-jar", a.jar("apksigner.jar"), "sign", "--ks", key,
		"--ks-pass", "env:TUNTAP_KEY_PASSWORD", "--alignment-preserved", "true",
		"--v1-signing-enabled", "false", "--v2-signing-enabled", "true",
		"--v3-signing-enabled", "true", "--v4-signing-enabled", "false",
		"--out", to, from); err != nil {
		return "", err
	}
	if err := fitsUnsigned(to, from); err != nil {
		return "", err
	}
	certificate, err = a.certificate(to)
	if err != nil {
		return "", err
	}
	fmt.Println("the SHA-256 of the certificate:", certificate)
	return certificate, nil
}

// certificate checks the signature of the APK, and returns the SHA-256 of the
// certificate that signed it.
func (a androidSDK) certificate(apk string) (string, error) {
	cmd := exec.Command(a.java("java"), "-jar", a.jar("apksigner.jar"), "verify", "--print-certs", apk)
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("the signature of %s: %w\n%s%s", apk, err, output, gobuild.Stderr(err))
	}
	found := certificateLine.FindAllSubmatch(output, -1)
	if len(found) != 1 {
		return "", fmt.Errorf("%s has %d signers, want one:\n%s", apk, len(found), output)
	}
	return string(found[0][1]), nil
}

var certificateLine = regexp.MustCompile(`(?m)^Signer #\d+ certificate SHA-256 digest: ([0-9a-f]{64})\r?$`)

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
