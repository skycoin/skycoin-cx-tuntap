// Command build makes the two APKs of the trial of M8 in out/android-trial,
// with the tools of the Android SDK and a JDK, and without Gradle
// (docs/design/M8-android.md, section 5). From the root of the repository:
//
//	go run ./android/trial/build -sdk <Android SDK> -jdk <JDK>
//
// The key that signs them is made at the first run and stays in out/.
package main

import (
	"archive/zip"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

const (
	out      = "out/android-trial"
	password = "trial-only"
)

var (
	sdk = flag.String("sdk", os.Getenv("ANDROID_HOME"), "the folder of the Android SDK")
	jdk = flag.String("jdk", os.Getenv("JAVA_HOME"), "the folder of the JDK (17 or newer)")
)

func main() {
	flag.Parse()
	if err := build(); err != nil {
		fmt.Fprintln(os.Stderr, "trial build:", err)
		os.Exit(1)
	}
}

func build() error {
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	program := filepath.Join(out, "libtuntap.so")
	goBuild := exec.Command("go", "build", "-trimpath", "-o", program, "./android/trial/program")
	goBuild.Env = append(os.Environ(), "GOOS=android", "GOARCH=arm64", "CGO_ENABLED=0",
		"GOFLAGS=-mod=vendor", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off")
	if err := run(goBuild); err != nil {
		return err
	}
	key := filepath.Join(out, "trial.keystore")
	if _, err := os.Stat(key); err != nil {
		if err := java("keytool", "-genkeypair", "-keystore", key, "-storepass", password,
			"-alias", "trial", "-keyalg", "RSA", "-keysize", "3072", "-validity", "365",
			"-dname", "CN=tuntap trial"); err != nil {
			return err
		}
	}
	if err := apk("app", key, map[string]string{"lib/arm64-v8a/libtuntap.so": program}); err != nil {
		return err
	}
	return apk("page", key, nil)
}

// apk makes the APK of the folder name, with the other files under their
// names in it.
func apk(name, key string, files map[string]string) error {
	tools := filepath.Join(*sdk, "build-tools", "36.0.0")
	platform := filepath.Join(*sdk, "platforms", "android-36", "android.jar")
	work := filepath.Join(out, name)
	if err := os.RemoveAll(work); err != nil {
		return err
	}
	classes := filepath.Join(work, "classes")
	if err := os.MkdirAll(classes, 0o755); err != nil {
		return err
	}
	sources, err := filepath.Glob(filepath.Join("android/trial", name, "java/com/skycoin/tuntap/*/*.java"))
	if err != nil {
		return err
	}
	if err := java("javac", append([]string{"-Xlint:all,-options", "-source", "17", "-target", "17",
		"-classpath", platform, "-d", classes}, sources...)...); err != nil {
		return err
	}
	compiled, err := filepath.Glob(filepath.Join(classes, "com/skycoin/tuntap/*/*.class"))
	if err != nil {
		return err
	}
	if err := java("java", append([]string{"-cp", filepath.Join(tools, "lib", "d8.jar"),
		"com.android.tools.r8.D8", "--lib", platform, "--min-api", "29", "--output", work},
		compiled...)...); err != nil {
		return err
	}
	linked, joined, aligned := filepath.Join(work, "linked.apk"), filepath.Join(work, "joined.apk"),
		filepath.Join(work, "aligned.apk")
	if err := run(exec.Command(filepath.Join(tools, "aapt2"), "link", "-o", linked, "-I", platform,
		"--manifest", filepath.Join("android/trial", name, "AndroidManifest.xml"))); err != nil {
		return err
	}
	all := map[string]string{"classes.dex": filepath.Join(work, "classes.dex")}
	for in, file := range files {
		all[in] = file
	}
	if err := join(linked, joined, all); err != nil {
		return err
	}
	if err := run(exec.Command(filepath.Join(tools, "zipalign"), "-f", "4", joined, aligned)); err != nil {
		return err
	}
	signed := filepath.Join(out, "trial-"+name+".apk")
	if err := java("java", "-jar", filepath.Join(tools, "lib", "apksigner.jar"), "sign",
		"--ks", key, "--ks-pass", "pass:"+password, "--out", signed, aligned); err != nil {
		return err
	}
	fmt.Println(signed)
	return nil
}

// join copies the APK from to the APK to, and puts files into it.
func join(from, to string, files map[string]string) (err error) {
	r, err := zip.OpenReader(from)
	if err != nil {
		return err
	}
	defer r.Close()
	f, err := os.Create(to)
	if err != nil {
		return err
	}
	defer func() {
		if e := f.Close(); err == nil {
			err = e
		}
	}()
	w := zip.NewWriter(f)
	for _, entry := range r.File {
		if err := w.Copy(entry); err != nil {
			return err
		}
	}
	for name, file := range files {
		b, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		e, err := w.Create(name)
		if err != nil {
			return err
		}
		if _, err := e.Write(b); err != nil {
			return err
		}
	}
	return w.Close()
}

// java runs a program of the JDK.
func java(name string, args ...string) error {
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return run(exec.Command(filepath.Join(*jdk, "bin", name), args...))
}

func run(c *exec.Cmd) error {
	c.Stdout, c.Stderr = io.Discard, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(c.Path), err)
	}
	return nil
}
