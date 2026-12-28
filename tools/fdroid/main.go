// Command fdroid runs the recipe of F-Droid (android/fdroid) as F-Droid does, in
// the image of its build server:
//
//	go run ./tools/fdroid [-signed <apk>]
//
// It takes the commit that is checked out, as if it had the tag of its version,
// and stops at the first thing that F-Droid would refuse:
//
//	the listing          fastlane/metadata/android is there and not too long
//	fdroid lint          the recipe, as the reviewers of F-Droid check it
//	fdroid checkupdates  the search for new versions finds this one by its tag
//	fdroid build         the APK is built as on their server, with Go and cx from
//	                     their sources, after the prebuilt files were taken away
//	                     and their scanner found nothing in what is left
//
// With -signed, it does with a signed APK what F-Droid does with the one of the
// release: the signature must be good on the APK that was just built, and its
// certificate the one that the recipe names.
//
// out/fdroid has what came out: tuntap-unsigned.apk, and com.skycoin.tuntap.yml,
// the recipe in the form in which F-Droid wants it handed in.
//
// This is no part of the build. It needs Docker, some 15 GB of disk and the
// internet: the image, the tools of F-Droid, Go and cx are downloaded, as F-Droid
// does it. The image is for Intel, and slow on another processor.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
)

const (
	appID = "com.skycoin.tuntap"
	image = "registry.gitlab.com/fdroid/fdroidserver:buildserver-trixie"

	recipeDir  = "android/fdroid"
	recipePath = recipeDir + "/" + appID + ".yml"

	// The folders of the image: the repository, and what comes out.
	srcDir = "/src"
	outDir = "/out"
	// The names in out/fdroid.
	insideName = "inside"
	signedName = "signed.apk"
	builtName  = "tuntap-unsigned.apk"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "tuntap fdroid:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	flags := flag.NewFlagSet("fdroid", flag.ContinueOnError)
	signed := flags.String("signed", "", "a signed APK, which must fit the one that is built")
	isInside := flags.Bool(insideName, false, "used by the command itself, in the image")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	if *isInside {
		return inside(*signed != "")
	}
	root, err := gobuild.RepoRoot()
	if err != nil {
		return err
	}
	return outside(root, *signed)
}

// outside checks what needs no image, and starts it.
func outside(root, signed string) error {
	said, err := checkListing(root)
	if err != nil {
		return err
	}
	fmt.Println(said)
	recipe, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(recipePath)))
	if err != nil {
		return err
	}
	for _, name := range placeholders(string(recipe)) {
		fmt.Printf("note: %s of the recipe is still a placeholder\n", name)
	}
	// F-Droid builds a commit. What is not in one would be left out in silence.
	changed, err := exec.Command("git", "-C", root, "status", "--porcelain").Output()
	if err != nil {
		return fmt.Errorf("git status: %w: %s", err, gobuild.Stderr(err))
	}
	if len(changed) > 0 {
		return fmt.Errorf("the commit that is checked out is built, and these files are not in it:\n%s", changed)
	}

	goBin, err := gobuild.Go()
	if err != nil {
		return err
	}
	out := filepath.Join(root, "out", "fdroid")
	if err := os.RemoveAll(out); err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	if err := gobuild.Run(goBin, root, []string{"build", "-trimpath", "-o", filepath.Join(out, insideName),
		"./tools/fdroid"}, "GOOS=linux", "GOARCH=amd64"); err != nil {
		return err
	}
	args := []string{"run", "--rm", "--platform", "linux/amd64",
		"-v", root + ":" + srcDir + ":ro", "-v", out + ":" + outDir,
		image, outDir + "/" + insideName, "-" + insideName}
	if signed != "" {
		if err := copyFile(signed, filepath.Join(out, signedName)); err != nil {
			return err
		}
		args = append(args, "-signed", signedName)
	}
	cmd := exec.Command("docker", args...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the run in the image of F-Droid: %w", err)
	}
	fmt.Println("done:", filepath.Join("out", "fdroid"))
	return nil
}

func copyFile(from, to string) (err error) {
	r, err := os.Open(from)
	if err != nil {
		return err
	}
	defer r.Close()
	w, err := os.Create(to)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, w.Close()) }()
	_, err = io.Copy(w, r)
	return err
}

// step says what comes next, so that the long output has parts.
func step(format string, args ...any) {
	fmt.Printf("\n==> "+format+"\n", args...)
}

// lines are the lines of the text without the empty ones.
func lines(text string) []string {
	return strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' })
}
