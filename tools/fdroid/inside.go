package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// What runs in the image, as root. It follows the job "fdroid build" of
// fdroiddata's .gitlab-ci.yml, as the check of Skywire does
// (android/fdroid/check.sh and sign.sh in skycoin/skywire).

const (
	gitlab = "https://gitlab.com/fdroid/"
	// serverCommit is the version of F-Droid's programs that runs: a newer one is
	// taken by a change of this line, and not by itself.
	serverCommit = "08c94c9e0062da004b841727164a55301127d07b"
	user         = "vagrant"
	bareRepo     = "/tmp/tuntap.git"
)

// server is the build server of F-Droid.
type server struct {
	home   string // of its user
	fdroid string // the folder of its programs
	env    []string
}

func inside(signed bool) error {
	s, err := prepare()
	if err != nil {
		return err
	}
	head, err := output("git", "-C", srcDir, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	fmt.Printf("%s %s (%d) at %s\n", appID, version.Version, version.Code, head)
	recipe, err := s.lint()
	if err != nil {
		return err
	}
	if recipe, err = s.checkUpdates(recipe, head); err != nil {
		return err
	}
	if err := s.build(recipe, head); err != nil {
		return err
	}
	if signed {
		return s.checkSigned()
	}
	return nil
}

// prepare gets the programs of F-Droid at the version of serverCommit, and the
// environment of the build server.
func prepare() (*server, error) {
	// The image says its folders in a file for the shell.
	env, err := output("bash", "-c", "source /etc/profile.d/bsenv.sh && env")
	if err != nil {
		return nil, err
	}
	s := &server{env: lines(env)}
	for name, value := range map[string]*string{"home_vagrant": &s.home, "fdroidserver": &s.fdroid} {
		for _, kv := range s.env {
			if v, found := strings.CutPrefix(kv, name+"="); found {
				*value = v
			}
		}
		if *value == "" {
			return nil, fmt.Errorf("this is not the image of F-Droid's build server: it does not say %s", name)
		}
	}
	step("fdroidserver %s", serverCommit)
	const java = "/usr/lib/jvm/java-21-openjdk-amd64/bin/java"
	for _, c := range [][]string{
		{"apt-get", "-qq", "update"},
		{"apt-get", "-qqy", "install", "sudo", "git", "openjdk-21-jdk-headless"},
		{"update-alternatives", "--set", "java", java},
		// The repository belongs to whoever started the image, and the builds
		// run as another user.
		{"git", "config", "--system", "--add", "safe.directory", "*"},
		{"rm", "-rf", s.fdroid},
		{"git", "init", "-q", s.fdroid},
		{"git", "-C", s.fdroid, "fetch", "-q", "--depth=1", gitlab + "fdroidserver.git", serverCommit},
		{"git", "-C", s.fdroid, "checkout", "-q", "--detach", "FETCH_HEAD"},
	} {
		if err := do(s.env, c...); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// run runs a command of F-Droid as the user of the build server.
func (s *server) run(args ...string) error {
	return do(s.env, append([]string{"sudo", "--preserve-env", "--user", user,
		"env", "--chdir=" + s.home, "--unset=CI",
		"PATH=" + s.fdroid + ":" + s.path(), "PYTHONPATH=" + s.fdroid + ":" + s.fdroid + "/examples",
		"PYTHONUNBUFFERED=true", "HOME=" + s.home, s.fdroid + "/fdroid"}, args...)...)
}

func (s *server) path() string {
	for _, kv := range s.env {
		if v, found := strings.CutPrefix(kv, "PATH="); found {
			return v
		}
	}
	return os.Getenv("PATH")
}

// metadata is the recipe as F-Droid's programs read it.
func (s *server) metadata() string { return filepath.Join(s.home, "metadata", appID+".yml") }

// give writes the file, and gives the whole home to the user of the server.
func (s *server) give(file, text string) error {
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		return err
	}
	return do(s.env, "chown", "-R", user, s.home)
}

// lint checks the recipe as it is handed in, and puts it into the folder of what
// comes out, in the form in which F-Droid writes it.
func (s *server) lint() (string, error) {
	step("fdroid lint")
	recipe, err := os.ReadFile(filepath.Join(srcDir, recipePath))
	if err != nil {
		return "", err
	}
	for _, dir := range []string{"logs", "tmp", "unsigned", "srclibs", "config"} {
		if err := os.MkdirAll(filepath.Join(s.home, dir), 0o755); err != nil {
			return "", err
		}
	}
	srclibs, err := filepath.Glob(filepath.Join(srcDir, recipeDir, "srclibs", "*.yml"))
	if err != nil {
		return "", err
	}
	for _, file := range srclibs {
		if err := copyFile(file, filepath.Join(s.home, "srclibs", filepath.Base(file))); err != nil {
			return "", err
		}
	}
	// The list of the categories is not in fdroidserver but in fdroiddata, and
	// names icons that are files there.
	categories, err := get(gitlab + "fdroiddata/-/raw/master/config/categories.yml")
	if err != nil {
		return "", err
	}
	categories = regexp.MustCompile(`(?m)^ *icon:.*\n`).ReplaceAllString(categories, "")
	if err := s.give(filepath.Join(s.home, "config", "categories.yml"), categories); err != nil {
		return "", err
	}
	if err := s.give(s.metadata(), string(recipe)); err != nil {
		return "", err
	}
	if err := s.run("lint", appID); err != nil {
		return "", err
	}
	if err := s.run("rewritemeta", appID); err != nil {
		return "", err
	}
	if err := copyFile(s.metadata(), filepath.Join(outDir, appID+".yml")); err != nil {
		return "", err
	}
	return string(recipe), nil
}

// checkUpdates lets the search for new versions find the commit head, in a copy of
// the repository where it has the tag of its version. It returns the recipe with an
// entry for it.
func (s *server) checkUpdates(recipe, head string) (string, error) {
	tag := "v" + version.Version
	step("fdroid checkupdates finds %s", tag)
	for _, c := range [][]string{
		// The copy shares the objects of the repository, and changes nothing
		// there. A clone of it checks out the branch that HEAD names.
		{"git", "clone", "-q", "--bare", "--shared", srcDir, bareRepo},
		{"git", "-C", bareRepo, "branch", "-f", "fdroid-check", head},
		{"git", "-C", bareRepo, "symbolic-ref", "HEAD", "refs/heads/fdroid-check"},
		{"git", "-C", bareRepo, "tag", "-f", tag, head},
	} {
		if err := do(s.env, c...); err != nil {
			return "", err
		}
	}
	recipe, err := withRepo(recipe, bareRepo)
	if err != nil {
		return "", err
	}
	if err := s.give(s.metadata(), recipe); err != nil {
		return "", err
	}
	// --allow-dirty: it wants to run in the repository of fdroiddata otherwise.
	if err := s.run("checkupdates", "--allow-dirty", "--auto", "--verbose", appID); err != nil {
		return "", err
	}
	after, err := os.ReadFile(s.metadata())
	if err != nil {
		return "", err
	}
	if want := fmt.Sprintf("\nCurrentVersionCode: %d\n", version.Code); !strings.Contains(string(after)+"\n", want) {
		return "", fmt.Errorf("the search for new versions did not find %s (%d) at the tag %s",
			version.Version, version.Code, tag)
	}
	return string(after), nil
}

// build builds the commit head as the build server does, and puts the APK into the
// folder of what comes out.
func (s *server) build(recipe, head string) error {
	recipe, err := withCommit(recipe, version.Code, head)
	if err != nil {
		return err
	}
	// With Binaries, the APK of the release would be downloaded and compared.
	// There is none yet: -signed does that.
	if err := s.give(s.metadata(), without(recipe, "Binaries")); err != nil {
		return err
	}
	build := fmt.Sprintf("%s:%d", appID, version.Code)

	// The server of F-Droid clones the srclibs with a setting of Git that checks
	// every object, with lists of exceptions for the repositories of other apps.
	// Here the lists are empty, which is stricter.
	step("fdroid fetchsrclibs %s", build)
	config, err := get(gitlab + "fdroid-bootstrap-buildserver/-/raw/master/roles/production_hardening/files/gitconfig")
	if err != nil {
		return err
	}
	lists := filepath.Join(s.home, "fdroiddata", "config")
	for _, name := range []string{"fetch", "fsck", "receive", "transfer"} {
		if err := s.give(filepath.Join(lists, name+".fsck.skipList"), ""); err != nil {
			return err
		}
	}
	gitconfig := filepath.Join(s.home, ".gitconfig")
	if err := s.give(gitconfig, config); err != nil {
		return err
	}
	if err := s.run("fetchsrclibs", build, "--verbose"); err != nil {
		return err
	}
	if err := errors.Join(os.Remove(gitconfig), os.RemoveAll(filepath.Join(s.home, "fdroiddata"))); err != nil {
		return err
	}

	step("fdroid build %s, with the scanner", build)
	if err := s.run("build", "--verbose", "--test", "--refresh-scanner", "--on-server", "--no-tarball", build); err != nil {
		return err
	}
	apk := filepath.Join(outDir, builtName)
	if err := copyFile(filepath.Join(s.home, "tmp", fmt.Sprintf("%s_%d.apk", appID, version.Code)), apk); err != nil {
		return err
	}
	data, err := os.ReadFile(apk)
	if err != nil {
		return err
	}
	fmt.Printf("%s: SHA-256 %x\n", builtName, sha256.Sum256(data))
	return nil
}

// verifySigned is what F-Droid does with the APK of a release (fdroidserver,
// build.py): the signature is put onto the APK that was built, and must be good
// there, and the certificate must be one that the recipe names.
const verifySigned = `
import sys, tempfile
from fdroidserver import common, metadata
signed, unsigned, recipe = sys.argv[1:4]
common.config = common.read_config()
with tempfile.TemporaryDirectory() as tmp:
    error = common.verify_apks(signed, unsigned, tmp)
if error:
    sys.exit("the signature is not good on the APK that was built:\n" + error)
allowed = metadata.parse_metadata(recipe).get("AllowedAPKSigningKeys") or []
signer = common.apk_signer_fingerprint(signed)
if signer not in [key.lower() for key in allowed]:
    sys.exit(f"the certificate is {signer}, and the recipe names {allowed}")
print("F-Droid would give out this APK; its certificate is", signer)
`

func (s *server) checkSigned() error {
	step("the signed APK on the one that was built")
	return do(append(s.env, "PYTHONPATH="+s.fdroid), "python3", "-c", verifySigned,
		filepath.Join(outDir, signedName), filepath.Join(outDir, builtName), s.metadata())
}

// do runs a program, and shows what it prints.
func do(env []string, args ...string) error {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env, cmd.Stdout, cmd.Stderr = env, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w", strings.Join(args[:min(len(args), 4)], " "), err)
	}
	return nil
}

// output is what a program prints, without the space at its ends.
func output(args ...string) (string, error) {
	var out, errs bytes.Buffer
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdout, cmd.Stderr = &out, &errs
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, errs.String())
	}
	return strings.TrimSpace(out.String()), nil
}

// get is the text at the address.
func get(address string) (string, error) {
	client := http.Client{Timeout: time.Minute}
	answer, err := client.Get(address)
	if err != nil {
		return "", err
	}
	defer answer.Body.Close()
	text, err := io.ReadAll(io.LimitReader(answer.Body, 1<<20))
	if err != nil {
		return "", err
	}
	if answer.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", address, answer.Status)
	}
	return string(text), nil
}
