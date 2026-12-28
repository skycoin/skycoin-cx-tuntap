package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/gobuild"
)

func root(t *testing.T) string {
	t.Helper()
	dir, err := gobuild.RepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root(t), filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// TestTheListingIsWithinTheLimits: a text that is too long would be cut by F-Droid,
// and a version without its text of what is new would be shown with none.
func TestTheListingIsWithinTheLimits(t *testing.T) {
	said, err := checkListing(root(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Log(said)
}

func TestCheckListingSaysWhatIsWrong(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		t.Helper()
		file := filepath.Join(dir, filepath.FromSlash(listingDir), filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	changes := fmt.Sprintf("changelogs/%d.txt", version.Code)
	write("title.txt", strings.Repeat("é", 50)+"\n") // characters are counted, not bytes
	write("short_description.txt", strings.Repeat("a", 81))
	write("full_description.txt", "\n")
	write("images/icon.png", "a picture")
	_, err := checkListing(dir)
	if err == nil {
		t.Fatal("a listing with faults was accepted")
	}
	for _, want := range []string{"short_description.txt has 81", "full_description.txt has 0", filepath.FromSlash(changes)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not say %q:\n%v", want, err)
		}
	}
	if strings.Contains(err.Error(), "title.txt has") {
		t.Errorf("a title of 50 characters was refused:\n%v", err)
	}

	write("short_description.txt", "short")
	write("full_description.txt", "full")
	write(changes, "new")
	write("images/phoneScreenshots/1.png", "a photo")
	if said, err := checkListing(dir); err != nil || !strings.Contains(said, "1 photos") {
		t.Errorf("a good listing gave %q, %v", said, err)
	}
}

// TestTheRecipeIsChangedForARun: the real recipe, with another repository, the
// commit that is checked out, and no Binaries.
func TestTheRecipeIsChangedForARun(t *testing.T) {
	recipe := read(t, recipePath)
	// F-Droid adds an entry for each version, and folds long lines.
	recipe = strings.Replace(recipe, "Binaries: ", "Binaries: \n  ", 1)
	recipe = strings.Replace(recipe, "Builds:\n", "Builds:\n  - versionName: 0.0.9\n    versionCode: 9\n"+
		"    commit: 1111111111111111111111111111111111111111\n\n", 1)

	got, err := withRepo(recipe, "/tmp/x.git")
	if err != nil {
		t.Fatal(err)
	}
	if got, err = withCommit(got, version.Code, "the-commit"); err != nil {
		t.Fatal(err)
	}
	got = without(got, "Binaries")
	for _, want := range []string{"\nRepo: /tmp/x.git\n", "\nRepoType: git\n",
		"commit: 1111111111111111111111111111111111111111\n",
		fmt.Sprintf("    versionCode: %d\n    commit: the-commit\n", version.Code), "\nBuilds:\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("the recipe has no %q", want)
		}
	}
	for _, bad := range []string{"\nBinaries", "/releases/download/", "skycoin-cx-tuntap.git"} {
		if strings.Contains(got, bad) {
			t.Errorf("the recipe still has %q", bad)
		}
	}
	if len(strings.Split(got, "\n")) != len(strings.Split(recipe, "\n"))-2 {
		t.Error("more than the two lines of Binaries are gone")
	}

	if _, err := withCommit(recipe, 7, "x"); err == nil {
		t.Error("a version that the recipe does not have was given a commit")
	}
	if _, err := withRepo("RepoType: git\n", "x"); err == nil {
		t.Error("a recipe without Repo was given one")
	}
}

func TestPlaceholders(t *testing.T) {
	recipe := "Builds:\n    commit: " + strings.Repeat("f", 40) + "\n\nAllowedAPKSigningKeys: " +
		strings.Repeat("f", 64) + "\n"
	if got := strings.Join(placeholders(recipe), " "); got != "commit AllowedAPKSigningKeys" {
		t.Errorf("found %q", got)
	}
	if got := placeholders(strings.ReplaceAll(recipe, "ff", "fa")); got != nil {
		t.Errorf("found %q in a recipe that has none", got)
	}
}
