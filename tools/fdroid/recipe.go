package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// The recipe is changed for a run line by line: it is ours, and F-Droid writes it
// in one form alone, so nothing that reads all of YAML is needed.

// placeholder is a value of the recipe that is not known yet.
var placeholder = regexp.MustCompile(`(?m)^ *(commit|AllowedAPKSigningKeys):\s+f{40,64}$`)

// placeholders are the names of the values that are not known yet.
func placeholders(recipe string) (names []string) {
	for _, m := range placeholder.FindAllStringSubmatch(recipe, -1) {
		names = append(names, m[1])
	}
	return names
}

// withRepo is the recipe with another repository.
func withRepo(recipe, repo string) (string, error) {
	all := strings.Split(recipe, "\n")
	found := 0
	for i, line := range all {
		if strings.HasPrefix(line, "Repo: ") {
			all[i] = "Repo: " + repo
			found++
		}
	}
	if found != 1 {
		return "", fmt.Errorf("the recipe has %d lines with Repo, want one", found)
	}
	return strings.Join(all, "\n"), nil
}

// withCommit is the recipe with another commit in the entry of the version with
// the number code.
func withCommit(recipe string, code int, commit string) (string, error) {
	all := strings.Split(recipe, "\n")
	ours := false
	for i, line := range all {
		switch {
		case strings.HasPrefix(line, "  - "):
			ours = false
		case line == fmt.Sprintf("    versionCode: %d", code):
			ours = true
		case ours && strings.HasPrefix(line, "    commit: "):
			all[i] = "    commit: " + commit
			return strings.Join(all, "\n"), nil
		}
	}
	return "", fmt.Errorf("the recipe has no entry with the versionCode %d and a commit", code)
}

// without is the recipe without the field name, and the lines that belong to it.
func without(recipe, name string) string {
	var kept []string
	gone := false
	for _, line := range strings.Split(recipe, "\n") {
		if gone && strings.HasPrefix(line, " ") {
			continue
		}
		if gone = strings.HasPrefix(line, name+":"); !gone {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n")
}

// listingDir is where F-Droid looks for the texts and the pictures of the app, in
// the source of each tag.
const listingDir = "fastlane/metadata/android/en-US"

// checkListing checks the texts and the pictures of the app against the limits of
// F-Droid, and says how long the texts are. A listing without photos of the screen
// is allowed.
func checkListing(root string) (string, error) {
	dir := filepath.Join(root, filepath.FromSlash(listingDir))
	var problems, said []string
	for _, text := range []struct {
		name string
		most int
	}{
		{"title.txt", 50}, {"short_description.txt", 80}, {"full_description.txt", 4000},
		{fmt.Sprintf("changelogs/%d.txt", version.Code), 500},
	} {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(text.name)))
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		n := utf8.RuneCountInString(strings.TrimSpace(string(data)))
		if n == 0 || n > text.most {
			problems = append(problems, fmt.Sprintf("%s has %d characters, want 1 to %d", text.name, n, text.most))
		}
		said = append(said, fmt.Sprintf("%s %d of %d", text.name, n, text.most))
	}
	if _, err := os.Stat(filepath.Join(dir, "images", "icon.png")); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return "", fmt.Errorf("the listing in %s:\n%s", listingDir, strings.Join(problems, "\n"))
	}
	photos, err := os.ReadDir(filepath.Join(dir, "images", "phoneScreenshots"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	return fmt.Sprintf("the listing: %s; %d photos of the screen", strings.Join(said, ", "), len(photos)), nil
}
