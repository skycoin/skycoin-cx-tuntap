package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// thirdPartyDir is the folder of the files from others (rule B5). Paths
// in MANIFEST.txt are written with slashes, from the repository root.
const thirdPartyDir = "third_party"

// manifestPath is the list of those files with their SHA-256.
const manifestPath = thirdPartyDir + "/MANIFEST.txt"

// manifestEntry is one line of MANIFEST.txt.
type manifestEntry struct {
	Path    string // from the repository root, for example third_party/wintun/0.14.1/amd64/wintun.dll
	Version string // of the package the file comes from
	Origin  string // where the package came from
	SHA256  string // of the file, in lower-case hex
	Licence string // of the file
}

// readManifest reads third_party/MANIFEST.txt in root. The entries come
// back sorted by path.
func readManifest(root string) (_ []manifestEntry, err error) {
	file, err := os.Open(filepath.Join(root, filepath.FromSlash(manifestPath)))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", manifestPath, err)
	}
	defer closeFile(file, &err)
	entries, err := parseManifest(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", manifestPath, err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, nil
}

// parseManifest reads the entries of MANIFEST.txt. Empty lines and lines
// that start with "#" are comments. Every other line has five fields,
// separated by " | ": path, version, origin, SHA-256 and licence.
func parseManifest(r io.Reader) ([]manifestEntry, error) {
	var entries []manifestEntry
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		entry, err := parseManifestLine(text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", line, err)
		}
		if seen[entry.Path] {
			return nil, fmt.Errorf("line %d: %s is listed twice", line, entry.Path)
		}
		seen[entry.Path] = true
		entries = append(entries, entry)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return entries, nil
}

// parseManifestLine parses one line of MANIFEST.txt.
func parseManifestLine(line string) (manifestEntry, error) {
	fields := strings.Split(line, " | ")
	if len(fields) != 5 {
		return manifestEntry{}, fmt.Errorf("need 5 fields separated by \" | \", found %d", len(fields))
	}
	for i, field := range fields {
		field = strings.TrimSpace(field)
		if field == "" {
			return manifestEntry{}, fmt.Errorf("field %d is empty", i+1)
		}
		fields[i] = field
	}
	entry := manifestEntry{
		Path:    fields[0],
		Version: fields[1],
		Origin:  fields[2],
		SHA256:  strings.ToLower(fields[3]),
		Licence: fields[4],
	}
	if err := checkManifestPath(entry.Path); err != nil {
		return manifestEntry{}, err
	}
	sum, err := hex.DecodeString(entry.SHA256)
	if err != nil || len(sum) != sha256.Size {
		return manifestEntry{}, fmt.Errorf("the SHA-256 %q is not 64 hex digits", fields[3])
	}
	return entry, nil
}

// checkManifestPath returns an error if p cannot be the path of a file
// under third_party/.
func checkManifestPath(p string) error {
	switch {
	case strings.EqualFold(p, manifestPath):
		return fmt.Errorf("%s lists the other files and is not listed itself", p)
	case p != path.Clean(p) || strings.Contains(p, "\\"):
		return fmt.Errorf("%q is not a clean path written with slashes", p)
	case !strings.HasPrefix(p, thirdPartyDir+"/"):
		return fmt.Errorf("%q is not under %s/", p, thirdPartyDir)
	}
	return nil
}

// checkManifest compares third_party/ in root with the entries of
// MANIFEST.txt, in both directions. Every listed file must be there and
// have its SHA-256. Nothing else may be in third_party/, except
// MANIFEST.txt itself. It returns all the problems at once.
func checkManifest(root string, entries []manifestEntry) error {
	_, err := checkManifestFor(root, entries, func(string) bool { return true })
	return err
}

// checkManifestFor is checkManifest for a tree from which files were taken
// away that the build does not need: a listed file for which needed says no
// may be missing. That is all it lets pass. A file that is there must have its
// SHA-256, whichever it is, and nothing else may be in third_party/. It returns
// how many of the listed files are there.
func checkManifestFor(root string, entries []manifestEntry, needed func(path string) bool) (int, error) {
	var problems []string
	there := 0
	listed := make(map[string]bool, len(entries))
	for _, entry := range entries {
		listed[entry.Path] = true
		sum, err := sha256File(filepath.Join(root, filepath.FromSlash(entry.Path)))
		switch {
		case errors.Is(err, fs.ErrNotExist) && !needed(entry.Path):
			continue
		case errors.Is(err, fs.ErrNotExist):
			problems = append(problems, fmt.Sprintf("%s is listed in MANIFEST.txt, but does not exist", entry.Path))
		case err != nil:
			problems = append(problems, fmt.Sprintf("%s: %v", entry.Path, err))
		case sum != entry.SHA256:
			problems = append(problems, fmt.Sprintf("%s does not match MANIFEST.txt: its SHA-256 is %s, the manifest says %s", entry.Path, sum, entry.SHA256))
		}
		there++
	}

	third := filepath.Join(root, thirdPartyDir)
	err := filepath.WalkDir(third, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == manifestPath {
			return nil
		}
		if !d.Type().IsRegular() {
			problems = append(problems, fmt.Sprintf("%s is in %s/ and is not a regular file", rel, thirdPartyDir))
		} else if !listed[rel] {
			problems = append(problems, fmt.Sprintf("%s is in %s/, but not in MANIFEST.txt", rel, thirdPartyDir))
		}
		return nil
	})
	if err != nil {
		return there, fmt.Errorf("%s/: %w", thirdPartyDir, err)
	}
	if len(problems) > 0 {
		return there, errors.New(strings.Join(problems, "\n"))
	}
	return there, nil
}

// sha256File returns the SHA-256 of a file, in lower-case hex.
func sha256File(name string) (_ string, err error) {
	file, err := os.Open(name)
	if err != nil {
		return "", err
	}
	defer closeFile(file, &err)
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func closeFile(file *os.File, err *error) {
	if closeErr := file.Close(); closeErr != nil {
		*err = errors.Join(*err, closeErr)
	}
}
