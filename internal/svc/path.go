package svc

import (
	"path"
	"slices"
	"strings"
)

// The PATH of the machine (playbook, M6): install puts the program folder
// in it, once, at the end, so that tuntap can be typed from any folder;
// uninstall takes the folder out again. It is a setting of the machine, in
// the registry (path_windows.go). What is decided about the list is here,
// with no system in it.
//
// Only the folder of the programs is put in: it is the one folder where only
// administrators can change the files (protectProgramFolder), so nothing can
// be planted on the PATH. It goes at the end, where it shadows no program of
// the system.

// pathKind is how the registry keeps a value of text. The kind of the PATH
// is kept as it is: a PATH with a variable of the environment in it (%...%)
// is an EXPAND, and must stay one, or the variable is never filled in.
const (
	pathKindString uint32 = 1 // REG_SZ
	pathKindExpand uint32 = 2 // REG_EXPAND_SZ
)

// pathWith is the PATH raw with the folder at its end, when no folder of it
// is the same. When one is, raw is given back as it is, and the kind too.
// The folders that are there keep what they say, and their order.
//
// A PATH that is not there (kind 0) gets the folder alone, as an EXPAND: that
// is what Windows makes. expand fills a variable of the environment in.
func pathWith(raw string, kind uint32, folder string, expand func(string) string) (
	string, uint32, bool) {
	want, folders := folderKey(folder), pathFolders(raw, expand)
	if slices.Contains(folders, want) {
		return raw, kind, false
	}
	if len(folders) == 0 || kind == 0 {
		return folder, pathKindExpand, true
	}
	return strings.TrimRight(raw, ";") + ";" + folder, kind, true
}

// pathWithout is the PATH raw without the folders that are the one given,
// and is given back as it is when none of them is. What is not the folder
// stays, in its order and as it is written: the PATH of a machine is not ours
// to change further. The PATH itself is never taken away: it can be left
// empty, and Windows then has no folder to look in.
func pathWithout(raw string, kind uint32, folder string, expand func(string) string) (
	string, uint32, bool) {
	want := folderKey(folder)
	var keep []string
	changed := false
	for _, part := range strings.Split(raw, ";") {
		written := strings.TrimSpace(part)
		if written == "" {
			continue
		}
		if folderKey(expand(written)) == want {
			changed = true
			continue
		}
		keep = append(keep, written)
	}
	if !changed {
		return raw, kind, false
	}
	return strings.Join(keep, ";"), kind, true
}

// pathFolders is the PATH as the folders it names, in one form (folderKey).
func pathFolders(raw string, expand func(string) string) []string {
	var out []string
	for _, part := range strings.Split(raw, ";") {
		if written := strings.TrimSpace(part); written != "" {
			out = append(out, folderKey(expand(written)))
		}
	}
	return out
}

// folderKey is a folder as folders are compared on Windows: without quotes,
// without the separators and dots that say nothing, and in one case.
func folderKey(folder string) string {
	folder = strings.Trim(strings.TrimSpace(folder), `"`)
	if folder == "" {
		return ""
	}
	// A separator at the end says nothing, but for the one of a root, "C:\".
	for len(folder) > 3 && strings.HasSuffix(folder, `\`) {
		folder = folder[:len(folder)-1]
	}
	// Windows takes a slash for a separator too. The folders are brought to
	// one form with slashes, which asks nothing of the system the program
	// runs on.
	return strings.ToLower(path.Clean(strings.ReplaceAll(folder, `\`, "/")))
}
