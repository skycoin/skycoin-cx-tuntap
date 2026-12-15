package cxmgr

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestRuleC2PacketPathAndCXManagerImportNothingFromEachOther enforces
// playbook rule C2: the packet path (internal/device, internal/filter and
// internal/forward, the stack behind the adapter) and the CX manager
// (internal/cxmgr) import nothing from each other, directly or through
// other packages of this module. It reads every non-test Go file across all
// operating systems. The stack is where internal/transport was before
// M-Fixing, part 6 (docs/design/M-Fixing.md, section 9).
func TestRuleC2PacketPathAndCXManagerImportNothingFromEachOther(t *testing.T) {
	const module = "github.com/skycoin/skycoin-cx-tuntap/"
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}

	// Build the internal import graph from every non-test Go file under
	// internal/, regardless of build tags, so platform-specific files are
	// checked too.
	imports := map[string]map[string]bool{}
	fset := token.NewFileSet()
	err = filepath.WalkDir(filepath.Join(root, "internal"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		pkg := filepath.ToSlash(rel)
		if imports[pkg] == nil {
			imports[pkg] = map[string]bool{}
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			target, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if rest, ok := strings.CutPrefix(target, module); ok {
				imports[pkg][rest] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	isPacketPath := func(pkg string) bool {
		for _, prefix := range []string{"internal/device", "internal/filter", "internal/forward"} {
			if pkg == prefix || strings.HasPrefix(pkg, prefix+"/") {
				return true
			}
		}
		return false
	}
	isCXManager := func(pkg string) bool {
		return pkg == "internal/cxmgr" || strings.HasPrefix(pkg, "internal/cxmgr/")
	}

	// Make sure both sides were actually found so a rename cannot hide a violation.
	var packetPkgs, cxPkgs []string
	for pkg := range imports {
		if isPacketPath(pkg) {
			packetPkgs = append(packetPkgs, pkg)
		}
		if isCXManager(pkg) {
			cxPkgs = append(cxPkgs, pkg)
		}
	}
	if len(packetPkgs) == 0 {
		t.Fatal("found no packet-path packages under internal/")
	}
	if len(cxPkgs) == 0 {
		t.Fatal("found no CX manager packages under internal/")
	}

	check := func(start string, forbidden func(string) bool) {
		seen := map[string]bool{start: true}
		type step struct {
			pkg  string
			path []string
		}
		queue := []step{{pkg: start, path: []string{start}}}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for next := range imports[cur.pkg] {
				chain := append(append([]string(nil), cur.path...), next)
				if forbidden(next) {
					t.Errorf("rule C2 violated: %s", strings.Join(chain, " -> "))
					continue
				}
				if !seen[next] {
					seen[next] = true
					queue = append(queue, step{pkg: next, path: chain})
				}
			}
		}
	}

	for _, pkg := range cxPkgs {
		check(pkg, isPacketPath)
	}
	for _, pkg := range packetPkgs {
		check(pkg, isCXManager)
	}
}
