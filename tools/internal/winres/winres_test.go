package winres

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
)

const manifest = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security>
    <requestedPrivileges>
      <requestedExecutionLevel level="requireAdministrator" uiAccess="false"/>
    </requestedPrivileges>
  </security></trustInfo>
</assembly>
`

// example makes the resources of a program: a manifest and an icon of two
// images.
func example(t *testing.T) (Resources, []sign.Image) {
	t.Helper()
	var icons []sign.Image
	for _, c := range []struct {
		size int
		png  bool
	}{{16, false}, {32, true}} {
		img, err := sign.Plate(sign.Up, c.size, sign.InkDark)
		if err != nil {
			t.Fatal(err)
		}
		var im sign.Image
		if c.png {
			im, err = sign.PNG(img)
		} else {
			im, err = sign.DIB(img)
		}
		if err != nil {
			t.Fatal(err)
		}
		icons = append(icons, im)
	}
	return Resources{Manifest: []byte(manifest), Icons: icons}, icons
}

func TestCOFFIsAnObjectFileWithTheResources(t *testing.T) {
	r, icons := example(t)
	for _, goarch := range []string{"amd64", "arm64"} {
		obj, err := COFF(goarch, r)
		if err != nil {
			t.Fatalf("%s: %v", goarch, err)
		}
		f, err := pe.NewFile(bytes.NewReader(obj))
		if err != nil {
			t.Fatalf("%s: the object file cannot be read: %v", goarch, err)
		}
		want := uint16(pe.IMAGE_FILE_MACHINE_AMD64)
		if goarch == "arm64" {
			want = pe.IMAGE_FILE_MACHINE_ARM64
		}
		if f.Machine != want || len(f.Sections) != 1 {
			t.Fatalf("%s: the machine is %#x and there are %d sections", goarch, f.Machine, len(f.Sections))
		}
		s := f.Sections[0]
		if s.Name != ".rsrc" || s.Characteristics != pe.IMAGE_SCN_CNT_INITIALIZED_DATA|pe.IMAGE_SCN_MEM_READ {
			t.Errorf("%s: the section is %q with the characteristics %#x", goarch, s.Name, s.Characteristics)
		}
		// Four leaves: the manifest, the two images of the icon, and the group.
		relocs := s.Relocs
		if len(relocs) != 4 {
			t.Fatalf("%s: the relocations are %d, not 4", goarch, len(relocs))
		}
		if len(f.Symbols) != 4 {
			t.Fatalf("%s: there are %d symbols, not 4", goarch, len(f.Symbols))
		}
		data, err := s.Data()
		if err != nil {
			t.Fatal(err)
		}
		for i, rel := range relocs {
			sym := f.Symbols[rel.SymbolTableIndex]
			if sym.SectionNumber != 1 || sym.StorageClass != 3 || sym.Name != names[i] {
				t.Errorf("%s: the symbol of the relocation %d is %+v", goarch, i, sym)
			}
			// The relocation is at the place of a data entry, and the
			// symbol is at the place of its data.
			entry := int(rel.VirtualAddress)
			if data[entry] == 0 || binary.LittleEndian.Uint32(data[entry:]) != uint32(sym.Value) {
				t.Errorf("%s: the relocation %d is at %d and points at the data at %d",
					goarch, i, entry, sym.Value)
			}
		}
		tree := resources(t, data, 0)
		if len(tree.types) != 3 || tree.types[0] != rtIcon || tree.types[1] != rtGroupIcon ||
			tree.types[2] != rtManifest {
			t.Errorf("%s: the types of the resources are %v", goarch, tree.types)
		}
		if got := tree.data(rtManifest, 1); !bytes.Equal(got, []byte(manifest)) {
			t.Errorf("%s: the manifest in the tree is %q", goarch, got)
		}
		for i, im := range icons {
			if got := tree.data(rtIcon, uint32(i+1)); !bytes.Equal(got, im.Data) {
				t.Errorf("%s: the image %d of the icon is not in the tree", goarch, i+1)
			}
		}
		group := tree.data(rtGroupIcon, IDIApplication)
		if len(group) != 6+14*2 || binary.LittleEndian.Uint16(group[2:]) != 1 ||
			binary.LittleEndian.Uint16(group[4:]) != 2 || group[6] != 16 || group[20] != 32 ||
			binary.LittleEndian.Uint16(group[6+12:]) != 1 || binary.LittleEndian.Uint16(group[20+12:]) != 2 {
			t.Errorf("%s: the group of the icon is % x", goarch, group)
		}
	}
}

var names = []string{"rsrc1", "rsrc2", "rsrc3", "rsrc4"}

// The linker of Go reads the object file and writes the resources into
// the program. This builds a program for Windows from a package that has
// the object file, as tuntap has, and reads the resources from it.
func TestTheLinkerPutsTheResourcesIntoTheProgram(t *testing.T) {
	if testing.Short() {
		t.Skip("the link of two programs takes a moment")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("the go command is not installed")
	}
	r, icons := example(t)
	for _, goarch := range []string{"amd64", "arm64"} {
		obj, err := COFF(goarch, r)
		if err != nil {
			t.Fatal(err)
		}
		pkg := filepath.Join(t.TempDir(), "pkg")
		if err := os.Mkdir(pkg, 0o755); err != nil {
			t.Fatal(err)
		}
		write := func(name string, content []byte) {
			if err := os.WriteFile(filepath.Join(pkg, name), content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		// The go command links a file of resources into the package when
		// its name ends in _windows_<arch>.syso.
		write("go.mod", []byte("module res\n\ngo 1.27\n"))
		write("main.go", []byte("package main\n\nfunc main() {}\n"))
		write("rsrc_windows_"+goarch+".syso", obj)

		out := filepath.Join(filepath.Dir(pkg), "program.exe")
		cmd := exec.Command(goBin, "build", "-o", out, ".")
		cmd.Dir = pkg
		cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+goarch, "CGO_ENABLED=0",
			"GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: go build: %v\n%s", goarch, err, b)
		}
		f, err := pe.Open(out)
		if err != nil {
			t.Fatalf("%s: the program cannot be read: %v", goarch, err)
		}
		// Open until the test ends, so closed before the folder of the
		// test goes: on Windows a file that is open cannot be taken away.
		defer f.Close()
		var rsrc *pe.Section
		for _, s := range f.Sections {
			if s.Name == ".rsrc" {
				rsrc = s
			}
		}
		if rsrc == nil {
			t.Fatalf("%s: the program has no section .rsrc", goarch)
		}
		// A program of 64 bits has an optional header of the 64 bit form,
		// whose data directory says where the resources are.
		oh, ok := f.OptionalHeader.(*pe.OptionalHeader64)
		if !ok {
			t.Fatalf("%s: the optional header is %T", goarch, f.OptionalHeader)
		}
		if dd := oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]; dd.VirtualAddress != rsrc.VirtualAddress ||
			dd.Size != rsrc.VirtualSize {
			t.Errorf("%s: the data directory of the resources is %+v, the section is at %#x and holds %#x bytes",
				goarch, dd, rsrc.VirtualAddress, rsrc.VirtualSize)
		}
		tree := resources(t, mustData(t, rsrc), int(rsrc.VirtualAddress))
		if got := tree.data(rtManifest, 1); !bytes.Equal(got, []byte(manifest)) {
			t.Errorf("%s: the manifest of the program is %q", goarch, got)
		}
		for i, im := range icons {
			if got := tree.data(rtIcon, uint32(i+1)); !bytes.Equal(got, im.Data) {
				t.Errorf("%s: the image %d of the icon is not in the program", goarch, i+1)
			}
		}
		if got := tree.data(rtGroupIcon, IDIApplication); len(got) != 6+14*2 {
			t.Errorf("%s: the group of the icon is %d bytes", goarch, len(got))
		}
	}
}

func TestResourcesNeedAManifestAKnownArchitectureAndImages(t *testing.T) {
	r, icons := example(t)
	bad := []Resources{
		{Icons: icons},
		func() Resources { c := r; c.Manifest = nil; return c }(),
		{Manifest: r.Manifest, Icons: []sign.Image{{Width: 16, Height: 16, BitCount: 32}}},
		{Manifest: r.Manifest, Icons: []sign.Image{{Width: 300, Height: 16, BitCount: 32, Data: []byte{1}}}},
	}
	for i, c := range bad {
		if _, err := COFF("amd64", c); err == nil {
			t.Errorf("the resources %d give no error", i)
		}
	}
	if _, err := COFF("386", r); err == nil {
		t.Error("the architecture 386 gives no error")
	}
}

// ---- Reading the tree of the resources ----

type resource struct {
	types []uint32
	ids   map[uint32][]uint32
	leaf  map[[2]uint32][]byte
}

// resources reads the tree of the resources in data, which starts where
// the tree starts. In the section of an object file the addresses are
// places in the section. In a program they are addresses from the start
// of the program, and base is the address of the section.
func resources(t *testing.T, data []byte, base int) resource {
	t.Helper()
	r := resource{ids: map[uint32][]uint32{}, leaf: map[[2]uint32][]byte{}}
	u16 := func(at int) int { return int(binary.LittleEndian.Uint16(data[at:])) }
	u32 := func(at int) uint32 { return binary.LittleEndian.Uint32(data[at:]) }
	// An entry of a directory points at a directory, with the highest bit
	// set, or at a data entry; both are places from the start of the
	// tree. A data entry says where its data is, as an address.
	place := func(addr uint32) int { return int(addr &^ 0x80000000) }
	address := func(addr uint32) int { return int(addr) - base }
	var dir func(at int, path ...uint32)
	dir = func(at int, path ...uint32) {
		n := u16(at+12) + u16(at+14)
		for i := 0; i < n; i++ {
			e := at + 16 + 8*i
			id, to := u32(e), u32(e+4)
			p := append(append([]uint32(nil), path...), id)
			if to&0x80000000 != 0 {
				if len(p) == 1 {
					r.types = append(r.types, id)
				}
				r.ids[p[0]] = append(r.ids[p[0]], id)
				dir(place(to), p...)
				continue
			}
			entry := place(to)
			at := address(u32(entry))
			r.leaf[[2]uint32{p[0], p[1]}] = data[at : at+int(u32(entry+4))]
		}
	}
	dir(0)
	return r
}

func (r resource) data(typ, id uint32) []byte { return r.leaf[[2]uint32{typ, id}] }

func mustData(t *testing.T, s *pe.Section) []byte {
	t.Helper()
	data, err := s.Data()
	if err != nil {
		t.Fatal(err)
	}
	return data
}
