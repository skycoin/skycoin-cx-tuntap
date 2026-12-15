// Package winres makes the resources of tuntap for Windows: the
// section of an object file that the Go linker puts into the program as its
// .rsrc section. It holds the application manifest, which makes Windows ask
// for administrator rights when the program starts, and the icon of the
// program.
//
// tools/build makes the objects for amd64 and for arm64, and keeps them
// in the repository next to the program, as rsrc_windows_<arch>.syso: the
// go command links each into the program it builds for that architecture
// ("go run ./tools/build -resources" makes them; a build checks that
// they are as this package makes them). The package needs only the
// standard library and the drawings of package sign.
package winres

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
)

// The types of the resources that are made, and the ID of the icon group.
const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtManifest  = 24

	langEnUS = 0x0409

	// IDIApplication is the ID of the icon group that Windows takes as
	// the icon of the program, and Wails as the icon of its windows.
	IDIApplication = 32512
)

// Resources is what goes into the resources of the program.
type Resources struct {
	// Manifest is the XML of the application manifest. It is required.
	Manifest []byte
	// Icons are the images of the icon of the program, the smallest
	// first. They are one icon group, with the ID IDIApplication.
	Icons []sign.Image
}

// COFF returns an object file for the Go architecture goarch, which is
// "amd64" or "arm64". It has one section, .rsrc, with the resources.
func COFF(goarch string, r Resources) ([]byte, error) {
	machine, reloc, err := machineOf(goarch)
	if err != nil {
		return nil, err
	}
	if len(r.Manifest) == 0 {
		return nil, errors.New("the application manifest is missing")
	}
	for i, im := range r.Icons {
		if im.Width < 1 || im.Width > 256 || im.Height < 1 || im.Height > 256 ||
			im.BitCount < 1 || im.BitCount > 32 || len(im.Data) == 0 {
			return nil, fmt.Errorf("the icon image %d is %d by %d with %d bits and %d bytes",
				i+1, im.Width, im.Height, im.BitCount, len(im.Data))
		}
	}

	// The tree of the resources: under the type, the name or the ID, and
	// under that the language.
	root := newDirectory()
	root.put(r.Manifest, rtManifest, 1, langEnUS)
	group := make([]byte, 6+14*len(r.Icons))
	binary.LittleEndian.PutUint16(group[2:], 1) // an icon
	binary.LittleEndian.PutUint16(group[4:], uint16(len(r.Icons)))
	for i, im := range r.Icons {
		root.put(im.Data, rtIcon, uint32(i+1), langEnUS)
		e := group[6+14*i:]
		e[0], e[1] = byte(im.Width), byte(im.Height) // 256 is written as 0
		binary.LittleEndian.PutUint16(e[4:], 1)      // the planes
		binary.LittleEndian.PutUint16(e[6:], uint16(im.BitCount))
		binary.LittleEndian.PutUint32(e[8:], uint32(len(im.Data)))
		binary.LittleEndian.PutUint16(e[12:], uint16(i+1))
	}
	if len(r.Icons) > 0 {
		root.put(group, rtGroupIcon, IDIApplication, langEnUS)
	}
	data, leaves, err := root.section()
	if err != nil {
		return nil, err
	}

	// Every data entry says where its data is, as an address from the
	// start of the program. In an object file that address is not known,
	// so the entry holds the place of the data in the section, and a
	// relocation tells the linker to add the address of the section.
	const (
		fileHeader = 20
		sectHeader = 40
		symbol     = 18
		relocEntry = 10
	)
	n := len(leaves)
	const header = fileHeader + sectHeader
	relocsAt := header + len(data)
	symbolsAt := relocsAt + relocEntry*n
	obj := make([]byte, symbolsAt+symbol*n+4)

	// The header of the object file.
	binary.LittleEndian.PutUint16(obj[0:], machine)
	binary.LittleEndian.PutUint16(obj[2:], 1) // one section
	binary.LittleEndian.PutUint32(obj[8:], uint32(symbolsAt))
	binary.LittleEndian.PutUint32(obj[12:], uint32(n))
	binary.LittleEndian.PutUint16(obj[16:], 0) // no optional header

	// The header of the section.
	s := obj[fileHeader:]
	copy(s[0:], ".rsrc")
	binary.LittleEndian.PutUint32(s[8:], uint32(len(data)))  // the virtual size
	binary.LittleEndian.PutUint32(s[16:], uint32(len(data))) // the size of the data
	binary.LittleEndian.PutUint32(s[20:], uint32(header))    // where the data is
	binary.LittleEndian.PutUint32(s[24:], uint32(relocsAt))  // where the relocations are
	binary.LittleEndian.PutUint16(s[32:], uint16(n))         // how many relocations
	binary.LittleEndian.PutUint32(s[36:], 0x40000040)        // data that is read

	copy(obj[header:], data)
	for i, leaf := range leaves {
		e := obj[relocsAt+relocEntry*i:]
		binary.LittleEndian.PutUint32(e[0:], uint32(leaf.entry)) // what is relocated
		binary.LittleEndian.PutUint32(e[4:], uint32(i))          // by the symbol i
		binary.LittleEndian.PutUint16(e[8:], reloc)

		// The symbol i is the data of the leaf i: in this section, at
		// its place in it. Its name is in the symbol, as it is short.
		// It is static, and has no auxiliary symbol.
		y := obj[symbolsAt+symbol*i:]
		copy(y[0:], fmt.Sprintf("rsrc%d", i+1))
		binary.LittleEndian.PutUint32(y[8:], uint32(leaf.at))
		binary.LittleEndian.PutUint16(y[12:], 1) // the section
		binary.LittleEndian.PutUint16(y[14:], 0) // no type
		y[16], y[17] = 3, 0
	}
	// The table of the names of the symbols is empty: it holds only its
	// own size.
	binary.LittleEndian.PutUint32(obj[len(obj)-4:], 4)
	return obj, nil
}

// machineOf gives the machine of the object file for a Go architecture,
// and the type of the relocation that adds the address of the section.
func machineOf(goarch string) (machine, reloc uint16, err error) {
	switch goarch {
	case "amd64":
		return 0x8664, 0x0003, nil // IMAGE_REL_AMD64_ADDR32NB
	case "arm64":
		return 0xaa64, 0x0002, nil // IMAGE_REL_ARM64_ADDR32NB
	}
	return 0, 0, fmt.Errorf("resources are made for amd64 and arm64, not %q", goarch)
}

// ---- The tree of the resources ----

// directory is one directory of the tree. Its entries are in the order of
// their IDs, as Windows wants them.
type directory struct {
	ids  []uint32
	next map[uint32]*directory
	data map[uint32][]byte
	at   int // its place in the section
}

func newDirectory() *directory {
	return &directory{next: map[uint32]*directory{}, data: map[uint32][]byte{}}
}

// put puts the data at the end of the path: the type, the ID, and what
// comes under it. The paths are those of this package, and each is used
// once with data.
func (d *directory) put(data []byte, path ...uint32) {
	for len(path) > 1 {
		id := path[0]
		child, ok := d.next[id]
		if !ok {
			child = newDirectory()
			d.next[id] = child
			d.add(id)
		}
		d = child
		path = path[1:]
	}
	id := path[0]
	if _, ok := d.data[id]; !ok {
		d.add(id)
	}
	d.data[id] = data
}

func (d *directory) add(id uint32) {
	for _, have := range d.ids {
		if have == id {
			return
		}
	}
	d.ids = append(d.ids, id)
}

// leaf is the data of one leaf of the tree, and where its data entry is.
type leaf struct {
	data  []byte
	at    int // the place of the data
	entry int // the place of the data entry
}

// section lays the tree out: every directory, then every data entry, then
// the data with a multiple of four bytes. It returns the section, and the
// leaves in the order of their entries.
func (root *directory) section() ([]byte, []leaf, error) {
	var dirs []*directory
	var walk func(*directory)
	walk = func(d *directory) {
		dirs = append(dirs, d)
		sort.Slice(d.ids, func(i, j int) bool { return d.ids[i] < d.ids[j] })
		for _, id := range d.ids {
			if child, ok := d.next[id]; ok {
				walk(child)
			}
		}
	}
	walk(root)

	at := 0
	for _, d := range dirs {
		d.at = at
		at += 16 + 8*len(d.ids)
	}
	var leaves []leaf
	entries := map[*directory]map[uint32]int{}
	for _, d := range dirs {
		for _, id := range d.ids {
			data, ok := d.data[id]
			if !ok {
				continue
			}
			if entries[d] == nil {
				entries[d] = map[uint32]int{}
			}
			entries[d][id] = at
			leaves = append(leaves, leaf{data: data, entry: at})
			at += 16
		}
	}
	dataAt := align(at, 4)
	for i := range leaves {
		leaves[i].at = dataAt
		dataAt = align(dataAt+len(leaves[i].data), 4)
	}
	out := make([]byte, dataAt)
	for _, d := range dirs {
		o := d.at
		binary.LittleEndian.PutUint16(out[o+12:], 0) // no entry with a name
		binary.LittleEndian.PutUint16(out[o+14:], uint16(len(d.ids)))
		for i, id := range d.ids {
			e := out[o+16+8*i:]
			binary.LittleEndian.PutUint32(e[0:], id)
			if child, ok := d.next[id]; ok {
				// The highest bit says that this is a directory.
				binary.LittleEndian.PutUint32(e[4:], 0x80000000|uint32(child.at))
			} else {
				binary.LittleEndian.PutUint32(e[4:], uint32(entries[d][id]))
			}
		}
	}
	for _, l := range leaves {
		e := out[l.entry:]
		binary.LittleEndian.PutUint32(e[0:], uint32(l.at)) // what the relocation changes
		binary.LittleEndian.PutUint32(e[4:], uint32(len(l.data)))
		copy(out[l.at:], l.data)
	}
	return out, leaves, nil
}

func align(at, to int) int { return (at + to - 1) / to * to }
