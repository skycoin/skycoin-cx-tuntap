package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

// signedWith is the APK with a block of signatures in it, as apksigner puts it
// there: after zeros, and with the list of the files moved behind it.
func signedWith(unsigned []byte, zeros int, signature string) []byte {
	list := int(binary.LittleEndian.Uint32(unsigned[len(unsigned)-endLen+listAt:]))
	size := binary.LittleEndian.AppendUint64(nil, uint64(len(signature)+8+len(blockMagic)))
	block := bytes.Join([][]byte{make([]byte, zeros), size, []byte(signature), size, []byte(blockMagic)}, nil)
	apk := bytes.Join([][]byte{unsigned[:list], block, unsigned[list:]}, nil)
	binary.LittleEndian.PutUint32(apk[len(apk)-endLen+listAt:], uint32(list+len(block)))
	return apk
}

// TestFits: a signature may add its block and nothing else, or F-Droid cannot put
// it onto the APK that it built.
func TestFits(t *testing.T) {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, name := range []string{"classes.dex", "lib/arm64-v8a/libcx.so"} {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write([]byte("what is in " + name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	unsigned := buf.Bytes()
	good := signedWith(unsigned, 100, "a signature")
	changed := func(at int) []byte {
		apk := bytes.Clone(good)
		apk[at] ^= 1
		return apk
	}
	list, err := listOf(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		signed []byte
		want   string // "" when it fits
	}{
		{"a block", good, ""},
		{"a block without zeros before it", signedWith(unsigned, 0, "a signature"), ""},
		{"the most zeros", signedWith(unsigned, blockStep-1, "a signature"), ""},
		{"too many zeros", signedWith(unsigned, blockStep, "a signature"), "more than the block"},
		{"no signature", unsigned, "has no signature"},
		{"a file is another", changed(40), "more than the block"},
		{"no zero before the block", changed(list + 50), "more than the block"},
		{"the list of the files is another", changed(len(good) - endLen - 3), "more than the block"},
		{"the end is another", changed(len(good) - endLen + 9), "more than the block"},
		{"the length of the block is another", changed(list + 100), "a wrong length"},
		{"cut", good[:len(good)-1], "is not a ZIP"},
		{"nothing", nil, "is not a ZIP"},
	} {
		err := fits(test.signed, unsigned)
		if test.want == "" && err != nil || test.want != "" && (err == nil || !strings.Contains(err.Error(), test.want)) {
			t.Errorf("%s: %v, want %q", test.name, err, test.want)
		}
	}
	// What F-Droid builds must be what was signed.
	other := bytes.Clone(unsigned)
	other[40] ^= 1
	if fits(good, other) == nil {
		t.Error("a signature fits an APK with another file")
	}
}
