package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
)

// F-Droid builds the APK of a release again, puts the signature of ours onto its
// own, and gives out ours when the signature is good there. So a signed APK must
// be the unsigned one with the block of the signatures in it, and no other
// change (source.android.com, "APK signature scheme v2"):
//
//	the files | zeros | block of the signatures | list of the files | end
//
// The end says where the list begins, and is the one place that differs. The
// zeros are of apksigner: its block begins at a full 4096 bytes.

const (
	// endLen is the length of the end of a ZIP file without a comment, and
	// endMagic how it begins. Where the list begins is at listAt in it.
	endLen   = 22
	endMagic = "PK\x05\x06"
	listAt   = 16
	// blockMagic ends the block of the signatures. Its length is in front of it,
	// and once more at the start of the block, which that length leaves out.
	blockMagic = "APK Sig Block 42"
	blockStep  = 4096
)

// listOf is where the list of the files begins in the APK.
func listOf(apk []byte) (int, error) {
	end := len(apk) - endLen
	if end < 0 || string(apk[end:end+len(endMagic)]) != endMagic {
		return 0, errors.New("is not a ZIP file without a comment")
	}
	list := binary.LittleEndian.Uint32(apk[end+listAt:])
	if uint64(list) > uint64(end) {
		return 0, errors.New("says that its list begins after its end")
	}
	return int(list), nil
}

// blockOf is where the block of the signatures begins in the APK, whose list of
// the files begins at list, right behind the block.
func blockOf(apk []byte, list int) (int, error) {
	tail := len(blockMagic) + 8
	if list < tail+8 || string(apk[list-len(blockMagic):list]) != blockMagic {
		return 0, errors.New("has no signature v2 or v3")
	}
	size := binary.LittleEndian.Uint64(apk[list-tail:])
	if size < uint64(tail) || size > uint64(list-8) ||
		binary.LittleEndian.Uint64(apk[list-int(size)-8:]) != size {
		return 0, errors.New("has a block of signatures with a wrong length")
	}
	return list - int(size) - 8, nil
}

// fits says whether the signed APK is the unsigned one with a block of
// signatures, and nothing else.
func fits(signed, unsigned []byte) error {
	list, err := listOf(signed)
	if err != nil {
		return fmt.Errorf("the signed APK %w", err)
	}
	block, err := blockOf(signed, list)
	if err != nil {
		return fmt.Errorf("the signed APK %w", err)
	}
	files, err := listOf(unsigned)
	if err != nil {
		return fmt.Errorf("the unsigned APK %w", err)
	}
	zeros := block - files
	end := bytes.Clone(unsigned[files:])
	binary.LittleEndian.PutUint32(end[len(end)-endLen+listAt:], uint32(list))
	if zeros < 0 || zeros >= blockStep || !bytes.Equal(signed[:files], unsigned[:files]) ||
		!bytes.Equal(signed[files:block], make([]byte, zeros)) || !bytes.Equal(signed[list:], end) {
		return errors.New("more than the block of the signatures was changed, and F-Droid would refuse the APK")
	}
	return nil
}

// fitsUnsigned is fits for two files.
func fitsUnsigned(signed, unsigned string) error {
	with, err := os.ReadFile(signed)
	if err != nil {
		return err
	}
	without, err := os.ReadFile(unsigned)
	if err != nil {
		return err
	}
	if err := fits(with, without); err != nil {
		return fmt.Errorf("the signature of %s does not fit %s: %w", signed, unsigned, err)
	}
	return nil
}
