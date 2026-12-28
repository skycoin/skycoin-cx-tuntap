package main

// The resources of tuntap for 64-bit Windows: what Windows reads from the
// program before it runs anything. The manifest makes Windows ask for the
// rights of an administrator when the program starts, and draw the window
// as sharp as the screen is. The icon is the sign of a tunnel that is up.
//
// The resources are in the repository as two object files next to the
// program, rsrc_windows_<arch>.syso, which the go command links into it
// for that architecture, and for no other target. They are made here, from the manifest and from
// the sign, and are never changed by hand:
//
//	go run ./tools/build -resources
//
// The version in the manifest is 0.0.0.0 there, and the one of internal/version
// in the object files.
//
// It runs on every system. A build checks that the files are what this
// tool makes, so that a change to the manifest or to the sign never goes
// out half.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"github.com/skycoin/skycoin-cx-tuntap/internal/sign"
	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
	"github.com/skycoin/skycoin-cx-tuntap/tools/internal/winres"
)

// guiDir is the folder of the program, with its manifest and its resource
// files.
const guiDir = "cmd/tuntap"

// guiArches are the architectures for which the program has a window, and
// so the manifest that asks for the rights of an administrator: 64-bit
// Windows only (docs/design/M5-desktop-gui.md). Anywhere else it is a
// program of the console, which asks for nothing by itself.
var guiArches = []string{"amd64", "arm64"}

// exeIconSizes are the sizes of the icon of the program: Windows takes
// the one that fits, from a title bar to the extra-large icons of
// Explorer.
var exeIconSizes = []int{16, 24, 32, 48, 64, 128, 256}

// resources makes the resource files of tuntap, and says which it
// changed.
func resources(root string) error {
	changed, err := writeResources(root)
	if err != nil {
		return err
	}
	for _, arch := range guiArches {
		name := filepath.ToSlash(filepath.Join(guiDir, resourceName(arch)))
		if changed[arch] {
			fmt.Println("made", name)
		} else {
			fmt.Println(name, "is as this tool makes it")
		}
	}
	return nil
}

// resourceName is the name of the resource file for the architecture, as
// the go command knows it: it links the file into the program it builds
// for Windows on that architecture, and for nothing else.
func resourceName(arch string) string {
	return "rsrc_windows_" + arch + ".syso"
}

// noVersion is what tuntap.manifest has in the place of the version.
const noVersion = `name="skycoin.tuntap.tuntap" version="0.0.0.0"`

// withVersion is the manifest with the version of internal/version in it.
func withVersion(manifest []byte) ([]byte, error) {
	if n := bytes.Count(manifest, []byte(noVersion)); n != 1 {
		return nil, fmt.Errorf("tuntap.manifest has %s %d times, want it once: "+
			"the version comes from internal/version", noVersion, n)
	}
	return bytes.Replace(manifest, []byte(noVersion),
		[]byte(`name="skycoin.tuntap.tuntap" version="`+version.Version+`.0"`), 1), nil
}

// resourceFiles makes the object files of the resources, by
// architecture.
func resourceFiles(root string) (map[string][]byte, error) {
	manifest, err := os.ReadFile(filepath.Join(root, guiDir, "tuntap.manifest"))
	if err != nil {
		return nil, err
	}
	if manifest, err = withVersion(manifest); err != nil {
		return nil, err
	}
	var icons []sign.Image
	for _, size := range exeIconSizes {
		img, err := sign.Plate(sign.Up, size, sign.InkDark)
		if err != nil {
			return nil, err
		}
		dib, err := sign.DIB(img)
		if err != nil {
			return nil, err
		}
		icons = append(icons, dib)
	}
	files := make(map[string][]byte, len(guiArches))
	for _, arch := range guiArches {
		obj, err := winres.COFF(arch, winres.Resources{Manifest: manifest, Icons: icons})
		if err != nil {
			return nil, err
		}
		files[arch] = obj
	}
	return files, nil
}

// writeResources makes the resource files and writes those that differ
// into the folder of the program. It returns, for each architecture,
// whether the file changed.
func writeResources(root string) (map[string]bool, error) {
	files, err := resourceFiles(root)
	if err != nil {
		return nil, err
	}
	changed := make(map[string]bool, len(guiArches))
	for _, arch := range guiArches {
		path := filepath.Join(root, guiDir, resourceName(arch))
		have, err := os.ReadFile(path)
		if err != nil || !bytes.Equal(have, files[arch]) {
			if err := os.WriteFile(path, files[arch], 0o644); err != nil {
				return nil, err
			}
			changed[arch] = true
		}
	}
	return changed, nil
}

// checkResources says whether the resource files in the folder of the
// program are what this tool makes from the manifest and the sign.
func checkResources(root string) error {
	files, err := resourceFiles(root)
	if err != nil {
		return err
	}
	for _, arch := range guiArches {
		name := filepath.ToSlash(filepath.Join(guiDir, resourceName(arch)))
		have, err := os.ReadFile(filepath.Join(root, guiDir, resourceName(arch)))
		if err != nil {
			return fmt.Errorf("%s cannot be read: %w", name, err)
		}
		if !bytes.Equal(have, files[arch]) {
			return fmt.Errorf("%s is not what tools/build makes from tuntap.manifest "+
				"and the sign of tuntap: run  go run ./tools/build -resources  and commit the files", name)
		}
	}
	return nil
}
