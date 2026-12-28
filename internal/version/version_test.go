package version

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestTheManifestsSayTheVersion: Windows and Android read the version from the
// manifest of the program, which no build changes.
func TestTheManifestsSayTheVersion(t *testing.T) {
	var major, minor, patch int
	if n, err := fmt.Sscanf(Version, "%d.%d.%d", &major, &minor, &patch); err != nil || n != 3 ||
		fmt.Sprintf("%d.%d.%d", major, minor, patch) != Version || minor > 99 || patch > 99 {
		t.Fatalf("the version is %q; want three numbers, the last two below 100", Version)
	}
	for file, want := range map[string]string{
		"../../cmd/tuntap/tuntap.manifest": `name="skycoin.tuntap.tuntap" version="` + Version + `.0"`,
		// Android installs an update only when this number is not smaller.
		"../../android/AndroidManifest.xml": fmt.Sprintf("android:versionCode=\"%d\"\n    android:versionName=%q",
			major*10000+minor*100+patch, Version),
	} {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.ReplaceAll(string(text), "\r\n", "\n"), want) {
			t.Errorf("%s does not say %s", file, want)
		}
	}
}
