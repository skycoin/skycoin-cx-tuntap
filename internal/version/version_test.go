package version

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestTheNumberIsTheVersion: Android and F-Droid tell an update by the number.
func TestTheNumberIsTheVersion(t *testing.T) {
	var major, minor, patch int
	if n, err := fmt.Sscanf(Version, "%d.%d.%d", &major, &minor, &patch); err != nil || n != 3 ||
		fmt.Sprintf("%d.%d.%d", major, minor, patch) != Version || minor > 99 || patch > 99 {
		t.Fatalf("the version is %q; want three numbers, the last two below 100", Version)
	}
	if want := major*10000 + minor*100 + patch; Code != want {
		t.Errorf("the number of the version %s is %d, want %d", Version, Code, want)
	}
}

// TestTheManifestsLeaveTheVersionToTheBuild: the version stands in version.go
// alone, and tools/build puts it into the two manifests.
func TestTheManifestsLeaveTheVersionToTheBuild(t *testing.T) {
	for file, bad := range map[string]string{
		"../../android/AndroidManifest.xml": `android:version(Code|Name)`,
		"../../cmd/tuntap/tuntap.manifest":  `name="skycoin\.tuntap\.tuntap" version="[^"]*[1-9]`,
	} {
		text, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if found := regexp.MustCompile(bad).Find(text); found != nil {
			t.Errorf("%s says a version, %s: it is said in internal/version alone", file, found)
		}
	}
}

// TestFDroidReadsTheVersion: the patterns of the recipe find both in version.go,
// as the program of F-Droid that looks for new versions uses them.
func TestFDroidReadsTheVersion(t *testing.T) {
	recipe, err := os.ReadFile("../../android/fdroid/com.skycoin.tuntap.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, line, found := strings.Cut(string(recipe), "\nUpdateCheckData: ")
	line, _, _ = strings.Cut(line, "\n")
	fields := strings.Split(line, "|")
	if !found || len(fields) != 4 {
		t.Fatalf("the recipe has the UpdateCheckData %q, want a file and a pattern for the "+
			"number, and the same for the version", line)
	}
	for i, want := range []string{strconv.Itoa(Code), Version} {
		text, err := os.ReadFile("../../" + fields[2*i])
		if err != nil {
			t.Fatal(err)
		}
		got := regexp.MustCompile(fields[2*i+1]).FindStringSubmatch(string(text))
		if len(got) != 2 || got[1] != want {
			t.Errorf("the pattern %s finds %q in %s, want %q", fields[2*i+1], got, fields[2*i], want)
		}
	}
}
