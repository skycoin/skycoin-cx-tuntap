// Package version holds the version of the tuntap programs.
package version

// The version of tuntap, and its number for Android. A release changes the two
// here and nowhere else: tools/build gives them to the APK of Android, and to the
// resource files of Windows (then "go run ./tools/build -resources"). The tag of
// the release is "v" and Version.
//
// Code is Version as one number, 10000 for the first part, 100 for the second and
// 1 for the third. Android installs an update only when it is not smaller. A test
// compares the two.
//
// F-Droid reads both lines in the source of each tag, with the patterns of
// UpdateCheckData in android/fdroid/com.skycoin.tuntap.yml. They stay as they
// are written: a name, "=" and the value.
const (
	Version = "0.1.1"
	Code    = 101
)
