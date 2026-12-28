// Package version holds the version of the tuntap programs.
package version

// Version is the version of tuntap. A release changes it here, and in the two
// manifests that say it too: cmd/tuntap/tuntap.manifest (then "go run
// ./tools/build -resources") and android/AndroidManifest.xml. A test compares
// the three. The tag of the release is "v" and this.
const Version = "0.1.0"
