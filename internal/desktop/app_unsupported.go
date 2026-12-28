//go:build !((windows && (amd64 || arm64)) || (darwin && purego))

package desktop

// The window runs on 64-bit Windows (app_windows.go) and on macOS when
// the build has the tag purego, as tools/build gives it (app_darwin.go):
// Wails v3 does not support 32-bit Windows, and its engine on macOS and
// on Linux needs either cgo, which rule B3 forbids, or that tag. A build
// of macOS without the tag is one made by hand, and it says so and ends.
// For Linux the window is a proposal (docs/design/M9-linux.md, section 4).
func start(Options) error { return ErrUnsupported }
