package cli

// What a command says of an error, on Android (words_*.go). The commands are not
// in the app: they are here so that the package builds.
const (
	startHint       = "Open the app of tuntap."
	rightsHint      = "Only the app controls tuntap."
	unsupportedHint = "tuntap does not do that on Android."
)
