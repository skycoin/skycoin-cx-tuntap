package server

import "io"

// The words of the service on Android (words_*.go), which has none: they are
// here so that the package builds.

const serviceLine = "run as the service of the system"

func saidWith(error) string { return "" }

const driverHeader = "tuntap said:"

func afterInstall(io.Writer) {}

func afterUninstall(io.Writer) {}
