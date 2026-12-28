//go:build ((windows && (amd64 || arm64)) || (darwin && purego) || (linux && !android && purego)) && !production

package desktop

// productionBuild says that this is a development build: the web engine
// has its developer tools and its context menu. It is for a developer on
// a machine of tests, and never for a program that is given out.
const productionBuild = false
