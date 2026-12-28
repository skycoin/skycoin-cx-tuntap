//go:build ((windows && (amd64 || arm64)) || (darwin && purego) || (linux && !android && purego)) && production

package desktop

// productionBuild says that the developer tools and the context menu of
// the web engine are out: tools/build builds tuntap so, and nothing
// else should.
const productionBuild = true
