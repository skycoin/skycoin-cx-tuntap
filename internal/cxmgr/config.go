package cxmgr

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
)

// ErrInvalid marks an error that says what is wrong with a CX instance.
var ErrInvalid = errors.New("invalid CX instance")

// The limits of the CX instances (docs/design/M4-cx-manager.md,
// sections 3 and 7).
const (
	// MaxInstances is how many CX instances config.json may name.
	MaxInstances = 64
	// MaxName is how long the name of a CX instance may be.
	MaxName = 32
	// MaxFile is how long the name of a .cx file may be, as config.json
	// keeps it: from the folder of the CX programs.
	MaxFile = 260
	// MaxArgs is how many arguments a CX program may get, MaxArg how long
	// each one may be, and MaxArgsTotal how many bytes all of them may take
	// together (leaving room for flags, paths, "++" prefixes and quoting
	// within Windows' 32,767-character command-line limit, S4-16).
	MaxArgs      = 64
	MaxArg       = 4096
	MaxArgsTotal = 16384
	// MaxLibraries is how many system libraries of cx an instance may
	// enable.
	MaxLibraries = 16
	// MaxRemote is the most addresses that an instance can be open to.
	MaxRemote = 16
	// RemoteAny, alone in "remote", opens an instance to every peer of
	// the machine.
	RemoteAny = "any"

	// DefaultMemory is the most a CX process may use when its instance
	// names no limit: 256 MiB. cx allocates a heap of 64 MiB when a
	// program loads, and the program takes some 20 MiB besides.
	DefaultMemory uint64 = 256 << 20
	// MinMemory is the smallest limit an instance may name, and
	// MaxMemory the largest. A smaller limit than 64 MiB ends every
	// program of cx at its start, and says that a size was not written in
	// bytes.
	MinMemory uint64 = 64 << 20
	MaxMemory uint64 = 1 << 40
)

// RunName is the name that no saved instance may have. "cx run" starts a
// program once, and /v1/cx/run is its path in the API.
const RunName = "run"

// windowsDevices are the names that Windows keeps for its devices: a file
// or a folder with one of them, with an extension after it or not, is the
// device and not a file in the folder. An instance name becomes the name
// of its folder and of its log, and each part of a .cx file's path names a
// folder or the file, so both are checked: what the manager names must be
// what Windows opens.
var windowsDevices = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true, "clock$": true,
	"conin$": true, "conout$": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true,
	"com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true,
	"lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// isWindowsDevice says whether name is a name that Windows reads as a
// device, also with an extension after it, as "nul.txt". It is asked of a
// name and of each part of a path.
func isWindowsDevice(name string) bool {
	device, _, _ := strings.Cut(name, ".")
	return windowsDevices[strings.ToLower(device)]
}

// Restart is what the manager does when an instance ended by itself
// (docs/design/M4-cx-manager.md, section 6).
type Restart string

const (
	// RestartNever does nothing: the instance stays "exited" until it is
	// started again.
	RestartNever Restart = "never"
	// RestartOnFailure starts the instance again when it ended with
	// another code than 0, or by a signal.
	RestartOnFailure Restart = "on-failure"
	// RestartAlways starts the instance again, however it ended.
	RestartAlways Restart = "always"
)

// Instance is one CX program instance: what config.json keeps of it,
// and what the manager runs it with (docs/design/M4-cx-manager.md,
// section 3).
type Instance struct {
	// Name is how the CLI and the API name the instance: 1 to 32 of the
	// letters in lower case, digits, "-" and "_", and not "run".
	Name string `json:"name"`
	// File is the program of the instance: a .cx file in the folder of
	// the CX programs, named from there, as "worker.cx" or "net/server.cx".
	File string `json:"file"`
	// Args are the arguments of the program, as it reads them with
	// os.ArgRead of cx. An empty argument cannot be given.
	Args []string `json:"args"`
	// Autostart says that the server starts the instance at its start.
	Autostart bool `json:"autostart"`
	// Restart says what the manager does when the process ended by
	// itself.
	Restart Restart `json:"restart"`
	// Memory is the most the process may use, in bytes.
	Memory uint64 `json:"memory"`
	// Enable names the system libraries of cx that the program may call,
	// or single operations of them, as "--enable" of cx takes them: for
	// example "file", "net" or "cipher.HashStateNew". With none, a
	// program reaches no file, no network and no command.
	Enable []string `json:"enable"`
	// Events names what the process is told of, as lines on its standard
	// input: "tunnel", "peers" and "conns"
	// (docs/design/CX-and-the-tunnel.md, section 4). With none it is told
	// nothing.
	Events []string `json:"events"`
	// Control names what the program may ask of the server, with a line
	// that begins with "@tuntap " on its standard output: "status",
	// "lists", "peers" and "tunnel" (docs/design/CX-and-the-tunnel.md,
	// section 5). With none it may ask nothing.
	Control []string `json:"control"`
	// Remote names the peers that may start, stop and restart the
	// instance and read its state and its log from their own machine, by
	// their addresses in the tunnel, or is the one word "any" for every
	// peer of the machine (docs/design/CX-and-the-tunnel.md, section 6).
	// With none, no other machine can do anything with it.
	Remote []string `json:"remote"`
}

// Filled is the instance as the server writes it: every field that may be
// left out in config.json has its value. It changes nothing else, so it is
// also what an instance gets before it is validated.
func (i Instance) Filled() Instance {
	if i.Restart == "" {
		i.Restart = RestartNever
	}
	if i.Memory == 0 {
		i.Memory = DefaultMemory
	}
	if i.Args == nil {
		i.Args = []string{}
	}
	if i.Enable == nil {
		i.Enable = []string{}
	}
	if i.Events == nil {
		i.Events = []string{}
	}
	if i.Control == nil {
		i.Control = []string{}
	}
	if i.Remote == nil {
		i.Remote = []string{}
	}
	return i
}

// Validate reports what cannot be used in the instance. It takes the
// instance as it is written, with every field set (Filled), and changes
// nothing.
func (i Instance) Validate() error {
	if !ValidName(i.Name) {
		return fmt.Errorf("an instance is named %q: %s", i.Name, nameRule(i.Name))
	}
	what := "instance " + strconv.Quote(i.Name) + " "
	if err := checkFile(i.File); err != nil {
		return fmt.Errorf("%s%s", what, err)
	}
	if len(i.Args) > MaxArgs {
		return fmt.Errorf("%shas %d arguments, and at most %d are allowed",
			what, len(i.Args), MaxArgs)
	}
	totalArgs := 0
	for _, arg := range i.Args {
		switch {
		case arg == "":
			return fmt.Errorf(`%shas an empty argument. cx gives a program an `+
				`argument with "++" in front, and "++" alone is no argument`, what)
		case len(arg) > MaxArg:
			return fmt.Errorf("%shas an argument with %d bytes, and at most %d "+
				"are allowed", what, len(arg), MaxArg)
		case strings.ContainsRune(arg, 0):
			return fmt.Errorf("%shas an argument with a NUL in it", what)
		}
		totalArgs += len(arg)
	}
	if totalArgs > MaxArgsTotal {
		return fmt.Errorf("%shas %d bytes of arguments in all, and at most %d "+
			"are allowed", what, totalArgs, MaxArgsTotal)
	}
	switch i.Restart {
	case RestartNever, RestartOnFailure, RestartAlways:
	default:
		return fmt.Errorf("%shas the restart policy %q, and it is %q, %q or %q",
			what, i.Restart, RestartNever, RestartOnFailure, RestartAlways)
	}
	if i.Memory < MinMemory || i.Memory > MaxMemory {
		return fmt.Errorf("%shas the memory limit %d, and it is in bytes, "+
			"from %d to %d", what, i.Memory, MinMemory, MaxMemory)
	}
	if len(i.Enable) > MaxLibraries {
		return fmt.Errorf("%senables %d libraries, and at most %d are allowed",
			what, len(i.Enable), MaxLibraries)
	}
	seen := make(map[string]bool, len(i.Enable))
	for _, name := range i.Enable {
		switch {
		case seen[name]:
			return fmt.Errorf("%senables %q twice", what, name)
		case !cxEnabledName(name):
			return fmt.Errorf("%senables %q: it names a system library of cx, "+
				"or one operation of one, as cx takes them in --enable: the "+
				`library in lower case letters, as "file", or the library and `+
				`the operation, as "cipher.HashStateNew"`, what, name)
		}
		seen[name] = true
	}
	if err := checkWords(i.Events, eventKinds); err != nil {
		return fmt.Errorf("%sis told the events %s", what, err)
	}
	if err := checkWords(i.Control, controlWords); err != nil {
		return fmt.Errorf("%shas the control %s", what, err)
	}
	if err := checkRemote(i.Remote); err != nil {
		return fmt.Errorf("%sis open to %s", what, err)
	}
	return nil
}

// checkRemote says what is wrong with what an instance is open to: the
// word "any" alone, or addresses. An address is one address of a peer in
// the tunnel, written as the server writes it: no network, no name, and
// none twice.
func checkRemote(addresses []string) error {
	if len(addresses) > MaxRemote {
		return fmt.Errorf("%d addresses, and at most %d are allowed", len(addresses), MaxRemote)
	}
	if slices.Contains(addresses, RemoteAny) {
		if len(addresses) > 1 {
			return fmt.Errorf("%q and addresses: %q alone is every peer", RemoteAny, RemoteAny)
		}
		return nil
	}
	for n, text := range addresses {
		addr, err := netip.ParseAddr(text)
		switch {
		case err != nil || addr.Zone() != "" || addr.Is4In6():
			return fmt.Errorf("%q: it is the address of a peer in the tunnel, "+
				"as 10.10.0.2 or fd00::2, or %q for every peer", text, RemoteAny)
		case addr.IsUnspecified() || addr.IsMulticast() || addr.IsLoopback():
			return fmt.Errorf("%q: it is the address of one peer in the tunnel", text)
		case addr.String() != text:
			return fmt.Errorf("%q: the address is written as %s", text, addr)
		case slices.Contains(addresses[:n], text):
			return fmt.Errorf("%q twice", text)
		}
	}
	return nil
}

// OpenTo says whether the instance is open to the peer with the address
// in the tunnel.
func (i Instance) OpenTo(addr netip.Addr) bool {
	return slices.Contains(i.Remote, RemoteAny) ||
		slices.Contains(i.Remote, addr.Unmap().WithZone("").String())
}

// OpenedTo is what the instance is open to after it is opened to more:
// addresses of peers in the tunnel, or "any". An address may be written
// in any form; the list has it as the server writes it. Open to every
// peer, the instance stays so.
func (i Instance) OpenedTo(more []string) ([]string, error) {
	more, err := remoteAddresses(more)
	switch {
	case err != nil:
		return nil, err
	case len(more) == 0:
		return nil, fmt.Errorf("say who the instance is opened to: the address of a peer "+
			"in the tunnel, or %q for every peer", RemoteAny)
	case slices.Contains(more, RemoteAny) || slices.Contains(i.Remote, RemoteAny):
		return []string{RemoteAny}, nil
	}
	next := slices.Clone(i.Remote)
	for _, addr := range more {
		if !slices.Contains(next, addr) {
			next = append(next, addr)
		}
	}
	if err := checkRemote(next); err != nil {
		return nil, fmt.Errorf("the instance would be open to %v", err)
	}
	return next, nil
}

// ClosedTo is what the instance is open to after it is closed to fewer:
// with none, or with "any", it is closed to everybody.
func (i Instance) ClosedTo(fewer []string) ([]string, error) {
	fewer, err := remoteAddresses(fewer)
	switch {
	case err != nil:
		return nil, err
	case len(fewer) == 0 || slices.Contains(fewer, RemoteAny):
		return []string{}, nil
	case slices.Contains(i.Remote, RemoteAny):
		return nil, fmt.Errorf("the instance is open to every peer, and cannot be closed to " +
			"one of them. Close it to all, and open it to those that may ask")
	}
	next := slices.Clone(i.Remote)
	for _, addr := range fewer {
		at := slices.Index(next, addr)
		if at < 0 {
			return nil, fmt.Errorf("the instance is not open to %s", addr)
		}
		next = slices.Delete(next, at, at+1)
	}
	if next == nil {
		next = []string{}
	}
	return next, nil
}

// remoteAddresses is what an administrator typed for "remote", each as
// the server writes it.
func remoteAddresses(typed []string) ([]string, error) {
	out := make([]string, 0, len(typed))
	for _, text := range typed {
		if text != RemoteAny {
			addr, err := netip.ParseAddr(text)
			if err != nil {
				return nil, fmt.Errorf("%q is no address of a peer in the tunnel, as 10.10.0.2 "+
					"or fd00::2, and not %q", text, RemoteAny)
			}
			text = addr.Unmap().String()
		}
		if !slices.Contains(out, text) {
			out = append(out, text)
		}
	}
	if slices.Contains(out, RemoteAny) && len(out) > 1 {
		return nil, fmt.Errorf("%q is every peer already: give it alone", RemoteAny)
	}
	if err := checkRemote(out); err != nil {
		return nil, err
	}
	return out, nil
}

// checkWords says what is wrong with a list of words that an instance
// names, as the kinds of its events: each is one of known, and none is
// there twice.
func checkWords(words, known []string) error {
	for n, word := range words {
		switch {
		case !slices.Contains(known, word):
			return fmt.Errorf("%q: it is one of %s", word, strings.Join(known, ", "))
		case slices.Contains(words[:n], word):
			return fmt.Errorf("%q twice", word)
		}
	}
	return nil
}

// ValidName says whether name can be the name of an instance: 1 to 32
// of the letters in lower case, digits, "-" and "_", the first a letter
// or a digit, and not "run".
func ValidName(name string) bool {
	if len(name) == 0 || len(name) > MaxName || name == RunName {
		return false
	}
	if isWindowsDevice(name) {
		return false
	}
	if !lowerOrDigit(name[0]) {
		return false
	}
	for n := 1; n < len(name); n++ {
		if c := name[n]; !lowerOrDigit(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// nameRule says in what the name is wrong, for one that is not valid.
func nameRule(name string) string {
	switch {
	case name == "":
		return "the name is missing"
	case len(name) > MaxName:
		return fmt.Sprintf("the name is longer than %d characters", MaxName)
	case name == RunName:
		return fmt.Sprintf("the name is %q, which \"cx run\" needs for itself", RunName)
	case isWindowsDevice(name):
		return fmt.Sprintf("the name is %q, which Windows reads as a device and not "+
			"as a folder: it is one of con, prn, aux, nul, clock$, conin$, conout$, "+
			"com1 to com9 and lpt1 to lpt9", name)
	case name != strings.ToLower(name):
		return "the name has letters that are not in lower case"
	}
	return `the name may have letters in lower case, digits, "-" and "_" ` +
		`in it, and starts with a letter or a digit`
}

func lowerOrDigit(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

// cxEnabledName says whether name is how cx takes a system library, or one
// operation of one, in "--enable": the library in lower case letters, as
// "file", or the library and the operation with a dot between them, as
// "cipher.HashStateNew". A name can hold nothing that changes what cx is
// asked: no comma, no space, no "=". Whether cx has the library or the
// operation is for cx to say when the program starts.
func cxEnabledName(name string) bool {
	library, operation, found := strings.Cut(name, ".")
	if found {
		if operation == "" || !upperOrDigit(operation[0], true) {
			return false
		}
		for n := 1; n < len(operation); n++ {
			if !upperOrDigit(operation[n], false) {
				return false
			}
		}
	}
	return lowerOrDigitName(library)
}

// lowerOrDigitName says whether name is not empty and has lower case
// letters and digits only.
func lowerOrDigitName(name string) bool {
	if name == "" {
		return false
	}
	for n := 0; n < len(name); n++ {
		if !lowerOrDigit(name[n]) {
			return false
		}
	}
	return true
}

// upperOrDigit says whether c is a letter or a digit: one in upper case
// when first is so, as the name of an operation begins.
func upperOrDigit(c byte, first bool) bool {
	if c >= 'A' && c <= 'Z' {
		return true
	}
	return !first && (c >= 'a' && c <= 'z' || c >= '0' && c <= '9')
}

// checkFile says what is wrong with file as config.json names the
// program of an instance: a .cx file in the folder of the CX programs,
// named from there. What would lead out of that folder is refused here:
// the folder is the only one that an instance may run a program from.
func checkFile(file string) error {
	switch {
	case file == "":
		return errors.New("names no file")
	case len(file) > MaxFile:
		return fmt.Errorf("names a file with more than %d characters", MaxFile)
	}
	what := fmt.Sprintf("names the file %q, which ", file)
	switch {
	case path.IsAbs(file):
		return errors.New(what + "is an absolute path. Name the file from the " +
			"folder of the CX programs")
	case strings.ContainsAny(file, "\\:\x00"):
		return errors.New(what + `has a backslash, a colon or a NUL in it. Name ` +
			`the file from the folder of the CX programs, with "/" between the folders`)
	case file != path.Clean(file):
		return errors.New(what + `is not a plain path, as "worker.cx" or "net/server.cx"`)
	case hasControl(file):
		return errors.New(what + "has a control character in it")
	case !strings.HasSuffix(file, ".cx"):
		return errors.New(what + `does not end with ".cx"`)
	}
	for _, element := range strings.Split(file, "/") {
		switch {
		case element == "..":
			return errors.New(what + "leads out of the folder of the CX programs")
		case isWindowsDevice(element):
			return errors.New(what + "has a part that Windows reads as a device, " +
				"as con, nul or com1, and not as a folder or a file")
		case strings.HasSuffix(element, ".") || strings.HasSuffix(element, " "):
			return errors.New(what + "has a part that ends with a dot or a space, " +
				"which Windows takes away from a name")
		case strings.ContainsAny(element, `<>"|?*`):
			return errors.New(what + `has one of the characters < > " | ? or *, ` +
				`which Windows does not allow in a name`)
		}
	}
	return nil
}

// hasControl says whether s has a control character in it.
func hasControl(s string) bool {
	for n := 0; n < len(s); n++ {
		if c := s[n]; c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}
