package state

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The CX instances in config.json and the logs of the instances
// (playbook, M4; docs/design/M4-cx-manager.md).

// aCXInstance is an instance as the server writes it, with every field.
func aCXInstance() CXInstance {
	return CXInstance{
		Name:      "worker",
		File:      "jobs/worker.cx",
		Args:      []string{"-v", "3"},
		Autostart: true,
		Restart:   RestartOnFailure,
		Memory:    512 << 20,
		Enable:    []string{"file"},
		Events:    []string{"tunnel", "conns"},
		Control:   []string{"status", "lists"},
		Remote:    []string{"10.10.0.2", "fd00::2"},
	}
}

// TestParseConfigBringsAnInstanceIntoOneForm: what the file leaves out
// gets its value, the file is read at version 3, and every field is
// written the next time.
func TestParseConfigBringsAnInstanceIntoOneForm(t *testing.T) {
	doc := `{
	  "version": 3,
	  "cx": {"instances": [{"name": "ticker", "file": "ticker.cx"}]}
	}`
	got, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := CXInstance{Name: "ticker", File: "ticker.cx", Args: []string{},
		Restart: RestartNever, Memory: DefaultCXMemory, Enable: []string{},
		Events: []string{}, Control: []string{}, Remote: []string{}}
	if !sameInstances(got.CX.Instances, []CXInstance{want}) {
		t.Fatalf(" got %+v\nwant %+v", got.CX.Instances, want)
	}
	data, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"name": "ticker"`, `"file": "ticker.cx"`,
		`"args": []`, `"autostart": false`, `"restart": "never"`,
		`"memory": 268435456`, `"enable": []`, `"events": []`, `"control": []`, `"remote": []`} {
		if !strings.Contains(string(data), field) {
			t.Errorf("the file written has no %s:\n%s", field, data)
		}
	}
}

// TestParseConfigOfAnOlderVersionHasNoInstance: a file of version 1 or 2
// cannot have instances, and is read with none.
func TestParseConfigOfAnOlderVersionHasNoInstance(t *testing.T) {
	for _, version := range []int{1, 2} {
		doc := `{"version": ` + strconv.Itoa(version) + `, "address": "10.10.0.2"}`
		got, err := ParseConfig([]byte(doc))
		if err != nil {
			t.Fatalf("version %d: %v", version, err)
		}
		if len(got.CX.Instances) != 0 || got.CX.Instances == nil {
			t.Errorf("version %d: the instances are %#v, want an empty list", version, got.CX.Instances)
		}
	}
}

// TestParseConfigKeepsTheOrderOfTheInstances: those with autostart start
// in the order of the file, so the order is kept.
func TestParseConfigKeepsTheOrderOfTheInstances(t *testing.T) {
	doc := `{"version": 3, "cx": {"instances": [
	  {"name": "second", "file": "b.cx", "autostart": true},
	  {"name": "first", "file": "a.cx", "autostart": true}
	]}}`
	got, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.CX.Instances) != 2 ||
		got.CX.Instances[0].Name != "second" || got.CX.Instances[1].Name != "first" {
		t.Fatalf("the instances came back as %+v, want second before first", got.CX.Instances)
	}
}

// TestParseConfigWritesNoInstanceAsAList: an empty list, and not null.
func TestParseConfigWritesNoInstanceAsAList(t *testing.T) {
	data, err := json.Marshal(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"cx": {"instances": []}`) &&
		!strings.Contains(string(data), `"cx":{"instances":[]}`) {
		t.Fatalf("%s has no empty list for the CX instances", data)
	}
}

func TestCXInstanceRefusesWhatCannotBeUsed(t *testing.T) {
	tests := []struct {
		name   string
		change func(*CXInstance)
		want   string // is in the error
	}{
		{"no name", func(i *CXInstance) { i.Name = "" }, `an instance is named "": the name is missing`},
		{"a name with a space", func(i *CXInstance) { i.Name = "my worker" },
			`an instance is named "my worker": the name may have`},
		{"a name in upper case", func(i *CXInstance) { i.Name = "Worker" },
			`an instance is named "Worker": the name has letters that are not in lower case`},
		{"a name that starts with a dash", func(i *CXInstance) { i.Name = "-worker" },
			`an instance is named "-worker"`},
		{"a name that Windows reads as a device", func(i *CXInstance) { i.Name = "con" },
			`the name is "con", which Windows reads as a device`},
		{"another device name", func(i *CXInstance) { i.Name = "lpt1" },
			`the name is "lpt1", which Windows reads as a device`},
		{"a name too long", func(i *CXInstance) { i.Name = strings.Repeat("a", 33) },
			"the name is longer than 32 characters"},
		{"the name run", func(i *CXInstance) { i.Name = "run" }, `"cx run" needs for itself`},
		{"a name with a slash", func(i *CXInstance) { i.Name = "../x" },
			`an instance is named "../x"`},
		{"no file", func(i *CXInstance) { i.File = "" }, `instance "worker" names no file`},
		{"an absolute file", func(i *CXInstance) { i.File = "/etc/worker.cx" }, "is an absolute path"},
		{"a file that leads out", func(i *CXInstance) { i.File = "../worker.cx" },
			"leads out of the folder of the CX programs"},
		{"a file with a way back", func(i *CXInstance) { i.File = "jobs/../worker.cx" },
			"is not a plain path"},
		{"a file with a dot", func(i *CXInstance) { i.File = "./worker.cx" }, "is not a plain path"},
		{"a file with a backslash", func(i *CXInstance) { i.File = `jobs\worker.cx` }, "has a backslash"},
		{"a file with a drive", func(i *CXInstance) { i.File = `C:worker.cx` }, "has a backslash, a colon"},
		{"a file that is not cx", func(i *CXInstance) { i.File = "worker.txt" }, `does not end with ".cx"`},
		{"a file with a NUL", func(i *CXInstance) { i.File = "worker\x00.cx" },
			"has a backslash, a colon or a NUL"},
		{"a file with a control character", func(i *CXInstance) { i.File = "worker\x01.cx" },
			"has a control character"},
		{"a file with a part of three dots", func(i *CXInstance) { i.File = ".../worker.cx" },
			"has a part that ends with a dot or a space"},
		{"a file that is a device", func(i *CXInstance) { i.File = "CON.cx" },
			"has a part that Windows reads as a device"},
		{"a device below a folder", func(i *CXInstance) { i.File = "net/NUL.cx" },
			"has a part that Windows reads as a device"},
		{"a part that ends with a space", func(i *CXInstance) { i.File = ".. /worker.cx" },
			"has a part that ends with a dot or a space"},
		{"a part that ends with a dot", func(i *CXInstance) { i.File = "jobs./worker.cx" },
			"has a part that ends with a dot or a space"},
		{"a character Windows does not allow", func(i *CXInstance) { i.File = `a<b.cx` },
			"has one of the characters"},
		{"an empty argument", func(i *CXInstance) { i.Args = []string{""} }, "has an empty argument"},
		{"an argument with a NUL", func(i *CXInstance) { i.Args = []string{"a\x00b"} }, "has an argument with a NUL"},
		{"too many arguments", func(i *CXInstance) { i.Args = make([]string, MaxCXArgs+1) },
			"has 65 arguments, and at most 64 are allowed"},
		{"too long an argument", func(i *CXInstance) { i.Args = []string{strings.Repeat("a", MaxCXArg+1)} },
			"an argument with 4097 bytes"},
		{"arguments too large in all", func(i *CXInstance) {
			i.Args = []string{
				strings.Repeat("a", MaxCXArg),
				strings.Repeat("b", MaxCXArg),
				strings.Repeat("c", MaxCXArg),
				strings.Repeat("d", MaxCXArg),
				"x",
			}
		}, "has 16385 bytes of arguments in all, and at most 16384 are allowed"},
		{"a restart policy that is not known", func(i *CXInstance) { i.Restart = "always!" },
			`the restart policy "always!", and it is "never", "on-failure" or "always"`},
		{"a memory limit that is not in bytes", func(i *CXInstance) { i.Memory = 256 },
			`has the memory limit 256, and it is in bytes, from 67108864 to 1099511627776`},
		{"too large a memory limit", func(i *CXInstance) { i.Memory = MaxCXMemory + 1 }, "in bytes"},
		{"too many libraries", func(i *CXInstance) {
			i.Enable = make([]string, MaxCXLibraries+1)
			for n := range i.Enable {
				i.Enable[n] = "lib" + strconv.Itoa(n)
			}
		}, "enables 17 libraries"},
		{"a library that is no name", func(i *CXInstance) { i.Enable = []string{"File"} },
			`enables "File": it names a system library of cx`},
		{"two libraries as one", func(i *CXInstance) { i.Enable = []string{"file,net"} },
			`enables "file,net"`},
		{"an operation with no name", func(i *CXInstance) { i.Enable = []string{"cipher."} },
			`enables "cipher."`},
		{"an operation of an operation", func(i *CXInstance) { i.Enable = []string{"cipher.a.b"} },
			`enables "cipher.a.b"`},
		{"an operation that starts in lower case", func(i *CXInstance) {
			i.Enable = []string{"cipher.hashStateNew"}
		}, `enables "cipher.hashStateNew"`},
		{"an operation with a space", func(i *CXInstance) {
			i.Enable = []string{"cipher.Hash StateNew"}
		}, `enables "cipher.Hash StateNew"`},
		{"a library twice", func(i *CXInstance) { i.Enable = []string{"file", "file"} }, `enables "file" twice`},
		{"an operation twice", func(i *CXInstance) {
			i.Enable = []string{"cipher.HashStateNew", "cipher.HashStateNew"}
		}, `enables "cipher.HashStateNew" twice`},
		{"an event that is no kind", func(i *CXInstance) { i.Events = []string{"tunnel", "packets"} },
			`instance "worker" is told the events "packets": it is one of tunnel, peers, conns`},
		{"an event twice", func(i *CXInstance) { i.Events = []string{"peers", "tunnel", "peers"} },
			`instance "worker" is told the events "peers" twice`},
		{"an event in upper case", func(i *CXInstance) { i.Events = []string{"Tunnel"} },
			`is told the events "Tunnel"`},
		{"a control that is no word", func(i *CXInstance) { i.Control = []string{"status", "cx"} },
			`instance "worker" has the control "cx": it is one of status, lists, peers, tunnel`},
		{"a control twice", func(i *CXInstance) { i.Control = []string{"lists", "lists"} },
			`instance "worker" has the control "lists" twice`},
		{"every control in one word", func(i *CXInstance) { i.Control = []string{"all"} },
			`has the control "all"`},
		{"open to a network", func(i *CXInstance) { i.Remote = []string{"10.10.0.0/24"} },
			`instance "worker" is open to "10.10.0.0/24": it is the address of a peer in the tunnel`},
		{"open to a peer twice", func(i *CXInstance) { i.Remote = []string{"10.10.0.2", "10.10.0.2"} },
			`is open to "10.10.0.2" twice`},
		{"open to every peer and to one", func(i *CXInstance) { i.Remote = []string{"any", "10.10.0.2"} },
			`is open to "any" and addresses`},
	}
	for _, tt := range tests {
		instance := aCXInstance()
		tt.change(&instance)
		err := instance.Filled().Validate()
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: Validate gave %v, want an error with %q", tt.name, err, tt.want)
		}
		// The file refuses it in the same words.
		c := DefaultConfig()
		c.CX.Instances = []CXInstance{instance.Filled()}
		if _, err := ParseConfig([]byte(mustMarshal(t, c))); err == nil ||
			!strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: ParseConfig gave %v, want an error with %q", tt.name, err, tt.want)
		}
	}
}

// TestCXInstanceTakesWhatCanBeUsed: every name, file and argument that
// follows the rules is taken.
func TestCXInstanceTakesWhatCanBeUsed(t *testing.T) {
	for _, name := range []string{"a", "worker-1", "net_srv", strings.Repeat("a", 32), "runs", "0"} {
		if !ValidCXName(name) {
			t.Errorf("%q is refused as a name", name)
		}
	}
	for _, file := range []string{"worker.cx", "net/server.cx", "My Program.cx", "a-b_c.d.cx", "ünïcode.cx", "com10.cx", "console.cx", "conifer.cx"} {
		instance := aCXInstance()
		instance.File = file
		if err := instance.Validate(); err != nil {
			t.Errorf("%q is refused as a file: %v", file, err)
		}
	}
	instance := aCXInstance()
	instance.Args = []string{"", "-"}
	instance.Args = []string{"--flag", "-v 3", "$(rm -rf /)", "a\nb", "+", "++x", strings.Repeat("a", MaxCXArg)}
	if err := instance.Validate(); err != nil {
		t.Errorf("an argument that follows the rules is refused: %v", err)
	}
	// Right at the total argument limit is allowed (S4-16).
	instance.Args = []string{
		strings.Repeat("a", MaxCXArg),
		strings.Repeat("b", MaxCXArg),
		strings.Repeat("c", MaxCXArg),
		strings.Repeat("d", MaxCXArg),
	}
	if err := instance.Validate(); err != nil {
		t.Errorf("arguments at the total limit are refused: %v", err)
	}
	instance.Memory = MinCXMemory
	if err := instance.Validate(); err != nil {
		t.Errorf("the smallest memory limit is refused: %v", err)
	}
	instance.Memory = MaxCXMemory
	if err := instance.Validate(); err != nil {
		t.Errorf("the largest memory limit is refused: %v", err)
	}
	// A library whole, and one operation of one: every operation of the
	// system libraries of cx is named so, with the library before the dot.
	instance.Enable = []string{"file", "net", "cipher.HashStateNew", "osproc.Run", "reflect.Array2D"}
	if err := instance.Validate(); err != nil {
		t.Errorf("a library or an operation that follows the rules is refused: %v", err)
	}
	// Every kind of event, in any order, and none.
	for _, events := range [][]string{{"conns", "tunnel", "peers"}, {"peers"}, {}} {
		instance.Events = events
		if err := instance.Validate(); err != nil {
			t.Errorf("the events %q are refused: %v", events, err)
		}
	}
	// And every word of the control.
	for _, control := range [][]string{{"tunnel", "peers", "lists", "status"}, {"status"}, {}} {
		instance.Control = control
		if err := instance.Validate(); err != nil {
			t.Errorf("the control %q is refused: %v", control, err)
		}
	}
}

// TestAnInstanceOfAnOlderVersionMayAskNothing: "control" came with version
// 7. An instance of a file of version 6 has none: it is read with none,
// so its program may ask nothing, and the file is written with the field.
func TestAnInstanceOfAnOlderVersionMayAskNothing(t *testing.T) {
	doc := `{"version": 6, "address": "10.10.0.2", "cx": {"instances": [
	  {"name": "worker", "file": "worker.cx", "args": [], "autostart": true,
	   "restart": "always", "memory": 268435456, "enable": [], "events": ["tunnel"]}
	]}}`
	got, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatalf("a file of version 6 is refused: %v", err)
	}
	if len(got.CX.Instances) != 1 || got.CX.Instances[0].Control == nil ||
		len(got.CX.Instances[0].Control) != 0 {
		t.Fatalf("the instances are %+v, want one that may ask nothing", got.CX.Instances)
	}
	if got.Version != ConfigVersion || ConfigVersion < 7 {
		t.Errorf("the config has version %d, want %d, which is 7 or later", got.Version, ConfigVersion)
	}
	data := string(mustMarshal(t, got))
	if !strings.Contains(data, `"control":[]`) && !strings.Contains(data, `"control": []`) {
		t.Errorf("the file written has no empty control:\n%s", data)
	}
	with := strings.Replace(doc, `"events": ["tunnel"]`, `"events": ["tunnel"], "control": ["lists", "status"]`, 1)
	got, err = ParseConfig([]byte(with))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.CX.Instances[0].Control, []string{"lists", "status"}) {
		t.Errorf("the control is %q, want lists and status", got.CX.Instances[0].Control)
	}
}

// TestAnInstanceOfAnOlderVersionIsToldNoEvents: "events" came with version
// 6. A file of version 5 has instances without it: they are read with
// none, and the file is written as this version, with the field.
func TestAnInstanceOfAnOlderVersionIsToldNoEvents(t *testing.T) {
	doc := `{"version": 5, "address": "10.10.0.2", "cx": {"instances": [
	  {"name": "worker", "file": "worker.cx", "args": [], "autostart": true,
	   "restart": "always", "memory": 268435456, "enable": ["net"]}
	]}}`
	got, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatalf("a file of version 5 is refused: %v", err)
	}
	if len(got.CX.Instances) != 1 || got.CX.Instances[0].Events == nil ||
		len(got.CX.Instances[0].Events) != 0 {
		t.Fatalf("the instances are %+v, want one that is told no events", got.CX.Instances)
	}
	if got.Version != ConfigVersion || ConfigVersion < 6 {
		t.Errorf("the config has version %d, want %d, which is 6 or later", got.Version, ConfigVersion)
	}
	data := string(mustMarshal(t, got))
	if !strings.Contains(data, `"events":[]`) && !strings.Contains(data, `"events": []`) {
		t.Errorf("the file written has no empty list of events:\n%s", data)
	}
	// And one that names them keeps them, in its order.
	with := strings.Replace(doc, `"enable": ["net"]`, `"enable": ["net"], "events": ["peers", "tunnel"]`, 1)
	got, err = ParseConfig([]byte(with))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.CX.Instances[0].Events, []string{"peers", "tunnel"}) {
		t.Errorf("the events are %q, want peers and tunnel", got.CX.Instances[0].Events)
	}
}

// TestParseConfigRefusesAnInstanceTwice, and too many.
func TestParseConfigRefusesAnInstanceTwiceAndTooMany(t *testing.T) {
	twice := DefaultConfig()
	one := CXInstance{Name: "worker", File: "worker.cx"}.Filled()
	twice.CX.Instances = []CXInstance{one, one}
	if _, err := ParseConfig([]byte(mustMarshal(t, twice))); err == nil ||
		!strings.Contains(err.Error(), `"cx" has the instance "worker" twice`) {
		t.Errorf("an instance twice gave %v", err)
	}
	tooMany := DefaultConfig()
	for n := 0; n < MaxCXInstances+1; n++ {
		tooMany.CX.Instances = append(tooMany.CX.Instances,
			CXInstance{Name: "i" + strconv.Itoa(n), File: "i.cx"}.Filled())
	}
	if _, err := ParseConfig([]byte(mustMarshal(t, tooMany))); err == nil ||
		!strings.Contains(err.Error(), `"cx" has 65 instances, and at most 64 are allowed`) {
		t.Errorf("too many instances gave %v", err)
	}
}

// TestSetCXKeepsTheRestOfTheFile: like the other setters, it is the one
// change to a config that exists.
func TestSetCXKeepsTheRestOfTheFile(t *testing.T) {
	s := testStore(t)
	c := DefaultConfig()
	c.Address = netip.MustParseAddr("10.10.0.9")
	c.Filter.Allow = []Rule{mustRule("10.20.0.0/16")}
	if err := s.Save(c); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCX([]CXInstance{aCXInstance()}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil {
		t.Fatal(err)
	}
	if got.Address.String() != "10.10.0.9" || len(got.Filter.Allow) != 1 {
		t.Errorf("SetCX changed the rest of the file: %+v", got)
	}
	if !sameInstances(got.CX.Instances, []CXInstance{aCXInstance()}) {
		t.Errorf("the instances are %+v", got.CX.Instances)
	}
	// What cannot be used is refused, and the file stays as it is.
	bad := aCXInstance()
	bad.File = "../worker.cx"
	if err := s.SetCX([]CXInstance{bad}); err == nil {
		t.Error("SetCX took an instance whose file leads out of the folder")
	}
	again, err := s.Load()
	if err != nil || !sameInstances(again.CX.Instances, []CXInstance{aCXInstance()}) {
		t.Errorf("after the refused save the instances are %+v (%v)", again.CX.Instances, err)
	}
	// No instance is saved as none.
	if err := s.SetCX(nil); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(s.Dir(), ConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"instances": []`) {
		t.Errorf("no instance is written as %s", data)
	}
}

// TestOpenCXLogIsOneLogPerInstance: each instance has a log file of its
// own, in the folder cx of the state folder, with the size limit.
func TestOpenCXLogIsOneLogPerInstance(t *testing.T) {
	s := testStore(t)
	worker, err := s.OpenCXLog("worker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { worker.Close() })
	if _, err := worker.Write([]byte("worker says\n")); err != nil {
		t.Fatal(err)
	}
	ticker, err := s.OpenCXLog("ticker")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ticker.Close() })
	if _, err := ticker.Write([]byte("tick\n")); err != nil {
		t.Fatal(err)
	}
	want := filepath.Join(s.CXDir(), "worker.log")
	if worker.path != want {
		t.Errorf("the log of the worker is %s, want %s", worker.path, want)
	}
	got, err := s.TailCXLog("worker", 10)
	if err != nil || slices.Equal(got, []string{"worker says"}) != true {
		t.Errorf("the log of the worker is %q, %v", got, err)
	}
	got, err = s.TailCXLog("ticker", 10)
	if err != nil || !slices.Equal(got, []string{"tick"}) {
		t.Errorf("the log of the ticker is %q, %v", got, err)
	}
	// The limit is the one of the log of the server, and the file before
	// it sits next to it.
	if worker.max != MaxLogSize {
		t.Errorf("the limit of the log is %d, want %d", worker.max, MaxLogSize)
	}
	// Two lines of eleven bytes go into a file. The first line of the
	// log leaves with the first file, and six lines fill three files: the
	// last two of them hold four lines.
	worker.max = 22
	for n := 0; n < 6; n++ {
		if _, err := worker.Write([]byte("0123456789\n")); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(filepath.Join(s.CXDir(), "worker.log.1")); err != nil {
		t.Errorf("there is no file before the log of the worker: %v", err)
	}
	got, err = s.TailCXLog("worker", 10)
	line := "0123456789"
	if err != nil || !slices.Equal(got, []string{line, line, line, line}) {
		t.Errorf("after two rotations the log of the worker is %q, %v; want four lines", got, err)
	}
	for _, name := range []string{"worker.log", "worker.log.1"} {
		info, err := os.Stat(filepath.Join(s.CXDir(), name))
		if err != nil || info.Size() > 22 {
			t.Errorf("%s has %v bytes (%v), and may have 22", name, info, err)
		}
	}
}

// TestCXLogsRefuseANameThatIsNoName: the name comes from the path of the
// API, so it cannot name a file outside the folder of the instances.
func TestCXLogsRefuseANameThatIsNoName(t *testing.T) {
	s := testStore(t)
	for _, name := range []string{"", "..", "../config", "config.json", "a/b", "run.cx"} {
		if l, err := s.OpenCXLog(name); err == nil {
			l.Close()
			t.Errorf("OpenCXLog(%q) made a log", name)
		}
		if lines, err := s.TailCXLog(name, 5); err == nil {
			t.Errorf("TailCXLog(%q) gave %q", name, lines)
		}
	}
	if _, err := os.Stat(filepath.Join(s.Dir(), CXFolder)); err == nil {
		t.Error("a refused name made the folder of the instances")
	}
}

func TestTailLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "worker.log")
	// Only a file before it: its last lines are the answer.
	if err := os.WriteFile(path+".1", []byte("one\ntwo\nthree\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := TailLog(path, 2)
	if err != nil || !slices.Equal(got, []string{"two", "three"}) {
		t.Errorf("with a file before it only: %q, %v", got, err)
	}
	// The log file has one whole line and the start of another. What is
	// asked for comes from before that.
	if err := os.WriteFile(path, []byte("four\nfi"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = TailLog(path, 4)
	if err != nil || !slices.Equal(got, []string{"two", "three", "four", "fi"}) {
		t.Errorf("over both files: %q, %v", got, err)
	}
	got, err = TailLog(path, 100)
	if err != nil || !slices.Equal(got, []string{"one", "two", "three", "four", "fi"}) {
		t.Errorf("more lines than there are: %q, %v", got, err)
	}
	got, err = TailLog(path, 1)
	if err != nil || !slices.Equal(got, []string{"fi"}) {
		t.Errorf("one line: %q, %v", got, err)
	}

	// The line ends of Windows are not part of the lines, a long line is
	// cut, and an empty line is a line.
	long := strings.Repeat("x", MaxLogLine+50)
	if err := os.WriteFile(path, []byte("a\r\n\n"+long+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err = TailLog(path, 3)
	if err != nil || len(got) != 3 || got[0] != "a" || got[1] != "" ||
		len(got[2]) != MaxLogLine || !strings.HasSuffix(got[2], "...") {
		t.Errorf("line ends and a long line: %d lines, %q, %v", len(got), got[:2], err)
	}

	// No log file at all is no error and no line.
	for _, name := range []string{path, beforeLog(path)} {
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
	}
	got, err = TailLog(path, 5)
	if err != nil || len(got) != 0 {
		t.Errorf("without a log file: %q, %v", got, err)
	}
	if _, err := TailLog(path, 0); err == nil {
		t.Error("TailLog took 0 lines")
	}
}

// TestOpenLogFileMakesTheFileForItsOwner: the log of a test, anywhere.
func TestOpenLogFileMakesTheFileForItsOwner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	l, err := OpenLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write([]byte("one\n")); err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("the log file was not made: %v", err)
	}
	// For its owner only, where the permission bits of a file say that.
	// On Windows they say nothing: the protection is in the ACL there,
	// which a log in the state folder gets from it (dir_windows_test.go).
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("the log file is %v; want a file for its owner only", info.Mode())
	}
	// Opened again, it goes on where it was.
	l, err = OpenLogFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := l.Write([]byte("two\n")); err != nil {
		t.Fatal(err)
	}
	if got, _ := TailLog(path, 5); !slices.Equal(got, []string{"one", "two"}) {
		t.Errorf("the log has %q", got)
	}
}

func mustMarshal(t *testing.T, c Config) []byte {
	t.Helper()
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestAnInstanceOfAnOlderVersionIsOpenToNobody: "remote" and
// "cx.remote_port" came with version 8. An instance of a file of version
// 7 has no "remote": it is read as open to nobody, and the file is
// written with the field. The port is 51821 when the file names none,
// and is written only when it names one.
func TestAnInstanceOfAnOlderVersionIsOpenToNobody(t *testing.T) {
	doc := `{"version": 7, "address": "10.10.0.1", "role": "hub", "port": 51820, "cx": {"instances": [
	  {"name": "worker", "file": "worker.cx", "args": [], "autostart": true,
	   "restart": "always", "memory": 268435456, "enable": [], "events": [], "control": ["status"]}
	]}}`
	got, err := ParseConfig([]byte(doc))
	if err != nil {
		t.Fatalf("a file of version 7 is refused: %v", err)
	}
	if len(got.CX.Instances) != 1 || got.CX.Instances[0].Remote == nil ||
		len(got.CX.Instances[0].Remote) != 0 {
		t.Fatalf("the instances are %+v, want one that is open to nobody", got.CX.Instances)
	}
	if got.Version != ConfigVersion || ConfigVersion < 8 {
		t.Errorf("the config has version %d, want %d, which is 8 or later", got.Version, ConfigVersion)
	}
	if got.CX.RemotePort != 0 || got.CX.Port() != 51821 || DefaultCXRemotePort != 51821 {
		t.Errorf("the port of the remote start is %d (%d in the file), want 51821 and none",
			got.CX.Port(), got.CX.RemotePort)
	}
	data := strings.ReplaceAll(string(mustMarshal(t, got)), " ", "")
	if !strings.Contains(data, `"remote":[]`) || strings.Contains(data, "remote_port") {
		t.Errorf("the file written has no empty \"remote\", or names a port that nobody gave:\n%s", data)
	}

	with := strings.Replace(doc, `"control": ["status"]`, `"control": ["status"], "remote": ["10.10.0.2", "fd00::2"]`, 1)
	with = strings.Replace(with, `"cx": {`, `"cx": {"remote_port": 40000, `, 1)
	got, err = ParseConfig([]byte(with))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.CX.Instances[0].Remote, []string{"10.10.0.2", "fd00::2"}) || got.CX.Port() != 40000 {
		t.Errorf("the instance is open to %q at the port %d", got.CX.Instances[0].Remote, got.CX.Port())
	}
	if data := strings.ReplaceAll(string(mustMarshal(t, got)), " ", ""); !strings.Contains(data, `"remote_port":40000`) ||
		!strings.Contains(data, `"remote":["10.10.0.2","fd00::2"]`) {
		t.Errorf("the file written lost the port or the peers:\n%s", data)
	}
	// The port is kept when the instances are saved (Store.SetCX).
	again, err := ParseConfig(mustMarshal(t, got))
	if err != nil || again.CX.Port() != 40000 {
		t.Errorf("read again, the port is %d, %v", again.CX.Port(), err)
	}
	for _, port := range []string{"0", "-1", "65536", `"51821"`} {
		bad := strings.Replace(with, `"remote_port": 40000`, `"remote_port": `+port, 1)
		_, err := ParseConfig([]byte(bad))
		if port == "0" {
			if err != nil {
				t.Errorf("the port 0, which is none, is refused: %v", err)
			}
			continue
		}
		if err == nil {
			t.Errorf("the port %s is taken", port)
		}
	}
}
