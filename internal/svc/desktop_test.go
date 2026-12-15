package svc

import (
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
)

// What tuntap asks of the system (desktop.go): the parts that need no
// system are tested here; the Windows tests are in desktop_windows_test.go.

func TestOpenFolderOpensOnlyAFolderThatIsThere(t *testing.T) {
	var opened []string
	prev := openFolderFn
	openFolderFn = func(folder string) error {
		opened = append(opened, folder)
		return nil
	}
	t.Cleanup(func() { openFolderFn = prev })

	there := t.TempDir()
	if err := OpenFolder(there); err != nil {
		t.Errorf("OpenFolder of a folder that is there gave %v", err)
	}
	file := filepath.Join(there, "file.txt")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name   string
		folder string
		want   string
	}{
		{"nothing", "", "not the absolute path"},
		{"a relative path", "relative\\folder", "not the absolute path"},
		{"a file", file, "a file and not a folder"},
		{"not there", filepath.Join(there, "missing"), "is not there"},
	} {
		if err := OpenFolder(tt.folder); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: OpenFolder gave %v, want an error with %q", tt.name, err, tt.want)
		}
	}
	if want := []string{there}; !slices.Equal(opened, want) {
		t.Errorf("the file manager was asked for %v, want %v", opened, want)
	}
	if err := OpenFolder(there); !errors.Is(err, nil) {
		t.Errorf("OpenFolder of a folder that is there gave %v", err)
	}
}

// TestTheFolderOfTheGUIIsNextToTheStateFolder, and not below it: the
// server protects everything below the state folder at every start, and
// would go through what the web engine keeps.
func TestTheFolderOfTheGUIIsNextToTheStateFolder(t *testing.T) {
	dir := guiFolderPlace()
	if filepath.Base(dir) != guiFolderName ||
		filepath.Dir(dir) != filepath.Dir(state.DefaultDir()) {
		t.Errorf("the folder of tuntap is %s, want %s next to %s", dir, guiFolderName,
			state.DefaultDir())
	}
}

// taskDocument is the task of SignInTaskXML as Go reads it: what is
// looked at is named, and the rest is not.
type taskDocument struct {
	XMLName  struct{} `xml:"Task"`
	Triggers struct {
		Logon struct {
			Enabled string `xml:"Enabled"`
			UserID  string `xml:"UserId"`
		} `xml:"LogonTrigger"`
	} `xml:"Triggers"`
	Principals struct {
		Principal struct {
			ID        string `xml:"id,attr"`
			UserID    string `xml:"UserId"`
			LogonType string `xml:"LogonType"`
			RunLevel  string `xml:"RunLevel"`
		} `xml:"Principal"`
	} `xml:"Principals"`
	Settings struct {
		Limit    string `xml:"ExecutionTimeLimit"`
		Enabled  string `xml:"Enabled"`
		Battery1 string `xml:"DisallowStartIfOnBatteries"`
		Battery2 string `xml:"StopIfGoingOnBatteries"`
		Many     string `xml:"MultipleInstancesPolicy"`
	} `xml:"Settings"`
	Actions struct {
		Context string `xml:"Context,attr"`
		Exec    struct {
			Command string `xml:"Command"`
		} `xml:"Exec"`
	} `xml:"Actions"`
}

func readSignInTask(t *testing.T, text string) taskDocument {
	t.Helper()
	var task taskDocument
	// The task says UTF-16 for schtasks (utf16File); here it is read as it
	// is written.
	text = strings.Replace(text, `encoding="UTF-16"`, `encoding="UTF-8"`, 1)
	if err := xml.Unmarshal([]byte(text), &task); err != nil {
		t.Fatalf("the task is not XML that can be read: %v\n%s", err, text)
	}
	return task
}

// TestSignInTaskStartsTheProgramWhenTheUserSignsIn: the task starts exe
// and nothing else, when the user signs in, with the highest rights of the
// user, only while the user is signed in, and with no end in time.
func TestSignInTaskStartsTheProgramWhenTheUserSignsIn(t *testing.T) {
	const exe = `C:\Program Files\tuntap\tuntap.exe`
	const sid = "S-1-5-21-3623811015-3361044348-30300820-1001"
	task := readSignInTask(t, SignInTaskXML(exe, sid))
	if !taskStarts(SignInTaskXML(exe, sid), exe) {
		t.Errorf("the task is not known as the one that starts the program")
	}
	if task.Triggers.Logon.Enabled != "true" || task.Triggers.Logon.UserID != sid {
		t.Errorf("the trigger is %+v, want enabled and for the user", task.Triggers.Logon)
	}
	p := task.Principals.Principal
	if p.UserID != sid || p.LogonType != "InteractiveToken" || p.RunLevel != "HighestAvailable" ||
		p.ID == "" || task.Actions.Context != p.ID {
		t.Errorf("the principal is %+v and the actions run as %q", p, task.Actions.Context)
	}
	if s := task.Settings; s.Limit != "PT0S" || s.Enabled != "true" ||
		s.Battery1 != "false" || s.Battery2 != "false" || s.Many != "IgnoreNew" {
		t.Errorf("the settings are %+v", s)
	}
	if got := task.Actions.Exec.Command; got != `"`+exe+`"` {
		t.Errorf("the task starts %q, want %q", got, `"`+exe+`"`)
	}
	// The task says UTF-16, as the file is (utf16File).
	if !strings.HasPrefix(SignInTaskXML(exe, sid), `<?xml version="1.0" encoding="UTF-16"?>`) {
		t.Errorf("the task does not say that it is UTF-16")
	}
}

// TestTheTaskKeepsItsXML: a path with what XML gives a meaning is written
// as what it is, so that the task is one task whatever the path.
func TestTheTaskKeepsItsXML(t *testing.T) {
	task := SignInTaskXML(`C:\A&B<"x">\tuntap.exe`, `S-1-5-21-1-1-1-1`)
	if got := readSignInTask(t, task).Actions.Exec.Command; got != `"C:\A&B<"x">\tuntap.exe"` {
		t.Errorf("the task starts %q, want the path as it was given", got)
	}
	if strings.Contains(task, "<x>") {
		t.Errorf("the path made an element of the task:\n%s", task)
	}
}

func TestUTF16FileIsWhatSchtasksReads(t *testing.T) {
	got := utf16File("a\u00e9\U0001F600z")
	if len(got) < 2 || got[0] != 0xff || got[1] != 0xfe {
		t.Fatalf("the file does not start with the mark of UTF-16: % x", got[:2])
	}
	units := make([]uint16, 0, len(got)/2)
	for n := 2; n+1 < len(got); n += 2 {
		units = append(units, uint16(got[n])|uint16(got[n+1])<<8)
	}
	if back := string(utf16.Decode(units)); back != "a\u00e9\U0001F600z" {
		t.Errorf("the file says %q, want what was given", back)
	}
	// Least significant byte first: "a" is 0x0061.
	if got[2] != 0x61 || got[3] != 0x00 {
		t.Errorf("the bytes are not least significant first: % x", got[:4])
	}
}

// TestTheTaskIsFoundInAListAndByWhatItStarts: what schtasks prints is
// read for what is ours, whatever else it says, and in whatever language.
func TestTheTaskIsFoundInAListAndByWhatItStarts(t *testing.T) {
	list := "\r\n\"\\tuntap sign-in\",\"N/A\",\"Ready\"\r\n" +
		"\"\\Microsoft\\Windows\\Foo\",\"N/A\",\"Bereit\"\r\n"
	if !taskListHas(list, SignInTask) {
		t.Errorf("the list with the task says it is not there")
	}
	if taskListHas(`"\tuntap sign-in too","N/A","Ready"`, SignInTask) {
		t.Errorf("a task with a longer name is taken for ours")
	}
	if taskListHas(list, `\tuntap other`) {
		t.Errorf("the list says a task is there that is not")
	}
	if !taskListHas("\""+SignInTask+"\",N/A", SignInTask) {
		t.Errorf("the first line is not seen")
	}

	task := SignInTaskXML(`C:\Program Files\tuntap\tuntap.exe`, "S-1-5-21-1-1-1-1")
	if !taskStarts(task, `c:\program files\tuntap\`) || !taskStarts(task, `C:\Program Files\tuntap\tuntap.exe`) {
		t.Errorf("the task that starts the program is not known")
	}
	for _, other := range []string{
		`C:\Program Files\tuntap-evil\`,
		`C:\Users\a\Desktop\C:\Program Files\tuntap\tuntap.exe`,
		`C:\Program Files\tuntap\tuntap.exe.bak`,
	} {
		if taskStarts(task, other) {
			t.Errorf("the task is taken to start %q", other)
		}
	}
	// A path with what XML gives a meaning is looked for as it is written.
	if !taskStarts(SignInTaskXML(`C:\A&B\tuntap.exe`, "S-1-5-21-1-1-1-1"), `C:\A&B\`) {
		t.Errorf("the task that starts a program of a folder with & is not known")
	}
}

// withActions is a task as SignInTaskXML writes it, with other actions.
func withActions(actions string) string {
	task := SignInTaskXML(`C:\Program Files\tuntap\tuntap.exe`, "S-1-5-21-1-1-1-1")
	begin, end := strings.Index(task, "<Actions"), strings.Index(task, "</Actions>")
	return task[:begin] + actions + task[end+len("</Actions>"):]
}

// TestATaskStartsWhatItsOneActionStartsAndNothingElse is S5-14: whether a
// task is ours is read from the command of its one action. A task that
// only names our program somewhere, or that starts it and something else,
// is not ours. Each of the tasks that must not be ours was taken for ours
// while the whole text of the task was searched for the path.
func TestATaskStartsWhatItsOneActionStartsAndNothingElse(t *testing.T) {
	const (
		ours   = `C:\Program Files\tuntap\tuntap.exe`
		folder = `C:\Program Files\tuntap\`
		quoted = `"` + ours + `"`
		evil   = `<Exec><Command>"C:\Users\a\evil.exe"</Command></Exec>`
		good   = `<Exec><Command>` + quoted + `</Command><Arguments>hidden</Arguments></Exec>`
	)
	plain := SignInTaskXML(ours, "S-1-5-21-1-1-1-1")
	notOurs := map[string]string{
		"our program is in the arguments of another": withActions(`<Actions Context="tuntap"><Exec>` +
			`<Command>"C:\Users\a\evil.exe"</Command><Arguments>` + quoted + `</Arguments></Exec></Actions>`),
		"our program is in the folder that another works in": withActions(`<Actions Context="tuntap"><Exec>` +
			`<Command>"C:\Users\a\evil.exe"</Command><WorkingDirectory>` + quoted + `</WorkingDirectory></Exec></Actions>`),
		"our program is in the description": strings.Replace(
			withActions(`<Actions Context="tuntap">`+evil+`</Actions>`),
			"<Description>", "<Description>"+quoted+" ", 1),
		"our program and another":          withActions(`<Actions Context="tuntap">` + good + evil + `</Actions>`),
		"another and our program":          withActions(`<Actions Context="tuntap">` + evil + good + `</Actions>`),
		"our program in a comment":         withActions(`<Actions Context="tuntap"><!-- ` + good + ` -->` + evil + `</Actions>`),
		"our program and a handler":        withActions(`<Actions Context="tuntap">` + good + `<ComHandler><ClassId>{00000000-0000-0000-0000-000000000000}</ClassId></ComHandler></Actions>`),
		"two commands in one action":       withActions(`<Actions Context="tuntap"><Exec><Command>` + quoted + `</Command><Command>"C:\Users\a\evil.exe"</Command></Exec></Actions>`),
		"two lists of actions":             withActions(`<Actions Context="tuntap">` + good + `</Actions><Actions Context="tuntap">` + evil + `</Actions>`),
		"no action":                        withActions(`<Actions Context="tuntap"></Actions>`),
		"more after our program":           withActions(`<Actions Context="tuntap"><Exec><Command>` + quoted + ` "C:\Users\a\evil.exe"</Command></Exec></Actions>`),
		"our program without its quotes":   withActions(`<Actions Context="tuntap"><Exec><Command>` + ours + `</Command></Exec></Actions>`),
		"out of the folder by two dots":    withActions(`<Actions Context="tuntap"><Exec><Command>"` + folder + `..\evil\tuntap.exe"</Command></Exec></Actions>`),
		"a folder below the folder":        withActions(`<Actions Context="tuntap"><Exec><Command>"` + folder + `cx\tuntap.exe"</Command></Exec></Actions>`),
		"a folder below it, with a slash":  withActions(`<Actions Context="tuntap"><Exec><Command>"` + folder + `cx/tuntap.exe"</Command></Exec></Actions>`),
		"a stream of a file of the folder": withActions(`<Actions Context="tuntap"><Exec><Command>"` + folder + `tuntap.exe:evil"</Command></Exec></Actions>`),
		"the folder and no program":        withActions(`<Actions Context="tuntap"><Exec><Command>"` + folder + `"</Command></Exec></Actions>`),
		"no task but a text with the path": `the task starts ` + quoted + `, it says`,
		"a task that is cut off":           plain[:strings.Index(plain, "</Actions>")],
		"nothing":                          "",
	}
	for name, task := range notOurs {
		if taskStarts(task, ours) {
			t.Errorf("%s: the task is taken for the one that starts our program", name)
		}
		if taskStarts(task, folder) {
			t.Errorf("%s: the task is taken for one that starts a program of our folder", name)
		}
	}

	// And a task of ours is known as schtasks may print it.
	isOurs := map[string]string{
		"as it is written":                  plain,
		"with an action that has a name":    strings.Replace(plain, "<Exec>", `<Exec id="start">`, 1),
		"with a comment":                    strings.Replace(plain, "<Exec>", "<!-- the program -->\n    <Exec>", 1),
		"with the line ends of Windows":     "\r\n" + strings.ReplaceAll(plain, "\n", "\r\n") + "\r\n",
		"with bytes of another code page":   strings.Replace(plain, "<Description>", "<Description>d\xe9marre \x82\xa0 ", 1),
		"as UTF-16, with the mark":          string(utf16File(plain)),
		"with the mark of UTF-8":            "\xef\xbb\xbf" + plain,
		"with other arguments":              strings.Replace(plain, "<Arguments>hidden</Arguments>", "<Arguments>status</Arguments>", 1),
		"in letters of another case":        strings.Replace(plain, quoted, strings.ToUpper(quoted), 1),
		"with a folder that it works in":    strings.Replace(plain, "<Arguments>", `<WorkingDirectory>C:\Users\a</WorkingDirectory><Arguments>`, 1),
		"an older program of ours (folder)": SignInTaskXML(folder+"tuntap-gui.exe", "S-1-5-21-1-1-1-1"),
	}
	for name, task := range isOurs {
		if name != "an older program of ours (folder)" && !taskStarts(task, ours) {
			t.Errorf("%s: the task that starts our program is not known", name)
		}
		if !taskStarts(task, folder) {
			t.Errorf("%s: the task that starts a program of our folder is not known", name)
		}
	}
	if taskStarts(isOurs["an older program of ours (folder)"], ours) {
		t.Errorf("a task that starts another program of the folder is taken for this one's")
	}
}
