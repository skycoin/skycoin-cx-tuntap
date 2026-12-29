package desktop

import (
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// The page of the window: what the program serves, and what the page has
// in it (rule B4: no package manager and no step that builds the page;
// the security record S5: nothing is loaded from anywhere else).

const testToken = "word-of-this-run-0123456789abcdef"

// getPage is what the program answers to a request for the page.
func getPage(method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	page(&assets, testToken).ServeHTTP(rec,
		httptest.NewRequest(method, target, nil))
	return rec
}

// TestThePageServesItsFilesWithThePolicy: each of the four files is
// served as it is in the program, with the policy, and with the word of
// the run in index.html and nowhere else.
func TestThePageServesItsFilesWithThePolicy(t *testing.T) {
	for name, kind := range pageFiles {
		inProgram, err := fs.ReadFile(&assets, "assets/"+name)
		if err != nil {
			t.Fatalf("%s cannot be read from the program: %v", name, err)
		}
		rec := getPage(http.MethodGet, "/"+name)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET /%s answered %d, want 200", name, rec.Code)
		}
		h := rec.Header()
		for header, want := range map[string]string{
			"Content-Type":            kind,
			"Content-Security-Policy": contentSecurityPolicy,
			"X-Content-Type-Options":  "nosniff",
			"Cache-Control":           "no-store",
			"Referrer-Policy":         "no-referrer",
		} {
			if got := h.Get(header); got != want {
				t.Errorf("%s: %s is %q, want %q", name, header, got, want)
			}
		}
		got := rec.Body.String()
		switch name {
		case "index.html":
			if strings.Contains(got, tokenPlace) {
				t.Errorf("index.html still has the place of the word")
			}
			if want := strings.ReplaceAll(string(inProgram), tokenPlace, testToken); got != want {
				t.Errorf("index.html is not the page with the word of the run")
			}
		default:
			if got != string(inProgram) {
				t.Errorf("%s is not served as it is in the program", name)
			}
			if strings.Contains(got, tokenPlace) || strings.Contains(got, testToken) {
				t.Errorf("%s has the word of the run in it", name)
			}
		}
	}
}

// TestTheRootIsThePage: "/" is index.html, with the word of the run.
func TestTheRootIsThePage(t *testing.T) {
	rec := getPage(http.MethodGet, "/")
	if rec.Code != http.StatusOK ||
		rec.Header().Get("Content-Type") != pageFiles["index.html"] ||
		!strings.Contains(rec.Body.String(), `content="`+testToken+`"`) {
		t.Fatalf("GET / answered %d, %q, %q", rec.Code,
			rec.Header().Get("Content-Type"), rec.Body.String())
	}
}

// TestThePageServesNothingElse: no other file is served, by any way of
// writing its name.
func TestThePageServesNothingElse(t *testing.T) {
	for _, target := range []string{
		"/mock.js", "/app.js.map", "/assets/app.js", "/go.mod", "/../go.mod",
		"/..%2Fgo.mod", "/index.html/../go.mod", "/index.html/x", "/.git/config",
		"/wails/runtime.js", "/data.js", "/new-app-ui/app.js", "/favicon.ico",
	} {
		if rec := getPage(http.MethodGet, target); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s answered %d, want 404", target, rec.Code)
		}
	}
}

// TestThePageIsReadOnly: the page is read with GET and with HEAD, and
// with nothing else.
func TestThePageIsReadOnly(t *testing.T) {
	for _, method := range []string{
		http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodOptions,
	} {
		rec := getPage(method, "/index.html")
		if rec.Code != http.StatusMethodNotAllowed ||
			rec.Header().Get("Allow") != "GET, HEAD" {
			t.Errorf("%s answered %d, %q; want 405 with the allowed ways",
				method, rec.Code, rec.Header().Get("Allow"))
		}
	}
	head := getPage(http.MethodHead, "/app.js")
	if head.Code != http.StatusOK || head.Body.Len() != 0 ||
		head.Header().Get("Content-Length") == "" {
		t.Errorf("HEAD answered %d with %d bytes; want 200 and the length only",
			head.Code, head.Body.Len())
	}
}

// TestThePageHasNothingFromElsewhere (S5): the page names no other
// address, loads no script it does not have, and writes no script and no
// style in itself.
func TestThePageHasNothingFromElsewhere(t *testing.T) {
	index, err := fs.ReadFile(&assets, "assets/index.html")
	if err != nil {
		t.Fatal(err)
	}
	html := string(index)
	if got := strings.Count(html, "<script"); got != 2 {
		t.Errorf("index.html has %d scripts, want 2", got)
	}
	for _, script := range []string{
		`<script src="app.js" defer></script>`,
		`<script type="module" src="main.js"></script>`,
	} {
		if !strings.Contains(html, script) {
			t.Errorf("index.html has no %s", script)
		}
	}
	if strings.Count(html, tokenPlace) != 1 ||
		!strings.Contains(html, `<meta name="tuntap-bridge" content="`+tokenPlace+`"`) {
		t.Errorf("the place of the word is not once, in the meta of the bridge")
	}
	// A script that is written in the page, a frame, and a form are not
	// written there: the policy refuses them, and the page has none.
	for _, what := range []string{"<style", "<iframe", "<form", "<input"} {
		if strings.Contains(html, what) {
			t.Errorf("index.html has %s", what)
		}
	}
	if got := strings.Count(html, "<link"); got != 1 ||
		!strings.Contains(html, `<link rel="stylesheet" href="app.css">`) {
		t.Errorf("index.html takes %d things besides app.css, want none", got-1)
	}

	err = fs.WalkDir(&assets, "assets", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() {
			if !d.IsDir() {
				t.Errorf("%s is not a file", path)
			}
			return nil
		}
		data, err := fs.ReadFile(&assets, path)
		if err != nil {
			return err
		}
		text := string(data)
		name := strings.TrimPrefix(path, "assets/")
		if _, served := pageFiles[name]; !served {
			t.Errorf("%s is in the page folder, and is not served: take it out, or serve it", path)
		}
		for _, refused := range []string{
			"://", "//cdn", "eval(", "new Function", "Function(", "fetch(",
			"XMLHttpRequest", "WebSocket", "localStorage", "sessionStorage",
			"document.cookie", "indexedDB", "window.open", "location.href",
			"window.location", "location.replace", "location.assign",
			"http-equiv", "<a ", "history.pushState", "history.replaceState",
			"createElement('script')", "createElement(\"script\")", "@import",
		} {
			if strings.Contains(text, refused) {
				t.Errorf("%s has %q in it", name, refused)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestThePageCallsTheBridgeByItsName: main.js calls what the program
// binds, with the word of the run that index.html carries.
func TestThePageCallsTheBridgeByItsName(t *testing.T) {
	main, err := fs.ReadFile(&assets, "assets/main.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(main)
	if !strings.Contains(text, "'"+BridgeName+"'") {
		t.Errorf("main.js does not call %s", BridgeName)
	}
	if !strings.Contains(text, `tuntap-bridge`) ||
		!strings.Contains(text, `import('/wails/runtime.js')`) {
		t.Errorf("main.js does not read the word of the run, or does not reach the runtime of Wails")
	}
}

// TestThePageTakesTheSystemFromTheWorldAndSaysWhenItIsDrawn: the window
// has words and keys of its own for each system, and takes the one it is
// on from what the program gave (platform), not from a guess. And once it
// drew the window it says so (drawn): the program opens the window then,
// for the web view is blank until the page is painted (seen white on
// macOS, 21 December 2026). That is said also when the program did not
// answer: the window opens, and says that.
func TestThePageTakesTheSystemFromTheWorldAndSaysWhenItIsDrawn(t *testing.T) {
	main, err := fs.ReadFile(&assets, "assets/main.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(main)
	if !strings.Contains(text, "platform: first.platform || 'win',") {
		t.Error("main.js does not give the window the system that the world says")
	}
	drawn := strings.Index(text, "call('drawn', {});")
	mounted := strings.Index(text, "document.getElementById('window').textContent = 'CX TUNTAP cannot open its window")
	if drawn < 0 || mounted < 0 || drawn < mounted {
		t.Errorf("main.js does not say that the page is drawn after the window was drawn, whatever the " +
			"program answered")
	}
	frames := strings.Index(text, "requestAnimationFrame(() => requestAnimationFrame(painted))")
	if frames < mounted || frames > drawn {
		t.Error("main.js does not wait for two frames on macOS before it says that the page is drawn")
	}
	if strings.Count(text, "call('drawn'") != 1 {
		t.Error("main.js does not say exactly once that the page is drawn")
	}
}

// TestTheWindowHasTheWordsOfMac: where the service does not run, or does
// not answer a program without the rights, the window says why and what to
// do with the words of the system it is on.
func TestTheWindowHasTheWordsOfMac(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)
	for _, one := range []string{
		"cli('sudo tuntap service start')",
		"cli('sudo tuntap install')",
		"CX TUNTAP needs the rights of root",
		"CX TUNTAP has them when it is started with sudo, from a terminal",
		"cli('net start tuntap')",
	} {
		if !strings.Contains(text, one) {
			t.Errorf("the window does not say\n%s", one)
		}
	}
	// On macOS the lights of the title bar do what the buttons do on
	// Windows: closing brings back the flyout, and the yellow one minimizes.
	start := strings.Index(text, "function titlebar() {")
	end := strings.Index(text[start:], "\n    }\n")
	if start < 0 || end < 0 {
		t.Fatal("app.js has no function titlebar()")
	}
	bar := text[start : start+end]
	if !strings.Contains(bar, `<button data-act="pin" aria-label="Close"`) ||
		!strings.Contains(bar, `<button data-act="minimize"`) {
		t.Errorf("the lights of the title bar on macOS are not the way back to the tray and to the taskbar:\n%s",
			bar)
	}
}

// TestTheKeysAreHeardWithoutAFocus: a key goes to the body of the page while
// nothing in the window has the focus, as when it has just opened. Esc and
// the command line did nothing then, while the page listened on its
// container, which is in the body (the run by hand on macOS of 23 December
// 2026).
func TestTheKeysAreHeardWithoutAFocus(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)
	if !strings.Contains(text, "document.addEventListener('keydown', (e) => onKey(e));") {
		t.Error("the page does not listen for its keys on the document")
	}
	if strings.Contains(text, "container.addEventListener('keydown'") {
		t.Error("the page listens for keys on its container, where they come only while something in it has the focus")
	}
}

// TestTheWebEngineShowsNoMenu: the page keeps the menu of the web engine
// away from everything in it, on every system. The program can tell only
// Windows so, and the runtime of Wails leaves the menu on a field and on
// selected text.
func TestTheWebEngineShowsNoMenu(t *testing.T) {
	main, err := fs.ReadFile(&assets, "assets/main.js")
	if err != nil {
		t.Fatal(err)
	}
	listens := strings.Index(string(main),
		"\nwindow.addEventListener('contextmenu', (e) => e.preventDefault(), { capture: true });")
	if listens < 0 {
		t.Fatal("main.js does not keep the menu of the web engine away")
	}
	if first := strings.Index(string(main), "const first = await"); listens > first {
		t.Error("main.js keeps the menu away only after the program answered")
	}
}

// TestAHeldWorldIsNotTakenForShown: a world that comes while somebody
// types or selects is held and not drawn. It must not be remembered as
// drawn: the program gives the same world again, and taken for drawn it
// was ignored, so the window stayed on the tunnel that was for as long as
// the world did not change (the S5 Windows run saw it say "up" with the
// service stopped).
func TestAHeldWorldIsNotTakenForShown(t *testing.T) {
	main, err := fs.ReadFile(&assets, "assets/main.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(main)
	start := strings.Index(text, "function given(w) {")
	end := strings.Index(text[start:], "\n}\n")
	if start < 0 || end < 0 {
		t.Fatal("main.js has no function given(w)")
	}
	given := text[start : start+end]
	held, shown := strings.Index(given, "heldWorld = w;"), strings.Index(given, "lastWorld = key;")
	if held < 0 || shown < 0 || shown < held {
		t.Errorf("given does not hold the world before it remembers one as shown:\n%s", given)
	}
	if !strings.Contains(given, "heldWorld = null;") {
		t.Errorf("given does not let go of the held world when the world is what the window shows:\n%s", given)
	}
}

// TestTheToastOfARemovedProgramSaysWhetherItWasKept: a program that was
// run once is not in config.json, so the toast after it is removed does
// not say it was taken out of there (S5-21). The page tells the two apart
// by what the world says of the program, read before the command: after
// it, the world no longer has the program.
func TestTheToastOfARemovedProgramSaysWhetherItWasKept(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)
	start := strings.Index(text, "function cxRemove(name) {")
	end := strings.Index(text[start:], "\n    }\n")
	if start < 0 || end < 0 {
		t.Fatal("app.js has no function cxRemove(name)")
	}
	remove := text[start : start+end]
	ran, command := strings.Index(remove, ".run;"), strings.Index(remove, "change(")
	if ran < 0 || command < 0 || command < ran {
		t.Errorf("cxRemove does not read whether the program was run once before it runs the command:\n%s",
			remove)
	}
	if !strings.Contains(remove, "was run once") || !strings.Contains(remove, "from config.json.") {
		t.Errorf("cxRemove does not say both, for a program that was run once and for one that is kept:\n%s",
			remove)
	}
}

// TestThePageCutsACopyToWhatTheProgramTakes is the page's part of S5-16:
// the page copies at most what the bridge takes (maxCopyBytes) and what
// one call carries without being cut into pieces, which the program
// refuses (policy.go). A longer text is cut by the page, and a copy that
// fails is said.
func TestThePageCutsACopyToWhatTheProgramTakes(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)
	if want := fmt.Sprintf("const COPY_MAX = %d * 1024;", maxCopyBytes/1024); !strings.Contains(text, want) {
		t.Errorf("app.js does not say %q: the page and the bridge take another size of text", want)
	}
	// The runtime of Wails cuts a call of more than 524288 characters into
	// pieces (runtime.js, CHUNK_THRESHOLD). What the page lets a copy be,
	// with room for the word of the run and the names, is under that.
	const piece = 524288
	var call int
	if at := strings.Index(text, "const CALL_MAX = "); at < 0 {
		t.Fatal("app.js has no CALL_MAX")
	} else if _, err := fmt.Sscanf(text[at:], "const CALL_MAX = %d;", &call); err != nil {
		t.Fatalf("CALL_MAX of app.js is not a number: %v", err)
	}
	if room := piece - call; room < 2048 || call < piece/2 {
		t.Errorf("CALL_MAX is %d: it leaves %d characters of a call of %d for the rest", call, room, piece)
	}
	start := strings.Index(text, "function copy(text, what) {")
	if start < 0 {
		t.Fatal("app.js has no function copy(text, what)")
	}
	end := strings.Index(text[start:], "\n    }\n")
	if end < 0 {
		t.Fatal("the function copy of app.js has no end")
	}
	copyFn := text[start : start+end]
	for _, want := range []string{
		"const part = tail(text);",          // the text is cut first
		"live.call('copy', { text: part })", // and only the part is sent
		"}, (err) => {",                     // a call that fails is said
	} {
		if !strings.Contains(copyFn, want) {
			t.Errorf("the function copy of app.js has no %q:\n%s", want, copyFn)
		}
	}
}

// TestTheNotesUnderTheProgramsSayTheAccountOfAProgram: on Windows a CX
// process is not the service (S4-01): it runs as LOCAL SERVICE, and it
// writes only in the folder of its instance. Until 2026-12-12 the two
// notes of the tab Programs still said "with the rights of the tuntap
// service". Both notes take what they say from one place, cxRights, which
// says it for Windows, where the window runs.
func TestTheNotesUnderTheProgramsSayTheAccountOfAProgram(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)
	part := func(from string) string {
		t.Helper()
		start := strings.Index(text, from)
		if start < 0 {
			t.Fatalf("app.js has no %q", from)
		}
		end := strings.Index(text[start:], "\n    }\n")
		if from == "const cxRights = () =>" {
			end = strings.Index(text[start:], ";\n")
		}
		if end < 0 {
			t.Fatalf("%q of app.js has no end", from)
		}
		return text[start : start+end]
	}
	rights := part("const cxRights = () =>")
	for _, want := range []string{
		"A program does not have the rights of the CX TUNTAP service",
		"runs as LOCAL SERVICE with low rights", "can write only in its own folder",
		// Where the service starts the process as itself, the note says that.
		"Programs run with the rights of the CX TUNTAP service",
	} {
		if !strings.Contains(rights, want) {
			t.Errorf("cxRights does not say %q:\n%s", want, rights)
		}
	}
	// The window is told which system it is on by the program (the world
	// says pagePlatform, bridge_test.go), and the note follows: on Windows
	// the account is the one above.
	main, err := fs.ReadFile(&assets, "assets/main.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(main), "platform: first.platform || 'win',") {
		t.Error("main.js does not take the system from the world: the note of the programs would not follow it")
	}
	// Both notes of the tab say it: with no program, and under the list.
	pane := part("function panePrograms() {")
	if n := strings.Count(pane, "${cxRights()}"); n != 2 {
		t.Errorf("the tab Programs says what a program may do in %d of its notes, want in both", n)
	}
	if strings.Contains(pane, "rights of the CX TUNTAP service") {
		t.Errorf("the tab Programs says the rights of a program in words of its own:\n%s", pane)
	}
}

// TestThePageNamesAProgramAsTheServiceDoes: the form "Add a CX program"
// proposed the name of the file with its folders ("examples/control" for
// examples/control.cx), and then refused it for the "/". It also took a
// name with a capital letter, which the service refuses. The page now has
// the rule of the service (cxmgr.ValidName) in one place, proposes the
// name of the file alone, and looks for the log of a run under the name
// that the service gives it (the file without its folders).
func TestThePageNamesAProgramAsTheServiceDoes(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)

	// The rule of the page, read from the page.
	var longest int
	if at := strings.Index(text, "const NAME_MAX = "); at < 0 {
		t.Fatal("app.js has no NAME_MAX")
	} else if _, err := fmt.Sscanf(text[at:], "const NAME_MAX = %d;", &longest); err != nil {
		t.Fatalf("NAME_MAX of app.js is not a number: %v", err)
	}
	if longest != cxmgr.MaxName {
		t.Errorf("NAME_MAX of app.js is %d, and the service takes a name of %d", longest, cxmgr.MaxName)
	}
	pattern := func(name string) *regexp.Regexp {
		t.Helper()
		from := "const " + name + " = /"
		start := strings.Index(text, from)
		if start < 0 {
			t.Fatalf("app.js has no %s", name)
		}
		start += len(from)
		end := strings.Index(text[start:], "/;\n")
		if end < 0 {
			t.Fatalf("%s of app.js has no end", name)
		}
		re, err := regexp.Compile(text[start : start+end])
		if err != nil {
			t.Fatalf("%s of app.js is not read: %v", name, err)
		}
		return re
	}
	letters, device := pattern("NAME_LETTERS"), pattern("NAME_DEVICE")
	start := strings.Index(text, "function nameWrong(name) {")
	if start < 0 {
		t.Fatal("app.js has no function nameWrong(name)")
	}
	end := strings.Index(text[start:], "\n  }\n")
	if end < 0 {
		t.Fatal("the function nameWrong of app.js has no end")
	}
	wrong := text[start : start+end]
	for _, want := range []string{
		"if (!name) return",
		"if (name.length > NAME_MAX) return",
		"if (name === '" + cxmgr.RunName + "') return",
		"if (NAME_DEVICE.test(name)) return",
		"if (!NAME_LETTERS.test(name)) return",
	} {
		if !strings.Contains(wrong, want) {
			t.Errorf("nameWrong of app.js does not say %q:\n%s", want, wrong)
		}
	}
	pageTakes := func(name string) bool {
		return name != "" && len(name) <= longest && name != cxmgr.RunName &&
			!device.MatchString(name) && letters.MatchString(name)
	}
	names := []string{
		"", "a", "0", "relay", "echo-server", "events_2", "control", "examples/control",
		"Relay", "RELAY", "run", "runs", "-a", "_a", "a-", "a_", "a b", "a.b", "a/b", `a\b`,
		"nul.txt", "clock$", "conin$", "conout$", "com0", "com10", "lpt0", "lpt10", "cons",
		"\u00e9", "a\u00e9", "a\n", " a", "a ",
		strings.Repeat("a", cxmgr.MaxName), strings.Repeat("a", cxmgr.MaxName+1),
	}
	for _, d := range []string{"con", "prn", "aux", "nul"} {
		names = append(names, d, strings.ToUpper(d))
	}
	for n := 1; n <= 9; n++ {
		names = append(names, fmt.Sprintf("com%d", n), fmt.Sprintf("lpt%d", n))
	}
	for _, name := range names {
		if page, service := pageTakes(name), cxmgr.ValidName(name); page != service {
			t.Errorf("the name %q: the page takes it: %v; the service takes it: %v", name, page, service)
		}
	}

	// The name is made from the file in one place, and nowhere by cutting
	// ".cx" off the path.
	if strings.Contains(text, `.replace(/\.cx$/`) {
		t.Error(`app.js still makes a name by cutting ".cx" off the path of a file, which keeps the folders`)
	}
	for _, want := range []string{
		"return { file, name: nameOf(file), named: false,", // the name that the form proposes
		"ui.sheet.v.name = nameOf(val);",                   // and when another file is chosen
		"const name = fileName(v.file);",                   // the name of a run, as the service gives it
		"nameWrong(v.name.trim())",                         // the name in the form is checked by the rule
		"return nameWrong(name) ? '' : name;",              // nothing is proposed that is refused
		"text.slice(text.lastIndexOf('/') + 1)",            // the file without its folders
	} {
		if !strings.Contains(text, want) {
			t.Errorf("app.js does not say %q", want)
		}
	}
}

// TestTheNotesUnderAProgramSayWhatItMayAsk (CXT-01 of the security review
// of 2026-12-13): the page prints, under a program, what the instance may
// ask of tuntap, and the events it is told. Before, it printed the
// libraries alone.
func TestTheNotesUnderAProgramSayWhatItMayAsk(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)
	for _, want := range []string{
		"...cxStanding(i),",
		"const control = i.control || [], events = i.events || [];",
		"if (control.length) notes.push(`May ask CX TUNTAP to ${control.map((w) => controlSays[w] || w).join(', ')}`);",
		"if (events.length) notes.push(`Is told these events: ${events.join(', ')}`);",
		// Every note is written into the page as text, never as HTML.
		"<p class=\"log-meta\">${meta.map(esc).join('. ')}.</p>",
		// So a note does not escape what it says by itself, and has no
		// full stop of its own: the line above does both, once. The ports
		// of a program read "tcp:8080-&gt;7007" in the window, and the note
		// of the program that decides ended with two full stops (seen on
		// 2026-12-16, when the pictures of the window were taken).
		"if (i.decides) notes.push('Decides of the connections the lists do not name');",
		"if ((i.ports || []).length) notes.push(`Has open ports at the address of CX TUNTAP: ${i.ports.join(', ')}`);",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("app.js has no %q", want)
		}
	}
	// The page and the box say the three words of the control alike.
	for word, said := range controlSays {
		if want := word + ": '" + said + "'"; !strings.Contains(text, want) {
			t.Errorf("app.js does not say %q of the word %q of the control", said, word)
		}
	}
	if len(controlSays) != 7 {
		t.Errorf("the box knows %d words of the control; want 7", len(controlSays))
	}
}

// TestThePageDoesNotSayThatPortsAreNotMatched: the page said under its
// lists that ports and protocols are not matched. From M-Fixing, part 2 a
// rule may say them, and the filter matches them: the sentence says so.
func TestThePageDoesNotSayThatPortsAreNotMatched(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)
	if strings.Contains(text, "Ports and protocols are not matched") {
		t.Error("the page says that ports and protocols are not matched, and the filter matches them from M-Fixing, part 2")
	}
	if !strings.Contains(text, "and the protocol and the port when a rule gives them") {
		t.Error("the page does not say that a rule may give a protocol and a port")
	}
}

// TestTheSheetOfThisMachineHasTheKillSwitch (M6): the sheet "This
// machine..." has the kill switch under full-tunnel mode, with the button
// that turns it. It was at the end of the tab of the peers, which went with
// M-Fixing, part 6; the kill switch stays, and the manual says it is under
// "...".
func TestTheSheetOfThisMachineHasTheKillSwitch(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)
	for _, want := range []string{
		"<dt>DNS</dt><dd class=\"sign\">${esc(s.dns.join(', '))}</dd>",
		"<dt>Kill switch</dt><dd class=\"with-btn\"><span id=\"kill-switch\">${s.kill_switch ? 'on' : 'off'}</span>" +
			"<button class=\"btn small\" data-act=\"killSwitch\" data-id=\"kill switch\">",
		"case 'killSwitch': {",
		"doing(change(['kill-switch', on ? 'on' : 'off'],",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("app.js has no %q", want)
		}
	}
	// The two rows are in the sheet of this machine, and under the full
	// tunnel only: there is no lock outside it. The sheet is cut out of
	// the page and looked at on its own.
	from := strings.Index(text, "function sheetMachine() {")
	if from < 0 {
		t.Fatal("app.js has no function sheetMachine")
	}
	to := strings.Index(text[from:], "\n    }\n")
	if to < 0 {
		t.Fatal("the end of sheetMachine is not found")
	}
	sheet := text[from : from+to]
	for _, want := range []string{"Kill switch", "DNS"} {
		if n := strings.Count(sheet, want); n != 1 {
			t.Errorf("the sheet of this machine says %q %d times; want once", want, n)
		}
	}
	if n := strings.Count(sheet, "s.capture"); n != 4 {
		t.Errorf("the sheet of this machine asks whether the traffic of the machine is captured %d times; want 4 (the row and its button, the DNS, the kill switch)", n)
	}
	if !strings.Contains(sheet, "Capture") {
		t.Error("the sheet of this machine says nothing of the capture")
	}
	if !strings.Contains(sheet, "captureSwitch") {
		t.Error("the sheet of this machine has no button that turns the capture")
	}
	if strings.Contains(sheet, "s.peers") || strings.Contains(sheet, "public_key") {
		t.Error("the sheet of this machine still speaks of the peers or of a public key")
	}
	// What the button asks for is one change, made as the terminal makes
	// it: the box asks before it, as before every other change.
	if !strings.Contains(text, "const on = !st().kill_switch;") {
		t.Error("the button does not turn the switch to what it is not")
	}
	if !strings.Contains(text, "const on = !st().capture;") {
		t.Error("the button of the capture does not turn it to what it is not")
	}
}

// TestThePageOffersWhatHelpsForADroppedConnection: what a rule of the deny
// list names is not allowed by a rule of the allow list. The entry of such a
// connection offers to take that rule out, in its menu and beside it, and
// every other one that was dropped offers "Allow...".
func TestThePageOffersWhatHelpsForADroppedConnection(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	text := string(app)
	for _, want := range []string{
		// The rule is looked for by the address, the protocol and the port.
		"function denies(filter, addr, protocol, port) {",
		"return filter.deny.find((rule) => {",
		"if (!contains(rule, addr)) return false;",
		"if (proto && proto !== (protocol === 'icmpv6' ? 'icmp' : protocol)) return false;",
		"return !ports || (first <= port && port <= last);",
		// Beside the entry.
		"const rule = pass ? '' : denies(st().filter, r.addr, c.protocol, r.port);",
		"data-act=\"confirm\" data-arg=\"removeRule\" data-id=\"${esc(`deny:${rule}`)}\"",
		// In its menu.
		"const rule = c.verdict === 'allow' ? '' : denies(s.filter, r.addr, c.protocol, r.port);",
		"? item(`Take deny ${rule} out…`, 'confirm', 'removeRule', `deny:${rule}`, { danger: true })",
		": item(`Allow ${r.addr}…`, 'sheet', 'addRule', 'allow', { v: r.addr }),",
		// What an entry is.
		"Each entry is one connection, with the address at the other end.",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("app.js has no %q", want)
		}
	}
}

// TestThePageSpeaksOfTheAdapter: there is no tunnel. What is up and down is
// the adapter. The word stays as the name of a kind of events and of a word
// of the control, which programs and config.json have.
func TestThePageSpeaksOfTheAdapter(t *testing.T) {
	app, err := fs.ReadFile(&assets, "assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for n, line := range strings.Split(string(app), "\n") {
		if said := strings.TrimSpace(line); !strings.HasPrefix(said, "//") &&
			strings.Contains(strings.ToLower(said), "the tunnel") {
			t.Errorf("line %d of app.js says %q", n+1, said)
		}
	}
}
