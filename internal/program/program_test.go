package program

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cli"
	"github.com/skycoin/skycoin-cx-tuntap/internal/desktop"
	"github.com/skycoin/skycoin-cx-tuntap/internal/version"
)

// whatRan is what a part of the program was asked to run, as the tests make
// the parts say.
type whatRan struct {
	who  string
	args []string
}

// standInForTheParts makes each part say that it ran, and what it was given.
// It puts the parts back after the test.
func standInForTheParts(t *testing.T) *[]whatRan {
	t.Helper()
	ran := &[]whatRan{}
	oldWindow, oldService, oldCommand := window, service, command
	window = func(opts desktop.Options) int {
		*ran = append(*ran, whatRan{"window", opts.Args})
		return 0
	}
	service = func(args []string, _, _ io.Writer) int {
		*ran = append(*ran, whatRan{"service", args})
		return 0
	}
	command = cli.Command
	t.Cleanup(func() { window, service, command = oldWindow, oldService, oldCommand })
	return ran
}

// asGivenToTheProgram makes a command write to what the test gives it, as
// on a system whose programs have a console. On Windows a command finds a
// console by itself (output_windows.go), and that is not the console of
// the runner of a test.
func asGivenToTheProgram(t *testing.T) {
	t.Helper()
	old := where
	where = given
	t.Cleanup(func() { where = old })
}

func TestNothingOpensTheWindow(t *testing.T) {
	ran := standInForTheParts(t)
	if code := Run(Options{}); code != 0 {
		t.Fatalf("the exit code is %d; want 0", code)
	}
	if len(*ran) != 1 || (*ran)[0].who != "window" || len((*ran)[0].args) != 0 {
		t.Errorf("what ran: %v; want the window, with no argument", *ran)
	}
}

func TestHiddenOpensTheWindowWithoutShowingIt(t *testing.T) {
	ran := standInForTheParts(t)
	if code := Run(Options{Args: []string{"hidden"}}); code != 0 {
		t.Fatalf("the exit code is %d; want 0", code)
	}
	if len(*ran) != 1 || (*ran)[0].who != "window" ||
		strings.Join((*ran)[0].args, " ") != "hidden" {
		t.Errorf("what ran: %v; want the window, with the word hidden", *ran)
	}
}

func TestTheWordsOfTheServiceGoToTheService(t *testing.T) {
	for _, word := range []string{"service", "run", "install", "uninstall"} {
		ran := standInForTheParts(t)
		args := []string{word}
		if word == "uninstall" {
			args = append(args, "nothing") // the service says what is wrong with it
		}
		Run(Options{Args: args})
		if len(*ran) != 1 || (*ran)[0].who != "service" ||
			strings.Join((*ran)[0].args, " ") != strings.Join(args, " ") {
			t.Errorf("%q: what ran: %v; want the service with the words", word, *ran)
		}
	}
}

// TestTheOtherWordsGoToTheCommands: everything else is a command of the
// terminal, "service start" too.
func TestTheOtherWordsGoToTheCommands(t *testing.T) {
	for _, words := range [][]string{
		{"status"}, {"up"}, {"allow", "list"}, {"service", "start"},
		{"sign-in", "on"}, {"not-a-command"},
	} {
		ran := standInForTheParts(t)
		oldCommand := command
		command = func(args []string, _, _ io.Writer) int {
			*ran = append(*ran, whatRan{"command", args})
			return 0
		}
		Run(Options{Args: words})
		command = oldCommand
		if len(*ran) != 1 || (*ran)[0].who != "command" ||
			strings.Join((*ran)[0].args, " ") != strings.Join(words, " ") {
			t.Errorf("%q: what ran: %v; want the command, with the words", words, *ran)
		}
	}
}

// TestHelpSaysTheServiceAndEveryCommand: the usage says the service and
// every command, and what is of the system alone (usageSays). Each
// paragraph is said once: the part of the program does not repeat what the
// usage of the commands ends with.
func TestHelpSaysTheServiceAndEveryCommand(t *testing.T) {
	// On Windows a command finds the console by itself: here it is to
	// write to what the test gives it.
	asGivenToTheProgram(t)
	var out, errOut bytes.Buffer
	if code := Run(Options{Args: []string{"help"}, Stdout: &out, Stderr: &errOut}); code != 0 {
		t.Fatalf("the exit code is %d; want 0", code)
	}
	if errOut.Len() != 0 {
		t.Errorf("help said on stderr:\n%s", errOut.String())
	}
	said := out.String()
	for _, want := range slices.Concat([]string{
		"Usage: tuntap", "service", "run", "install", "uninstall",
		"status [-json]", "up", "allow add", "deny add", "conns",
		"cx start", "cx run", "service start", "sign-in [on|off]",
		"kill-switch [on|off]", "version",
	}, usageSays) {
		if !strings.Contains(said, want) {
			t.Errorf("help does not say %q:\n%s", want, said)
		}
	}
	for _, old := range []string{"tuntap-cli", "tuntap-gui", "tuntap-server"} {
		if strings.Contains(said, old) {
			t.Errorf("help names the old program %q", old)
		}
	}
	for _, once := range slices.Concat([]string{
		"Every command needs administrator rights",
		"The deny list is asked first, and then the allow list.", "Usage: tuntap",
	}, usageOnce) {
		if n := strings.Count(said, once); n != 1 {
			t.Errorf("help says %q %d times, want once:\n%s", once, n, said)
		}
	}
}

// TestHelpHasTheFormsManyProgramsTake: -h and --help are help.
func TestHelpHasTheFormsManyProgramsTake(t *testing.T) {
	asGivenToTheProgram(t)
	for _, word := range []string{"-h", "--help"} {
		var out, errOut bytes.Buffer
		if code := Run(Options{Args: []string{word}, Stdout: &out, Stderr: &errOut}); code != 0 {
			t.Errorf("%s gave the exit code %d and said %q; want 0", word, code, errOut.String())
		}
		if !strings.Contains(out.String(), "Usage: tuntap") {
			t.Errorf("%s printed no usage:\n%s", word, out.String())
		}
	}
}

func TestHelpTakesNoArgument(t *testing.T) {
	asGivenToTheProgram(t)
	var out, errOut bytes.Buffer
	code := Run(Options{Args: []string{"help", "status"}, Stdout: &out, Stderr: &errOut})
	if code != 2 || !strings.Contains(errOut.String(), `help takes no argument "status"`) ||
		!strings.Contains(errOut.String(), "Usage: tuntap") {
		t.Errorf("help with an argument gave %d and said %q; want 2 and the reason with the usage",
			code, errOut.String())
	}
}

func TestVersionPrintsTheVersion(t *testing.T) {
	asGivenToTheProgram(t)
	for _, word := range []string{"version", "-v", "--version"} {
		var out, errOut bytes.Buffer
		if code := Run(Options{Args: []string{word}, Stdout: &out, Stderr: &errOut}); code != 0 {
			t.Fatalf("%s gave the exit code %d; want 0", word, code)
		}
		if out.String() != "tuntap "+version.Version+"\n" || errOut.Len() != 0 {
			t.Errorf("%s printed %q and %q; want the version alone", word, out.String(), errOut.String())
		}
	}
}

func TestVersionTakesNoArgument(t *testing.T) {
	asGivenToTheProgram(t)
	var out, errOut bytes.Buffer
	if code := Run(Options{Args: []string{"version", "x"}, Stdout: &out, Stderr: &errOut}); code != 2 {
		t.Errorf("version with an argument gave the exit code %d; want 2", code)
	}
}

// TestACommandWritesToWhatTheProgramWasGiven: on a system whose programs
// have a console, the writers are the ones the program was given, and nil
// is nowhere.
func TestACommandWritesToWhatTheProgramWasGiven(t *testing.T) {
	var out, errOut bytes.Buffer
	got := given(&out, &errOut)
	if got.Out != io.Writer(&out) || got.Err != io.Writer(&errOut) {
		t.Errorf("the writers are not the ones the program was given")
	}
	nowhere := given(nil, nil)
	if nowhere.Out != io.Discard || nowhere.Err != io.Discard {
		t.Errorf("nil is not nowhere: %T, %T", nowhere.Out, nowhere.Err)
	}
}

// TestTheExitCodeOfAPartIsTheExitCodeOfTheProgram.
func TestTheExitCodeOfAPartIsTheExitCodeOfTheProgram(t *testing.T) {
	standInForTheParts(t)
	for _, part := range []struct {
		name string
		set  func(int)
	}{
		{"window", func(code int) { window = func(desktop.Options) int { return code } }},
		{"service", func(code int) { service = func([]string, io.Writer, io.Writer) int { return code } }},
		{"command", func(code int) {
			command = func([]string, io.Writer, io.Writer) int { return code }
		}},
	} {
		for _, code := range []int{0, 1, 2} {
			part.set(code)
			args := []string{"status"}
			if part.name == "window" {
				args = nil
			} else if part.name == "service" {
				args = []string{"install"}
			}
			if got := Run(Options{Args: args}); got != code {
				t.Errorf("%s ending with %d: the program ends with %d", part.name, code, got)
			}
		}
	}
}

// TestTheWordThatIsNotACommandSaysSoWithTheCode2: the whole way, with the
// command line of the terminal as it is.
func TestTheWordThatIsNotACommandSaysSoWithTheCode2(t *testing.T) {
	asGivenToTheProgram(t)
	standInForTheParts(t)
	var out, errOut bytes.Buffer
	code := Run(Options{Args: []string{"frobnicate"}, Stdout: &out, Stderr: &errOut})
	if code != 2 || !strings.Contains(errOut.String(), `"frobnicate" is not a command`) {
		t.Errorf("the code is %d and it said %q; want 2 and that it is not a command", code,
			errOut.String())
	}
}

// TestTheUsageNamesNoOldProgram, for the usage of the commands too.
func TestTheUsageOfTheCommandsNamesTheOneProgram(t *testing.T) {
	var out bytes.Buffer
	cli.Usage(&out)
	said := out.String()
	for _, old := range []string{"tuntap-cli", "tuntap-gui", "tuntap-server"} {
		if strings.Contains(said, old) {
			t.Errorf("the usage names the old program %q", old)
		}
	}
}
