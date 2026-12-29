# M5 — The desktop program of the tray: design note

- Date: 2026-12-09. Author: the M5 maintainer.
- Status: written with the code, after the owner decided on 2026-12-09
  that the GUI of version 1 is a desktop program and not pages in a
  browser. The code is complete and passes its tests on macOS; what
  needs a Windows desktop is written and not run yet (section 12).

## 1. What M5 is

`tuntap-gui` is a program of the tray. A double-click starts it: Windows
asks once for the rights of an administrator, and the sign of the tunnel
is in the tray. A click opens one window, 380 by 600, with the design of
`new-app-ui/`: the sign of the tunnel, the peers, the lists, the traffic
and the CX programs, and under the tabs the command line, with every
command of `tuntap-cli`. The program listens on no port.

It is for 64-bit Windows only in M5 (section 11). On 32-bit Windows, on
macOS and on Linux `tuntap-gui` starts and says that it does not run
there yet.

The GUI in the browser (`internal/webui`), with its listener, its login
ticket and its session, is taken out. What a program could attack there
went with it: there is no address to open and no browser to start. The
GUI in the browser started the `http` handler of the user with the token
of the administrator. One start of that kind is still needed: the window
can open the folder of the CX programs in Explorer, and Explorer is
started with the token of the desktop's user, never with ours
(section 8).

## 2. Where it sits

    the page (app.js, main.js, app.css; in the program)
        |  one method, through the bridge of Wails
    internal/desktop.pageBridge.Call
        |  the client of the API, as tuntap-cli uses it
    internal/api.Client  <->  the named pipe  <->  tuntap-server

The program has a window because Wails v3 holds a web engine (WebView2
of Microsoft Edge) in the process and serves the page to it itself.
There is no listener of ours: Wails answers the engine from inside the
process. The page reaches Go through one method and through nothing
else; Go reaches the service as the CLI does.

Every change the window makes is a command of the CLI, run in this
process with the words the window shows under the form (`cli.Run`): no
shell, no other program, the same checks and the same answers. The
parser and the printers of the CLI moved from `cmd/tuntap-cli` to
`internal/cli` for that, unchanged; `cmd/tuntap-cli` is the thin program
around them.

## 3. The page

The page is the design of `new-app-ui/` (plain HTML, CSS and JavaScript,
no framework, no package manager, no step that builds it; rule B4), with
what a live service needs:

- Nothing in the page changes the tunnel by itself. Every change is a
  command, asked through `live.run({argv})` or, from the command line,
  `live.run({line})`; the page shows what the command said, and the
  world is what the service says after it.
- The times of the service are RFC 3339; the page wants milliseconds.
  The bridge converts (section 4).
- A `config.json` that could not be read has "Read it again": the status
  re-reads the file (section 10).
- "Add a CX program" and "Run a program once" need the `.cx` files that
  exist: the service lists them (`GET /v1/cx-files`, `tuntap-cli cx
  files`).
- `mock.js` and the sample data of the design are not in the program. A
  test can give another bridge as `window.tuntapBridge`.

The files are `index.html`, `app.css`, `app.js` and `main.js`, in
`internal/desktop/assets/`, in the program by `go:embed`. The program
serves those four and nothing else, with:

    default-src 'none'; script-src 'self'; style-src 'self';
    img-src 'self' data:; connect-src 'self'; base-uri 'none';
    form-action 'none'; frame-ancestors 'none'

`connect-src 'self'` stays because the runtime of Wails fetches its own
address for a large event. `assets_test.go` holds the page to it: no
address of another origin in any file, no script that is not one of the
four, no `fetch`, no storage, no script made at run time. The page was
also driven in a browser under this policy: nothing was refused.

Wails has no filter for navigation, and a content security policy does
not stop the top-level page from being navigated. What keeps the page
where it is is the page itself: it has no link, no form that acts, no
window to open and no script that goes to an address. A page that was
navigated away would be outside the page of this program, and the bridge
would still ask for the word of the run. The filter is still missing.

**On a hub the page shows what the lists say there (2026-12-12).** The
world carries, for every peer, `online` and, on a hub, `use`, as the
service sends them (`docs/design/M6-all-traffic.md`, section 11). On a
hub the Lists tab has a part "On this hub": what the clients may reach
through the hub and which clients may use it, in words, and a row for
each client with "online" or "offline" and whether the hub forwards for
it, with the rules under the row. The row of a client in the Peers tab
says when the deny list names it. The page does not work this out from
the rules: it shows what the service said. On a client the tabs are as
before.

## 4. The bridge

`pageBridge.Call(token, name, args)` answers a JSON object. Wails binds
every exported method of the type it is given, so the page is given
`pageBridge`, which has this one method; `Bridge` itself is not bound.
The token is
256 random bits, new at every start, written into `index.html` when it is
served, and compared in constant time: nothing that is not the page this
program opened can ask. The arguments must be exactly one JSON object
with the fields of the call and no others.

| Name          | Arguments               | What it does |
|---------------|-------------------------|--------------|
| `snapshot`    | `{}`                    | the world, read now |
| `watch`       | `{"conns": bool, "logs": [names]}` | what the page looks at, and the world read for it |
| `cli`         | `{"argv": [...]}` or `{"line": "..."}` | a command of the CLI, with what it said and the world after it |
| `startService`| `{}`                    | starts the service and waits for it (30 s) |
| `openFolder`  | `{}`                    | the folder of the CX programs, in Explorer |
| `openConfig`  | `{}`                    | `config.json`, in Notepad |
| `setSignIn`   | `{"on": bool}`          | the task of the sign-in, or none |
| `setPinned`   | `{"on": bool}`          | a window that stays, or the flyout |
| `minimize`    | `{}`                    | a window that stays goes to the taskbar |
| `copy`        | `{"text": "..."}`       | to the clipboard |
| `hide`        | `{}`                    | the window goes to the tray |
| `quit`        | `{}`                    | the program ends |

That is all. There is no name that starts a program, reads a file the
service does not name, or opens an address.

**A change waits for the administrator (2026-12-12).** The word of the
run keeps out what comes through the page. It does not keep out a
program of the signed-in user: the web engine runs below the
administrator, and such a program can read the word in its processes. So
the page is not trusted with a change. `cli` with a command that is more
than a reading, `startService`, `openConfig` and `setSignIn` are made
after the administrator said yes in a box of the program (`consent.go`).
The box shows the change as it is run. It is a window of the program,
which runs as administrator, so Windows takes no answer for it from a
program below. No is the button that Enter reaches; a yes in under a
second is not taken; one box at a time; after a no the window is quiet
for a while. The other names only read, or are of the window alone, and
are answered as before. The menu of the tray is the program's own and is
not asked (`Bridge.Tray`).

*What is no command (2026-12-12, later).* The command of `cli` is read
before anything is asked (`cli.Parse`), and what was read is what is run
after the yes. Reading it asks nothing of the service or of the machine.
A line that is no command of the CLI (a word that is none, a word too
many, a flag that is not known) has nothing that is run, so there is no
change to say yes to: it is answered as in a terminal, with the code 2
and how the command is used, and no box is shown. Before, a mistyped line
in the command line of the window brought the box, and a no to it kept
the window quiet for a while. A command that the CLI runs and that the
bridge does not know as a reading is asked about, as before.

A call has a longest size: its arguments are 3 MiB at most; the page
looks at 4 logs at most, each by a name that a program can have; a
command of the CLI is 64 KiB at most, all its words together; a text for
the clipboard is 512 KiB at most, which is what one call of the page can
carry. The page cuts a longer text to its end before it asks.

The world is what the window shows: the status of the API with the times
in milliseconds, the connection table (only while the Traffic tab is
open), the CX instances, the logs of the programs whose sheet is open,
the names of the `.cx` files, and what is not of the service: whether the
program starts at sign-in, whether the window is kept open, and the
version. Every list is there, also when it is empty; a part that could
not be read says so in its place (`cx_error`, `files_error`); when the
service cannot be reached, `fail` says why in the codes of the design:
503 when it does not run, 403 when this program may not ask, 500 for the
rest. The private key is nowhere in it.

Go asks the service, every second, with 3 seconds for an answer, and
gives the page and the tray what it says. The page does not ask by
itself: the icon of the tray follows the tunnel while the window is
hidden, and a web engine slows the timers of a page that nobody sees. A
command may take 2 minutes, as `up` can after a boot.

## 5. The command line of the window

What is typed there is cut into words as Windows cuts the command line of
a program (`splitLine`, after `CommandLineToArgvW`): spaces and tabs
separate the words, and quotes keep a word together. So
`cx run ticker.cx --out "a b"` gives the CLI what a command prompt
would. On Windows a test holds `splitLine` against `CommandLineToArgvW`
itself (`split_windows_test.go`).

A command that is not one asks nothing and gives no world. A command
that can change anything gives the world after it, said or refused, so
the window is always what the service says.

## 6. The whole program as administrator

Only administrators can open the socket of the service. A program of the
tray cannot ask for the rights in the middle: so the manifest of
`tuntap-gui` says `requireAdministrator`, and Windows asks before it
starts. That is where the security of M5 is. The Go process runs with
those rights; the web engine of Windows does not. Microsoft's WebView2
starts its browser process at medium integrity (and its renderers lower)
even when the host is elevated, and Microsoft recommends that a WebView2
host not be elevated at all. So the page runs in a process below the
administrator, and it reaches the elevated program only through the
bridge, which asks for the word of the run.

- **The files of the web engine.** They are in
  `%LOCALAPPDATA%\tuntap-gui\webview`, the local data of the user the
  program runs as, and not in the folder of the program (section 9). The
  browser process runs below the administrator, with the rights of that
  user. In a folder that only SYSTEM and Administrators reach it cannot
  make its own, and the window has no page (seen on Windows on
  2026-12-09). That a program of the user can change what is kept there
  is accepted by the owner (2026-12-09): the engine has the rights of
  that user, so nothing is gained that such a program does not have.
  Microsoft's guidance for an elevated host is a separate, de-elevated
  helper for the web content; the owner did not choose it.
- **The page is the only surface.** It is ours, it loads nothing else
  (section 3), and it reaches Go through one method with a word of this
  run (section 4).
- **A production build only.** Wails builds the developer tools and the
  context menu of the engine in unless the build has the tag
  `production`. `tools/build` builds `tuntap-gui` for 64-bit Windows
  with `-tags production` only: the tool has no way to build it without
  the tag. `tools/check` vets that build too. A development build (by
  hand, with `go build`) writes in its log that it is one, and does not run
  with the rights of an administrator unless `TUNTAP_GUI_DEV` is set.
- **No way in from outside.** No port, no cookie, no address: nothing
  from another machine or from a browser reaches the page. A program of
  the same user can reach the processes of the engine, and read the word
  of the run there. Since 2026-12-12 it changes nothing that way without
  the yes of the administrator (section 4). It still reads what the page
  reads, and it can put a window over the box: it cannot press its
  buttons.
- **What the window starts.** The folder of the CX programs is opened by
  Explorer with the token of the desktop's user (section 8).
  `config.json` is opened in Notepad from System32, with our token,
  because only an administrator can save that file. Nothing else is
  started.
- **The CLI's powers are in the window.** Whoever sits at the window of
  an administrator can change the lists and the peers. That is what the
  owner asked for (the commands of `tuntap-cli` in the program), and the
  window asks before what takes the tunnel from others: taking a hub
  down, taking a peer away, taking a rule out.

## 7. The window and the tray

The window is a flyout while nothing keeps it: without a frame, 380 by
600, without a button in the taskbar, opened at the icon of the tray. It
goes back to the tray when it loses the focus, or when Esc is pressed
and nothing is open in it. A layer of the page (a sheet, a menu, the
command line) takes Esc first.

"Keep open as a window" makes it a window that stays: still without a
frame, as the design has a title bar of its own that drags the window;
resizable from 380 by 480 to 380 by 900; with a button in the taskbar;
and it does not go back to the tray when it loses the focus. Its title
bar has the way back to the tray. The place of the window is not kept
from one start to the next.

Two things in Wails are not as their names say, and the code works
around both:

- Wails says that the window lost the focus also when the focus goes to
  the page of the window itself (after the window was dragged or
  resized, the first click in the page does that). So the window goes
  back to the tray only when the window in front is one of another
  program.
- Every window that Wails makes has the class name we give it (its own
  hidden window, the window of the tray, and ours). So the window of
  tuntap is not looked for by its class: Wails says which one it is.

The icon of the tray is the sign of the tunnel, in its five states (up,
down, busy, could not come up, service not there), drawn at run time by
`internal/sign`. Its menu says what the tunnel is, has the one thing to
do from there ("Bring up", "Take down", "Try again", "Start the
service"), opens the window, copies the address, starts and stops a CX
program, switches "Start at sign-in", and ends the program. A hub is not
taken down from the tray: the window asks first.

Started again, the second program only tells the first to show its
window, and ends. (It finds the first by a mutex of Wails; another
program that took that name first would make `tuntap-gui` unable to
start, and no more than that.)

The program needs the WebView2 Runtime of Microsoft Edge, which Windows
10 and Windows 11 have. Without it Wails would end the program with a
line in its log: `tuntap-gui` looks for it first, and says in a message
what to install.

## 8. What the window does outside the service

- **Start the service.** When the service does not run, the plate says
  so and has the button. It starts the service as `net start tuntap`
  does (`svc.StartService`): nothing when it runs already, `ErrNotInstalled`
  when `tuntap-server` was not installed on this machine, and the reason
  when it did not come up in 30 seconds.
- **Open the CX folder.** Explorer is started with the token of the
  desktop's shell (`internal/svc/shelltoken_windows.go`). Without a
  shell to borrow the token from (an SSH session), the window says why
  and opens nothing.
- **Open config.json.** Notepad, from System32, with the token of the
  program: the file is saved by it.
- **Start at sign-in.** Section 9.

## 9. The sign-in task and the folder of the program

"Start at sign-in" is a task of the Task Scheduler of Windows, `\tuntap
sign-in`: it starts `tuntap-gui hidden` when the user signs in, with the
highest rights of that user, and without asking. The manifest would ask
at every sign-in otherwise. A key under `Run` in the registry cannot do
it: Windows does not start a program that asks for the rights of an
administrator from there.

The task is made from an XML file (`svc.SignInTaskXML`) because the
defaults of `schtasks` would end the program after three days: it has no
limit in time, it runs only while the user is signed in, and a second
start while one runs is ignored. The file is written, as UTF-16, into the
folder of the program (below), which only administrators can change, so
that no other account can give `schtasks` another task to make in its
place.

The task starts the program with the rights of an administrator without
asking. So it is made only when `tuntap-gui` is in
`C:\Program Files\tuntap`, where only administrators can change the
files (`ErrNotInProgramFolder` anywhere else). A task with the name of ours
that starts another program is an error: it is not ours to change. It is
neither taken away nor written over. What a task starts is the command
of its one action, read from the XML of the task; a task that names our
program anywhere else, or that does more than start it, is not ours.
`tuntap-server uninstall` takes the task away with the service.

**This changes a setting of the machine.** The owner agreed to the
design of it; making the task on a machine is to be done only with the
owner's go-ahead for that machine. It was not made anywhere while this
was written. It was made on the hub on 2026-12-09, read and started by
the real Task Scheduler, and taken away after.

The folder of the program is `%ProgramData%\tuntap-gui`, next to the
state folder and not below it (the server gives everything below the
state folder the protection of its files at every start). The program
makes it with the protection of the state folder: only SYSTEM and
Administrators reach it. In it:

    tuntap-gui.log      the log of the program (two files of 1 MiB, as the log of the service)
    sign-in.xml         only while the task is made or made again

The files of the web engine are not in it: they are in the local data
of the user (section 6).

A folder of that name that another account made makes the program refuse
to start, as it does for the state folder.

## 10. What changed in the service

- `GET /v1/cx-files` answers the `.cx` files an instance can run, in
  order and named from the folder of the CX programs, at most
  `cxmgr.MaxFiles`. `tuntap-cli cx files` prints them.
- When `config.json` or the private key could not be read at the start
  of the server, every status reads them again. When they can be read,
  the service keeps what it read, gives the CX instances with
  `autostart` to the manager, and logs it. The adapter stays down: "up"
  brings it up. The status never waits for a change of the adapter. So
  "Read it again" in the window is a status, and the tunnel comes back
  without a restart of the service.

Nothing else changed in the API, and the packet path was not touched.

## 11. What is not in M5

- **macOS and Linux.** There Wails needs cgo for its window, and rule B3
  forbids cgo; its backend without cgo calls itself experimental. That
  is a decision for the owner, to take with M7 and M9 (playbook,
  "Open for the boss").
  Decided on 2026-12-21: no cgo anywhere, and the backend without it.
  The window runs on macOS since M7, as root and started with sudo
  (`docs/design/M7-macos.md`).
- **32-bit Windows.** Wails v3 does not support it.
- **The place of a window that stays** is not kept from one start to the
  next. The design says it keeps its place; a small file is a later step
  if the owner wants it.
- **The WebView2 Runtime** is not installed by tuntap. It is on Windows
  10 and 11; when it is not, the program says so.
- **Version information of the program file** (the Details tab of
  Explorer): the resource files have the manifest and the icon.

## 12. Tests, and what was not run

In `internal/desktop`, on every system:

- the bridge with the API of a test over a local connection: the word of
  the run, every name of the table, the arguments that are refused, the
  world and its times, what the page looks at, what the sheets send (it
  is what the CLI takes), the service that is not there, the parts that
  do not answer, the hooks of the window, the tray told of a change;
- the page server: the four files, the policy, the word of the run in
  `index.html` and nowhere else, nothing else served, GET and HEAD only;
- what the page must not have (section 3); the command line cut into
  words; the texts of the tray; `Main`;
- the yes of the administrator: every call that changes something, with
  a no and with a yes; what only reads; the menu of the tray; the text
  of the box; a yes that comes too fast; one box at a time; the quiet
  time after a no.

On Windows (in `internal/desktop`, `internal/svc`, `internal/state`),
only on a Windows machine: `splitLine` against `CommandLineToArgvW`;
the service started, Notepad, the shell token that is not elevated, the
task of the sign-in made, changed and taken away against a stand-in for
`schtasks`; the folder of the program is private; and the opt-in
`TUNTAP_DESKTOP_TEST=1` test that records what rights a program started
as the desktop user has.

The page was driven in a browser against a stand-in for the bridge:
every sheet, every menu, the command line, the window that stays, and
every state of the plate.

**Not run when this was written:** everything that needs a Windows
desktop; the two Windows machines were off. It ran on 2026-12-09 and
2026-12-10 on the two Windows machines. Still not run after that: a
machine that has a WebView2 Runtime for one user only, and Windows 11
with its Notepad. The list as it was: the Windows-only tests above; the
program itself, started by a double-click and by the task; the flyout
and the window that stays; the icon and the menu of the tray; the folder
opened as the desktop's user; `schtasks` with the real Task Scheduler;
`tuntap-cli cx files` and the new route; and a start without the rights
of an administrator, which must end with error 740. On Windows 11,
Notepad is a program of the Store: that it opens `config.json` with the
rights of the program is to be looked at there.
