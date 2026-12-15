# M6, part 1 — One program: design note

- Date: 2026-12-10. Author: the M6 maintainer.
- Status: written with the code. The owner decided on 2026-12-09 that
  `tuntap-cli` and `tuntap-gui` become one program, and moved it here from
  M5. What ran on a Windows machine and what did not is in section 6.

## 1. What it is

There is one program, `tuntap`. The first word of the command line decides
what runs (`internal/program`):

    tuntap                     the window, in the tray
    tuntap hidden              the same, without opening the window
    tuntap help | version      prints
    tuntap <command>           a command of the terminal (internal/cli)

The commands keep their names. What only the window did are two commands
now: `service start` and `sign-in [on|off]`. `cmd/tuntap-gui` became
`cmd/tuntap`; `cmd/tuntap-cli` is gone, as its code was in `internal/cli`
since M5.

Kept as they were, so that nothing of an installation has to be made
again: the service `tuntap`, the state folder `%ProgramData%\tuntap`, the
folder `%ProgramData%\tuntap-gui` with its log, and the task
`\tuntap sign-in`.

## 2. Where the answer of a command goes on Windows

`tuntap.exe` stays a program without a console, so that a double-click
opens no black window. A command then has no place to write to by itself.
It writes (`internal/program/output_windows.go`):

1. to what it was given at the start, when that is a pipe or a file;
2. else to the console of the program that started it: it takes that
   console (`AttachConsole`) and opens its screen;
3. else nowhere.

In the case of 2 there is a console, but it is not ours: a program without
a console that is started from a console gets none of its own. In the case
of 1 there is nothing to take: the pipes are the answer.

The window never takes a console.

## 3. What that costs, and how to use it

- cmd does not wait for a program without a console: the prompt comes back
  at once, and a batch file gets no exit code. To wait, write
  `start /wait tuntap up`. The answer is on the screen either way.
- PowerShell waits when the answer goes through a pipe:
  `tuntap status | Out-Host`. Without a pipe it does not wait either.
- A command typed in a terminal that is not elevated makes Windows ask for
  the rights of an administrator first, as a double-click does. Only
  administrators can open the local socket.
- Started without a terminal (the Task Scheduler, a shortcut with a
  command), a command gives no answer, and still does its work.

## 4. The service

`tuntap install` stops a service that runs, and starts it again, so that
the new program is the one that runs. Before, an install over a running
service left the old program running until the next boot.

`install` puts the program folder in the PATH of the machine, once, at the
end, and `uninstall` takes it away. It is a setting of the machine: on the
test machines it is made only with the owner's go-ahead.

## 5. Dependencies

None.

## 6. What ran, and what did not

Ran on the hub (Windows 10), on 2026-12-10, with the build in a folder
of its own and `tuntap run` in place of the service: `tuntap version`,
`tuntap status` and `tuntap up` in six ways, each with the whole answer
and the right exit code: through pipes, in the console of cmd, to a file
with `>`, with `start /wait`, with `start /wait cmd /c "..." > file`, and
in PowerShell with a pipe. Also `help`, and `run` in a console.

Did not run on a machine: `install` and `uninstall` with the PATH (the
owner's go-ahead was not asked for); `sign-in on` and `sign-in off` (the
same); a double-click, as the program is not installed from the folder of
the programs there; the window on macOS and Linux, where it says that it
does not run yet. All of it is covered by the tests, including the
Windows-only ones, which ran on the client machine. Two changes came after
that run, in code that is the same on every system (the API of the kill
switch and what the forwarder counts); their tests ran on macOS.
