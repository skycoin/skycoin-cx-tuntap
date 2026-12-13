# M4 — CX manager: design note

- Date: 2026-12-08. Author: the M4 maintainer.
- Status: written before the code of M4, updated for what the Windows
  runs found, reviewed after the code in R4 (R4-02), and signed off by
  the owner when M4 closed. The boss's long-term answers on CX remain
  open for later milestones (playbook, section 10: tunnel use, graphics
  libraries, source vs. binaries in our repo). The note starts from
  "supervised only" (proposal, section 10, use 1) and the core of the
  official release.
- 2026-12-12: the owner asked for the other three uses, and for a start
  of a program from another machine. They are in
  `docs/design/CX-and-the-tunnel.md`.

## 1. Where the manager sits

    tuntap-server:  control API  <->  CX manager  ->  cx process 1, 2, ...

`internal/cxmgr` only starts and stops processes and owns its instance
config type; it imports only the Go standard library, so neither it nor
the packet path (`internal/device`, `internal/filter`,
`internal/transport`) imports the other, directly or transitively (rule
C2, enforced by `internal/cxmgr/rule_test.go`). A CX program gets no
packet and no event from the tunnel in M4.

> 2026-12-14, M-Fixing, part 3: only the first packet of a connection
> waits for a CX program, and for a bounded time. The manager carries
> the question and the answer, and no packet
> (docs/design/M-Fixing.md, sections 4 and 9).

The engine owns the manager. Instances with `autostart` start after
`config.json` is read, before the API answers. On shutdown they stop
after the API closes and before the adapter goes away. A fault of the
manager never blocks the adapter: if `cx.exe` is missing, `cx start`
says so and the tunnel keeps running.

## 2. The cx program and the .cx files

`skycoin/skycoin-cx` `v0.9.0-alpha2` no longer has `make build-core`:
`make build` builds the cgo-free core (`-tags="netgo osusergo"`), and
`make build-gui` adds graphics. Rebuilt with the Makefile's release
flags (`-trimpath -ldflags="-s -X main.VERSION=0.9.0-alpha2"`), the
output matches the official Windows release byte for byte
(`docs/BUILD.md`, "CX"). `cx.exe` for `amd64` and `arm64` lives in
`third_party/cx/v0.9.0-alpha2/` with its licence and SHA-256 in
`MANIFEST.txt`; `tools/build` copies it next to the Windows binaries.

`.cx` files come from one folder only: `cx` next to the server
(`C:\Program Files\tuntap\cx`), writable only by administrators. Paths
are relative to that folder; absolute paths, `..`, backslashes, colons,
Windows device names (as `CON` or `NUL`), names that end with a dot or a
space, and symlinks escaping the folder are refused (`os.OpenRoot`).
The manager keeps the file open from that look until `cx` is started,
and immediately before the start it looks at what the path leads to:
that must be the open file, or the start is refused (S4-10). `cx` opens
the path by itself after that.

## 3. Instances and states

An instance has `name` (`1..32` of `[a-z0-9_-]`, starting with
`[a-z0-9]`, not `run` and not a name Windows reads as a device),
`file` (relative `.cx`), `args` (up to 64 of 4096 B and at most 16384 B
total so the command line fits Windows' 32,767-character limit, no empty
or NUL), `autostart` (default false), `restart`
(`never`, `on-failure`, `always`), `memory` (64 MiB..1 TiB, default
256 MiB), and `enable` (up to 16 libraries like `file` or single
operations like `cipher.HashStateNew`; default none).

`cx remove` leaves the old log and sandbox folder on disk for inspection,
and adding a new instance (or starting a `cx run`) with a previously used
name wipes any leftover log and sandbox folder so the new definition
starts fresh (S4-09). `cx run` starts a program once without saving it in
`config.json`: named after its file without `.cx`, `autostart: false`,
`restart: never`. Running the same file again after it ended replaces the
old run and removes its log and sandbox folder.

States: `stopped` (never started, stopped, or failed to start with
`error`), `running` (`pid` set), `stopping` (waiting up to 5 s), and
`exited` (ended by itself; `exit` holds `code` — signed 32-bit on
Windows — and `signal` on Unix). An external kill moves the instance to
`exited` and follows its restart policy.

## 4. Stop, restart, process, and limits

- **Stop:** close stdin, send SIGTERM to the process group on
  macOS/Linux (Windows has no SIGTERM), wait 5 s, then kill the whole
  tree (process group SIGKILL on Unix; `TerminateJobObject` on Windows).
  Output goes through two pipes owned by `internal/svc` (not `exec.Cmd`),
  so `Wait` finishes when the process exits even if a descendant holds
  stdout/stderr; descendants are then killed and the pipes drain for up
  to 500 ms.
  2026-12-12: for an instance with `events` or `control`, whose program
  reads its input, the SIGTERM comes half a second after the close of
  stdin, inside the 5 s, so that the program can end by itself at the
  end of its input (docs/design/CX-and-the-tunnel.md, section 5).
- **Restart:** `on-failure` restarts on non-zero exit or signal;
  `always` also after 0; never after a stop. Backoff doubles from 1 s
  to 1 min, resetting to 1 s after a run of at least 1 min. Manual
  `start` skips the wait.
- **Process:** launched directly without a shell:
  `cx --cxpath=<programs> --sandbox=<dir> -output-mode instant [--enable=...] -- <file.cx> ++arg ...`
  The file comes after `--`, so a name that begins with `-` is the
  program and not a flag of cx. Clean environment (`TEMP`/`TMP`/
  `SYSTEMROOT` on Windows; `PATH`, `HOME`, `TMPDIR` on Unix),
  per-instance sandbox folder, only stdin / stdout / stderr inherited.
- **Limits and priority:** up to 64 instances, the runs of `cx run`
  included (S4-04); per-instance rotating log of 1 MiB + `.1` (default
  50 lines, max 1000 in `cx logs`);
  Windows job object per instance with `KILL_ON_JOB_CLOSE`, commit
  memory limit (`JOB_OBJECT_LIMIT_JOB_MEMORY`), and
  `BELOW_NORMAL_PRIORITY_CLASS` (`JOB_OBJECT_LIMIT_PRIORITY_CLASS`),
  plus a server-wide `KILL_ON_JOB_CLOSE` job established before any CX
  child is launched so no CX process survives a server crash. Each child
  is created suspended (`CREATE_SUSPENDED`), assigned to its per-instance
  job before its main thread is resumed, and terminated with an error
  from `Start` if job setup or assignment fails (R4-01, S4-02).
  Below-normal priority (and `nice +10` on Unix) lets
  CX use idle CPU without starving the tunnel under full load.

## 5. Which account runs CX

Not ready in M4: CX processes run as the server account (`SYSTEM` on
Windows). This is recorded as an open finding for S4, as the playbook
allows, and must be closed before S10 (a dedicated low-privilege local
account created by `install` on Windows, and service accounts in M7/M9).

Since 2026-12-12 it is ready on Windows (S4-01), and not by an account
that `install` makes: such an
account shows on the machine, has a password to make and keep, and must
be taken away again. The server makes a token for each process
(`internal/svc/cxtoken_windows.go`):

- the account is `LOCAL SERVICE`, by a logon that SYSTEM may ask for
  without a password. A server that is not SYSTEM uses its own account;
- every privilege is taken out but the one to pass through a folder;
- the token is restricted to four SIDs: one of the instance, Everyone,
  Users and RESTRICTED. The SID of the instance is the one Windows gives
  a service of the name `tuntap-cx-<name>`; no such service is made;
- the integrity level is low.

The process is started with `CreateProcessAsUser`, and the job and the
handles are as in section 4. The folder of the instance is given to the
account and to the SID of the instance, and is marked low
(`state.GiveCXFolder`); the server does not walk it when it starts. The
rest of the state folder, the pipe, the folder of the programs for
writing, and the server process are closed to the process. When the
token cannot be made, no process is started. macOS and Linux get their
account with the service of each (M7, M9).

## 6. config.json, API, CLI, and open items

`config.json` advances to version 3 with `"cx": {"instances": [...]}`
(versions 1 and 2 load with no instances; hand edits apply at next
server start). Local API: `GET/POST /v1/cx`, `POST /v1/cx/run`,
`POST /v1/cx/{name}/{start,stop,restart}`, `GET /v1/cx/{name}/logs`,
`DELETE /v1/cx/{name}`. CLI: `tuntap-cli cx list|add|remove|start|stop|restart|run|logs`.

Open for R4 / the boss:
- Default limits (5 s, 1 s..1 min, 256 MiB, 50 lines, 64 instances).
- Shipping two `cx.exe` binaries (13.1 MB + 11.9 MB) in `third_party/`
  vs. vendoring/building CX source vs. operator-supplied binary.
- Per-system process code in `internal/svc` alongside the firewall
  (R2-07 is still open for the boss; closed on 2026-12-12).
