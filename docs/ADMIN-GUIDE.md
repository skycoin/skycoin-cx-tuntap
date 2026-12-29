# CX TUNTAP: the administrator guide

This guide is for a person who installs CX TUNTAP on the computers of others, or on
servers, and keeps it running. It says what to know before, how to install and
update without a person at the screen, and how to get a machine back that has no
network. Each part names its place in the manual, [BUILD.md](BUILD.md), which has the
details.

How a person uses it is in the [user guide](USER-GUIDE.md).

- [Know this first](#know-this-first)
- [What it needs](#what-it-needs)
- [What an installation makes](#what-an-installation-makes)
- [Install without questions](#install-without-questions)
- [Set it up](#set-it-up)
- [Turn the capture on, on a machine that is far away](#turn-the-capture-on-on-a-machine-that-is-far-away)
- [CX programs](#cx-programs)
- [Watch it](#watch-it)
- [Save the settings, and bring them back](#save-the-settings-and-bring-them-back)
- [Update](#update)
- [Uninstall](#uninstall)
- [Get a machine back that has no network](#get-a-machine-back-that-has-no-network)
- [Security settings to choose](#security-settings-to-choose)

## Know this first

1. **The capture closes the machine to the outside.** While it is on, nothing comes
   in: no SSH, no Remote Desktop, no monitoring that asks the machine, no web server
   on it. CX TUNTAP is for machines that open connections, and not for servers that
   take them.
2. **The default is "deny".** With the capture on, no rule, and no CX program that
   decides, nothing leaves either.
3. **What is behind the machine has no network under the capture:** WSL, Docker,
   other containers and virtual machines.
4. **Only TCP, UDP and pings of IPv4 pass.** Every other protocol does not, and a VPN
   with an adapter of its own does not work next to the capture.
5. **Who is an administrator can change everything,** and nobody else can change
   anything. There are no roles in between.
6. An installation alone captures nothing. All of the above begins with
   `tuntap capture on`.

## What it needs

| System | Needs |
|--------|-------|
| Windows 10 or 11 | For the window, the WebView2 Runtime installed for all users: both have it |
| macOS 13 or newer | Nothing else |
| Linux, 64-bit | systemd, a kernel of 5.4 or newer, and nftables. For the window, a desktop with GTK 4, WebKitGTK 6.0 and `pkexec`. A server needs no window |

What was run on which system, and what was not, is in the README:
[Where it runs](../README.md#where-it-runs) and
[Not tested yet](../README.md#not-tested-yet).

CX TUNTAP opens no port to the network, asks no server for an update, and sends
nothing about the machine to anyone.

## What an installation makes

| | Windows | macOS | Linux |
|---|---|---|---|
| Programs | `C:\Program Files\tuntap` | `/Library/PrivilegedHelperTools/tuntap` | `/opt/tuntap` |
| Your CX programs | `cx\` in it | `cx-files/` in it | `cx-files/` in it |
| Settings and logs (the state folder) | `C:\ProgramData\tuntap` | `/Library/Application Support/tuntap` | `/var/lib/tuntap` |
| Service | `tuntap`, as SYSTEM | `com.skycoin.tuntap` of launchd, as root | `tuntap` of systemd, as root |
| Account of the CX programs | `LOCAL SERVICE`, restricted | `_tuntap-cx` | `tuntap-cx` |
| Network lock | Windows Filtering Platform | an anchor of pf, two lines in `/etc/pf.conf` | a table of nftables, `inet tuntap` |
| Adapter | `tuntap` | a `utun` | `tuntap` |

A new installation has the address `10.10.0.2`, the network `10.10.0.0/24`, the
default "deny", empty lists, and the capture off. **If your network uses
`10.10.0.0/24`,** change the address and the routes first ([Set it up](#set-it-up)).

Every file is listed in the manual: [Windows](BUILD.md#what-is-where),
[macOS](BUILD.md#what-is-where-on-macos), [Linux](BUILD.md#what-is-where-on-linux).

## Install without questions

Compare the file with `SHA256SUMS` of the release first. `0.1.0` stands for the
version.

**Windows,** in PowerShell as administrator:

    $p = Start-Process .\tuntap-0.1.0-windows-amd64-setup.exe -Wait -PassThru -ArgumentList '/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/LOG=C:\Windows\Temp\tuntap-setup.log'
    $p.ExitCode

`0` is good. `100` says that the files are in place and the service could not be
installed: the log has the reason.

**macOS:**

    sudo installer -pkg tuntap-0.1.0-macos-arm64.pkg -target /

**Ubuntu and Debian.** The second form leaves out what only the window needs:

    sudo apt-get install -y ./tuntap-0.1.0-linux-amd64.deb
    sudo apt-get install -y --no-install-recommends ./tuntap-0.1.0-linux-amd64.deb

**Fedora.** The same two forms:

    sudo dnf install -y ./tuntap-0.1.0-linux-amd64.rpm
    sudo dnf install -y --setopt=install_weak_deps=False ./tuntap-0.1.0-linux-amd64.rpm

Then look whether it is up:

    tuntap status

The first line is `State: up`. On Windows the adapter can take a minute the first
time, for its driver is put in.

There is a ZIP for each system too, for a machine where no installer may run. The
manual has the steps: [Windows](BUILD.md#install), [macOS](BUILD.md#install-on-macos),
[Linux](BUILD.md#install-on-linux).

## Set it up

**With commands.** A script can do all of it. Each command ends with the code 0 when
it went well:

    tuntap allow add 0.0.0.0/0 udp 53
    tuntap allow add 0.0.0.0/0 tcp 53
    tuntap allow add 0.0.0.0/0 tcp 443
    tuntap deny add 203.0.113.0/24

A deny rule for an IPv4 address also covers that address behind the common gateways
from IPv6 to IPv4 (NAT64 with `64:ff9b::/96` or `64:ff9b:1::/48`, and 6to4). When your
network has a NAT64 with a prefix of its own, CX TUNTAP cannot know it: deny that
prefix too, or allow only the IPv6 networks that you need.

In PowerShell end a command with `| Out-Host`, or it does not wait, and
`$LASTEXITCODE` is not the one of the command.

**In `config.json`** in the state folder. A few settings have no command:

| Setting | What it is |
|---------|------------|
| `address`, `routes` | the address of the adapter and its network |
| `dns` | the DNS servers under the capture. Without it: 1.1.1.1 and 8.8.8.8 |
| `filter.default` | `"deny"`, or `"allow"` for what no list names and no program answers |
| `mtu` | 1420 |

> **The DNS servers matter in a company.** Under the capture, names go to the servers
> of `dns`, and without it to 1.1.1.1 and 8.8.8.8. Names that only your own servers
> know are not found then. Name your servers, and let them pass in the allow list.

Edit the file as an administrator, save it as UTF-8, and then:

    tuntap down
    tuntap up

When the file has a mistake, the adapter stays down, and `tuntap status` says which
line is wrong. Each field is in the manual: [config.json](BUILD.md#configjson).

## Turn the capture on, on a machine that is far away

`tuntap capture on` ends your session, and nobody can come in to turn it off. So let
the machine turn it off by itself, before you turn it on. This gives you ten
minutes.

**Linux:**

    sudo systemd-run --on-calendar="$(date -d '+10 min' '+%F %T')" \
      --timer-property=AccuracySec=1s /opt/tuntap/tuntap capture off
    sudo tuntap capture on

**Windows,** in PowerShell as administrator:

    $do = New-ScheduledTaskAction -Execute 'C:\Program Files\tuntap\tuntap.exe' -Argument 'capture off'
    $at = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(10)
    Register-ScheduledTask -TaskName 'tuntap capture off' -Action $do -Trigger $at -User SYSTEM -RunLevel Highest
    tuntap capture on | Out-Host

Take that task away after it: `Unregister-ScheduledTask -TaskName 'tuntap capture off'`.

Leave the kill switch off while you try. A machine that has to be reached from outside
all the time is not one for the capture.

## CX programs

A CX program is code that you put on the machine. Only an administrator can put one
into the folder of the CX programs, and say what it may do:

    tuntap cx add -autostart -restart on-failure -control decide decide examples/decide.cx
    tuntap cx start decide
    tuntap cx list
    tuntap cx logs decide

- **Give it only the words it needs.** `-control decide` lets it answer for
  connections. `-control lists` lets it change your lists, and `-control tunnel` lets
  it take the adapter up and down. `-enable net` gives it the network,
  `-enable file` the files of its own folder, and `-enable osproc` lets it start other
  programs, with the few rights it has.
- **The deny list stands over it.** What must never pass belongs there, and not into a
  program.
- **One program decides at a time.** When it is slow or dead, the default holds after
  two seconds, so leave the default on "deny".
- It has a limit of memory (256 MiB, `-memory`). On Windows a CX program needs
  about 150 MB of it to start: with less it ends at once, with the code 2. **It has no
  limit on the disk:** it can fill the disk with what it writes into its folder.
- **With `-enable osproc` a program can leave work behind** on macOS and Linux: a job of
  `cron` or `at` under the account of the CX programs, which runs after the program was
  stopped. Give it only to a program that you trust, and look with
  `sudo crontab -l -u _tuntap-cx` (macOS) or `sudo crontab -l -u tuntap-cx` (Linux).
- On macOS and Linux all CX programs run under one account, so one can read and change
  the files of another. Programs that must not see each other belong on two machines,
  or on Windows.

All options: [CX programs](BUILD.md#cx-programs).

## Watch it

    tuntap status -json
    tuntap conns -json
    tuntap cx list -json

What to look at in `status -json`:

| Field | Good |
|-------|------|
| `state` | `"up"` |
| `error`, `warning` | empty |
| `capture`, `lock` | both `true` on a machine that is to be captured |
| `lock_error` | not there |
| `kill_switch` | as you set it |
| `decider` | the name of your program, when one is to decide |

Under the capture nothing can ask the machine from outside. So let the machine send:
a task on it that runs these commands and reports to a place that the lists allow.

**Logs.** `tuntap.log` in the state folder, and `cx/<name>.log` for each CX program.
Each is two files of 1 MiB at most, so they never fill the disk. They have no
connections in them: `conns` is kept in memory alone, for ten minutes and 4096
entries. When you need a record of the connections, let a CX program write one, with
`-events conns`.

When the service does not start: the Event Viewer on Windows ("Windows Logs",
"Application"), `output.log` in the state folder on macOS, and `journalctl -u tuntap`
on Linux.

## Save the settings, and bring them back

Two things are yours: `config.json` in the state folder, and the `.cx` files that you
put into the folder of the CX programs. Save both as an administrator. The state
folder can be read by nobody else.

**Bring them back** onto a machine where CX TUNTAP is installed. Copy the text **into**
the file that is there, so that it keeps its protection, and do not put another
folder in the place of the state folder: the service refuses one that it did not make.

Linux:

    sudo tuntap down
    sudo cp config.json /var/lib/tuntap/config.json
    sudo systemctl restart tuntap
    sudo tuntap up

macOS:

    sudo tuntap down
    sudo cp config.json "/Library/Application Support/tuntap/config.json"
    sudo launchctl stop com.skycoin.tuntap
    sudo tuntap service start
    sudo tuntap up

Windows, in PowerShell as administrator:

    tuntap down | Out-Host
    Copy-Item config.json C:\ProgramData\tuntap\config.json
    Restart-Service tuntap
    tuntap up | Out-Host

The restart is for the CX programs: the service reads them when it starts. The same way
gives many machines the same settings.

## Update

Install the newer file over the old one, with the same command as the first time. The
settings, the lists, the CX programs and your `.cx` files stay, and the service starts
anew. The examples of CX TUNTAP are written anew: do not change those, copy them under
another name.

- **Save `config.json` first.** A newer version writes the file in its own form, and an
  older program refuses a form that it does not know. So the saved file is the way back
  to an older version.
- **The connections that are open end** when the service starts anew.
- **With the capture on and the kill switch off,** the traffic of the machine goes
  around CX TUNTAP for a moment in between. With the kill switch on, nothing leaves in
  it. On Ubuntu 26.04 that was measured: less than a tenth of a second without the
  switch, and not one packet with it.

## Uninstall

    tuntap capture off

Then:

| System | Command |
|--------|---------|
| Windows | `& 'C:\Program Files\tuntap\unins000.exe' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART` |
| macOS | `sudo tuntap uninstall`, then `sudo rm -r /Library/PrivilegedHelperTools/tuntap` and `sudo pkgutil --forget com.skycoin.tuntap` |
| Ubuntu, Debian | `sudo apt-get remove -y tuntap`, or `purge` with the state folder |
| Fedora | `sudo dnf remove -y tuntap` |

The service, the adapter, the rules of the lock and the account of the CX programs go.
The state folder stays, but with `purge`; so do your own `.cx` files, but with `purge`
and on macOS, where the command above deletes the folder they are in. Save them first.
On Windows the driver of Wintun stays, for another program may use it:
[the manual](BUILD.md#the-commands) says how to take it away.

## Get a machine back that has no network

At the keyboard of the machine, or at the console of the virtual machine, as an
administrator. Try them in this order, and stop when the network is back:

1. `tuntap capture off`
2. When the service does not run: `tuntap kill-switch off`. It needs no service.
3. `tuntap uninstall`. It takes every rule of the lock away. The settings stay.

When the program itself is gone and the lock is there still:

| System | Command |
|--------|---------|
| Linux | `sudo nft delete table inet tuntap`, and `sudo rm /etc/tuntap/lock.nft` for the next start |
| macOS | `sudo pfctl -a com.skycoin.tuntap -F rules` |
| Windows | Install CX TUNTAP again, then `tuntap kill-switch off` |

## Security settings to choose

- **The default stays "deny",** and the allow list names what is needed.
- **The kill switch on,** where nothing may leave without the lists. Know what it does not
  cover: on macOS it begins when the service starts and not with the boot, and while CX
  TUNTAP runs there, pings pass. On Linux and Windows it holds from the start of the
  system.
- **On macOS, give the right of Accessibility to no program that you do not trust.** One
  that has it can press the buttons of the window.
- **Answer "No"** when the window asks for a change that you did not ask for. Another
  program of the same person can ask through the window.
- **Take the newest version.** How to report a problem of security is in
  [SECURITY.md](../SECURITY.md).
