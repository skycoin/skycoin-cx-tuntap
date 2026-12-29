# CX TUNTAP: the user guide

This guide is for a person who downloads CX TUNTAP and wants to use it on one
computer or one phone. Nothing is built here, and no other document has to be
read first.

If you look after the computers of others, read the
[administrator guide](ADMIN-GUIDE.md) too.

- [What it does](#what-it-does)
- [Which file to download](#which-file-to-download)
- [Install it](#install-it)
- [The first five minutes](#the-first-five-minutes)
- [Rules: what may pass](#rules-what-may-pass)
- [Who decided about a connection](#who-decided-about-a-connection)
- [Let a program decide](#let-a-program-decide)
- [The kill switch](#the-kill-switch)
- [On a phone](#on-a-phone)
- [Update it](#update-it)
- [Take it away](#take-it-away)
- [When something does not work](#when-something-does-not-work)

## What it does

CX TUNTAP stands between the programs of your computer and the network. It sees
each connection that a program wants to make, and lets it pass or stops it:

1. A rule in your **deny list** stops it.
2. A rule in your **allow list** lets it pass.
3. When no rule names it, a small **CX program** can decide, if you started one.
4. Otherwise the **default** holds, which is "deny": it is stopped.

It is not a VPN service. No other server is in between, and your address on the
internet stays the same. It sees where a connection goes, and not what is in it.

On a computer the program is called `tuntap` in the terminal.

## Which file to download

All files are on the page of the
[releases](https://github.com/skycoin/skycoin-cx-tuntap/releases). `0.1.1` stands
for the version here.

| You have | Take |
|----------|------|
| Windows 10 or 11, 64-bit | `tuntap-0.1.1-windows-amd64-setup.exe` |
| Windows 11 on ARM | `tuntap-0.1.1-windows-arm64-setup.exe` |
| A Mac with Apple Silicon (M1 and later) | `tuntap-0.1.1-macos-arm64.pkg` |
| A Mac with Intel | `tuntap-0.1.1-macos-amd64.pkg` |
| Ubuntu or Debian | `tuntap-0.1.1-linux-amd64.deb`, or `-arm64.deb` on ARM |
| Fedora | `tuntap-0.1.1-linux-amd64.rpm`, or `-arm64.rpm` on ARM |
| Android 10 or newer | `tuntap-0.1.1-android-arm64.apk` |

What was tried on which system is in the README, under
[Where it runs](../README.md#where-it-runs) and
[Not tested yet](../README.md#not-tested-yet).

**Check the file.** The release has a file `SHA256SUMS` with one line for each
file. The number that your system prints must be the one in that line:

| System | Command |
|--------|---------|
| Windows, in PowerShell | `Get-FileHash .\tuntap-0.1.1-windows-amd64-setup.exe` |
| macOS | `shasum -a 256 tuntap-0.1.1-macos-arm64.pkg` |
| Linux | `sha256sum tuntap-0.1.1-linux-amd64.deb` |

## Install it

You need the rights of an administrator on the computer.

**Windows.** Open the setup file and follow it. Windows says "Windows protected
your PC", because 0.1.1 is not signed: choose "More info", then "Run anyway". CX
TUNTAP is in the Start menu after it.

**macOS.** Open the package. macOS says that it cannot check it, because 0.1.1 is
not signed: close that, open System Settings, "Privacy & Security", choose "Open
Anyway", and follow the installer. Then open a **new** terminal.

**Ubuntu and Debian**, in the folder of the file:

    sudo apt install ./tuntap-0.1.1-linux-amd64.deb

**Fedora:**

    sudo dnf install ./tuntap-0.1.1-linux-amd64.rpm

**Android.** See [On a phone](#on-a-phone).

The installer starts a service that runs from then on, also after a restart.
**Nothing changes for your programs yet:** your traffic goes through CX TUNTAP
only when you turn the capture on, which is the next part.

## The first five minutes

**Open the window.**

| System | How |
|--------|-----|
| Windows | "CX TUNTAP" in the Start menu. Then click its sign in the tray, next to the clock |
| macOS | `sudo tuntap` in a terminal. Then click its sign in the bar of the menu |
| Linux | "CX TUNTAP" among your programs. Your desktop asks for your password |

The sign at the top says "Up". Under it are three tabs: **Lists** are your rules,
**Traffic** is what passed and what was stopped, and **Programs** are the CX
programs.

You can do everything in the window, or type it in a terminal. This guide shows
the commands, for they are the same on each system:

- **Windows:** open "Command Prompt" with "Run as administrator".
- **macOS and Linux:** put `sudo` before each command, as `sudo tuntap status`.
- **In the window:** press `Ctrl+K` (`Cmd+K` on a Mac) and type the command without `tuntap`.

**1. Say what may pass.** Do this first. Without a rule nothing would leave the
computer in the next step:

    tuntap allow add 0.0.0.0/0

This lets everything of IPv4 pass. You stop single things in a moment.

**2. Turn the capture on:**

    tuntap capture on

> **While the capture is on, nothing can come into the computer from outside.** If
> you work on it from another computer (Remote Desktop, SSH), your session ends.
> Do this at its own keyboard.

**3. Look at it.** Open a page in your browser. In the tab "Traffic", or with
`tuntap conns`, you see its connections.

**4. Stop something.** This stops all pages that are not encrypted (`http://`):

    tuntap deny add 0.0.0.0/0 tcp 80

A page with `https://` still opens. Take the rule away again:

    tuntap deny remove 0.0.0.0/0 tcp 80

**5. Turn it off** when you want your network as it was:

    tuntap capture off

If your network is gone and you do not know why, this command brings it back.

## Rules: what may pass

| Rule | What it names |
|------|---------------|
| `203.0.113.9` | one address |
| `192.168.1.0/24` | a network |
| `0.0.0.0/0` | every address of IPv4 |
| `::/0` | every address of IPv6 |
| `0.0.0.0/0 tcp 443` | one port, at every address |
| `0.0.0.0/0 udp 6881-6999` | a row of ports |
| `0.0.0.0/0 icmp` | pings |

A rule names addresses and not names: `example.com` is not a rule.

    tuntap allow add <rule>        let it pass
    tuntap deny add <rule>         stop it
    tuntap allow list              show the list
    tuntap allow remove <rule>     take a rule out

- **Deny wins.** What a rule of the deny list names is stopped, whatever the allow
  list says.
- **A rule holds at once,** and is kept after a restart.
- Two ways to work are common. Allow everything (`0.0.0.0/0`) and deny what you do
  not want; or allow only what you need, and everything else is stopped.

  If you choose the second way, do not forget the names: a browser asks for them on
  port 53, so it needs `0.0.0.0/0 udp 53` and `0.0.0.0/0 tcp 53` besides
  `0.0.0.0/0 tcp 443`.

## Who decided about a connection

`tuntap conns`, or the tab "Traffic", shows each connection with its answer:

| It says | Who decided |
|---------|-------------|
| `allow` | your allow list |
| `deny` | your deny list |
| `deny (default)` | nobody named it, so it was stopped |
| `allow (decide)`, `deny (decide)` | the CX program with that name |

When a program of yours does not work, look here for a `deny` with its address and
port. In the window, the entry has "Allow..." to let it pass.

An entry goes after ten minutes without traffic. What was in a connection is never
shown and never kept.

## Let a program decide

Rules are a list. A CX program can decide by itself, for each connection that no
rule names. Nine examples come with CX TUNTAP. The one named `decide` lets pings,
names and web pages pass, and stops the rest:

    tuntap allow remove 0.0.0.0/0
    tuntap cx add -autostart -control decide decide examples/decide.cx
    tuntap cx start decide

The first line is needed: a program is asked only about what no rule names.
`-autostart` starts it again after a restart. Stop it and take it away with:

    tuntap cx stop decide
    tuntap cx remove decide

> A CX program is code. Run one that you wrote, or that you trust. It runs with few
> rights, but one that may decide does decide about your connections.

How to write one is in the tutorial, from
[part 8](TUTORIAL.md#8-a-first-cx-program) on.

## The kill switch

What happens when CX TUNTAP ends by itself while the capture is on?

- **Off** (at the start): your computer uses the network as before, without your
  rules.
- **On:** nothing leaves the computer until the capture is on again.

      tuntap kill-switch on
      tuntap kill-switch off

With the kill switch on and no network, `tuntap capture off` brings it back. When
that says that the service does not run, use `tuntap kill-switch off`.

## On a phone

**Install it.** Open the `.apk` file on the phone. Android asks once whether your
browser, or your file manager, may install apps. The app is on
[GitHub](https://github.com/skycoin/skycoin-cx-tuntap/releases) alone for now, and
[not on F-Droid yet](../README.md#f-droid).

**Turn it on.** Open CX TUNTAP and tap "Turn on". Android asks whether the app may
set up a VPN connection: say yes. It is the part of Android that the app uses to see
the connections; nothing is sent to a VPN server. **Another VPN app cannot run at
the same time.**

**What passes at the start.** The program `decide` is chosen already. It lets pings,
names, web pages and the push messages of Google pass, and stops the rest. So
**an app that uses another port has no connection until you allow it:**

1. Open the tab "Traffic" and tap "Dropped". Each entry has the name of the app.
2. Tap "..." at the entry, and then "Allow ...".

**Choose another program** in the tab "Programs": tap "..." at one, then "Let it
decide". One program decides at a time. You cannot add programs of your own on a
phone yet.

**The kill switch of a phone** is a setting of Android, and only you can turn it on.
The app shows the way under "...", "Kill switch...".

**After a restart of the phone** CX TUNTAP is off, unless you turned on "Always-on
VPN" on that page.

## Update it

Install the newer file over the one you have, in the same way. Your rules, your CX
programs and your settings stay. The service starts anew, so the connections that
are open end once.

On a phone, the update from version 0.1.0 leaves it off, though it was on before: open
the app and tap "Turn on". From 0.1.1 on it turns itself on again after an update.

## Take it away

Turn the capture off first: `tuntap capture off`.

| System | How |
|--------|-----|
| Windows | Settings, "Apps", CX TUNTAP, "Uninstall" |
| macOS | The three commands below |
| Ubuntu, Debian | `sudo apt remove tuntap`, or `sudo apt purge tuntap` with the settings |
| Fedora | `sudo dnf remove tuntap` |
| Android | As every app |

On macOS:

    sudo tuntap uninstall
    sudo rm -r /Library/PrivilegedHelperTools/tuntap
    sudo pkgutil --forget com.skycoin.tuntap

Your rules and settings stay on a computer, for the case that you install it again.
To remove them too, delete this folder:

| System | Folder |
|--------|--------|
| Windows | `C:\ProgramData\tuntap` |
| macOS | `/Library/Application Support/tuntap` |
| Linux | `/var/lib/tuntap` |

## When something does not work

| What you see | What to do |
|--------------|------------|
| No page opens after `capture on` | There is no rule: `tuntap allow add 0.0.0.0/0`. Or go back with `tuntap capture off` |
| One program has no connection | `tuntap conns` shows it with `deny`. Allow its address and port, or take the deny rule out |
| The network is gone, and `capture off` says that the service does not run | `tuntap kill-switch off` |
| `Access is denied.` | Windows: open the terminal with "Run as administrator". macOS and Linux: put `sudo` before the command |
| `The tuntap service is not running` | `tuntap service start` |
| `tuntap` is not found | Open a new terminal: the old one does not know it yet |
| In PowerShell, no answer | End the command with `\| Out-Host` |
| The window does not open on Linux | It needs GTK 4 and WebKitGTK 6.0. On Ubuntu: `sudo apt install libgtk-4-1 libwebkitgtk-6.0-4 pkexec` |
| WSL, Docker or a virtual machine has no network | That is so while the capture is on |

What each message means is in the manual:
[When something fails](BUILD.md#when-something-fails).

**To ask or to report a fault:** open an issue at
<https://github.com/skycoin/skycoin-cx-tuntap/issues>, with your system, what you
did, and the answer of `tuntap status`. Take out the addresses that you do not want
to show. A problem of **security** does not go into an issue:
[SECURITY.md](../SECURITY.md) says where.

More about each tab and each button: [USING.md](USING.md).
