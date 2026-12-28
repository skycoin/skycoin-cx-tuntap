## Which file

| System | Installer | Archive |
|--------|-----------|---------|
| Windows 10 and 11, 64-bit | `tuntap-@VERSION@-windows-amd64-setup.exe` | `tuntap-@VERSION@-windows-amd64.zip` |
| Windows on ARM | `tuntap-@VERSION@-windows-arm64-setup.exe` | `tuntap-@VERSION@-windows-arm64.zip` |
| Windows 10, 32-bit (no window, no CX) | `tuntap-@VERSION@-windows-386-setup.exe` | `tuntap-@VERSION@-windows-386.zip` |
| macOS 13 or newer, Apple Silicon | `tuntap-@VERSION@-macos-arm64.pkg` | `tuntap-@VERSION@-macos-arm64.zip` |
| macOS 13 or newer, Intel | `tuntap-@VERSION@-macos-amd64.pkg` | `tuntap-@VERSION@-macos-amd64.zip` |
| Ubuntu, Debian | `tuntap-@VERSION@-linux-amd64.deb`, `-arm64.deb` | `tuntap-@VERSION@-linux-amd64.zip`, `-arm64.zip` |
| Fedora | `tuntap-@VERSION@-linux-amd64.rpm`, `-arm64.rpm` | the same |
| Android 10 or newer, ARM64 | `tuntap-@VERSION@-android-arm64.apk` | |

An installer makes the service and starts it. An installer over an older version
is an update, and keeps the lists and the settings.

## The programs are not signed

There is no certificate for Windows and for macOS yet, so both warn. Compare the
file with `SHA256SUMS` first.

- **Windows** says "Windows protected your PC": choose "More info", then "Run
  anyway".
- **macOS** says that it cannot check the package: close that, open System
  Settings, "Privacy & Security", and choose "Open Anyway" there.

How to use it: [docs/USING.md](https://github.com/skycoin/skycoin-cx-tuntap/blob/v@VERSION@/docs/USING.md).
