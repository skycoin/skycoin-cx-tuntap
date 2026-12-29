# Security

## Report a problem

**Do not open a public issue for a problem of security.** Write to
[contact@skycoin.com](mailto:contact@skycoin.com), with "CX TUNTAP security" in the
subject.

Please say:

- the version (`tuntap version`; on a phone, "..." and "About CX TUNTAP") and the
  system;
- what somebody can do with it, and what that person needs for it: another account on
  the machine, a CX program, a place in the same network;
- the steps that show it.

Take out what is private: addresses, names, and the parts of `config.json` and of the
logs that do not matter. Please give us the time to correct it before you tell others.
We say in the notes of the release who found it, if you want that.

## Which versions are corrected

The newest release. A correction comes as a new release, and there are none for older
versions.

## What CX TUNTAP promises

A way around one of these is a problem of security:

- **Only an administrator controls it.** Another account of the machine cannot change
  the lists, start a CX program, or read the settings, the connections and the logs of
  the service.
- **The lists hold.** What the deny list names does not pass through the adapter. With
  the capture on, nothing goes around the adapter but what the manual names.
- **The kill switch holds:** with it on, nothing leaves the machine when the capture
  ends by itself, but what the manual names.
- **A CX program has only what it was given.** It cannot read the settings, change the
  programs, reach the service, or get the rights of the service.
- **Nothing of CX TUNTAP is reachable from the network.** The service and the window open
  no port. A CX program can open one only when an administrator gave it `net` or `ports`.
- **Nothing is sent to us.** The program has no key, no account and no telemetry, and
  does not look for updates.
- **The phone:** a CX program of the app reaches neither the network nor other apps.

## What it does not promise

These are known, and are no news to us. The manual, [`docs/BUILD.md`](docs/BUILD.md), and
the README have the details:

- An administrator, or a program that runs with those rights, can turn all of it off.
- On macOS and Linux all CX programs run under one account: one can read, change and end
  another.
- A CX program can fill the disk with what it writes into its folder.
- On a phone a CX program can read the files of the app, with your rules. It has no way to
  send them anywhere.
- A program that has taken over the session of a person can do in the window what that
  person can. On macOS so can one with the right of Accessibility.
- On macOS pings pass while the program runs, and the kill switch begins when the
  service starts, and not with the boot.
- A virtual machine that is bridged to the network goes around the adapter.
- On a phone, the app cannot turn the kill switch of Android on: the owner of the phone
  does.
- CX TUNTAP sees where a connection goes, and not what is in it. It is no protection
  against a program that sends its data to an address that you allow.

## Check what you download

Every release has `SHA256SUMS`. The APK is signed with one key, whose certificate has this
SHA-256:

    0f1c226f2b6072cb15fcc60b5d0d594d47b8f61fe78352c286d93bee06c36887

`apksigner verify --print-certs <file>.apk` prints it. The programs for Windows and macOS
are not signed in 0.1.0: see [Signing](README.md#signing).

What the program takes from others is in the repository, and nothing is downloaded when it
is built. `third_party/MANIFEST.txt` has the SHA-256 and the source of each finished file.
