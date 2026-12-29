#!/bin/bash
# Tries the packages of macOS, as root:
#
#	packaging/try/macos.sh <a package of an older version> <the package>
#
# It installs the first, the second over it, and takes it away, and looks each
# time at what is there. It changes the machine: run it on one that is thrown away
# after it.
set -euo pipefail
old=$1 new=$2
folder=/Library/PrivilegedHelperTools/tuntap
state="/Library/Application Support/tuntap"
tuntap=$folder/tuntap

fail() { echo "FAILED: $*"; tail -30 "$state/tuntap.log" /var/log/install.log 2>/dev/null || true; exit 1; }
say() { echo "--- $*"; }
installed() { pkgutil --pkg-info com.skycoin.tuntap | sed -n 's/^version: //p'; }
pid() { launchctl print system/com.skycoin.tuntap | sed -n 's/^[[:space:]]*pid = //p'; }

# up waits until the adapter is up.
up() {
	for _ in $(seq 60); do
		$tuntap status -json | grep '"state": *"up"' >/dev/null && return
		sleep 1
	done
	$tuntap status || true
	fail "the adapter is not up"
}

# settings gives tuntap one of each thing that an update has to keep. The kill switch
# is on without the capture, which would cut the machine off from who runs this.
settings() {
	$tuntap allow add 10.10.0.77
	$tuntap deny add "10.10.0.78 tcp 80"
	$tuntap kill-switch on
	cp $folder/cx-files/examples/decide.cx $folder/cx-files/own.cx
	$tuntap cx add -autostart -restart on-failure -memory 128MiB -control decide own own.cx
	$tuntap cx start own
	decides
}

# decides waits until the CX program decides.
decides() {
	for _ in $(seq 30); do
		$tuntap status -json | grep '"decider": *"own"' >/dev/null && return
		sleep 1
	done
	$tuntap cx list || true
	fail "the CX program does not decide"
}

# kept says whether the update kept them.
kept() {
	$tuntap allow list | grep '^10.10.0.77/32$' >/dev/null || fail "the allow list was not kept"
	$tuntap deny list | grep '^10.10.0.78/32 tcp 80$' >/dev/null || fail "the deny list was not kept"
	$tuntap status -json | grep '"kill_switch": *true' >/dev/null || fail "the kill switch was not kept"
	cmp $folder/cx-files/examples/decide.cx $folder/cx-files/own.cx || fail "the .cx file of the user was not kept"
	decides
	$tuntap cx list -json | tr -d ' \n' | grep '"autostart":true,"restart":"on-failure","memory":134217728' >/dev/null ||
		fail "the settings of the CX program were not kept"
}

say "the older version"
installer -pkg "$old" -target /
[ "$(stat -f '%Su %Lp' $tuntap)" = "root 755" ] || fail "the program is not root's"
[ -z "$(find $folder -name '._*')" ] || fail "there are files that are none of tuntap"
$tuntap version
before=$(installed)
up
settings
first=$(pid)

say "the package over it"
installer -pkg "$new" -target /
[ "$(installed)" != "$before" ] || fail "the version is $before still"
up
[ "$(pid)" != "$first" ] || fail "the service was not started anew"
kept
$tuntap cx run examples/hello.cx

say "taken away, as packaging/macos/resources/conclusion.txt says"
$tuntap uninstall
rm -r $folder
pkgutil --forget com.skycoin.tuntap
! launchctl print system/com.skycoin.tuntap >/dev/null 2>&1 || fail "the service is there still"
[ ! -e /Library/LaunchDaemons/com.skycoin.tuntap.plist ] || fail "the plist is there still"
! dscl . -read /Users/_tuntap-cx >/dev/null 2>&1 || fail "the account is there still"
grep -q 10.10.0.77 "$state/config.json" || fail "the state was not kept"
say "all as wanted"
