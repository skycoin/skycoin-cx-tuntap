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

say "the older version"
installer -pkg "$old" -target /
[ "$(stat -f '%Su %Lp' $tuntap)" = "root 755" ] || fail "the program is not root's"
[ -z "$(find $folder -name '._*')" ] || fail "there are files that are none of tuntap"
$tuntap version
before=$(installed)
up
$tuntap allow add 10.10.0.77
first=$(pid)

say "the package over it"
installer -pkg "$new" -target /
[ "$(installed)" != "$before" ] || fail "the version is $before still"
up
[ "$(pid)" != "$first" ] || fail "the service was not started anew"
$tuntap allow list | grep 10.10.0.77 >/dev/null || fail "the lists were not kept"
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
