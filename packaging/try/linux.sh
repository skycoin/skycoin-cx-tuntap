#!/bin/bash
# Tries the packages of Linux, as root:
#
#	packaging/try/linux.sh <a package of an older version> <the package>
#
# It installs the first, the second over it, and takes it away, and looks each
# time at what is there. It changes the machine: run it on one that is thrown away
# after it. Without systemd, as in a container, it looks at the files alone.
set -euo pipefail
old=$(realpath "$1") new=$(realpath "$2")
tuntap=/opt/tuntap/tuntap

fail() { echo "FAILED: $*"; journalctl -u tuntap -n 30 --no-pager 2>/dev/null || true; exit 1; }
say() { echo "--- $*"; }

case $new in
*.deb)
	add() { apt-get install -y --no-install-recommends "$1"; }
	remove() { apt-get remove -y tuntap; }
	installed() { dpkg-query -W -f '${Version}' tuntap; }
	apt-get update -q
	;;
*.rpm)
	add() { dnf install -y --setopt=install_weak_deps=False "$1"; }
	remove() { dnf remove -y tuntap; }
	installed() { rpm -q --qf '%{VERSION}' tuntap; }
	;;
*) fail "$new is no package of Linux" ;;
esac

runs=no
[ -d /run/systemd/system ] && runs=yes

# up waits until the adapter is up.
up() {
	for _ in $(seq 60); do
		$tuntap status -json | grep '"state": *"up"' >/dev/null && return
		sleep 1
	done
	$tuntap status || true
	fail "the adapter is not up"
}
pid() { systemctl show -p MainPID --value tuntap; }

# settings gives tuntap one of each thing that an update has to keep. The kill switch
# is on without the capture, which would cut the machine off from who runs this.
settings() {
	$tuntap allow add 10.10.0.77
	$tuntap deny add "10.10.0.78 tcp 80"
	$tuntap kill-switch on
	cp /opt/tuntap/cx-files/examples/decide.cx /opt/tuntap/cx-files/own.cx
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
	cmp /opt/tuntap/cx-files/examples/decide.cx /opt/tuntap/cx-files/own.cx || fail "the .cx file of the user was not kept"
	decides
	$tuntap cx list -json | tr -d ' \n' | grep '"autostart":true,"restart":"on-failure","memory":134217728' >/dev/null ||
		fail "the settings of the CX program were not kept"
}

say "the older version"
add "$old"
[ "$(stat -c '%U %a' /opt/tuntap/tuntap)" = "root 755" ] || fail "the program is not root's"
$tuntap version
before=$(installed)
if [ $runs = yes ]; then
	up
	settings
	first=$(pid)
fi

say "the package over it"
add "$new"
[ "$(installed)" != "$before" ] || fail "the version is $before still"
if [ $runs = yes ]; then
	up
	[ "$(pid)" != "$first" ] || fail "the service was not started anew"
	kept
	systemctl is-enabled tuntap tuntap-lock
	[ "$(readlink /usr/local/bin/tuntap)" = $tuntap ] || fail "tuntap is not in the PATH"
	$tuntap cx run examples/hello.cx
fi

say "taken away"
remove
[ ! -e $tuntap ] || fail "the program is there still"
if [ $runs = yes ]; then
	! systemctl is-active tuntap || fail "the service runs still"
	[ ! -e /etc/systemd/system/tuntap.service ] || fail "the unit is there still"
	[ ! -L /usr/local/bin/tuntap ] || fail "the link is there still"
	! getent passwd tuntap-cx || fail "the account is there still"
	! ip link show tuntap 2>/dev/null || fail "the adapter is there still"
	grep -q 10.10.0.77 /var/lib/tuntap/config.json || fail "the state was not kept"
fi
case $new in *.deb)
	apt-get purge -y tuntap
	[ ! -e /var/lib/tuntap ] && [ ! -e /opt/tuntap ] || fail "a purge left something"
	;;
esac
say "all as wanted"
