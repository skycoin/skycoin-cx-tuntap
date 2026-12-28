# The package of Fedora. tools/package fills in what is between two @.
#
# The programs are built already, and stay as they are: nothing is stripped, and
# no package for a debugger is made.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

Name: tuntap
Version: @VERSION@
Release: 1
Summary: CX TUNTAP, a virtual network adapter with lists and CX programs
License: AGPL-3.0-only AND BSD-3-Clause
URL: https://github.com/skycoin/skycoin-cx-tuntap
Requires: systemd, nftables
Recommends: gtk4, webkitgtk6.0, polkit
AutoReqProv: no

%description
CX TUNTAP makes a network adapter whose traffic ends in a program: lists of
addresses say what may pass, and programs of CX can decide of the rest, answer it
or send it on.

The window needs GTK 4 and WebKitGTK 6.0. The service and the commands of the
terminal need neither.

%install
mkdir -p %{buildroot}/opt/tuntap
cp -R @FROM@/. %{buildroot}/opt/tuntap/

%files
%defattr(-,root,root)
/opt/tuntap

%post
@INSTALLED@

%preun
# 0: the last one goes. At an update the new one is there already.
[ "$1" = 0 ] || exit 0
@REMOVED@
