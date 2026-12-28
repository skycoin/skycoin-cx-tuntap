# The files go. The service goes first, with the rules of the lock, the routes and
# the account. When it cannot, the package stays, and with it the program that can
# do it.
if [ -e /etc/systemd/system/tuntap.service ]; then
	/opt/tuntap/tuntap uninstall
fi
