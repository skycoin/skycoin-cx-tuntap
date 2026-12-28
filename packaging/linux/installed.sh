# The files are there. "tuntap install" makes the service and starts it; over a
# service that runs it starts it anew.
if [ -d /run/systemd/system ]; then
	/opt/tuntap/tuntap install
else
	echo "tuntap: systemd does not run here, so the service was not made. Where it runs: sudo /opt/tuntap/tuntap install"
fi
