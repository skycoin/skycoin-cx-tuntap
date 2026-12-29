//go:build !android

package svc

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/skycoin/skycoin-cx-tuntap/internal/device"
	"github.com/skycoin/skycoin-cx-tuntap/internal/lock"
	"github.com/skycoin/skycoin-cx-tuntap/internal/state"
	"github.com/skycoin/skycoin-cx-tuntap/internal/tempfile"
)

// The service on Linux is a service of systemd (playbook, M9;
// docs/design/M9-linux.md). Install writes two units and hands them to
// systemd with systemctl; uninstall takes them away:
//
//   - tuntap.service is the server. It runs as root, at every start of the
//     machine, and again after an error;
//   - tuntap-lock.service puts the rules of the kill switch in the kernel at a
//     start of the machine, before the network comes up. It does something only
//     when there are such rules (package lock, BootFile).
//
// NetworkManager is told to leave the adapter alone (networkManagerText).
//
// systemd is told the states of the service (sd_notify(3)), as the service
// control manager of Windows is: "systemctl start" returns when the server is
// ready.
//
// What the service prints goes to the journal: "journalctl -u tuntap".

// ProgramFolder is the one folder where the program files may be on Linux.
// Only root can change what is in it, so no other account can give the service
// another program to run (playbook, M1 and section 8.2).
const ProgramFolder = "/opt/tuntap"

const (
	serviceUnit = Name + ".service"
	lockUnit    = Name + "-lock.service"
)

// systemctlTimeout is how long systemctl may take: longer than systemd waits
// for a service to stop, and then to start.
const systemctlTimeout = 2 * time.Minute

// systemctlPlaces is where systemctl may be, by its full path: no folder of a
// normal account is asked for it.
var systemctlPlaces = []string{"/usr/bin/systemctl", "/bin/systemctl"}

// ErrNoSystemd says that the machine was not started by systemd.
var ErrNoSystemd = errors.New("this machine does not run systemd, and the service of tuntap needs it. " +
	`To run the server in a console, use "tuntap run"`)

// Where the service keeps its files. A test points them at a folder of its
// own.
var (
	unitFolder = "/etc/systemd/system"
	// programLink is the program in a folder of the PATH.
	programLink = "/usr/local/bin/tuntap"
	// systemdRuns is there while systemd is what runs the machine
	// (sd_booted(3)).
	systemdRuns = "/run/systemd/system"
	// networkManager has the settings of NetworkManager, where a machine has
	// it.
	networkManager = "/etc/NetworkManager"
)

// What the service asks of Linux alone (what it asks of every system is in
// svc_unix.go). Tests stand in for them.
var (
	systemctl = runSystemctl
	lockTool  = lock.Tool
	cleanLock = func() error { return lock.Locker{}.Clean() }
)

func unitFile(name string) string { return filepath.Join(unitFolder, name) }

func install(opts InstallOptions) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if _, err := os.Stat(systemdRuns); err != nil {
		return ErrNoSystemd
	}
	exe, err := programToInstall(opts)
	if err != nil {
		return err
	}
	if err := protectProgramFolder(exe); err != nil {
		return err
	}
	// The network lock comes with the engine. That it can is seen now, and not
	// when it is needed.
	nft, err := lockTool()
	if err != nil {
		return err
	}
	if err := makeState(); err != nil {
		return err
	}
	// The account the CX processes run as is made now too. The service makes it
	// when it is not there, but it is a thing of the machine, and the
	// administrator is to learn now that it could not be made.
	if err := makeTheAccount(); err != nil {
		return err
	}

	// The units come before the service that may run is stopped: when they
	// cannot be written, that one keeps running.
	for name, text := range map[string]string{
		serviceUnit: serviceUnitText(exe),
		lockUnit:    lockUnitText(nft, lock.BootFile()),
	} {
		if err := writeSystemFile(unitFile(name), []byte(text)); err != nil {
			return fmt.Errorf("writing the unit of the service: %w", err)
		}
	}
	if err := keepNetworkManagerOff(); err != nil {
		return err
	}
	if _, err := systemctl("daemon-reload"); err != nil {
		return fmt.Errorf("making systemd read the units: %w", err)
	}
	if _, err := systemctl("enable", serviceUnit, lockUnit); err != nil {
		return fmt.Errorf("making the service start with the machine: %w", err)
	}
	// Started anew: what ran is a version before this one.
	if err := start("restart"); err != nil {
		return err
	}

	// The link in the PATH comes at the end, when everything else is there.
	if err := linkProgram(exe); err != nil {
		return fmt.Errorf("the service is installed, but %s could not be made: %w", programLink, err)
	}
	if err := addLauncher(exe); err != nil {
		return fmt.Errorf("the service is installed, but: %w", err)
	}
	return nil
}

// The targets of systemd that start the two units with the machine, and the service
// that loads the rules of the machine, where it has one.
const (
	serviceTarget = "multi-user.target"
	lockTarget    = "sysinit.target"
	firewallUnit  = "nftables.service"
)

// serviceUnitText is what systemd reads about the service.
//
// The program tells when it is ready (Type=notify). It is asked to stop alone,
// and ends its CX processes itself; what is left after it is killed
// (KillMode=mixed). Killed or not, "tuntap guard" runs after it, and takes away
// what it left (guard_linux.go).
//
// It may do what it has to, and no more: it changes the network, runs programs
// as another account, and looks at the sockets of those. /etc stays open to it
// for /etc/resolv.conf and for the account; the folders of the users are closed.
//
// No path here has to be quoted: the program is in ProgramFolder, and the files
// are in the state folder.
func serviceUnitText(exe string) string {
	seconds := func(d time.Duration) string { return strconv.Itoa(int(d / time.Second)) }
	return `# tuntap install writes this file. Do not edit it: use "systemctl edit tuntap".
[Unit]
Description=CX TUNTAP
Wants=network.target
After=network.target systemd-resolved.service dbus.socket ` + lockUnit + `
StartLimitIntervalSec=0

[Service]
Type=notify
ExecStart=` + exe + ` ` + ServiceCommand + `
ExecStopPost=` + exe + ` ` + GuardCommand + `
Restart=on-failure
RestartSec=5
KillMode=mixed
UMask=0077
TimeoutStartSec=` + seconds(startTimeout) + `
TimeoutStopSec=` + seconds(stopWaitHint) + `
NoNewPrivileges=yes
ProtectSystem=yes
ProtectHome=yes
PrivateTmp=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_KILL CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_SYS_PTRACE CAP_SYS_NICE CAP_AUDIT_WRITE

[Install]
WantedBy=` + serviceTarget + `
`
}

// lockUnitText is what systemd reads about the rules for the start of the
// machine. They come after those of nftables.service, whose file begins by
// taking every rule away, and before any network. It counts as
// running after that: while a machine starts, systemd starts one that ended
// again (three times, on 28 December 2026).
//
// When nftables.service is started again, on a machine that runs, or reads its file
// again, that takes the rules away as well. So this unit is started with it and after
// it, whether it ran before or not (WantedBy, PartOf), and reads its file again with it
// (ReloadPropagatedFrom): a kill switch stands also when the service of tuntap does
// not run. The file is gone when the kill switch was turned off since, and that is no
// failure of the unit (ExecReload=-).
//
// It runs one program, which reads one file and changes the rules, and it may do no
// more. It has no PrivateTmp: that would have it wait for /tmp. And it has no
// NoNewPrivileges: under SELinux nft is a domain of its own, which systemd may not
// start it in with that, and the unit fails (Fedora 45).
func lockUnitText(nft, file string) string {
	return `# tuntap install writes this file. Do not edit it.
[Unit]
Description=CX TUNTAP: the kill switch, until the service runs
DefaultDependencies=no
RequiresMountsFor=` + filepath.Dir(file) + `
ConditionPathExists=` + file + `
Wants=network-pre.target
Before=network-pre.target shutdown.target
After=` + firewallUnit + `
PartOf=` + firewallUnit + `
ReloadPropagatedFrom=` + firewallUnit + `
Conflicts=shutdown.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=` + nft + ` -f ` + file + `
ExecReload=-` + nft + ` -f ` + file + `
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictAddressFamilies=AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=CAP_NET_ADMIN

[Install]
WantedBy=` + lockTarget + ` ` + firewallUnit + `
`
}

// networkManagerText tells NetworkManager to leave the adapter alone. Without
// it, NetworkManager looks for the internet through the adapter, past every
// route: at each "up" "conns" had forty connections that nobody made (Ubuntu
// 26.04, 28 December 2026). And it would have a say in the DNS servers of the
// adapter.
const networkManagerText = `# tuntap install writes this file. Do not edit it.
[device-tuntap]
match-device=interface-name:=` + device.Name + `
managed=0
`

func networkManagerFile() string { return filepath.Join(networkManager, "conf.d", Name+".conf") }

// keepNetworkManagerOff writes that file, where the machine has NetworkManager.
func keepNetworkManagerOff() error {
	if _, err := os.Stat(networkManager); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if old, err := os.ReadFile(networkManagerFile()); err == nil && string(old) == networkManagerText {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(networkManagerFile()), 0o755); err != nil {
		return err
	}
	if err := writeSystemFile(networkManagerFile(), []byte(networkManagerText)); err != nil {
		return fmt.Errorf("telling NetworkManager to leave the adapter alone: %w", err)
	}
	return reloadNetworkManager()
}

// forgetNetworkManager takes the file away again.
func forgetNetworkManager() error {
	err := os.Remove(networkManagerFile())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return reloadNetworkManager()
}

// reloadNetworkManager makes NetworkManager read its settings again, when it
// runs. Its connections stay.
func reloadNetworkManager() error {
	const unit = "NetworkManager.service"
	if _, err := systemctl("is-active", unit); err != nil {
		return nil // it does not run, and reads them when it starts
	}
	_, err := systemctl("reload", unit)
	return err
}

// runSystemctl runs systemctl with args and returns what it printed.
func runSystemctl(args ...string) (string, error) {
	tool := ""
	for _, place := range systemctlPlaces {
		if _, err := os.Stat(place); err == nil {
			tool = place
			break
		}
	}
	if tool == "" {
		return "", ErrNoSystemd
	}
	ctx, cancel := context.WithTimeout(context.Background(), systemctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, tool, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "SYSTEMD_PAGER="}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err,
			strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// start starts the service, with "start" or "restart", and returns when the
// server is ready, or says why it is not. systemctl waits for it (Type=notify).
func start(how string) error {
	_, err := systemctl(how, serviceUnit)
	if err == nil && !serverAnswers() {
		err = errors.New("systemd says that it runs, and it does not answer")
	}
	if err != nil {
		return fmt.Errorf("the service did not come up: %w. The logs in %s and \"journalctl -u %s\" say why",
			err, state.DefaultDir(), Name)
	}
	return nil
}

// linkProgram puts the program in the PATH. A file there that is no link of
// ours is somebody else's, and stays.
func linkProgram(exe string) error {
	if ours, err := linkIsOurs(); err != nil || ours {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(programLink), 0o755); err != nil {
		return err
	}
	return os.Symlink(exe, programLink)
}

// unlinkProgram takes the link away again.
func unlinkProgram() error {
	if ours, err := linkIsOurs(); err != nil || !ours {
		return nil // what is there is not ours, and nothing of it is changed
	}
	return os.Remove(programLink)
}

// linkIsOurs says whether the link is there and names the program. A file that
// is another's is an error.
func linkIsOurs() (bool, error) {
	to, err := os.Readlink(programLink)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("%s is there, and is not of tuntap", programLink)
	case to != filepath.Join(programFolder, Name):
		return false, fmt.Errorf("%s is there, and is a link to %s", programLink, to)
	}
	return true, nil
}

func uninstall() error {
	if err := requireAdmin(); err != nil {
		return err
	}
	// Each step is made although another failed: what can go goes, and what
	// stays is said. Only a server that goes on keeps everything: it uses it.
	var errs []error
	step := func(what string, err error) {
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
	}
	installed := false
	for _, name := range []string{serviceUnit, lockUnit} {
		if _, err := os.Lstat(unitFile(name)); err != nil {
			continue
		}
		installed = true
		// Stopped, and "tuntap guard" ran after it.
		_, err := systemctl("disable", "--now", name)
		if err != nil && name == serviceUnit && serverAnswers() {
			return fmt.Errorf("the service did not stop: %w", err)
		}
		step("turning "+name+" off", err)
	}
	// The units, and the links by which they are started: those are there still
	// when systemd could not turn a unit off.
	wants := func(by, name string) string { return filepath.Join(unitFolder, by+".wants", name) }
	for _, file := range []string{unitFile(serviceUnit), wants(serviceTarget, serviceUnit),
		unitFile(lockUnit), wants(lockTarget, lockUnit), wants(firewallUnit, lockUnit)} {
		if err := os.Remove(file); err != nil && !errors.Is(err, fs.ErrNotExist) {
			step("removing the unit of the service", err)
		}
	}
	if installed {
		_, err := systemctl("daemon-reload")
		step("making systemd forget the units", err)
	}
	// The rules of the network lock go, also those that stay (the kill switch
	// on) (M6). There is no rule of another firewall to take away.
	_, err := disableLock()
	step("the rules of the network lock could not all be taken off", err)
	step("the routes and the DNS servers of the adapter could not be taken off", takeDNSAway())
	step("the CX processes that a service before left could not be ended", endCXLeft())
	step("the folders of the CX instances could not be given back to root", takeCXFoldersBack())
	step("the account of the CX processes could not be taken away", deleteTheAccount())
	step("the adapter", removeTheDevice(device.Name))
	step(programLink+" could not be taken away", unlinkProgram())
	step("the settings of NetworkManager", forgetNetworkManager())
	step("tuntap among the programs of the desktop", removeLauncher())
	step("the files that a process which was killed left", cleanFiles())
	if len(errs) > 0 {
		return fmt.Errorf("the service is gone, but not all of it. \"tuntap uninstall\" may be "+
			"asked again: %w", errors.Join(errs...))
	}
	return nil
}

// cleanFiles takes away the files of a moment that a process which was killed
// left (package tempfile).
var cleanFiles = func() error {
	errs := []error{cleanLock()}
	for _, file := range []string{unitFile(serviceUnit), unitFile(lockUnit), networkManagerFile(), launcherFile(), iconFile()} {
		errs = append(errs, tempfile.Clean(filepath.Dir(file), "."+filepath.Base(file)+"-", "")) // writeSystemFile
	}
	return errors.Join(errs...)
}

// startTheService starts the service, as "systemctl start" does, and returns
// when the server is ready: at once when it runs already.
func startTheService() error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if _, err := os.Stat(unitFile(serviceUnit)); errors.Is(err, fs.ErrNotExist) {
		return ErrNotInstalled
	}
	return start("start")
}

// noNewPrivileges gives the server in a console what the unit gives the
// service (NoNewPrivileges): no program that it starts, a CX program above all,
// gets more rights by a file that has the bit of setuid. It is a setting of
// each thread, and those that come later have it from the one that made them.
func noNewPrivileges() error {
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL,
		unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		return fmt.Errorf("no_new_privs: %w", errno)
	}
	return nil
}

// runService runs the server as the service of systemd. systemd must have
// started the program for that: it names the socket that it is told the states
// by. It returns when systemd stops it.
func runService(run RunFunc) error {
	socket := os.Getenv("NOTIFY_SOCKET")
	if socket == "" {
		return errors.New(
			`this program was not started by systemd as a service. ` +
				`To run the server in a console, use "tuntap run"`)
	}
	return serveUntilAsked(run, systemd(socket))
}

// systemd is serviceStates for systemd: it is told by a datagram to a socket
// (sd_notify(3)).
type systemd string

// starting says nothing: the unit has how long that may take.
func (systemd) starting(time.Duration) {}

func (s systemd) running() { s.tell("READY=1") }

func (s systemd) stopping(time.Duration) { s.tell("STOPPING=1") }

func (s systemd) tell(what string) {
	// A name that begins with "@" is one of the abstract kind, and package net
	// reads it as that.
	conn, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: string(s), Net: "unixgram"})
	if err == nil {
		_, err = conn.Write([]byte(what))
		err = errors.Join(err, conn.Close())
	}
	if err != nil {
		serviceLog(eventWarningKind, eventWarning, fmt.Sprintf("telling systemd %s: %v", what, err))
	}
}
