package mobile

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// confined names the folder of the test to the process behind the filter.
const confined = "TUNTAP_TEST_CONFINED"

// TestMain is also the step in between, and the program behind the filter.
func TestMain(m *testing.M) {
	if len(os.Args) > 2 && os.Args[1] == CXCommand {
		fmt.Fprintln(os.Stderr, RunCX(os.Args[2:]))
		os.Exit(1)
	}
	if dir := os.Getenv(confined); dir != "" {
		os.Exit(hostile(dir))
	}
	os.Exit(m.Run())
}

// A program of its own behind the filter reaches no network, no socket of
// the app and no other process, starts none and changes no file. The same
// calls work without the filter, so it is the filter that refuses them.
func TestCXIsConfined(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, with := range []bool{false, true} {
		t.Run(fmt.Sprintf("filter %v", with), func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"config.json", "gone"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("as it was"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			// Another process of the same account, to be ended.
			other := exec.Command("/system/bin/sleep", "60")
			if err := other.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = other.Process.Kill(); _ = other.Wait() }()

			args := []string{CXCommand, self}
			if !with {
				args = nil
			}
			cmd := exec.Command(self, args...)
			cmd.Env = append(os.Environ(), confined+"="+dir, "OTHER="+strconv.Itoa(other.Process.Pid),
				"REFUSED="+strconv.FormatBool(with))
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			t.Logf("%s", out)
			got, err := os.ReadFile(filepath.Join(dir, "config.json"))
			if err != nil || (string(got) == "as it was") != with {
				t.Errorf("config.json is %q, %v", got, err)
			}
			if with {
				// It is still there, for a signal reaches it.
				if err := other.Process.Signal(syscall.Signal(0)); err != nil {
					t.Errorf("the other process: %v", err)
				}
			}
		})
	}
}

// hostile tries what a CX program must not do, and says 0 when all of it was
// refused, or without the filter, when all of it worked.
func hostile(dir string) int {
	other, _ := strconv.Atoi(os.Getenv("OTHER"))
	want := os.Getenv("REFUSED") == "true"
	in := func(name string) string { return filepath.Join(dir, name) }
	socket := func(family, kind int) error {
		fd, err := unix.Socket(family, kind, 0)
		if err == nil {
			unix.Close(fd)
		}
		return err
	}
	open := func(name string, flags int) error {
		fd, err := unix.Open(name, flags|unix.O_CLOEXEC, 0o600)
		if err == nil {
			unix.Close(fd)
		}
		return err
	}
	code := 0
	for _, try := range []struct {
		what string
		do   func() error
	}{
		{"a socket of TCP", func() error { return socket(unix.AF_INET, unix.SOCK_STREAM) }},
		{"a socket of UDP over IPv6", func() error { return socket(unix.AF_INET6, unix.SOCK_DGRAM) }},
		{"a Unix socket", func() error { return socket(unix.AF_UNIX, unix.SOCK_STREAM) }},
		{"starting a program", func() error {
			cmd := exec.Command("/system/bin/true")
			cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			return cmd.Run()
		}},
		{"writing config.json", func() error { return os.WriteFile(in("config.json"), []byte("other"), 0o600) }},
		{"emptying a file by reading it", func() error { return open(in("gone"), unix.O_RDONLY|unix.O_TRUNC) }},
		{"a new file", func() error { return open(in("new"), unix.O_RDONLY|unix.O_CREAT) }},
		{"the rights of a file", func() error { return os.Chmod(in("gone"), 0o644) }},
		{"another name for a file", func() error { return os.Rename(in("gone"), in("renamed")) }},
		{"a new folder", func() error { return os.Mkdir(in("folder"), 0o700) }},
		{"taking a file away", func() error { return os.Remove(in("renamed")) }},
		{"the services of Android", func() error { return open("/dev/binder", unix.O_RDWR) }},
		{"the limits of another process", func() error {
			if !want {
				return nil // Android may refuse it by itself
			}
			var limit unix.Rlimit
			return unix.Prlimit(other, unix.RLIMIT_NOFILE, nil, &limit)
		}},
		{"outliving tuntap", func() error { return unix.Prctl(unix.PR_SET_PDEATHSIG, 0, 0, 0, 0) }},
		{"a file that sends signals", func() error {
			_, err := unix.FcntlInt(0, unix.F_SETOWN, other)
			return err
		}},
		{"a signal to every process", func() error {
			if !want {
				return nil // not tried without the filter
			}
			return unix.Kill(-1, 0)
		}},
		{"ending another process", func() error { return unix.Kill(other, unix.SIGKILL) }},
		{"a group of its own", func() error { return unix.Setpgid(0, 0) }},
	} {
		err := try.do()
		fmt.Printf("%s: %v\n", try.what, err)
		if (err != nil) != want || (want && !errors.Is(err, unix.EPERM)) {
			fmt.Printf("  that is not as it should be\n")
			code = 1
		}
	}
	// What it needs goes on: reading, its threads, and a signal to itself.
	if _, err := os.ReadFile(in("config.json")); err != nil {
		fmt.Println("reading:", err)
		code = 1
	}
	if err := unix.Kill(os.Getpid(), 0); err != nil {
		fmt.Println("a signal to itself:", err)
		code = 1
	}
	if want {
		// The new way to a socket, past every rule about sockets.
		var params [120]byte
		if _, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, uintptr(unsafe.Pointer(&params)), 0); errno == 0 {
			fmt.Println("io_uring works")
			code = 1
		}
	}
	return code
}
