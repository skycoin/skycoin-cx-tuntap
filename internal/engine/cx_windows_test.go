package engine

import "golang.org/x/sys/windows"

// What a process is on Windows, for the test with real ones.
func processAlive(pid int) bool { return !processGone(pid) }

func processGone(pid int) bool {
	process, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return true // there is no such process
	}
	defer windows.CloseHandle(process)
	state, err := windows.WaitForSingleObject(process, 0)
	return err == nil && state == windows.WAIT_OBJECT_0
}
