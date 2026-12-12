//go:build windows

package svc

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// "Start at sign-in" of tuntap is a task of the Task Scheduler of
// Windows (SignInTask). It starts tuntap when the user who turned it
// on signs in, with the highest rights of that user, so that the prompt of
// UAC does not come. A Run key or the Start-up folder cannot do that for a
// program that runs as administrator: Windows starts it there without the
// administrator rights, and the manifest of tuntap makes it fail.
//
// Windows is asked through schtasks.exe, from System32 and nowhere else.
// The task is given to schtasks in a file (SignInTaskXML).

// The steps of the sign-in task. Tests replace them, so that the Task
// Scheduler of the machine is not asked in a test.
var (
	// runSchtasks runs schtasks.exe with args, and returns what it printed.
	runSchtasks = func(args ...string) (string, error) {
		schtasks, err := systemProgram("schtasks.exe")
		if err != nil {
			return "", err
		}
		out, err := runCommand(schtasks, args...)
		return string(out), err
	}
	// guiProgram is the path of tuntap, the program that runs.
	guiProgram = os.Executable
	// taskUser is the account that signs in, as a SID.
	taskUser = currentUserSID
	// signInFolder is the folder of tuntap, where the file for
	// schtasks is.
	signInFolder = guiFolder
	// programsFolder is the one folder where the program files may be.
	programsFolder = programFolder
)

// signInFile is the file that holds the task for schtasks while the task
// is made. It is in the folder of tuntap, which only administrators
// can change: schtasks reads a file, and no other account may give it
// another task to make in its place.
const signInFile = "sign-in.xml"

// signInTask asks the Task Scheduler for the task, and returns what it
// holds, and whether there is one. The task is looked for in the list of
// the tasks first: asked for by name, schtasks says no when there is no
// such task in the same words as when it cannot say, in the language of
// the machine.
func signInTask() (task string, there bool, err error) {
	if err := requireAdmin(); err != nil {
		return "", false, err
	}
	list, err := runSchtasks("/Query", "/FO", "CSV", "/NH")
	if err != nil {
		return "", false, fmt.Errorf("asking the Task Scheduler for its tasks: %w: %s",
			err, firstLine(list))
	}
	if !taskListHas(list, SignInTask) {
		return "", false, nil
	}
	task, err = runSchtasks("/Query", "/TN", SignInTask, "/XML")
	if err != nil {
		return "", true, fmt.Errorf("asking the Task Scheduler for the task %s: %w: %s",
			SignInTask, err, firstLine(task))
	}
	return task, true, nil
}

// signInInstalled is SignInInstalled on Windows. The task is tuntap's
// when it starts the program that asks.
func signInInstalled() (bool, error) {
	task, there, err := signInTask()
	if err != nil || !there {
		return false, err
	}
	exe, err := guiProgram()
	if err != nil {
		return false, err
	}
	if !taskStarts(task, exe) {
		return false, fmt.Errorf("the task %s is there, but starts another "+
			"program than %s. It is not ours to change", SignInTask, exe)
	}
	return true, nil
}

// setSignIn is SetSignIn on Windows.
func setSignIn(on bool) error {
	if err := requireAdmin(); err != nil {
		return err
	}
	if !on {
		installed, err := signInInstalled()
		if err != nil || !installed {
			return err // nothing to take away when there is none
		}
		if out, err := runSchtasks("/Delete", "/TN", SignInTask, "/F"); err != nil {
			return fmt.Errorf("removing the task %s: %w: %s", SignInTask, err, firstLine(out))
		}
		return nil
	}

	exe, err := guiProgram()
	if err != nil {
		return err
	}
	// The task starts the program with the rights of an administrator,
	// without asking: so the program must be where only administrators
	// can change it.
	folder, err := programsFolder()
	if err != nil {
		return err
	}
	if dir := filepath.Dir(exe); !strings.EqualFold(dir, folder) {
		return fmt.Errorf("%w: tuntap is in %s, and must be in %s. The "+
			"task would start it with the rights of an administrator at "+
			"every sign-in", ErrNotInProgramFolder, dir, folder)
	}
	// A task with the name of ours is made anew only when it is ours: it
	// starts a program of the folder of the programs, this one or the one
	// of a version before (moveSignInTaskTo). Another task with the name
	// is not ours to change, and "/F" would put ours in its place without
	// a word (S5-14).
	task, there, err := signInTask()
	if err != nil {
		return err
	}
	if there && !taskStarts(task, folder+string(filepath.Separator)) {
		return fmt.Errorf("the task %s is there, but does not start a program "+
			"of %s. It is not ours to change: take it away in the Task "+
			"Scheduler first, if tuntap should start at sign-in", SignInTask, folder)
	}
	sid, err := taskUser()
	if err != nil {
		return err
	}
	dir, err := signInFolder()
	if err != nil {
		return err
	}
	// The file is in the folder of tuntap, which only administrators
	// can change: no other account can give schtasks another task to make
	// in its place, between the write and the read.
	file := filepath.Join(dir, signInFile)
	if err := os.WriteFile(file, utf16File(SignInTaskXML(exe, sid)), 0o600); err != nil {
		return fmt.Errorf("writing the task to %s: %w", file, err)
	}
	defer func() {
		// The file says nothing that is not known. It goes when it can;
		// when it cannot, it is written over the next time.
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			logPrintf("removing %s, which held the task for schtasks: %v", file, err)
		}
	}()
	if out, err := runSchtasks("/Create", "/TN", SignInTask, "/XML", file, "/F"); err != nil {
		return fmt.Errorf("making the task %s: %w: %s", SignInTask, err, firstLine(out))
	}
	return nil
}

// removeSignInWithService takes the task away when the service is
// uninstalled: there is nothing left for tuntap to control at sign-in.
// A task with the name of ours that starts a program from somewhere else
// is left, as it is not ours.
func removeSignInWithService() error {
	task, there, err := signInTask()
	if err != nil || !there {
		return err
	}
	folder, err := programsFolder()
	if err != nil {
		return err
	}
	if !taskStarts(task, folder+string(filepath.Separator)) {
		logPrintf("uninstall: the task %s is left: it starts a program from "+
			"outside %s", SignInTask, folder)
		return nil
	}
	if out, err := runSchtasks("/Delete", "/TN", SignInTask, "/F"); err != nil {
		return fmt.Errorf("removing the task %s: %w: %s", SignInTask, err, firstLine(out))
	}
	return nil
}

// currentUserSID is the account of this process, as a SID: the user who
// turns "start at sign-in" on, and who signs in.
func currentUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("reading the account of this process: %w", err)
	}
	return user.User.Sid.String(), nil
}

// firstLine is the first line of what schtasks printed, without the end
// of the line: its messages are one line.
func firstLine(out string) string {
	line, _, _ := strings.Cut(out, "\n")
	return strings.TrimRight(line, "\r ")
}
