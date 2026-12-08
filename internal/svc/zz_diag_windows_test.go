//go:build windows

// TEMPORARY, for one run on a runner of Windows (the evidence of R2-02). It
// goes out of the branch with the workflow of the evidence.
//
// The rule of the tunnel was refused by the firewall on the runner: "The
// parameter is incorrect" when the adapters of the rule were said. This test
// asks why, from the system itself: what the type information of a rule says
// of its Interfaces property (where it is in the table, and how its value
// goes); what PowerShell can give it; what a rule that the cmdlets made
// holds; and what Go can give it, by the table and by IDispatch.

package svc

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/skycoin/tuntap/internal/device"
	"github.com/skycoin/tuntap/internal/state"
)

// runPowerShell runs a script with the PowerShell of Windows, and gives what
// it said, with the error it ended with, if any.
func runPowerShell(script string) (string, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	var out bytes.Buffer
	cmd := exec.Command(filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe"),
		"-NoProfile", "-NonInteractive", "-Command", script)
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return out.String(), err
}

// diagRule is a rule of the firewall that is never added to it, with what a
// rule of tuntap has before its adapters are said.
func diagRule(t *testing.T) *comObject {
	t.Helper()
	rule, err := createObject(&classRule, &ifaceRule)
	if err != nil {
		t.Fatal(err)
	}
	if err := rule.set(ruleSetName, "tuntap diag, not added"); err != nil {
		t.Fatalf("the name: %v", err)
	}
	if err := rule.call(ruleSetEnabled, variantOn); err != nil {
		t.Fatalf("on: %v", err)
	}
	if err := rule.call(ruleSetProtocol, anyProtocol); err != nil {
		t.Fatalf("the protocol: %v", err)
	}
	return rule
}

// diagTry gives the rule's adapters in the way and the form that are said,
// reads them back, and says what the firewall answered. All of it is on a
// thread where COM is made ready.
func diagTry(t *testing.T, what, way, form, name string) {
	t.Helper()
	err := withCOM(func() error {
		rule := diagRule(t)
		defer rule.release()
		var v *variant
		switch form {
		case "one string":
			b, err := newBSTR(name)
			if err != nil {
				return err
			}
			v = &variant{kind: vtBSTR, value: uintptr(unsafe.Pointer(b))}
		case "an array of strings":
			array, err := newStringArray([]string{name}, vtBSTR)
			if err != nil {
				return err
			}
			v = &variant{kind: vtArray | vtBSTR, value: array}
		case "an array of variants":
			array, err := newStringArray([]string{name}, vtVariant)
			if err != nil {
				return err
			}
			v = &variant{kind: vtArray | vtVariant, value: array}
		}
		defer v.free()
		var err error
		switch {
		case way == "by the table, by value":
			err = rule.call(30, uintptr(unsafe.Pointer(v)))
		case strings.HasPrefix(way, "by IDispatch"):
			err = diagInvoke(rule, "Interfaces", v, way)
		}
		if err != nil {
			return fmt.Errorf("REFUSED: %w", err)
		}
		got, err := rule.interfaceNames()
		if err != nil {
			return fmt.Errorf("TAKEN, and reading it back: %w", err)
		}
		return fmt.Errorf("TAKEN; it reads back %q", got)
	})
	t.Logf("RESULT DIAG: %-40s %-22s %-24s %v", what, form, way, err)
}

// diagInvoke is what comObject.putVariant does, with the flags said.
func diagInvoke(o *comObject, name string, v *variant, way string) error {
	text, err := newBSTR(name)
	if err != nil {
		return err
	}
	defer freeBSTR(text)
	var (
		iid    windows.GUID
		names  = [...]bstr{text}
		id     int32
		named  = [...]int32{dispidPropertyPut}
		badArg uint32
	)
	if err := o.call(getIDsOfNames, uintptr(unsafe.Pointer(&iid)),
		uintptr(unsafe.Pointer(&names[0])), 1, 0,
		uintptr(unsafe.Pointer(&id))); err != nil {
		return fmt.Errorf("asking for the id of %q: %w", name, err)
	}
	flags := uint(4)
	if strings.Contains(way, "putref") {
		flags = 8
	}
	if strings.Contains(way, "no lcid") {
		// The call is made with the locale of the system instead.
	}
	nNamed := uint32(1)
	if strings.Contains(way, "no named argument") {
		nNamed = 0
	}
	params := dispParams{args: v, named: &named[0], nArgs: 1, nNamed: nNamed}
	err = o.call(invoke, uintptr(uint32(id)), uintptr(unsafe.Pointer(&iid)),
		0, uintptr(flags), uintptr(unsafe.Pointer(&params)), 0, 0,
		uintptr(unsafe.Pointer(&badArg)))
	return fmt.Errorf("(the id is %d, the flags %d, the argument said wrong: %d): %w",
		id, flags, badArg, err)
}

// diagWhatTheSystemSays prints what the type information of a rule says of
// each of its functions: the name, the slot in the table, and how the first
// parameter goes.
func diagWhatTheSystemSays(t *testing.T) {
	t.Helper()
	err := withCOM(func() error {
		rule, err := createObject(&classRule, &ifaceRule)
		if err != nil {
			return err
		}
		defer rule.release()
		var info *comObject
		// IDispatch::GetTypeInfo(iTInfo, lcid, &info)
		if err := rule.call(4, 0, 0, uintptr(unsafe.Pointer(&info))); err != nil {
			return fmt.Errorf("GetTypeInfo: %w", err)
		}
		defer info.release()
		var attr unsafe.Pointer
		if err := info.call(3, uintptr(unsafe.Pointer(&attr))); err != nil { // GetTypeAttr
			return fmt.Errorf("GetTypeAttr: %w", err)
		}
		defer info.call(19, uintptr(attr)) // ReleaseTypeAttr
		functions := int(*(*uint16)(unsafe.Add(attr, 48)))
		for i := 0; i < functions && i < 60; i++ {
			var desc unsafe.Pointer
			if err := info.call(5, uintptr(i), uintptr(unsafe.Pointer(&desc))); err != nil { // GetFuncDesc
				return fmt.Errorf("GetFuncDesc %d: %w", i, err)
			}
			memid := *(*int32)(unsafe.Add(desc, 0))
			params := *(*unsafe.Pointer)(unsafe.Add(desc, 16))
			kind := *(*uint32)(unsafe.Add(desc, 28))
			count := *(*int16)(unsafe.Add(desc, 36))
			slot := *(*int16)(unsafe.Add(desc, 40)) / 8
			var (
				text bstr
				n    uint32
			)
			if err := info.call(7, uintptr(uint32(memid)), // GetNames
				uintptr(unsafe.Pointer(&text)), 1,
				uintptr(unsafe.Pointer(&n))); err != nil {
				return fmt.Errorf("GetNames: %w", err)
			}
			name := bstrToString(text)
			freeBSTR(text)
			first := ""
			if count > 0 {
				vt := *(*uint16)(unsafe.Add(params, 8))
				if vt == 26 { // VT_PTR: the parameter is a pointer to its type
					inner := *(*unsafe.Pointer)(unsafe.Add(params, 0))
					first = fmt.Sprintf("a pointer to a value of the kind %d",
						*(*uint16)(unsafe.Add(inner, 8)))
				} else {
					first = fmt.Sprintf("a value of the kind %d", vt)
				}
			}
			info.call(20, uintptr(desc)) // ReleaseFuncDesc
			if strings.HasPrefix(name, "Interface") {
				t.Logf("RESULT DIAG: the type information says: %s (id %d, kind %d): slot %d, %d parameter(s); the first is %s",
					name, memid, kind, slot, count, first)
			}
		}
		return nil
	})
	if err != nil {
		t.Logf("RESULT DIAG: the type information of a rule could not be read: %v", err)
	}
}

// diagPowerShell is what a script of PowerShell says. It is for the log.
func diagPowerShell(t *testing.T, script string) {
	t.Helper()
	out, err := runPowerShell(script)
	t.Logf("RESULT DIAG: PowerShell says:\n%s", strings.TrimRight(out, "\r\n"))
	if err != nil {
		t.Logf("RESULT DIAG: PowerShell ended with %v", err)
	}
}

func TestDiagInterfaces(t *testing.T) {
	if os.Getenv("TUNTAP_SERVICE_TEST") == "" || !state.IsAdmin() {
		t.Skip("it runs only by hand, with administrator rights")
	}
	const there = "Ethernet 3" // an adapter that is on the runner

	diagWhatTheSystemSays(t)

	diagPowerShell(t, `
$r = New-Object -ComObject HNetCfg.FWRule
$r.Name = 'tuntap diag, by PowerShell, not added'
foreach ($v in @('`+there+`', @('`+there+`'))) {
    try { $r.Interfaces = $v; "  given [" + ($v -join ', ') + "]: TAKEN; it reads back [" + ($r.Interfaces -join ', ') + "]" }
    catch { "  given [" + ($v -join ', ') + "]: REFUSED: " + $_.Exception.Message }
}
New-NetFirewallRule -DisplayName 'tuntap diag, made by PowerShell' -Direction Inbound -Action Allow -InterfaceAlias '`+there+`' | Out-Null
"  the cmdlets made a rule for `+there+`; its interfaces are [" + ((Get-NetFirewallRule -DisplayName 'tuntap diag, made by PowerShell' | Get-NetFirewallInterfaceFilter).Interfaces -join ', ') + "]"
`)

	// What the cmdlets made, read by Go from the table.
	err := withCOM(func() error {
		rules, err := firewallRules()
		if err != nil {
			return err
		}
		defer rules.release()
		name, err := newBSTR("tuntap diag, made by PowerShell")
		if err != nil {
			return err
		}
		defer freeBSTR(name)
		rule, err := rules.item(name)
		if err != nil {
			return err
		}
		defer rule.release()
		var v variant
		if err := rule.call(ruleInterfaces, uintptr(unsafe.Pointer(&v))); err != nil {
			return fmt.Errorf("reading them from slot %d: %w", ruleInterfaces, err)
		}
		defer v.free()
		got, err := v.strings()
		return fmt.Errorf("Go reads from slot %d a value of the kind %#04x: %q, %v",
			ruleInterfaces, v.kind, got, err)
	})
	t.Logf("RESULT DIAG: the rule that the cmdlets made: %v", err)
	diagPowerShell(t, `Remove-NetFirewallRule -DisplayName 'tuntap diag, made by PowerShell'`)

	ways := []string{"by the table, by value", "by IDispatch, put",
		"by IDispatch, putref", "by IDispatch, put, no named argument"}
	for _, way := range ways {
		for _, form := range []string{"one string", "an array of strings", "an array of variants"} {
			diagTry(t, "the adapter that is there", way, form, there)
		}
	}
	diagTry(t, "an adapter that is not there", "by the table, by value", "an array of variants", "diag-no-such-adapter")

	dev, err := device.Open("tuntap", 1420)
	if err != nil {
		t.Fatalf("making the adapter of the tunnel: %v", err)
	}
	defer dev.Close()
	time.Sleep(time.Second)
	diagTry(t, "the adapter of the tunnel", "by the table, by value", "an array of variants", "tuntap")
	diagTry(t, "the adapter of the tunnel", "by IDispatch, put", "an array of variants", "tuntap")
}
