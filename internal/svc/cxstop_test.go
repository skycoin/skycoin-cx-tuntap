package svc

import (
	"strconv"
	"testing"
	"time"

	"github.com/skycoin/skycoin-cx-tuntap/internal/cxmgr"
)

// TestTheStopOfAProgramThatEndsWithItsInputIsNoError: a program that
// reads its input ends when the stop closes it, which is at the very
// moment in which the manager asks the process to end. The process may
// be gone then, or ended and not waited for yet: there is nothing to ask,
// and that is no error of the stop. (macOS says "operation not permitted"
// of a process group in which every process ended.)
func TestTheStopOfAProgramThatEndsWithItsInputIsNoError(t *testing.T) {
	exe, programs := standInOf(t)
	ct := newCXTest(t, exe, programs, cxTestStopLong, cxTestRestartMin,
		cxTestRestartMax, time.Hour)
	// Many at once, so that the moment is met.
	const rounds, each = 40, 8
	for round := 0; round < rounds; round++ {
		for n := 0; n < each; n++ {
			name := "reader-" + strconv.Itoa(n)
			if round == 0 {
				ct.start(instance(name, "reader.cx"))
			} else if _, err := ct.m.Start(name); err != nil {
				t.Fatalf("round %d: starting %s: %v", round, name, err)
			}
		}
		for n := 0; n < each; n++ {
			ct.logHas("reader-"+strconv.Itoa(n), "reading")
		}
		errs := make(chan error, each)
		for n := 0; n < each; n++ {
			go func() {
				st, err := ct.m.Stop("reader-" + strconv.Itoa(n))
				if err == nil && st.State != cxmgr.StateStopped {
					t.Errorf("after the stop the instance is %+v", st)
				}
				errs <- err
			}()
		}
		for n := 0; n < each; n++ {
			if err := <-errs; err != nil {
				t.Fatalf("round %d: a stop gave %v", round, err)
			}
		}
	}
}
