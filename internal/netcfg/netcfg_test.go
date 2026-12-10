package netcfg

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

var errNotReady = errors.New("not found")

// readyAfter makes op fail with errNotReady for its first failures calls.
func readyAfter(failures *int) func() error {
	return func() error {
		if *failures > 0 {
			*failures--
			return errNotReady
		}
		return nil
	}
}

func TestBootRetryTriesAgainWhileNotReady(t *testing.T) {
	failures := 3
	err := bootRetry(context.Background(), 15, time.Millisecond, errNotReady,
		readyAfter(&failures))
	if err != nil {
		t.Fatalf("bootRetry gave %v", err)
	}
	if failures != 0 {
		t.Errorf("bootRetry stopped after %d tries, before it worked", 15-failures)
	}
}

func TestBootRetryGivesUpAfterItsTries(t *testing.T) {
	failures := 100
	calls := 0
	err := bootRetry(context.Background(), 4, time.Millisecond, errNotReady,
		func() error {
			calls++
			failures--
			return errNotReady
		})
	if !errors.Is(err, errNotReady) {
		t.Fatalf("bootRetry gave %v, want the error of the last try", err)
	}
	if calls != 4 {
		t.Errorf("bootRetry tried %d times, want 4", calls)
	}
}

func TestBootRetryDoesNotTryAgainAfterAnotherError(t *testing.T) {
	other := errors.New("the address is in use")
	calls := 0
	err := bootRetry(context.Background(), 15, time.Hour, errNotReady,
		func() error {
			calls++
			return other
		})
	if !errors.Is(err, other) {
		t.Fatalf("bootRetry gave %v, want %v", err, other)
	}
	if calls != 1 {
		t.Errorf("bootRetry tried %d times after an error that trying again cannot change, want once", calls)
	}
}

func TestBootRetryEndsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	done := make(chan error, 1)
	go func() {
		done <- bootRetry(ctx, 15, time.Hour, errNotReady, func() error {
			calls++
			return fmt.Errorf("setting the address: %w", errNotReady)
		})
	}()
	time.Sleep(10 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		// The error says both what the last try gave and that the
		// context ended.
		if !errors.Is(err, errNotReady) || !errors.Is(err, context.Canceled) {
			t.Errorf("bootRetry gave %v; it must say the error of the try and that the context ended", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("bootRetry waited for its long pause instead of ending")
	}
	if calls != 1 {
		t.Errorf("bootRetry tried %d times, want once", calls)
	}
}

func TestBootRetryDoesNothingWhenTheContextEndedBefore(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	err := bootRetry(ctx, 15, time.Millisecond, errNotReady, func() error {
		called = true
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("bootRetry gave %v, want %v", err, context.Canceled)
	}
	if called {
		t.Error("bootRetry ran the operation although its context had ended")
	}
}

// TestByFamily: the addresses of the adapter by their family, whichever
// of the two is the second (R6-02).
func TestByFamily(t *testing.T) {
	must := netip.MustParsePrefix
	for _, tc := range []struct {
		name            string
		cfg             Config
		address4, addr6 string
	}{
		{"one address of IPv4", Config{Address: must("10.10.0.2/32")},
			"10.10.0.2/32", ""},
		{"one address of IPv6", Config{Address: must("fd00::2/128")},
			"", "fd00::2/128"},
		{"of IPv4, and its second of IPv6",
			Config{Address: must("10.10.0.2/32"), SecondAddress: must("fd00::2/128")},
			"10.10.0.2/32", "fd00::2/128"},
		{"of IPv6, and its second of IPv4",
			Config{Address: must("fd00::2/128"), SecondAddress: must("10.10.0.2/32")},
			"10.10.0.2/32", "fd00::2/128"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			address4, address6 := tc.cfg.ByFamily()
			if got := said(address4); got != tc.address4 || said(address6) != tc.addr6 {
				t.Errorf("got %s and %s; want %s and %s", said(address4), said(address6),
					tc.address4, tc.addr6)
			}
		})
	}
}

// said is an address as text, "" when there is none.
func said(address netip.Prefix) string {
	if !address.IsValid() {
		return ""
	}
	return address.String()
}
