package netcfg

import (
	"context"
	"errors"
	"fmt"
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
