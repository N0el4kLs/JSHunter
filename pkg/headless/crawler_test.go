package headless

import (
	"context"
	"errors"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestTakeScreenshotReleasesLockOnTimeout(t *testing.T) {
	atomic.StoreUint32(&COUNTER, 1)
	c := &Crawler{}
	dir := t.TempDir()

	blockCh := make(chan struct{})
	defer close(blockCh)

	_, err := c.takeScreenshot(50*time.Millisecond, dir, func(ctx context.Context, loc string) error {
		select {
		case <-blockCh:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}

	// Verify lock was released and COUNTER was not incremented on failure
	loc, err := c.takeScreenshot(200*time.Millisecond, dir, func(ctx context.Context, loc string) error {
		return nil
	})
	if err != nil {
		t.Fatalf("subsequent takeScreenshot failed: %v", err)
	}
	want := filepath.Join(dir, "1.png")
	if loc != want {
		t.Fatalf("got location %q, want %q", loc, want)
	}
	if got := atomic.LoadUint32(&COUNTER); got != 2 {
		t.Fatalf("expected COUNTER=2 after one successful screenshot, got %d", got)
	}
}

func TestTakeScreenshotReleasesLockOnPanic(t *testing.T) {
	atomic.StoreUint32(&COUNTER, 1)
	c := &Crawler{}
	dir := t.TempDir()

	_, err := c.takeScreenshot(200*time.Millisecond, dir, func(ctx context.Context, loc string) error {
		panic("boom")
	})
	if err == nil {
		t.Fatalf("expected error on panic, got nil")
	}

	// Lock must be released so subsequent screenshot succeeds
	if _, err := c.takeScreenshot(200*time.Millisecond, dir, func(ctx context.Context, loc string) error {
		return nil
	}); err != nil {
		t.Fatalf("subsequent takeScreenshot after panic failed: %v", err)
	}
}
