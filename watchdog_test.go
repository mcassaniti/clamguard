package main

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestSDNotifyToSocket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "notify.sock")
	addr := &net.UnixAddr{Name: sockPath, Net: "unixgram"}
	conn, err := net.ListenUnixgram("unixgram", addr)
	if err != nil {
		t.Fatalf("failed to listen on unixgram socket: %v", err)
	}
	defer conn.Close()

	if err := sdNotifyToSocket(sockPath, "READY=1"); err != nil {
		t.Fatalf("sdNotifyToSocket failed: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("failed to read notification: %v", err)
	}
	if got := string(buf[:n]); got != "READY=1" {
		t.Fatalf("expected READY=1, got %q", got)
	}
}

func TestGlobalWatchdogHealthy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var notified atomic.Int32
	var tripped atomic.Bool

	gw := &GlobalWatchdog{
		Timeout:     250 * time.Millisecond,
		ProbeFn:     func() error { return nil },
		QueueLenFn:  func() int { return 0 },
		ProcessedFn: func() uint64 { return 1 },
		NotifyFn: func(s string) error {
			if s == "WATCHDOG=1" {
				notified.Add(1)
			}
			return nil
		},
		OnTrip: func(reason string) {
			tripped.Store(true)
		},
	}
	gw.Start(ctx)

	time.Sleep(350 * time.Millisecond)
	cancel()

	if tripped.Load() {
		t.Fatalf("expected healthy watchdog not to trip")
	}
	if notified.Load() == 0 {
		t.Fatalf("expected at least one WATCHDOG=1 notification")
	}
}

func TestGlobalWatchdogTripsOnStalledProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	unblockProbe := make(chan struct{})
	defer close(unblockProbe)

	trippedCh := make(chan string, 1)
	gw := &GlobalWatchdog{
		Timeout: 200 * time.Millisecond,
		ProbeFn: func() error {
			<-unblockProbe
			return nil
		},
		QueueLenFn:  func() int { return 0 },
		ProcessedFn: func() uint64 { return 0 },
		OnTrip: func(reason string) {
			select {
			case trippedCh <- reason:
			default:
			}
		},
	}
	gw.Start(ctx)

	select {
	case reason := <-trippedCh:
		if !strings.Contains(reason, "fanotify probe stalled") {
			t.Fatalf("unexpected trip reason: %q", reason)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("watchdog did not trip on stalled probe")
	}
}

func TestGlobalWatchdogTripsOnStalledQueue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	trippedCh := make(chan string, 1)
	gw := &GlobalWatchdog{
		Timeout:     200 * time.Millisecond,
		ProbeFn:     func() error { return nil },
		QueueLenFn:  func() int { return 42 },
		ProcessedFn: func() uint64 { return 7 },
		OnTrip: func(reason string) {
			select {
			case trippedCh <- reason:
			default:
			}
		},
	}
	gw.Start(ctx)

	select {
	case reason := <-trippedCh:
		if !strings.Contains(reason, "0 workers made progress") {
			t.Fatalf("unexpected trip reason: %q", reason)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("watchdog did not trip on stalled worker queue")
	}
}

func TestGlobalWatchdogSeparateQueueTimeout(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	trippedCh := make(chan string, 1)
	gw := &GlobalWatchdog{
		Timeout:      120 * time.Millisecond,
		QueueTimeout: 350 * time.Millisecond,
		ProbeFn:      func() error { return nil },
		QueueLenFn:   func() int { return 5 },
		ProcessedFn:  func() uint64 { return 10 },
		OnTrip: func(reason string) {
			select {
			case trippedCh <- reason:
			default:
			}
		},
	}
	start := time.Now()
	gw.Start(ctx)

	select {
	case reason := <-trippedCh:
		elapsed := time.Since(start)
		if elapsed < 300*time.Millisecond {
			t.Fatalf("watchdog tripped too early (%s < 300ms): %s", elapsed, reason)
		}
		if !strings.Contains(reason, "0 workers made progress") {
			t.Fatalf("unexpected trip reason: %q", reason)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("watchdog did not trip after QueueTimeout")
	}
}
