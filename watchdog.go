package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const WatchdogExitCode = 2

// sdNotify sends a systemd notification message (e.g. "READY=1", "WATCHDOG=1")
// to the socket specified by NOTIFY_SOCKET. No-op if NOTIFY_SOCKET is unset.
func sdNotify(state string) error {
	sockPath := os.Getenv("NOTIFY_SOCKET")
	if sockPath == "" {
		return nil
	}
	return sdNotifyToSocket(sockPath, state)
}

func sdNotifyToSocket(sockPath, state string) error {
	if sockPath[0] == '@' {
		sockPath = "\x00" + sockPath[1:]
	}
	addr := &net.UnixAddr{Name: sockPath, Net: "unixgram"}
	conn, err := net.DialUnix("unixgram", nil, addr)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_, err = conn.Write([]byte(state))
	return err
}

// probeFileOpen opens and immediately closes probePath with O_RDONLY.
// Because the probe file lives on a fanotify-marked filesystem, this exercises
// the kernel FAN_OPEN_PERM -> ReadEvents -> FAN_ALLOW round-trip.
func probeFileOpen(probePath string) error {
	fd, err := unix.Open(probePath, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// GlobalWatchdog monitors end-to-end fanotify responsiveness and worker progress.
// If the pipeline stalls beyond Timeout, OnTrip is invoked from a pure-memory
// goroutine (no filesystem syscalls) to immediately terminate clamguard and
// release all kernel-blocked processes.
type GlobalWatchdog struct {
	Timeout      time.Duration // Max allowed stall for the active fanotify probe
	QueueTimeout time.Duration // Max allowed stall with 0 workers making progress (defaults to Timeout)
	ProbeFn      func() error
	QueueLenFn   func() int
	ProcessedFn  func() uint64
	NotifyFn     func(string) error
	OnTrip       func(reason string)
	Debug        bool
}

// Start launches the probe and pure-memory monitor goroutines.
// No-op if Timeout <= 0.
func (w *GlobalWatchdog) Start(ctx context.Context) {
	if w.Timeout <= 0 {
		return
	}

	queueTimeout := w.QueueTimeout
	if queueTimeout <= 0 {
		queueTimeout = w.Timeout
	}

	probeInterval := w.Timeout / 3
	if probeInterval > 5*time.Second {
		probeInterval = 5 * time.Second
	}
	if probeInterval < 50*time.Millisecond {
		probeInterval = 50 * time.Millisecond
	}

	monitorInterval := w.Timeout / 4
	if monitorInterval > time.Second {
		monitorInterval = time.Second
	}
	if monitorInterval < 25*time.Millisecond {
		monitorInterval = 25 * time.Millisecond
	}

	// Capture Go's monotonic clock reference (CLOCK_MONOTONIC on Linux).
	// Unlike UnixNano() wall-clock timestamps, CLOCK_MONOTONIC pauses during
	// system suspend/sleep and is unaffected by NTP/wall-clock jumps.
	startTime := time.Now()
	monotonicNanos := func() int64 {
		return int64(time.Since(startTime))
	}

	var lastProbeOK atomic.Int64
	lastProbeOK.Store(monotonicNanos())

	var queueHealthy atomic.Bool
	queueHealthy.Store(true)

	// 1. Active Fanotify probe goroutine
	go func() {
		ticker := time.NewTicker(probeInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if w.ProbeFn != nil {
					if err := w.ProbeFn(); err != nil {
						if w.Debug {
							fmt.Fprintf(os.Stderr, "[WARN] Global watchdog probe error: %v\n", err)
						}
						continue
					}
				}
				lastProbeOK.Store(monotonicNanos())
				if queueHealthy.Load() && w.NotifyFn != nil {
					_ = w.NotifyFn("WATCHDOG=1")
				}
			}
		}
	}()

	// 2. Pure-memory monitor goroutine (ZERO filesystem I/O so it cannot deadlock)
	go func() {
		ticker := time.NewTicker(monitorInterval)
		defer ticker.Stop()

		var lastProcessed uint64
		if w.ProcessedFn != nil {
			lastProcessed = w.ProcessedFn()
		}
		lastQueueOK := time.Now()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				now := time.Now()

				// Check active probe freshness using monotonic elapsed time
				probeAge := time.Duration(monotonicNanos() - lastProbeOK.Load())
				if probeAge > w.Timeout {
					reason := fmt.Sprintf("fanotify probe stalled for %s (limit: %s)", probeAge.Round(time.Millisecond), w.Timeout)
					if w.OnTrip != nil {
						w.OnTrip(reason)
					}
					return
				}

				// Check worker queue progress
				if w.QueueLenFn != nil && w.ProcessedFn != nil {
					qLen := w.QueueLenFn()
					proc := w.ProcessedFn()
					if qLen == 0 || proc != lastProcessed {
						lastProcessed = proc
						lastQueueOK = now
						queueHealthy.Store(true)
					} else {
						queueAge := now.Sub(lastQueueOK)
						if queueAge > queueTimeout/2 {
							queueHealthy.Store(false)
						}
						if queueAge > queueTimeout {
							reason := fmt.Sprintf("0 workers made progress for %s with %d queued events (limit: %s)", queueAge.Round(time.Millisecond), qLen, queueTimeout)
							if w.OnTrip != nil {
								w.OnTrip(reason)
							}
							return
						}
					}
				}
			}
		}
	}()
}
