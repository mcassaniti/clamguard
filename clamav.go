package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// getUnixPeerPID retrieves the peer process ID from a connected Unix domain socket via SO_PEERCRED.
// Returns 0 if unavailable or if the socket is owned by PID 1 (systemd socket activation).
func getUnixPeerPID(conn *net.UnixConn) int32 {
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return 0
	}
	var peerPID int32
	_ = rawConn.Control(func(fd uintptr) {
		ucred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err == nil && ucred != nil && ucred.Pid > 1 {
			peerPID = ucred.Pid
		}
	})
	return peerPID
}

// findClamdPID scans /proc to find the PID of a running trusted clamd binary.
// Used as a fallback when clamd is socket-activated by systemd (SO_PEERCRED returns PID 1).
func findClamdPID() int32 {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pidNum, err := strconv.Atoi(entry.Name())
		if err != nil || pidNum <= 1 {
			continue
		}
		if isTrustedClamdProcess(int32(pidNum)) {
			return int32(pidNum)
		}
	}
	return 0
}

// PingClamd sends a zPING command to clamd and verifies a PONG response.
// On success, it returns clamd's PID (from SO_PEERCRED, or 0 if unavailable).
func PingClamd(ctx context.Context, socketPath string) (int32, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return 0, fmt.Errorf("failed to connect to clamd socket: %w", err)
	}
	defer conn.Close()

	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("connection is not a UnixConn")
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = unixConn.SetDeadline(deadline)
	}

	if _, err := unixConn.Write([]byte("zPING\x00")); err != nil {
		return 0, fmt.Errorf("failed to send zPING command: %w", err)
	}

	buf := make([]byte, 128)
	n, err := unixConn.Read(buf)
	if err != nil && err != io.EOF {
		return 0, fmt.Errorf("failed to read PONG response: %w", err)
	}

	resp := strings.Trim(string(buf[:n]), "\x00\r\n ")
	if resp != "PONG" {
		return 0, fmt.Errorf("unexpected clamd ping response: %q", resp)
	}

	return getUnixPeerPID(unixConn), nil
}

// WaitForClamd polls clamd with zPING until it responds PONG or ctx is canceled/expired.
// It returns the peer PID of clamd on success.
func WaitForClamd(ctx context.Context, socketPath string, debug bool) (int32, error) {
	const attemptTimeout = 2 * time.Second
	const retryInterval = 500 * time.Millisecond

	start := time.Now()
	lastLog := time.Time{}

	for {
		attemptCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		pid, err := PingClamd(attemptCtx, socketPath)
		cancel()
		if err == nil {
			if pid <= 1 {
				pid = findClamdPID()
			}
			return pid, nil
		}

		if ctx.Err() != nil {
			return 0, fmt.Errorf("clamd not ready at %s after %s (last error: %v): %w",
				socketPath, time.Since(start).Round(time.Millisecond), err, ctx.Err())
		}

		if debug || lastLog.IsZero() || time.Since(lastLog) >= 10*time.Second {
			fmt.Printf("[INFO] Waiting for clamd at %s to become ready (%v)...\n", socketPath, err)
			lastLog = time.Now()
		}

		timer := time.NewTimer(retryInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, fmt.Errorf("clamd wait canceled: %w", ctx.Err())
		case <-timer.C:
		}
	}
}

// isClamdExePath returns true if exePath refers to a trusted system clamd executable.
func isClamdExePath(exePath string) bool {
	clean := strings.TrimSuffix(strings.TrimSpace(exePath), " (deleted)")
	clean = filepath.Clean(clean)
	if filepath.Base(clean) != "clamd" {
		return false
	}
	switch filepath.Dir(clean) {
	case "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/local/sbin", "/usr/local/bin":
		return true
	default:
		return false
	}
}

// isTrustedClamdProcess checks whether pid is running a trusted system clamd binary.
func isTrustedClamdProcess(pid int32) bool {
	if pid <= 0 {
		return false
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return false
	}
	return isClamdExePath(exe)
}

// ScanFD connects to clamd via Unix socket and sends the FD for scanning.
// It returns (isClean, virusName, error).
func ScanFD(ctx context.Context, socketPath string, fd int) (bool, string, error) {
	// Connect to clamd Unix socket with a timeout
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return false, "", fmt.Errorf("failed to connect to clamd socket: %w", err)
	}
	defer conn.Close()

	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return false, "", errors.New("connection is not a UnixConn")
	}

	// Set deadline on the socket BEFORE writing or reading so stalled writes also time out
	if deadline, ok := ctx.Deadline(); ok {
		_ = unixConn.SetDeadline(deadline)
	}

	// Reset the file offset to 0 so ClamAV reads from the beginning (critical for FAN_CLOSE_WRITE / append modes)
	if _, err := unix.Seek(fd, 0, io.SeekStart); err != nil && err != unix.ESPIPE {
		// Non-pipe files should be seekable; log or continue if not
	}

	// In ClamAV protocol, send the zFILDES command first, then send the dummy byte with the FD as ancillary data (SCM_RIGHTS).
	_, err = unixConn.Write([]byte("zFILDES\x00"))
	if err != nil {
		return false, "", fmt.Errorf("failed to send zFILDES command: %w", err)
	}

	oob := unix.UnixRights(fd)
	_, _, err = unixConn.WriteMsgUnix([]byte{0}, oob, nil)
	if err != nil {
		return false, "", fmt.Errorf("failed to send FD: %w", err)
	}

	// Read the response from clamd
	buf := make([]byte, 4096)
	n, err := unixConn.Read(buf)
	if err != nil && err != io.EOF {
		return false, "", fmt.Errorf("failed to read clamd response: %w", err)
	}

	resp := string(buf[:n])
	// fmt.Printf("[DEBUG] clamd raw resp: %q\n", resp)
	// Response format is typically:
	// Clean: "stream: OK\n" or "fd[x]: OK\x00"
	// Infected: "stream: <VirusName> FOUND\n" or "fd[x]: <VirusName> FOUND\x00"
	// Error: "stream: <ErrorMsg> ERROR\n"
	if strings.Contains(resp, "FOUND") {
		parts := strings.Split(resp, ":")
		virusName := "Unknown Virus"
		if len(parts) >= 2 {
			virusAndFound := strings.Trim(strings.TrimSpace(parts[1]), "\x00\r\n ")
			if strings.HasSuffix(virusAndFound, " FOUND") {
				virusName = strings.TrimSuffix(virusAndFound, " FOUND")
			} else {
				virusName = virusAndFound
			}
		}
		return false, virusName, nil
	}

	if strings.Contains(resp, "OK") {
		return true, "", nil
	}

	if strings.Contains(resp, "ERROR") {
		return false, "", fmt.Errorf("clamd scan error: %s", strings.TrimSpace(resp))
	}

	return false, "", fmt.Errorf("unexpected clamd response: %s", strings.TrimSpace(resp))
}
