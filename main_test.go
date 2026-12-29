package main

import (
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

type dummyTimeoutError struct{}

func (e *dummyTimeoutError) Error() string   { return "i/o timeout" }
func (e *dummyTimeoutError) Timeout() bool   { return true }
func (e *dummyTimeoutError) Temporary() bool { return true }

func TestIsInWatchPath(t *testing.T) {
	tests := []struct {
		path      string
		watchPath string
		expected  bool
	}{
		{"/var/log/syslog", "/", true},
		{"/tmp/test/file.txt", "/tmp/test", true},
		{"/tmp/test/sub/file.txt", "/tmp/test", true},
		{"/tmp/test", "/tmp/test", true},
		{"/tmp/test2/file.txt", "/tmp/test", false},
		{"/var/tmp/file.txt", "/tmp", false},
		{"/home/user/document.pdf", "/home/user", true},
		{"/home/user_other/doc.pdf", "/home/user", false},
	}

	for _, tt := range tests {
		result := isInWatchPath(tt.path, tt.watchPath)
		if result != tt.expected {
			t.Errorf("isInWatchPath(%q, %q) = %v; expected %v", tt.path, tt.watchPath, result, tt.expected)
		}
	}
}

func TestErrorsIsTimeout(t *testing.T) {
	if errorsIsTimeout(nil) {
		t.Fatalf("expected nil to not be timeout")
	}

	deadlineErr := errors.New("context deadline exceeded")
	if !errorsIsTimeout(deadlineErr) {
		t.Fatalf("expected deadlineErr to be recognized as timeout")
	}

	var netErr net.Error = &dummyTimeoutError{}
	if !errorsIsTimeout(netErr) {
		t.Fatalf("expected net.Error timeout to be recognized as timeout")
	}

	randomErr := errors.New("connection refused")
	if errorsIsTimeout(randomErr) {
		t.Fatalf("expected randomErr to not be recognized as timeout")
	}
}

func TestParseTrustedPaths(t *testing.T) {
	tests := []struct {
		input    string
		expected []string
	}{
		{
			input:    "/my path,/usr,/mnt/",
			expected: []string{"/my path", "/usr", "/mnt"},
		},
		{
			input:    " /my path , /usr/local/bin/ , /mnt/ ",
			expected: []string{"/my path", "/usr/local/bin", "/mnt"},
		},
		{
			input:    "\"/path with, comma\",/usr",
			expected: []string{"/path with, comma", "/usr"},
		},
		{
			input:    "",
			expected: nil,
		},
		{
			input:    "   ",
			expected: nil,
		},
	}

	for _, tt := range tests {
		result := ParseTrustedPaths(tt.input)
		if len(result) != len(tt.expected) {
			t.Fatalf("ParseTrustedPaths(%q) returned %d items (%v), expected %d (%v)",
				tt.input, len(result), result, len(tt.expected), tt.expected)
		}
		for i := range result {
			if result[i] != tt.expected[i] {
				t.Errorf("ParseTrustedPaths(%q)[%d] = %q; expected %q",
					tt.input, i, result[i], tt.expected[i])
			}
		}
	}
}

func TestBuildTrustedPaths(t *testing.T) {
	tests := []struct {
		trustedPaths string
		clamavDir    string
		expected     []string
	}{
		{
			trustedPaths: "",
			clamavDir:    "/var/lib/clamav",
			expected:     []string{"/var/lib/clamav"},
		},
		{
			trustedPaths: "/my path,/usr",
			clamavDir:    "/var/lib/clamav",
			expected:     []string{"/my path", "/usr", "/var/lib/clamav"},
		},
		{
			trustedPaths: "/my path,/var/lib/clamav",
			clamavDir:    "/var/lib/clamav",
			expected:     []string{"/my path", "/var/lib/clamav"},
		},
		{
			trustedPaths: "/my path,/var/lib/clamav/",
			clamavDir:    "/var/lib/clamav",
			expected:     []string{"/my path", "/var/lib/clamav"},
		},
		{
			trustedPaths: "/my path,/usr",
			clamavDir:    "",
			expected:     []string{"/my path", "/usr"},
		},
		{
			trustedPaths: "",
			clamavDir:    "",
			expected:     nil,
		},
		{
			trustedPaths: "  ",
			clamavDir:    "  ",
			expected:     nil,
		},
	}

	for _, tt := range tests {
		result := BuildTrustedPaths(tt.trustedPaths, tt.clamavDir)
		if len(result) != len(tt.expected) {
			t.Fatalf("BuildTrustedPaths(%q, %q) returned %d items (%v), expected %d (%v)",
				tt.trustedPaths, tt.clamavDir, len(result), result, len(tt.expected), tt.expected)
		}
		for i := range result {
			if result[i] != tt.expected[i] {
				t.Errorf("BuildTrustedPaths(%q, %q)[%d] = %q; expected %q",
					tt.trustedPaths, tt.clamavDir, i, result[i], tt.expected[i])
			}
		}
	}
}

func TestBuildTrustedPathsFromList(t *testing.T) {
	var f trustedPathsFlag
	_ = f.Set("/usr")
	_ = f.Set("/var/log/journal,/mnt/")
	_ = f.Set("/usr/")

	result := BuildTrustedPathsFromList(f, "/var/lib/clamav")
	expected := []string{"/usr", "/var/log/journal", "/mnt", "/var/lib/clamav"}
	if len(result) != len(expected) {
		t.Fatalf("BuildTrustedPathsFromList returned %d items (%v), expected %d (%v)",
			len(result), result, len(expected), expected)
	}
	for i := range expected {
		if result[i] != expected[i] {
			t.Errorf("result[%d] = %q; expected %q", i, result[i], expected[i])
		}
	}
}

func TestBuildTrustedPathsWithEnv(t *testing.T) {
	envVal := "/usr,/var/log/journal,/var/lib/extensions"
	cliFlags := []string{"/opt", "/usr/"}
	inputs := append([]string{envVal}, cliFlags...)

	result := BuildTrustedPathsFromList(inputs, "/var/lib/clamav")
	expected := []string{"/usr", "/var/log/journal", "/var/lib/extensions", "/opt", "/var/lib/clamav"}
	if len(result) != len(expected) {
		t.Fatalf("BuildTrustedPathsFromList returned %d items (%v), expected %d (%v)",
			len(result), result, len(expected), expected)
	}
	for i := range expected {
		if result[i] != expected[i] {
			t.Errorf("result[%d] = %q; expected %q", i, result[i], expected[i])
		}
	}
}

func TestIsTrustedPath(t *testing.T) {
	trusted := BuildTrustedPaths("/my path,/usr,/mnt/", "/var/lib/clamav")

	tests := []struct {
		path     string
		expected bool
	}{
		{"/my path/sub/file.txt", true},
		{"/my path/file.txt", true},
		{"/my path", true},
		{"/my path_extra/file.txt", false},
		{"/usr/bin/python3", true},
		{"/usr/lib/x86_64/libc.so", true},
		{"/usr", true},
		{"/usr_backup/file.txt", false},
		{"/mnt/usb/data.csv", true},
		{"/mnt", true},
		{"/var/lib/clamav/daily.cvd", true},
		{"/var/lib/clamav/main.cvd", true},
		{"/var/lib/clamav", true},
		{"/var/lib/clamav_extra/file", false},
		{"/var/log/syslog", false},
		{"/home/user/document.pdf", false},
	}

	for _, tt := range tests {
		result := isTrustedPath(tt.path, trusted)
		if result != tt.expected {
			t.Errorf("isTrustedPath(%q, %v) = %v; expected %v", tt.path, trusted, result, tt.expected)
		}
	}
}

func TestParseFileSize(t *testing.T) {
	tests := []struct {
		input     string
		expected  int64
		expectErr bool
	}{
		{"0", 0, false},
		{"0M", 0, false},
		{"1024", 1024, false},
		{"512B", 512, false},
		{"10K", 10 * 1024, false},
		{"10k", 10 * 1024, false},
		{"10KB", 10 * 1024, false},
		{"10KiB", 10 * 1024, false},
		{"100M", 100 * 1024 * 1024, false},
		{"100m", 100 * 1024 * 1024, false},
		{"100MB", 100 * 1024 * 1024, false},
		{"100MiB", 100 * 1024 * 1024, false},
		{"2G", 2 * 1024 * 1024 * 1024, false},
		{"1T", 1024 * 1024 * 1024 * 1024, false},
		{" 100M ", 100 * 1024 * 1024, false},
		{"", 0, true},
		{"   ", 0, true},
		{"-10M", 0, true},
		{"M", 0, true},
		{"100X", 0, true},
		{"abc", 0, true},
		{"999999999999T", 0, true},
	}

	for _, tt := range tests {
		result, err := ParseFileSize(tt.input)
		if tt.expectErr {
			if err == nil {
				t.Errorf("ParseFileSize(%q) expected error, got %d", tt.input, result)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseFileSize(%q) unexpected error: %v", tt.input, err)
			continue
		}
		if result != tt.expected {
			t.Errorf("ParseFileSize(%q) = %d; expected %d", tt.input, result, tt.expected)
		}
	}
}

func TestShouldSkipFileSize(t *testing.T) {
	const limit100M = 100 * 1024 * 1024
	tests := []struct {
		fileSize int64
		maxSize  int64
		expected bool
	}{
		{0, limit100M, true},
		{0, 0, true},
		{1, limit100M, false},
		{1024, limit100M, false},
		{limit100M, limit100M, false},
		{limit100M + 1, limit100M, true},
		{limit100M + 1, 0, false},
		{limit100M + 1, -1, false},
	}

	for _, tt := range tests {
		result := shouldSkipFileSize(tt.fileSize, tt.maxSize)
		if result != tt.expected {
			t.Errorf("shouldSkipFileSize(%d, %d) = %v; expected %v", tt.fileSize, tt.maxSize, result, tt.expected)
		}
	}
}

func TestParseClamdConf(t *testing.T) {
	sample := `
# Comment line
LocalSocket /run/clamav/custom.ctl
DatabaseDirectory /srv/clamav/db
MaxFileSize 25M
MaxScanTime 120000
ReadTimeout 180
`
	vals := ParseClamdConf(strings.NewReader(sample))
	if vals.LocalSocket != "/run/clamav/custom.ctl" {
		t.Errorf("LocalSocket = %q; expected /run/clamav/custom.ctl", vals.LocalSocket)
	}
	if vals.DatabaseDirectory != "/srv/clamav/db" {
		t.Errorf("DatabaseDirectory = %q; expected /srv/clamav/db", vals.DatabaseDirectory)
	}
	if vals.MaxFileSize != "25M" {
		t.Errorf("MaxFileSize = %q; expected 25M", vals.MaxFileSize)
	}
	if vals.MaxScanTime != 120*time.Second {
		t.Errorf("MaxScanTime = %s; expected 2m0s", vals.MaxScanTime)
	}
	if vals.ReadTimeout != 180*time.Second {
		t.Errorf("ReadTimeout = %s; expected 3m0s", vals.ReadTimeout)
	}
}

func TestApplyClamdConfDefaults(t *testing.T) {
	vals := ClamdConfValues{
		LocalSocket:       "/run/clamav/custom.ctl",
		DatabaseDirectory: "/srv/clamav/db",
		MaxFileSize:       "50M",
		MaxScanTime:       90 * time.Second,
		ReadTimeout:       180 * time.Second,
	}

	// No explicit CLI flags -> inherit all from clamd.conf
	cfg := &Config{
		ClamdSocket: "/var/run/clamav/clamd.ctl",
		ClamAVDir:   "/var/lib/clamav",
		MaxFileSize: "100M",
		ScanTimeout: 30 * time.Second,
	}
	applyClamdConfDefaults(cfg, map[string]bool{}, vals)
	if cfg.ClamdSocket != "/run/clamav/custom.ctl" ||
		cfg.ClamAVDir != "/srv/clamav/db" ||
		cfg.MaxFileSize != "50M" ||
		cfg.ScanTimeout != 90*time.Second {
		t.Fatalf("expected clamd.conf defaults to apply, got %+v", cfg)
	}

	// Explicit CLI flags must override clamd.conf
	cfgOverride := &Config{
		ClamdSocket: "/explicit/clamd.ctl",
		ClamAVDir:   "/explicit/clamav",
		MaxFileSize: "10M",
		ScanTimeout: 15 * time.Second,
	}
	explicit := map[string]bool{
		"clamd-socket":  true,
		"clamav-dir":    true,
		"max-file-size": true,
		"scan-timeout":  true,
	}
	applyClamdConfDefaults(cfgOverride, explicit, vals)
	if cfgOverride.ClamdSocket != "/explicit/clamd.ctl" ||
		cfgOverride.ClamAVDir != "/explicit/clamav" ||
		cfgOverride.MaxFileSize != "10M" ||
		cfgOverride.ScanTimeout != 15*time.Second {
		t.Fatalf("expected explicit CLI flags to win over clamd.conf, got %+v", cfgOverride)
	}

	// Fallback to ReadTimeout when MaxScanTime is 0
	valsNoScanTime := ClamdConfValues{ReadTimeout: 180 * time.Second}
	cfgFallback := &Config{ScanTimeout: 30 * time.Second}
	applyClamdConfDefaults(cfgFallback, map[string]bool{}, valsNoScanTime)
	if cfgFallback.ScanTimeout != 180*time.Second {
		t.Fatalf("expected ReadTimeout fallback 3m0s, got %s", cfgFallback.ScanTimeout)
	}
}
