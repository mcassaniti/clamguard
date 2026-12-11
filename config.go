package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ClamdSocket        string
	ClamdWaitTimeout   time.Duration
	WatchdogTimeout    time.Duration
	ClamAVDir          string
	QuarantineDir      string
	WorkerCount        int
	Debug              bool
	StubClamd          bool
	WatchPath          string
	CacheSize          int
	MaxFileSize        string
	MaxFileSizeBytes   int64
	TrustedPaths       string
	ParsedTrustedPaths []string
}

type trustedPathsFlag []string

func (f *trustedPathsFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *trustedPathsFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

func LoadConfig() *Config {
	cfg := &Config{}
	var trustedFlags trustedPathsFlag
	flag.StringVar(&cfg.ClamdSocket, "clamd-socket", "/var/run/clamav/clamd.ctl", "Path to ClamAV Unix socket")
	flag.DurationVar(&cfg.ClamdWaitTimeout, "clamd-wait-timeout", 120*time.Second, "Maximum time to wait for clamd to answer PING at startup")
	flag.DurationVar(&cfg.WatchdogTimeout, "watchdog-timeout", 10*time.Second, "Global self-watchdog timeout before terminating clamguard on stall (0 disables)")
	flag.StringVar(&cfg.ClamAVDir, "clamav-dir", "/var/lib/clamav", "Path to ClamAV database/data directory to trust (defaults to /var/lib/clamav)")
	flag.StringVar(&cfg.QuarantineDir, "quarantine-dir", "/var/spool/clamav-quarantine", "Directory to store quarantined threats")
	flag.IntVar(&cfg.WorkerCount, "workers", 16, "Number of worker goroutines (16-32 recommended)")
	flag.BoolVar(&cfg.Debug, "debug", false, "Enable verbose debug logging")
	flag.BoolVar(&cfg.StubClamd, "stub-clamav", false, "Stub ClamAV scanning and always assume success")
	flag.StringVar(&cfg.WatchPath, "watch-path", "/", "Interception path limit (defaults to root '/')")
	flag.IntVar(&cfg.CacheSize, "cache-size", 200000, "Maximum number of entries in the LRU cache")
	flag.StringVar(&cfg.MaxFileSize, "max-file-size", "100M", "Maximum file size to scan (e.g. 100M, 500K, 1G; 0 disables limit)")
	flag.Var(&trustedFlags, "trusted-paths", "Trusted paths to bypass scanning; may be comma-separated and/or repeated (e.g. '/my path,/usr,/mnt/')")
	flag.Parse()

	maxBytes, err := ParseFileSize(cfg.MaxFileSize)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Invalid -max-file-size %q: %v\n", cfg.MaxFileSize, err)
		os.Exit(1)
	}
	cfg.MaxFileSizeBytes = maxBytes
	cfg.TrustedPaths = trustedFlags.String()
	cfg.ParsedTrustedPaths = BuildTrustedPathsFromList(trustedFlags, cfg.ClamAVDir)
	return cfg
}

// ParseFileSize parses a human-readable size string (e.g. "100M", "512K", "1G", "0") into bytes.
func ParseFileSize(input string) (int64, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return 0, fmt.Errorf("file size cannot be empty")
	}

	splitIdx := 0
	for splitIdx < len(s) && ((s[splitIdx] >= '0' && s[splitIdx] <= '9') || (splitIdx == 0 && (s[splitIdx] == '+' || s[splitIdx] == '-'))) {
		splitIdx++
	}
	if splitIdx == 0 {
		return 0, fmt.Errorf("missing numeric value in %q", input)
	}

	numStr := s[:splitIdx]
	unit := strings.ToUpper(strings.TrimSpace(s[splitIdx:]))

	val, err := strconv.ParseInt(numStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid numeric value %q: %w", numStr, err)
	}
	if val < 0 {
		return 0, fmt.Errorf("file size cannot be negative: %q", input)
	}

	var multiplier int64
	switch unit {
	case "", "B":
		multiplier = 1
	case "K", "KB", "KIB":
		multiplier = 1024
	case "M", "MB", "MIB":
		multiplier = 1024 * 1024
	case "G", "GB", "GIB":
		multiplier = 1024 * 1024 * 1024
	case "T", "TB", "TIB":
		multiplier = 1024 * 1024 * 1024 * 1024
	default:
		return 0, fmt.Errorf("unknown size unit %q", unit)
	}

	if val > math.MaxInt64/multiplier {
		return 0, fmt.Errorf("file size overflows int64: %q", input)
	}
	return val * multiplier, nil
}

// BuildTrustedPaths combines a comma-separated trusted paths string and the ClamAV directory into a cleaned, deduplicated slice.
func BuildTrustedPaths(trustedPathsInput, clamavDir string) []string {
	return BuildTrustedPathsFromList([]string{trustedPathsInput}, clamavDir)
}

// BuildTrustedPathsFromList combines one or more trusted path flag values (each optionally comma-separated)
// and the ClamAV directory into a cleaned, deduplicated slice.
func BuildTrustedPathsFromList(trustedPathsInputs []string, clamavDir string) []string {
	var paths []string
	seen := make(map[string]struct{})
	addUnique := func(p string) {
		if _, exists := seen[p]; !exists {
			seen[p] = struct{}{}
			paths = append(paths, p)
		}
	}

	for _, input := range trustedPathsInputs {
		for _, p := range ParseTrustedPaths(input) {
			addUnique(p)
		}
	}

	trimmedClamAV := strings.TrimSpace(clamavDir)
	if trimmedClamAV != "" {
		addUnique(filepath.Clean(trimmedClamAV))
	}
	return paths
}

// ParseTrustedPaths parses a comma-separated string of trusted paths, accounting for spaces and quotes.
func ParseTrustedPaths(input string) []string {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil
	}

	var rawList []string
	// Attempt CSV reader to support quotes and comma delimiters
	r := csv.NewReader(strings.NewReader(trimmed))
	r.TrimLeadingSpace = true
	records, err := r.ReadAll()
	if err == nil && len(records) > 0 {
		for _, row := range records {
			for _, p := range row {
				pClean := strings.TrimSpace(p)
				if pClean != "" {
					rawList = append(rawList, pClean)
				}
			}
		}
	} else {
		// Fallback to simple comma split if CSV parsing fails
		for _, p := range strings.Split(trimmed, ",") {
			pClean := strings.TrimSpace(p)
			if pClean != "" {
				rawList = append(rawList, pClean)
			}
		}
	}

	var cleaned []string
	for _, p := range rawList {
		cleaned = append(cleaned, filepath.Clean(p))
	}
	return cleaned
}

// isTrustedPath checks if a resolved path is within any of the configured trusted paths.
func isTrustedPath(path string, trustedPaths []string) bool {
	if len(trustedPaths) == 0 {
		return false
	}
	cleanPath := filepath.Clean(path)
	for _, trusted := range trustedPaths {
		if trusted == "/" {
			return true
		}
		if cleanPath == trusted {
			return true
		}
		if strings.HasPrefix(cleanPath, trusted+string(filepath.Separator)) {
			return true
		}
	}
	return false
}
