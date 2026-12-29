package main

import (
	"bufio"
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ClamdConf          string
	ClamdSocket        string
	ClamdWaitTimeout   time.Duration
	ScanTimeout        time.Duration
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

// ClamdConfValues holds relevant settings parsed from clamd.conf.
type ClamdConfValues struct {
	Path              string
	LocalSocket       string
	DatabaseDirectory string
	MaxFileSize       string
	MaxScanTime       time.Duration
	ReadTimeout       time.Duration
}

const EnvTrustedPaths = "CLAMGUARD_TRUSTED_PATHS"

var defaultClamdConfPaths = []string{
	"/etc/clamav/clamd.conf",
	"/etc/clamd.d/scan.conf",
	"/etc/clamd.conf",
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
	flag.StringVar(&cfg.ClamdConf, "clamd-conf", "", "Path to clamd.conf to inherit defaults from (auto-detected if empty)")
	flag.StringVar(&cfg.ClamdSocket, "clamd-socket", "/var/run/clamav/clamd.ctl", "Path to ClamAV Unix socket")
	flag.DurationVar(&cfg.ClamdWaitTimeout, "clamd-wait-timeout", 120*time.Second, "Maximum time to wait for clamd to answer PING at startup")
	flag.DurationVar(&cfg.ScanTimeout, "scan-timeout", 30*time.Second, "Per-file ClamAV scan timeout (defaults to clamd.conf MaxScanTime if configured)")
	flag.DurationVar(&cfg.WatchdogTimeout, "watchdog-timeout", 10*time.Second, "Global self-watchdog probe timeout before terminating on stall (0 disables)")
	flag.StringVar(&cfg.ClamAVDir, "clamav-dir", "/var/lib/clamav", "Path to ClamAV database/data directory to trust (defaults to /var/lib/clamav)")
	flag.StringVar(&cfg.QuarantineDir, "quarantine-dir", "/var/spool/clamav-quarantine", "Directory to store quarantined threats")
	flag.IntVar(&cfg.WorkerCount, "workers", 16, "Number of worker goroutines (16-32 recommended)")
	flag.BoolVar(&cfg.Debug, "debug", false, "Enable verbose debug logging")
	flag.BoolVar(&cfg.StubClamd, "stub-clamav", false, "Stub ClamAV scanning and always assume success")
	flag.StringVar(&cfg.WatchPath, "watch-path", "/", "Interception path limit (defaults to root '/')")
	flag.IntVar(&cfg.CacheSize, "cache-size", 200000, "Maximum number of entries in the LRU cache")
	flag.StringVar(&cfg.MaxFileSize, "max-file-size", "100M", "Maximum file size to scan (e.g. 100M, 500K, 1G; 0 disables limit)")
	flag.Var(&trustedFlags, "trusted-paths", "Trusted paths to bypass scanning; may be comma-separated and/or repeated, and also read from "+EnvTrustedPaths)
	flag.Parse()

	explicitFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	if clamdVals, ok := LoadClamdConf(cfg.ClamdConf); ok {
		cfg.ClamdConf = clamdVals.Path
		applyClamdConfDefaults(cfg, explicitFlags, clamdVals)
		fmt.Printf("Loaded ClamAV defaults from %s (scan-timeout: %s, max-file-size: %s, clamd-socket: %s, clamav-dir: %s).\n",
			clamdVals.Path, cfg.ScanTimeout, cfg.MaxFileSize, cfg.ClamdSocket, cfg.ClamAVDir)
	}

	maxBytes, err := ParseFileSize(cfg.MaxFileSize)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Invalid -max-file-size %q: %v\n", cfg.MaxFileSize, err)
		os.Exit(1)
	}
	cfg.MaxFileSizeBytes = maxBytes

	var trustedInputs []string
	if envTrusted := strings.TrimSpace(os.Getenv(EnvTrustedPaths)); envTrusted != "" {
		trustedInputs = append(trustedInputs, envTrusted)
	}
	trustedInputs = append(trustedInputs, trustedFlags...)
	cfg.TrustedPaths = strings.Join(trustedInputs, ",")
	cfg.ParsedTrustedPaths = BuildTrustedPathsFromList(trustedInputs, cfg.ClamAVDir)
	return cfg
}

// LoadClamdConf loads settings from explicitPath if provided, or probes standard distro locations.
func LoadClamdConf(explicitPath string) (ClamdConfValues, bool) {
	candidates := defaultClamdConfPaths
	if strings.TrimSpace(explicitPath) != "" {
		candidates = []string{strings.TrimSpace(explicitPath)}
	}
	for _, p := range candidates {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		vals := ParseClamdConf(f)
		_ = f.Close()
		vals.Path = p
		return vals, true
	}
	return ClamdConfValues{}, false
}

// ParseClamdConf extracts relevant ClamAV daemon settings from a clamd.conf reader.
func ParseClamdConf(r io.Reader) ClamdConfValues {
	var vals ClamdConfValues
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.ToLower(fields[0])
		val := strings.Trim(strings.Join(fields[1:], " "), `"'`)
		switch key {
		case "localsocket":
			vals.LocalSocket = val
		case "databasedirectory":
			vals.DatabaseDirectory = val
		case "maxfilesize":
			vals.MaxFileSize = val
		case "maxscantime":
			if ms, err := strconv.ParseInt(val, 10, 64); err == nil && ms > 0 {
				vals.MaxScanTime = time.Duration(ms) * time.Millisecond
			}
		case "readtimeout":
			if sec, err := strconv.ParseInt(val, 10, 64); err == nil && sec > 0 {
				vals.ReadTimeout = time.Duration(sec) * time.Second
			}
		}
	}
	return vals
}

// applyClamdConfDefaults applies clamd.conf settings to cfg for flags not explicitly set on the CLI.
func applyClamdConfDefaults(cfg *Config, explicitFlags map[string]bool, vals ClamdConfValues) {
	if !explicitFlags["clamd-socket"] && vals.LocalSocket != "" {
		cfg.ClamdSocket = vals.LocalSocket
	}
	if !explicitFlags["clamav-dir"] && vals.DatabaseDirectory != "" {
		cfg.ClamAVDir = vals.DatabaseDirectory
	}
	if !explicitFlags["max-file-size"] && vals.MaxFileSize != "" {
		if _, err := ParseFileSize(vals.MaxFileSize); err == nil {
			cfg.MaxFileSize = vals.MaxFileSize
		}
	}
	if !explicitFlags["scan-timeout"] {
		if vals.MaxScanTime > 0 {
			cfg.ScanTimeout = vals.MaxScanTime
		} else if vals.ReadTimeout > 0 {
			cfg.ScanTimeout = vals.ReadTimeout
		}
	}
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
