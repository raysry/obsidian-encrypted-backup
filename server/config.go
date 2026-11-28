package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	MinPasswordLength = 8
	// MaxConfigurableMB caps archive/extracted byte limits safely below math.MaxInt64.
	MaxConfigurableMB = 1024 * 1024 // 1 TiB
)

// ServerVersion can be overridden at build time via -ldflags "-X main.ServerVersion=...".
var ServerVersion = "1.0.1"

// Config holds all runtime settings for the backup server.
type Config struct {
	Addr              string
	Password          string
	BackupDir         string
	MaxSnapshots      int
	SessionTTL        time.Duration
	MaxArchiveMB      int64
	MaxExtractedMB    int64
	MaxFiles          int
	MaxActiveSessions int
	MaxStagingMB      int64
	TLSCert           string
	TLSKey            string
}

func (c *Config) MaxArchiveBytes() int64 {
	return c.MaxArchiveMB * 1024 * 1024
}

func (c *Config) MaxExtractedBytes() int64 {
	return c.MaxExtractedMB * 1024 * 1024
}

func (c *Config) MaxStagingBytes() int64 {
	return c.MaxStagingMB * 1024 * 1024
}

func parseEnvInt(key string, def int) (int, error) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def, nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return n, nil
}

func parseEnvInt64(key string, def int64) (int64, error) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return n, nil
}

func parseEnvDuration(key string, def time.Duration) (time.Duration, error) {
	v, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(v) == "" {
		return def, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("invalid %s=%q: %w", key, v, err)
	}
	return d, nil
}

func envOrDefault(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// LoadConfig parses CLI flags with strict environment variable validation and clear precedence.
func LoadConfig(args []string) (*Config, error) {
	fs := flag.NewFlagSet("obsidian-backup-server", flag.ContinueOnError)

	cfg := &Config{}
	var passwordFile string

	fs.StringVar(&cfg.Addr, "addr", envOrDefault("OEB_ADDR", ":8765"), "Listen address (env: OEB_ADDR)")
	fs.StringVar(&cfg.Password, "password", os.Getenv("OEB_PASSWORD"), "Shared encryption password (prefer -password-file or OEB_PASSWORD_FILE)")
	fs.StringVar(&passwordFile, "password-file", strings.TrimSpace(os.Getenv("OEB_PASSWORD_FILE")), "Path to file containing shared password (env: OEB_PASSWORD_FILE)")
	fs.StringVar(&cfg.BackupDir, "backup-dir", envOrDefault("OEB_BACKUP_DIR", "./backups"), "Directory to store plaintext snapshots (env: OEB_BACKUP_DIR)")
	fs.IntVar(&cfg.MaxSnapshots, "max-snapshots", 10, "Max snapshots to retain per vault, 0 for unlimited (env: OEB_MAX_SNAPSHOTS)")
	fs.DurationVar(&cfg.SessionTTL, "session-ttl", 24*time.Hour, "Expiration TTL for incomplete upload sessions (env: OEB_SESSION_TTL)")
	fs.Int64Var(&cfg.MaxArchiveMB, "max-archive-mb", 2048, "Max compressed archive size in MiB (env: OEB_MAX_ARCHIVE_MB)")
	fs.Int64Var(&cfg.MaxExtractedMB, "max-extracted-mb", 5120, "Max extracted plaintext size in MiB (env: OEB_MAX_EXTRACTED_MB)")
	fs.IntVar(&cfg.MaxFiles, "max-files", 100000, "Max number of files allowed in a single snapshot (env: OEB_MAX_FILES)")
	fs.IntVar(&cfg.MaxActiveSessions, "max-active-sessions", 16, "Max concurrent active upload sessions (env: OEB_MAX_ACTIVE_SESSIONS)")
	fs.Int64Var(&cfg.MaxStagingMB, "max-staging-mb", 4096, "Max aggregate staging disk quota in MiB (env: OEB_MAX_STAGING_MB)")
	fs.StringVar(&cfg.TLSCert, "tls-cert", strings.TrimSpace(os.Getenv("OEB_TLS_CERT")), "Optional TLS certificate file path (env: OEB_TLS_CERT)")
	fs.StringVar(&cfg.TLSKey, "tls-key", strings.TrimSpace(os.Getenv("OEB_TLS_KEY")), "Optional TLS private key file path (env: OEB_TLS_KEY)")

	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	explicit := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		explicit[f.Name] = true
	})

	if !explicit["max-snapshots"] {
		v, err := parseEnvInt("OEB_MAX_SNAPSHOTS", cfg.MaxSnapshots)
		if err != nil {
			return nil, err
		}
		cfg.MaxSnapshots = v
	}
	if !explicit["session-ttl"] {
		v, err := parseEnvDuration("OEB_SESSION_TTL", cfg.SessionTTL)
		if err != nil {
			return nil, err
		}
		cfg.SessionTTL = v
	}
	if !explicit["max-archive-mb"] {
		v, err := parseEnvInt64("OEB_MAX_ARCHIVE_MB", cfg.MaxArchiveMB)
		if err != nil {
			return nil, err
		}
		cfg.MaxArchiveMB = v
	}
	if !explicit["max-extracted-mb"] {
		v, err := parseEnvInt64("OEB_MAX_EXTRACTED_MB", cfg.MaxExtractedMB)
		if err != nil {
			return nil, err
		}
		cfg.MaxExtractedMB = v
	}
	if !explicit["max-files"] {
		v, err := parseEnvInt("OEB_MAX_FILES", cfg.MaxFiles)
		if err != nil {
			return nil, err
		}
		cfg.MaxFiles = v
	}
	if !explicit["max-active-sessions"] {
		v, err := parseEnvInt("OEB_MAX_ACTIVE_SESSIONS", cfg.MaxActiveSessions)
		if err != nil {
			return nil, err
		}
		cfg.MaxActiveSessions = v
	}
	if !explicit["max-staging-mb"] {
		v, err := parseEnvInt64("OEB_MAX_STAGING_MB", cfg.MaxStagingMB)
		if err != nil {
			return nil, err
		}
		cfg.MaxStagingMB = v
	}

	if explicit["password"] && explicit["password-file"] {
		return nil, errors.New("cannot specify both -password and -password-file")
	}
	if explicit["password"] {
		log.Printf("[security] warning: passing -password on the CLI exposes it in process listings; prefer -password-file or OEB_PASSWORD_FILE")
	}
	if passwordFile != "" && !explicit["password"] {
		info, err := os.Lstat(passwordFile)
		if err != nil {
			return nil, fmt.Errorf("stat password file: %w", err)
		}
		if !info.Mode().IsRegular() {
			return nil, errors.New("password-file must be a regular file")
		}
		if info.Mode().Perm()&0o077 != 0 {
			log.Printf("[security] warning: password file %q has overly broad permissions (%04o); recommend chmod 600", passwordFile, info.Mode().Perm())
		}
		raw, err := os.ReadFile(passwordFile)
		if err != nil {
			return nil, fmt.Errorf("read password file: %w", err)
		}
		cfg.Password = strings.TrimRight(string(raw), "\r\n")
		clear(raw)
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (c *Config) Validate() error {
	if strings.TrimSpace(c.Addr) == "" {
		return errors.New("addr must not be empty")
	}
	if c.Password == "" {
		return errors.New("password is required (use -password-file, OEB_PASSWORD_FILE, OEB_PASSWORD, or -password)")
	}
	if len(c.Password) < MinPasswordLength {
		return fmt.Errorf("password must be at least %d characters long", MinPasswordLength)
	}
	if len(c.Password) < 12 {
		log.Printf("[security] warning: password length is %d; strongly recommend >= 16 random characters", len(c.Password))
	}
	if strings.TrimSpace(c.BackupDir) == "" {
		return errors.New("backup-dir is required")
	}
	if c.MaxSnapshots < 0 {
		return errors.New("max-snapshots must be >= 0")
	}
	if c.SessionTTL <= 0 {
		return errors.New("session-ttl must be > 0")
	}
	if c.MaxArchiveMB <= 0 || c.MaxArchiveMB > MaxConfigurableMB {
		return fmt.Errorf("max-archive-mb must be between 1 and %d", MaxConfigurableMB)
	}
	if c.MaxExtractedMB <= 0 || c.MaxExtractedMB > MaxConfigurableMB {
		return fmt.Errorf("max-extracted-mb must be between 1 and %d", MaxConfigurableMB)
	}
	if c.MaxFiles <= 0 || c.MaxFiles > math.MaxInt/4 {
		return errors.New("max-files must be > 0")
	}
	if c.MaxActiveSessions <= 0 {
		c.MaxActiveSessions = 16
	}
	if c.MaxStagingMB <= 0 {
		c.MaxStagingMB = max(c.MaxArchiveMB*2, 4096)
	}
	if c.MaxStagingMB > MaxConfigurableMB*4 {
		return fmt.Errorf("max-staging-mb exceeds limit")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("both tls-cert and tls-key must be set together")
	}
	return nil
}
