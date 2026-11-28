package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	snapshotNameRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}_\d{6})(?:_(\d{2,}))?$`)
	unsafeVaultRe  = regexp.MustCompile(`[<>:"/\\|?*\x00-\x1f\x7f]`)
	winReservedRe  = regexp.MustCompile(`(?i)^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$`)

	ErrInvalidArchive = errors.New("invalid or unsafe archive")
)

const (
	MaxTarPathDepth    = 128
	MaxDecompressExtra = 64 * 1024 * 1024 // Extra allowance for tar headers/PAX/padding
	MaxTarHeaderBytes  = 1 * 1024 * 1024  // Cap per-entry PAX/GNU metadata read to prevent OOM
)

// ExtractStats summarizes the result of extracting a tar.gz archive.
type ExtractStats struct {
	FilesExtracted int
	BytesExtracted int64
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := 0
	for i := range s {
		if i > maxBytes {
			break
		}
		cut = i
	}
	if cut == 0 {
		_, size := utf8.DecodeRuneInString(s)
		if size <= maxBytes {
			return s[:size]
		}
		return ""
	}
	return s[:cut]
}

// SanitizeVaultName produces a safe single directory component from a vault name.
func SanitizeVaultName(name string) string {
	s := strings.TrimSpace(name)
	s = unsafeVaultRe.ReplaceAllString(s, "_")
	s = strings.Trim(s, ". ")
	s = truncateUTF8Bytes(s, 128)
	s = strings.Trim(s, ". ")
	if s == "" || s == "." || s == ".." ||
		strings.EqualFold(s, ".staging") ||
		strings.HasPrefix(s, ".") ||
		winReservedRe.MatchString(s) {
		if winReservedRe.MatchString(s) {
			return "vault-" + s
		}
		return "default-vault"
	}
	return s
}

func hasDrivePrefix(p string) bool {
	return len(p) >= 2 && p[1] == ':' && ((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z'))
}

// ValidateTarPath ensures a tar entry path is strictly relative and safe against path traversal.
func ValidateTarPath(raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: empty path", ErrInvalidArchive)
	}
	if strings.ContainsRune(raw, '\x00') {
		return "", fmt.Errorf("%w: path contains NUL byte", ErrInvalidArchive)
	}
	if strings.ContainsRune(raw, '\\') {
		return "", fmt.Errorf("%w: path contains backslash: %q", ErrInvalidArchive, raw)
	}
	if strings.HasPrefix(raw, "/") {
		return "", fmt.Errorf("%w: absolute path not allowed: %q", ErrInvalidArchive, raw)
	}
	if hasDrivePrefix(raw) {
		return "", fmt.Errorf("%w: drive-prefixed path not allowed: %q", ErrInvalidArchive, raw)
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal segment detected: %q", ErrInvalidArchive, raw)
		}
	}

	cleaned := path.Clean(raw)
	if cleaned == "." || cleaned == "" {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") || hasDrivePrefix(cleaned) {
		return "", fmt.Errorf("%w: unsafe cleaned path: %q", ErrInvalidArchive, raw)
	}
	segments := strings.Split(cleaned, "/")
	if len(segments) > MaxTarPathDepth {
		return "", fmt.Errorf("%w: path exceeds max depth (%d)", ErrInvalidArchive, MaxTarPathDepth)
	}
	for _, seg := range segments {
		if seg == ".." {
			return "", fmt.Errorf("%w: path traversal segment detected: %q", ErrInvalidArchive, raw)
		}
	}
	if !filepath.IsLocal(filepath.FromSlash(cleaned)) {
		return "", fmt.Errorf("%w: non-local path rejected: %q", ErrInvalidArchive, raw)
	}
	return cleaned, nil
}

// budgetReader enforces an optional per-phase byte limit on top of an underlying reader
// (used to cap tar.Next() PAX/GNU header allocations to MaxTarHeaderBytes).
type budgetReader struct {
	r         io.Reader
	budget    int64
	enforcing bool
	exceeded  bool
}

func (b *budgetReader) SetBudget(limit int64) {
	b.budget = limit
	b.enforcing = true
	b.exceeded = false
}

func (b *budgetReader) ClearBudget() {
	b.enforcing = false
	b.exceeded = false
}

func (b *budgetReader) Read(p []byte) (int, error) {
	if b.enforcing {
		if b.budget <= 0 {
			b.exceeded = true
			return 0, fmt.Errorf("%w: tar header metadata exceeds limit", ErrInvalidArchive)
		}
		if int64(len(p)) > b.budget {
			p = p[:b.budget]
		}
	}
	n, err := b.r.Read(p)
	if b.enforcing {
		b.budget -= int64(n)
	}
	return n, err
}

func mkdirAllInRoot(root *os.Root, relSlashPath string, perm os.FileMode) error {
	if relSlashPath == "" || relSlashPath == "." {
		return nil
	}
	parts := strings.Split(relSlashPath, "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		err := root.Mkdir(cur, perm)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}

// ExtractTarGzSafe extracts a .tar.gz archive into a freshly created exclusive destDir
// using Go 1.24's kernel-confined os.OpenRoot, private 0o700/0o600 permissions, and strict limits.
func ExtractTarGzSafe(ctx context.Context, archivePath, destDir string, maxBytes int64, maxFiles int) (*ExtractStats, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, fmt.Errorf("open archive: %w", err)
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid gzip stream: %v", ErrInvalidArchive, err)
	}
	defer gzr.Close()
	gzr.Multistream(false)

	// Exclusive mkdir ensures destDir cannot be a pre-existing directory or symlink.
	if err := os.Mkdir(destDir, 0o700); err != nil {
		return nil, fmt.Errorf("create extract dir exclusively: %w", err)
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return nil, fmt.Errorf("open confined extract root: %w", err)
	}
	defer root.Close()

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, fmt.Errorf("resolve extract dir: %w", err)
	}

	maxEntries := maxFiles * 2
	if maxEntries < maxFiles+1000 {
		maxEntries = maxFiles + 1000
	}
	overhead := int64(maxEntries)*4096 + MaxDecompressExtra
	maxStreamBytes := maxBytes + overhead
	if maxStreamBytes < maxBytes {
		maxStreamBytes = math.MaxInt64 - 1
	}
	streamLimiter := &io.LimitedReader{R: gzr, N: maxStreamBytes + 1}
	headerCapped := &budgetReader{r: streamLimiter}

	tr := tar.NewReader(headerCapped)
	stats := &ExtractStats{}
	totalEntries := 0
	var dirMtimes []struct {
		path  string
		mtime time.Time
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("extraction cancelled: %w", err)
		}

		// Bound single-entry metadata reads (PAX/GNU headers) to 1 MiB.
		headerCapped.SetBudget(MaxTarHeaderBytes)
		hdr, err := tr.Next()
		headerExceeded := headerCapped.exceeded
		headerCapped.ClearBudget()

		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if headerExceeded || errors.Is(err, ErrInvalidArchive) {
				return nil, fmt.Errorf("%w: tar header exceeds limit", ErrInvalidArchive)
			}
			if streamLimiter.N <= 0 {
				return nil, fmt.Errorf("%w: decompressed stream exceeds size limit", ErrInvalidArchive)
			}
			return nil, fmt.Errorf("%w: read tar entry: %v", ErrInvalidArchive, err)
		}
		if streamLimiter.N <= 0 {
			return nil, fmt.Errorf("%w: decompressed stream exceeds size limit", ErrInvalidArchive)
		}

		totalEntries++
		if totalEntries > maxEntries {
			return nil, fmt.Errorf("%w: archive exceeds max entry count (%d)", ErrInvalidArchive, maxEntries)
		}

		if hdr.Typeflag == tar.TypeXHeader || hdr.Typeflag == tar.TypeXGlobalHeader {
			continue
		}

		cleanRel, err := ValidateTarPath(hdr.Name)
		if err != nil {
			return nil, err
		}
		if cleanRel == "" {
			if hdr.Typeflag != tar.TypeDir || hdr.Size != 0 {
				return nil, fmt.Errorf("%w: non-directory or non-empty root entry %q disallowed", ErrInvalidArchive, hdr.Name)
			}
			continue
		}

		osRel := filepath.FromSlash(cleanRel)
		targetAbs := filepath.Join(absDest, osRel)

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := mkdirAllInRoot(root, cleanRel, 0o700); err != nil {
				return nil, fmt.Errorf("create directory %q: %w", cleanRel, err)
			}
			if !hdr.ModTime.IsZero() && len(dirMtimes) < maxFiles {
				dirMtimes = append(dirMtimes, struct {
					path  string
					mtime time.Time
				}{path: targetAbs, mtime: hdr.ModTime})
			}

		case tar.TypeReg, tar.TypeRegA:
			stats.FilesExtracted++
			if stats.FilesExtracted > maxFiles {
				return nil, fmt.Errorf("%w: archive exceeds max file count (%d)", ErrInvalidArchive, maxFiles)
			}
			if hdr.Size < 0 {
				return nil, fmt.Errorf("%w: negative file size for %q", ErrInvalidArchive, cleanRel)
			}
			if hdr.Size > maxBytes-stats.BytesExtracted {
				return nil, fmt.Errorf("%w: archive exceeds max extracted size (%d bytes)", ErrInvalidArchive, maxBytes)
			}

			parentSlash := path.Dir(cleanRel)
			if parentSlash != "." {
				if err := mkdirAllInRoot(root, parentSlash, 0o700); err != nil {
					return nil, fmt.Errorf("create parent dir for %q: %w", cleanRel, err)
				}
			}

			// Kernel-confined open via os.Root + O_EXCL + private 0o600 file permissions.
			outFile, err := root.OpenFile(osRel, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
			if err != nil {
				if errors.Is(err, os.ErrExist) {
					return nil, fmt.Errorf("%w: duplicate or case-colliding file path %q", ErrInvalidArchive, cleanRel)
				}
				return nil, fmt.Errorf("create file %q: %w", cleanRel, err)
			}

			remaining := maxBytes - stats.BytesExtracted
			copyLimit := remaining
			if copyLimit < math.MaxInt64 {
				copyLimit++
			}
			limited := io.LimitReader(tr, copyLimit)
			written, copyErr := io.Copy(outFile, limited)
			closeErr := outFile.Close()
			if copyErr != nil {
				return nil, fmt.Errorf("write file %q: %w", cleanRel, copyErr)
			}
			if closeErr != nil {
				return nil, fmt.Errorf("close file %q: %w", cleanRel, closeErr)
			}
			if written > remaining {
				return nil, fmt.Errorf("%w: archive exceeds max extracted size (%d bytes)", ErrInvalidArchive, maxBytes)
			}
			stats.BytesExtracted += written

			if !hdr.ModTime.IsZero() {
				_ = os.Chtimes(targetAbs, hdr.ModTime, hdr.ModTime)
			}

		default:
			return nil, fmt.Errorf("%w: unsupported tar entry type %q for %q", ErrInvalidArchive, hdr.Typeflag, cleanRel)
		}
	}

	for i := len(dirMtimes) - 1; i >= 0; i-- {
		_ = os.Chtimes(dirMtimes[i].path, dirMtimes[i].mtime, dirMtimes[i].mtime)
	}

	return stats, nil
}

func compareSnapshotNames(a, b string) int {
	ma := snapshotNameRe.FindStringSubmatch(a)
	mb := snapshotNameRe.FindStringSubmatch(b)
	if len(ma) < 2 || len(mb) < 2 {
		return strings.Compare(a, b)
	}
	if ma[1] != mb[1] {
		return strings.Compare(ma[1], mb[1])
	}
	sa := 0
	if ma[2] != "" {
		sa, _ = strconv.Atoi(ma[2])
	}
	sb := 0
	if mb[2] != "" {
		sb, _ = strconv.Atoi(mb[2])
	}
	if sa < sb {
		return -1
	}
	if sa > sb {
		return 1
	}
	return 0
}

func allocateNextSnapshotName(vaultDir string, now time.Time) (string, error) {
	base := now.UTC().Format("2006-01-02_150405")

	entries, err := os.ReadDir(vaultDir)
	if err != nil {
		return "", fmt.Errorf("read vault dir: %w", err)
	}

	var maxExisting string
	for _, e := range entries {
		if !snapshotNameRe.MatchString(e.Name()) {
			continue
		}
		if maxExisting == "" || compareSnapshotNames(e.Name(), maxExisting) > 0 {
			maxExisting = e.Name()
		}
	}

	if maxExisting == "" || compareSnapshotNames(base, maxExisting) > 0 {
		p := filepath.Join(vaultDir, base)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			return base, nil
		} else if err != nil {
			return "", fmt.Errorf("lstat candidate %q: %w", base, err)
		}
	}

	m := snapshotNameRe.FindStringSubmatch(maxExisting)
	prefix := base
	nextSuffix := 1
	if len(m) >= 2 {
		prefix = m[1]
		if m[2] != "" {
			n, _ := strconv.Atoi(m[2])
			nextSuffix = n + 1
		}
	}

	for i := nextSuffix; i < nextSuffix+10000; i++ {
		candidate := fmt.Sprintf("%s_%02d", prefix, i)
		p := filepath.Join(vaultDir, candidate)
		_, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		}
		if err != nil {
			return "", fmt.Errorf("lstat candidate %q: %w", candidate, err)
		}
	}
	return "", errors.New("failed to allocate unique snapshot directory name")
}

// ensureNonSymlinkDir ensures dir exists with 0o700 permissions and is not a symlink.
func ensureNonSymlinkDir(dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("path %q must be a real directory (symlinks disallowed)", dir)
	}
	return nil
}

// PublishSnapshot moves extractedDir atomically into <backupDir>/<safeVault>/<utc_timestamp>
// and prunes older snapshots if maxSnapshots > 0. Caller MUST hold the per-vault lock.
func PublishSnapshot(backupDir, vaultName, extractedDir string, maxSnapshots int, now time.Time) (snapshotName string, pruned []string, err error) {
	safeVault := SanitizeVaultName(vaultName)
	vaultDir := filepath.Join(backupDir, safeVault)
	if err := ensureNonSymlinkDir(vaultDir); err != nil {
		return "", nil, fmt.Errorf("verify vault dir: %w", err)
	}

	snapshotName, err = allocateNextSnapshotName(vaultDir, now)
	if err != nil {
		return "", nil, err
	}
	finalPath := filepath.Join(vaultDir, snapshotName)

	if err := os.Rename(extractedDir, finalPath); err != nil {
		return "", nil, fmt.Errorf("publish snapshot atomically: %w", err)
	}

	if maxSnapshots > 0 {
		pruned, err = PruneSnapshots(vaultDir, maxSnapshots, snapshotName)
		if err != nil {
			return snapshotName, pruned, fmt.Errorf("snapshot published as %s, but pruning failed: %w", snapshotName, err)
		}
	}

	return snapshotName, pruned, nil
}

// PruneSnapshots keeps the newest maxSnapshots timestamped snapshot directories in vaultDir,
// never deleting keepName, and atomically renaming victims to .deleting-* before removal.
func PruneSnapshots(vaultDir string, maxSnapshots int, keepName string) ([]string, error) {
	if maxSnapshots <= 0 {
		return nil, nil
	}

	entries, err := os.ReadDir(vaultDir)
	if err != nil {
		return nil, err
	}

	var snapshots []string
	for _, e := range entries {
		if e.IsDir() && e.Type()&os.ModeSymlink == 0 && snapshotNameRe.MatchString(e.Name()) {
			snapshots = append(snapshots, e.Name())
		}
	}

	if len(snapshots) <= maxSnapshots {
		return nil, nil
	}

	sort.Slice(snapshots, func(i, j int) bool {
		return compareSnapshotNames(snapshots[i], snapshots[j]) < 0
	})

	excess := len(snapshots) - maxSnapshots
	var pruned []string
	for _, name := range snapshots {
		if len(pruned) >= excess {
			break
		}
		if name == keepName {
			continue
		}
		target := filepath.Join(vaultDir, name)
		deletingPath := filepath.Join(vaultDir, ".deleting-"+name)
		if err := os.Rename(target, deletingPath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return pruned, fmt.Errorf("stage old snapshot %s for deletion: %w", name, err)
		}
		if err := os.RemoveAll(deletingPath); err != nil {
			return pruned, fmt.Errorf("remove old snapshot %s: %w", name, err)
		}
		pruned = append(pruned, name)
	}
	return pruned, nil
}

// CleanupOrphanVaultTempDirs sweeps leftover .tmp-* and .deleting-* directories inside vault folders on startup.
func CleanupOrphanVaultTempDirs(backupDir string) {
	vaults, err := os.ReadDir(backupDir)
	if err != nil {
		return
	}
	for _, v := range vaults {
		if !v.IsDir() || v.Type()&os.ModeSymlink != 0 || v.Name() == ".staging" {
			continue
		}
		vDir := filepath.Join(backupDir, v.Name())
		entries, err := os.ReadDir(vDir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.Type()&os.ModeSymlink != 0 {
				continue
			}
			if strings.HasPrefix(e.Name(), ".deleting-") || strings.HasPrefix(e.Name(), ".tmp-") {
				_ = os.RemoveAll(filepath.Join(vDir, e.Name()))
			}
		}
	}
}
