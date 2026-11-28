package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func buildTestTarGz(t *testing.T, entries []struct {
	name     string
	typeflag byte
	body     string
	linkname string
}) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "test.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Mode:     0o644,
			Size:     int64(len(e.body)),
			ModTime:  time.Unix(1700000000, 0),
			Linkname: e.linkname,
		}
		if e.typeflag == tar.TypeDir {
			hdr.Mode = 0o755
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSanitizeVaultNameUTF8AndReserved(t *testing.T) {
	longCJK := strings.Repeat("笔", 50)
	sanitized := SanitizeVaultName(longCJK)
	if !utf8.ValidString(sanitized) {
		t.Fatalf("SanitizeVaultName produced invalid UTF-8: %x", sanitized)
	}
	if len(sanitized) > 128 || len(sanitized) == 0 {
		t.Fatalf("unexpected byte length %d for sanitized CJK vault name", len(sanitized))
	}

	withDot := strings.Repeat("a", 127) + ".vault"
	if s := SanitizeVaultName(withDot); strings.HasSuffix(s, ".") {
		t.Fatalf("trailing dot survived truncation: %q", s)
	}

	if s := SanitizeVaultName("CON"); s == "CON" {
		t.Fatalf("expected reserved name CON to be prefixed, got %q", s)
	}
	if s := SanitizeVaultName(".staging"); s == ".staging" {
		t.Fatalf("expected .staging to be rejected, got %q", s)
	}
}

func TestValidateTarPathSecurity(t *testing.T) {
	badPaths := []string{
		"../../evil.txt",
		"/etc/passwd",
		"C:/Windows/win.ini",
		"./C:/evil.txt",
		"a/../C:/evil.txt",
		`a\b\c.txt`,
		"bad\x00name.md",
	}
	for _, p := range badPaths {
		if _, err := ValidateTarPath(p); err == nil {
			t.Fatalf("expected ValidateTarPath(%q) to fail", p)
		}
	}
}

func TestExtractTarGzSafeValidPermissionsAndSecurity(t *testing.T) {
	ctx := context.Background()

	validArchive := buildTestTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: "日记/2026年/测试笔记.md", typeflag: tar.TypeReg, body: "# 标题\n内容"},
		{name: ".obsidian/app.json", typeflag: tar.TypeReg, body: `{"strictLineBreaks":true}`},
	})

	dest := filepath.Join(t.TempDir(), "out")
	stats, err := ExtractTarGzSafe(ctx, validArchive, dest, 10*1024*1024, 100)
	if err != nil {
		t.Fatalf("ExtractTarGzSafe failed: %v", err)
	}
	if stats.FilesExtracted != 2 {
		t.Fatalf("expected 2 files, got %d", stats.FilesExtracted)
	}
	notePath := filepath.Join(dest, "日记", "2026年", "测试笔记.md")
	content, err := os.ReadFile(notePath)
	if err != nil || string(content) != "# 标题\n内容" {
		t.Fatalf("unexpected extracted content: %q, err=%v", string(content), err)
	}

	// Security regression (HIGH-5): extracted plaintext files & dirs must be private (0600 / 0700) on POSIX
	if runtime.GOOS != "windows" {
		fInfo, err := os.Stat(notePath)
		if err != nil {
			t.Fatal(err)
		}
		if fInfo.Mode().Perm()&0o077 != 0 {
			t.Fatalf("plaintext backup file has overly broad permissions: %04o (want 0600)", fInfo.Mode().Perm())
		}
		dInfo, err := os.Stat(filepath.Join(dest, "日记"))
		if err != nil {
			t.Fatal(err)
		}
		if dInfo.Mode().Perm()&0o077 != 0 {
			t.Fatalf("plaintext backup dir has overly broad permissions: %04o (want 0700)", dInfo.Mode().Perm())
		}
	}

	// Duplicate entry must fail (O_EXCL)
	dupArchive := buildTestTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: "dup.md", typeflag: tar.TypeReg, body: "v1"},
		{name: "dup.md", typeflag: tar.TypeReg, body: "v2"},
	})
	if _, err := ExtractTarGzSafe(ctx, dupArchive, filepath.Join(t.TempDir(), "out-dup"), 1024*1024, 100); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive on duplicate entry, got %v", err)
	}

	// Regular file named "." must be rejected
	dotFileArchive := buildTestTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: ".", typeflag: tar.TypeReg, body: "bomb"},
	})
	if _, err := ExtractTarGzSafe(ctx, dotFileArchive, filepath.Join(t.TempDir(), "out-dot"), 1024*1024, 100); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive for regular file '.', got %v", err)
	}

	// Directory flood bomb exceeding maxEntries must be rejected
	var dirEntries []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}
	for i := 0; i < 1100; i++ {
		dirEntries = append(dirEntries, struct {
			name     string
			typeflag byte
			body     string
			linkname string
		}{name: fmt.Sprintf("d%04d/", i), typeflag: tar.TypeDir})
	}
	dirBombArchive := buildTestTarGz(t, dirEntries)
	if _, err := ExtractTarGzSafe(ctx, dirBombArchive, filepath.Join(t.TempDir(), "out-dirs"), 1024*1024, 10); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive on directory flood, got %v", err)
	}

	// Symlink rejection
	symlinkArchive := buildTestTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: "link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
	})
	if _, err := ExtractTarGzSafe(ctx, symlinkArchive, filepath.Join(t.TempDir(), "out3"), 1024*1024, 100); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive for symlink, got %v", err)
	}

	// Size limit rejection
	bigArchive := buildTestTarGz(t, []struct {
		name     string
		typeflag byte
		body     string
		linkname string
	}{
		{name: "big.txt", typeflag: tar.TypeReg, body: strings.Repeat("A", 4096)},
	})
	if _, err := ExtractTarGzSafe(ctx, bigArchive, filepath.Join(t.TempDir(), "out4"), 1024, 100); !errors.Is(err, ErrInvalidArchive) {
		t.Fatalf("expected ErrInvalidArchive when exceeding maxBytes, got %v", err)
	}
}

func TestPublishSnapshotMonotonicSuffixAndBackwardClock(t *testing.T) {
	backupDir := t.TempDir()
	vaultDir := filepath.Join(backupDir, "MyVault")
	if err := os.MkdirAll(filepath.Join(vaultDir, "custom-keep-folder"), 0o700); err != nil {
		t.Fatal(err)
	}

	makeExtracted := func(marker string) string {
		ext := filepath.Join(vaultDir, ".tmp-"+marker)
		if err := os.MkdirAll(ext, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ext, "note.md"), []byte(marker), 0o600); err != nil {
			t.Fatal(err)
		}
		return ext
	}

	fixedTime := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)
	for i := 1; i <= 5; i++ {
		marker := fmt.Sprintf("backup-%d", i)
		name, pruned, err := PublishSnapshot(backupDir, "MyVault", makeExtracted(marker), 1, fixedTime)
		if err != nil {
			t.Fatalf("PublishSnapshot %d: %v", i, err)
		}
		for _, p := range pruned {
			if p == name {
				t.Fatalf("CRITICAL REGRESSION: newly published snapshot %q was immediately pruned!", name)
			}
		}
		got, err := os.ReadFile(filepath.Join(vaultDir, name, "note.md"))
		if err != nil || string(got) != marker {
			t.Fatalf("newly published snapshot %q missing or wrong content: %q err=%v", name, string(got), err)
		}
	}

	earlierTime := fixedTime.Add(-30 * time.Minute)
	name, pruned, err := PublishSnapshot(backupDir, "MyVault", makeExtracted("after-clock-jump"), 1, earlierTime)
	if err != nil {
		t.Fatalf("PublishSnapshot after backward clock jump: %v", err)
	}
	for _, p := range pruned {
		if p == name {
			t.Fatalf("CRITICAL REGRESSION: snapshot after clock jump %q was immediately pruned!", name)
		}
	}
	got, err := os.ReadFile(filepath.Join(vaultDir, name, "note.md"))
	if err != nil || string(got) != "after-clock-jump" {
		t.Fatalf("snapshot after backward clock jump missing: %q err=%v", string(got), err)
	}

	if _, err := os.Stat(filepath.Join(vaultDir, "custom-keep-folder")); err != nil {
		t.Fatalf("custom folder should not be pruned: %v", err)
	}
}
