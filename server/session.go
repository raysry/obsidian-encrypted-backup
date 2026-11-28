package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	MinChunkSize        = 4 * 1024         // 4 KiB
	MaxChunkSize        = 16 * 1024 * 1024 // 16 MiB
	MaxTotalChunks      = 1_000_000        // Hard cap on chunks per session
	CompletedReceiptTTL = 15 * time.Minute // Idempotent /complete retry cache TTL
)

var (
	sessionIDRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,64}$`)
	sha256HexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

	ErrSessionNotFound   = errors.New("session not found")
	ErrSessionConflict   = errors.New("session already exists with different parameters")
	ErrSessionCompleting = errors.New("session is currently finalizing")
	ErrInvalidSession    = errors.New("invalid session parameters")
	ErrStorageQuota      = errors.New("server staging quota or active session limit exceeded")
	ErrChunkOutOfRange   = errors.New("chunk index out of range")
	ErrChunkSizeInvalid  = errors.New("decrypted chunk size does not match expected length")
	ErrIncompleteChunks  = errors.New("not all chunks have been uploaded")
	ErrChecksumMismatch  = errors.New("assembled archive sha256 mismatch")
)

type sessionLifecycle int

const (
	sessionUploading sessionLifecycle = iota
	sessionCompleting
	sessionClosed
)

// InitPayload is the decrypted client payload sent to initialize an upload session.
type InitPayload struct {
	VaultName     string `json:"vault_name"`
	TotalSize     int64  `json:"total_size"`
	ChunkSize     int    `json:"chunk_size"`
	TotalChunks   int    `json:"total_chunks"`
	ArchiveSHA256 string `json:"archive_sha256"`
	FileCount     int    `json:"file_count"`
	CreatedAt     string `json:"created_at"`
}

// SessionMeta is immutable session metadata persisted once in .staging/<dir>/meta.json.
type SessionMeta struct {
	SessionID     string    `json:"session_id"`
	SaltB64       string    `json:"salt_b64"`
	VaultName     string    `json:"vault_name"`
	TotalSize     int64     `json:"total_size"`
	ChunkSize     int       `json:"chunk_size"`
	TotalChunks   int       `json:"total_chunks"`
	ArchiveSHA256 string    `json:"archive_sha256"`
	FileCount     int       `json:"file_count"`
	ClientCreated string    `json:"client_created"`
	CreatedAt     time.Time `json:"created_at"`
}

// SessionStatusPayload is returned (encrypted) on GET /api/v1/sessions/{id}/status.
type SessionStatusPayload struct {
	SessionID      string `json:"session_id"`
	Status         string `json:"status"`
	VaultName      string `json:"vault_name"`
	TotalSize      int64  `json:"total_size"`
	ChunkSize      int    `json:"chunk_size"`
	TotalChunks    int    `json:"total_chunks"`
	ReceivedChunks []int  `json:"received_chunks"`
}

// CompletePayload is returned (encrypted) on POST /api/v1/sessions/{id}/complete.
type CompletePayload struct {
	SnapshotName    string   `json:"snapshot_name"`
	VaultDir        string   `json:"vault_dir"`
	FilesExtracted  int      `json:"files_extracted"`
	BytesExtracted  int64    `json:"bytes_extracted"`
	PrunedSnapshots []string `json:"pruned_snapshots"`
}

type completedReceipt struct {
	payload   CompletePayload
	encKey    []byte
	expiresAt time.Time
}

type activeSession struct {
	mu            sync.Mutex
	state         sessionLifecycle
	meta          SessionMeta
	updatedAt     time.Time
	bitset        []byte
	receivedCount int
	encKey        []byte
	dir           string
	partPath      string
	bitsetPath    string
}

// SessionManager manages upload staging directories, resume state, and completion.
// Lock invariant: sm.mu, sess.mu, and vaultLocks[v] are NEVER nested — at most ONE mutex is held at any instant.
type SessionManager struct {
	mu         sync.RWMutex
	cfg        *Config
	crypto     *CryptoEngine
	stagingDir string
	sessions   map[string]*activeSession
	completed  map[string]completedReceipt
	vaultLocks map[string]*sync.Mutex
	nowFunc    func() time.Time
}

func NewSessionManager(cfg *Config, ce *CryptoEngine) (*SessionManager, error) {
	if err := os.MkdirAll(cfg.BackupDir, 0o755); err != nil {
		return nil, fmt.Errorf("create backup dir: %w", err)
	}
	stagingDir := filepath.Join(cfg.BackupDir, ".staging")
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return nil, fmt.Errorf("create staging dir: %w", err)
	}

	CleanupOrphanVaultTempDirs(cfg.BackupDir)

	sm := &SessionManager{
		cfg:        cfg,
		crypto:     ce,
		stagingDir: stagingDir,
		sessions:   make(map[string]*activeSession),
		completed:  make(map[string]completedReceipt),
		vaultLocks: make(map[string]*sync.Mutex),
		nowFunc:    time.Now,
	}

	if err := sm.loadExistingSessions(); err != nil {
		return nil, err
	}
	return sm, nil
}

func (sm *SessionManager) getVaultLock(safeVault string) *sync.Mutex {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	mu, ok := sm.vaultLocks[safeVault]
	if !ok {
		mu = &sync.Mutex{}
		sm.vaultLocks[safeVault] = mu
	}
	return mu
}

func (sm *SessionManager) validateSessionParams(sessionID string, salt []byte, totalSize int64, chunkSize, totalChunks int, archiveSHA string) (string, error) {
	if !sessionIDRe.MatchString(sessionID) {
		return "", fmt.Errorf("%w: invalid session_id", ErrInvalidSession)
	}
	if len(salt) != 32 {
		return "", fmt.Errorf("%w: salt must be 32 bytes", ErrInvalidSession)
	}
	if totalSize <= 0 || totalSize > sm.cfg.MaxArchiveBytes() {
		return "", fmt.Errorf("%w: total_size %d out of bounds (max %d)", ErrInvalidSession, totalSize, sm.cfg.MaxArchiveBytes())
	}
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return "", fmt.Errorf("%w: chunk_size %d out of bounds", ErrInvalidSession, chunkSize)
	}
	// Overflow-free ceiling division for totalSize >= 1.
	expectedChunks64 := (totalSize-1)/int64(chunkSize) + 1
	if expectedChunks64 <= 0 || expectedChunks64 > MaxTotalChunks || expectedChunks64 > int64(math.MaxInt) {
		return "", fmt.Errorf("%w: total_chunks %d exceeds limit", ErrInvalidSession, expectedChunks64)
	}
	if totalChunks != int(expectedChunks64) {
		return "", fmt.Errorf("%w: total_chunks mismatch (got %d, expected %d)", ErrInvalidSession, totalChunks, expectedChunks64)
	}
	hashLower := strings.ToLower(strings.TrimSpace(archiveSHA))
	if !sha256HexRe.MatchString(hashLower) {
		return "", fmt.Errorf("%w: invalid archive_sha256", ErrInvalidSession)
	}
	return hashLower, nil
}

func bitsetLen(totalChunks int) int {
	return (totalChunks + 7) / 8
}

func hasBit(bs []byte, idx int) bool {
	return (bs[idx/8] & (1 << uint(idx%8))) != 0
}

func setBit(bs []byte, idx int) {
	bs[idx/8] |= 1 << uint(idx%8)
}

func clearBit(bs []byte, idx int) {
	bs[idx/8] &^= 1 << uint(idx%8)
}

func expectedChunkLen(totalSize int64, chunkSize, totalChunks, chunkIndex int) int64 {
	if chunkIndex < totalChunks-1 {
		return int64(chunkSize)
	}
	return totalSize - int64(totalChunks-1)*int64(chunkSize)
}

func (sm *SessionManager) loadExistingSessions() error {
	entries, err := os.ReadDir(sm.stagingDir)
	if err != nil {
		return fmt.Errorf("read staging dir: %w", err)
	}

	now := sm.nowFunc()
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(sm.stagingDir, entry.Name())
		metaPath := filepath.Join(dir, "meta.json")
		raw, err := os.ReadFile(metaPath)
		if err != nil {
			_ = os.RemoveAll(dir)
			continue
		}

		var meta SessionMeta
		if err := json.Unmarshal(raw, &meta); err != nil {
			_ = os.RemoveAll(dir)
			continue
		}

		// Directory name must be either exact SessionID or SessionID-<random>
		if entry.Name() != meta.SessionID && !strings.HasPrefix(entry.Name(), meta.SessionID+"-") {
			_ = os.RemoveAll(dir)
			continue
		}

		salt, err := base64.StdEncoding.DecodeString(meta.SaltB64)
		if err != nil {
			_ = os.RemoveAll(dir)
			continue
		}
		hashLower, err := sm.validateSessionParams(
			meta.SessionID, salt, meta.TotalSize, meta.ChunkSize, meta.TotalChunks, meta.ArchiveSHA256,
		)
		if err != nil {
			_ = os.RemoveAll(dir)
			continue
		}
		meta.ArchiveSHA256 = hashLower

		partPath := filepath.Join(dir, "archive.tar.gz.part")
		partInfo, err := os.Stat(partPath)
		if err != nil || !partInfo.Mode().IsRegular() || partInfo.Size() > meta.TotalSize {
			_ = os.RemoveAll(dir)
			continue
		}

		bitsetPath := filepath.Join(dir, "received.bitset")
		updatedAt := meta.CreatedAt
		if bsInfo, err := os.Stat(bitsetPath); err == nil && bsInfo.ModTime().After(updatedAt) {
			updatedAt = bsInfo.ModTime()
		}
		if partInfo.ModTime().After(updatedAt) {
			updatedAt = partInfo.ModTime()
		}
		if now.Sub(updatedAt) > sm.cfg.SessionTTL {
			_ = os.RemoveAll(dir)
			continue
		}

		encKey, err := sm.crypto.DeriveSessionKey(salt, meta.SessionID)
		if err != nil {
			_ = os.RemoveAll(dir)
			continue
		}

		bs := make([]byte, bitsetLen(meta.TotalChunks))
		if rawBS, err := os.ReadFile(bitsetPath); err == nil && len(rawBS) == len(bs) {
			copy(bs, rawBS)
		}

		// Validate every claimed chunk actually fits within the on-disk .part file size.
		recCount := 0
		for i := 0; i < meta.TotalChunks; i++ {
			if !hasBit(bs, i) {
				continue
			}
			endOff := int64(i)*int64(meta.ChunkSize) + expectedChunkLen(meta.TotalSize, meta.ChunkSize, meta.TotalChunks, i)
			if endOff > partInfo.Size() {
				clearBit(bs, i)
				continue
			}
			recCount++
		}

		// Avoid duplicate sessionIDs on disk
		if _, dup := sm.sessions[meta.SessionID]; dup {
			_ = os.RemoveAll(dir)
			continue
		}

		sm.sessions[meta.SessionID] = &activeSession{
			state:         sessionUploading,
			meta:          meta,
			updatedAt:     updatedAt,
			bitset:        bs,
			receivedCount: recCount,
			encKey:        encKey,
			dir:           dir,
			partPath:      partPath,
			bitsetPath:    bitsetPath,
		}
		log.Printf("[session] restored pending session %q (%d/%d chunks)", meta.SessionID, recCount, meta.TotalChunks)
	}
	return nil
}

func randomHexSuffix(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func writeFileAtomicSynced(destPath string, data []byte, perm os.FileMode) error {
	tmpPath := destPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

func removeSessionDirSafely(dir string) error {
	// Delete meta.json first so a mid-cleanup crash can never resurrect the session on restart.
	_ = os.Remove(filepath.Join(dir, "meta.json"))
	return os.RemoveAll(dir)
}

// InitSession creates (or idempotently resumes) an upload session.
func (sm *SessionManager) InitSession(sessionID string, salt []byte, payload InitPayload) (*SessionStatusPayload, []byte, error) {
	hashLower, err := sm.validateSessionParams(
		sessionID, salt, payload.TotalSize, payload.ChunkSize, payload.TotalChunks, payload.ArchiveSHA256,
	)
	if err != nil {
		return nil, nil, err
	}

	encKey, err := sm.crypto.DeriveSessionKey(salt, sessionID)
	if err != nil {
		return nil, nil, err
	}
	saltB64 := base64.StdEncoding.EncodeToString(salt)

	for attempt := 0; attempt < 2; attempt++ {
		// Step 1: check map without nesting locks.
		sm.mu.RLock()
		existing := sm.sessions[sessionID]
		sm.mu.RUnlock()

		if existing != nil {
			existing.mu.Lock()
			now := sm.nowFunc()
			if existing.state == sessionClosed {
				existing.mu.Unlock()
				// Concurrent close finished; retry map insertion.
				continue
			}
			if existing.state == sessionCompleting {
				existing.mu.Unlock()
				return nil, nil, ErrSessionCompleting
			}
			if now.Sub(existing.updatedAt) > sm.cfg.SessionTTL {
				existing.state = sessionClosed
				dir := existing.dir
				existing.mu.Unlock()
				_ = removeSessionDirSafely(dir)
				sm.deleteSessionIfMatch(sessionID, existing)
				continue
			}
			if existing.meta.ArchiveSHA256 == hashLower &&
				existing.meta.TotalSize == payload.TotalSize &&
				existing.meta.ChunkSize == payload.ChunkSize &&
				existing.meta.SaltB64 == saltB64 &&
				existing.meta.VaultName == payload.VaultName {
				existing.updatedAt = now
				status := existing.statusLocked()
				keyCopy := append([]byte(nil), existing.encKey...)
				existing.mu.Unlock()
				return status, keyCopy, nil
			}
			existing.mu.Unlock()
			return nil, nil, ErrSessionConflict
		}

		// Step 2: create unique staging directory on disk before publishing into map.
		now := sm.nowFunc()
		dir := filepath.Join(sm.stagingDir, sessionID+"-"+randomHexSuffix(6))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, nil, fmt.Errorf("create session dir: %w", err)
		}
		partPath := filepath.Join(dir, "archive.tar.gz.part")
		pf, err := os.OpenFile(partPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
		if err != nil {
			_ = os.RemoveAll(dir)
			return nil, nil, fmt.Errorf("create staging archive file: %w", err)
		}
		_ = pf.Sync()
		_ = pf.Close()

		bs := make([]byte, bitsetLen(payload.TotalChunks))
		bitsetPath := filepath.Join(dir, "received.bitset")
		if err := writeFileAtomicSynced(bitsetPath, bs, 0o600); err != nil {
			_ = os.RemoveAll(dir)
			return nil, nil, fmt.Errorf("init chunk bitset: %w", err)
		}

		meta := SessionMeta{
			SessionID:     sessionID,
			SaltB64:       saltB64,
			VaultName:     payload.VaultName,
			TotalSize:     payload.TotalSize,
			ChunkSize:     payload.ChunkSize,
			TotalChunks:   payload.TotalChunks,
			ArchiveSHA256: hashLower,
			FileCount:     payload.FileCount,
			ClientCreated: payload.CreatedAt,
			CreatedAt:     now,
		}
		metaBytes, err := json.MarshalIndent(&meta, "", "  ")
		if err != nil {
			_ = os.RemoveAll(dir)
			return nil, nil, err
		}
		if err := writeFileAtomicSynced(filepath.Join(dir, "meta.json"), metaBytes, 0o600); err != nil {
			_ = os.RemoveAll(dir)
			return nil, nil, fmt.Errorf("save session metadata: %w", err)
		}

		sess := &activeSession{
			state:         sessionUploading,
			meta:          meta,
			updatedAt:     now,
			bitset:        bs,
			receivedCount: 0,
			encKey:        encKey,
			dir:           dir,
			partPath:      partPath,
			bitsetPath:    bitsetPath,
		}

		// Step 3: atomically insert into sm.sessions checking quotas and concurrent races.
		sm.mu.Lock()
		if _, raced := sm.sessions[sessionID]; raced {
			sm.mu.Unlock()
			_ = removeSessionDirSafely(dir)
			continue
		}
		if len(sm.sessions) >= sm.cfg.MaxActiveSessions {
			sm.mu.Unlock()
			_ = removeSessionDirSafely(dir)
			return nil, nil, fmt.Errorf("%w: max active sessions (%d) reached", ErrStorageQuota, sm.cfg.MaxActiveSessions)
		}
		var stagedBytes int64
		for _, s := range sm.sessions {
			stagedBytes += s.meta.TotalSize
		}
		if stagedBytes+payload.TotalSize > sm.cfg.MaxStagingBytes() {
			sm.mu.Unlock()
			_ = removeSessionDirSafely(dir)
			return nil, nil, fmt.Errorf("%w: staging quota (%d MiB) exceeded", ErrStorageQuota, sm.cfg.MaxStagingMB)
		}
		sm.sessions[sessionID] = sess
		sm.mu.Unlock()

		return sess.statusLocked(), append([]byte(nil), encKey...), nil
	}

	return nil, nil, ErrSessionConflict
}

func (sm *SessionManager) deleteSessionIfMatch(sessionID string, target *activeSession) {
	sm.mu.Lock()
	if sm.sessions[sessionID] == target {
		delete(sm.sessions, sessionID)
	}
	sm.mu.Unlock()
}

func (sm *SessionManager) lookupSession(sessionID string) (*activeSession, error) {
	if !sessionIDRe.MatchString(sessionID) {
		return nil, ErrSessionNotFound
	}
	sm.mu.RLock()
	sess, ok := sm.sessions[sessionID]
	sm.mu.RUnlock()
	if !ok {
		return nil, ErrSessionNotFound
	}
	return sess, nil
}

// ValidateChunkTarget checks session existence and chunk index bounds BEFORE reading large request bodies.
func (sm *SessionManager) ValidateChunkTarget(sessionID string, chunkIndex int) error {
	sess, err := sm.lookupSession(sessionID)
	if err != nil {
		return err
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()

	if sess.state == sessionClosed {
		return ErrSessionNotFound
	}
	if sess.state == sessionCompleting {
		return ErrSessionCompleting
	}
	if sm.nowFunc().Sub(sess.updatedAt) > sm.cfg.SessionTTL {
		return ErrSessionNotFound
	}
	if chunkIndex < 0 || chunkIndex >= sess.meta.TotalChunks {
		return ErrChunkOutOfRange
	}
	return nil
}

// GetStatus returns the session's current resume status and its encryption key.
func (sm *SessionManager) GetStatus(sessionID string) (*SessionStatusPayload, []byte, error) {
	sess, err := sm.lookupSession(sessionID)
	if err != nil {
		return nil, nil, err
	}

	sess.mu.Lock()
	if sess.state == sessionClosed {
		sess.mu.Unlock()
		return nil, nil, ErrSessionNotFound
	}
	if sess.state == sessionUploading && sm.nowFunc().Sub(sess.updatedAt) > sm.cfg.SessionTTL {
		sess.state = sessionClosed
		dir := sess.dir
		sess.mu.Unlock()
		_ = removeSessionDirSafely(dir)
		sm.deleteSessionIfMatch(sessionID, sess)
		return nil, nil, ErrSessionNotFound
	}
	st := sess.statusLocked()
	keyCopy := append([]byte(nil), sess.encKey...)
	sess.mu.Unlock()
	return st, keyCopy, nil
}

// PutChunk decrypts, validates, fsyncs, and records a single chunk, returning the session key for response encryption.
func (sm *SessionManager) PutChunk(sessionID string, chunkIndex int, sealedBody []byte) ([]byte, error) {
	sess, err := sm.lookupSession(sessionID)
	if err != nil {
		return nil, err
	}

	sess.mu.Lock()
	if sess.state == sessionClosed {
		sess.mu.Unlock()
		return nil, ErrSessionNotFound
	}
	if sess.state == sessionCompleting {
		sess.mu.Unlock()
		return nil, ErrSessionCompleting
	}
	now := sm.nowFunc()
	if now.Sub(sess.updatedAt) > sm.cfg.SessionTTL {
		sess.state = sessionClosed
		dir := sess.dir
		sess.mu.Unlock()
		_ = removeSessionDirSafely(dir)
		sm.deleteSessionIfMatch(sessionID, sess)
		return nil, ErrSessionNotFound
	}
	if chunkIndex < 0 || chunkIndex >= sess.meta.TotalChunks {
		sess.mu.Unlock()
		return nil, ErrChunkOutOfRange
	}

	aad := []byte(fmt.Sprintf("chunk:%s:%d", sessionID, chunkIndex))
	plaintext, err := DecryptAESGCM(sess.encKey, sealedBody, aad)
	if err != nil {
		sess.mu.Unlock()
		return nil, err
	}

	expectedLen := expectedChunkLen(sess.meta.TotalSize, sess.meta.ChunkSize, sess.meta.TotalChunks, chunkIndex)
	if int64(len(plaintext)) != expectedLen {
		sess.mu.Unlock()
		return nil, fmt.Errorf("%w: got %d, expected %d", ErrChunkSizeInvalid, len(plaintext), expectedLen)
	}

	// Open WITHOUT O_CREATE so a deleted/corrupted staging file fails loudly instead of creating a sparse hole.
	f, err := os.OpenFile(sess.partPath, os.O_WRONLY, 0o600)
	if err != nil {
		sess.mu.Unlock()
		return nil, fmt.Errorf("open staging file: %w", err)
	}
	offset := int64(chunkIndex) * int64(sess.meta.ChunkSize)
	n, writeErr := f.WriteAt(plaintext, offset)
	var syncErr error
	if writeErr == nil {
		syncErr = f.Sync()
	}
	closeErr := f.Close()
	if writeErr != nil {
		sess.mu.Unlock()
		return nil, fmt.Errorf("write chunk %d: %w", chunkIndex, writeErr)
	}
	if int64(n) != expectedLen {
		sess.mu.Unlock()
		return nil, fmt.Errorf("short write for chunk %d", chunkIndex)
	}
	if syncErr != nil {
		sess.mu.Unlock()
		return nil, fmt.Errorf("sync chunk %d: %w", chunkIndex, syncErr)
	}
	if closeErr != nil {
		sess.mu.Unlock()
		return nil, fmt.Errorf("close staging file: %w", closeErr)
	}

	wasSet := hasBit(sess.bitset, chunkIndex)
	if !wasSet {
		setBit(sess.bitset, chunkIndex)
		sess.receivedCount++
	}
	if err := writeFileAtomicSynced(sess.bitsetPath, sess.bitset, 0o600); err != nil {
		if !wasSet {
			clearBit(sess.bitset, chunkIndex)
			sess.receivedCount--
		}
		sess.mu.Unlock()
		return nil, fmt.Errorf("persist chunk progress: %w", err)
	}
	sess.updatedAt = now
	keyCopy := append([]byte(nil), sess.encKey...)
	sess.mu.Unlock()

	return keyCopy, nil
}

// CompleteSession verifies all chunks and archive SHA-256, extracts plaintext snapshot into same-filesystem
// vault staging dir, atomically publishes under per-vault lock, caches an idempotent receipt, and cleans up staging.
func (sm *SessionManager) CompleteSession(ctx context.Context, sessionID string) (*CompletePayload, []byte, error) {
	if !sessionIDRe.MatchString(sessionID) {
		return nil, nil, ErrSessionNotFound
	}

	// Check idempotent completion receipt cache first (handles client retries after network disconnect).
	sm.mu.RLock()
	if receipt, ok := sm.completed[sessionID]; ok && sm.nowFunc().Before(receipt.expiresAt) {
		sm.mu.RUnlock()
		cp := receipt.payload
		return &cp, append([]byte(nil), receipt.encKey...), nil
	}
	sess := sm.sessions[sessionID]
	sm.mu.RUnlock()

	if sess == nil {
		return nil, nil, ErrSessionNotFound
	}

	// Transition session into completing state under sess.mu, then release lock during heavy disk I/O.
	sess.mu.Lock()
	if sess.state == sessionClosed {
		sess.mu.Unlock()
		return nil, nil, ErrSessionNotFound
	}
	if sess.state == sessionCompleting {
		sess.mu.Unlock()
		return nil, nil, ErrSessionCompleting
	}
	if sm.nowFunc().Sub(sess.updatedAt) > sm.cfg.SessionTTL {
		sess.state = sessionClosed
		dir := sess.dir
		sess.mu.Unlock()
		_ = removeSessionDirSafely(dir)
		sm.deleteSessionIfMatch(sessionID, sess)
		return nil, nil, ErrSessionNotFound
	}
	if sess.receivedCount != sess.meta.TotalChunks {
		missing := sess.meta.TotalChunks - sess.receivedCount
		sess.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: missing %d of %d chunks", ErrIncompleteChunks, missing, sess.meta.TotalChunks)
	}
	sess.state = sessionCompleting
	meta := sess.meta
	partPath := sess.partPath
	sessDir := sess.dir
	encKeyCopy := append([]byte(nil), sess.encKey...)
	sess.mu.Unlock()

	revertToUploading := func() {
		sess.mu.Lock()
		if sess.state == sessionCompleting {
			sess.state = sessionUploading
			sess.updatedAt = sm.nowFunc()
		}
		sess.mu.Unlock()
	}

	// 1. Verify file size and SHA-256 checksum
	st, err := os.Stat(partPath)
	if err != nil {
		revertToUploading()
		return nil, nil, fmt.Errorf("stat staged archive: %w", err)
	}
	if st.Size() != meta.TotalSize {
		revertToUploading()
		return nil, nil, fmt.Errorf("%w: size %d != expected %d", ErrChecksumMismatch, st.Size(), meta.TotalSize)
	}
	actualHash, err := fileSHA256Hex(ctx, partPath)
	if err != nil {
		revertToUploading()
		return nil, nil, fmt.Errorf("hash staged archive: %w", err)
	}
	if actualHash != meta.ArchiveSHA256 {
		revertToUploading()
		return nil, nil, fmt.Errorf("%w: got %s, expected %s", ErrChecksumMismatch, actualHash, meta.ArchiveSHA256)
	}

	// 2. Extract safely inside <backupDir>/<safeVault>/.tmp-<id>-<rand> so final os.Rename is always same-filesystem (no EXDEV).
	safeVault := SanitizeVaultName(meta.VaultName)
	vaultDir := filepath.Join(sm.cfg.BackupDir, safeVault)
	if err := os.MkdirAll(vaultDir, 0o755); err != nil {
		revertToUploading()
		return nil, nil, fmt.Errorf("create vault dir: %w", err)
	}
	extractedDir := filepath.Join(vaultDir, ".tmp-"+sessionID+"-"+randomHexSuffix(4))
	stats, err := ExtractTarGzSafe(ctx, partPath, extractedDir, sm.cfg.MaxExtractedBytes(), sm.cfg.MaxFiles)
	if err != nil {
		_ = os.RemoveAll(extractedDir)
		revertToUploading()
		return nil, nil, fmt.Errorf("extract archive: %w", err)
	}

	// 3. Serialize PublishSnapshot + PruneSnapshots per vault (no nested locks held).
	vaultMu := sm.getVaultLock(safeVault)
	vaultMu.Lock()
	snapshotName, pruned, pubErr := PublishSnapshot(
		sm.cfg.BackupDir,
		meta.VaultName,
		extractedDir,
		sm.cfg.MaxSnapshots,
		sm.nowFunc(),
	)
	vaultMu.Unlock()

	if pubErr != nil && snapshotName == "" {
		_ = os.RemoveAll(extractedDir)
		revertToUploading()
		return nil, nil, pubErr
	}
	if pubErr != nil {
		log.Printf("[warn] %v", pubErr)
	}

	result := CompletePayload{
		SnapshotName:    snapshotName,
		VaultDir:        safeVault,
		FilesExtracted:  stats.FilesExtracted,
		BytesExtracted:  stats.BytesExtracted,
		PrunedSnapshots: pruned,
	}

	// 4. Mark session closed, cache idempotent completion receipt, delete staging dir safely.
	sess.mu.Lock()
	sess.state = sessionClosed
	sess.mu.Unlock()

	if err := removeSessionDirSafely(sessDir); err != nil {
		log.Printf("[warn] failed to remove staging dir %q: %v", sessDir, err)
	}

	sm.mu.Lock()
	if sm.sessions[sessionID] == sess {
		delete(sm.sessions, sessionID)
	}
	sm.completed[sessionID] = completedReceipt{
		payload:   result,
		encKey:    append([]byte(nil), encKeyCopy...),
		expiresAt: sm.nowFunc().Add(CompletedReceiptTTL),
	}
	sm.mu.Unlock()

	return &result, encKeyCopy, nil
}

// AbortSession removes an active session and its staging directory.
func (sm *SessionManager) AbortSession(sessionID string) error {
	if !sessionIDRe.MatchString(sessionID) {
		return ErrInvalidSession
	}
	sess, err := sm.lookupSession(sessionID)
	if err != nil {
		return err
	}

	sess.mu.Lock()
	if sess.state == sessionClosed {
		sess.mu.Unlock()
		return ErrSessionNotFound
	}
	if sess.state == sessionCompleting {
		sess.mu.Unlock()
		return ErrSessionCompleting
	}
	sess.state = sessionClosed
	dir := sess.dir
	sess.mu.Unlock()

	rmErr := removeSessionDirSafely(dir)
	sm.deleteSessionIfMatch(sessionID, sess)
	return rmErr
}

// CleanupExpired deletes staging sessions inactive longer than SessionTTL and prunes expired completion receipts.
// Never nests sm.mu and sess.mu.
func (sm *SessionManager) CleanupExpired() int {
	now := sm.nowFunc()

	sm.mu.RLock()
	candidates := make([]*activeSession, 0, len(sm.sessions))
	for _, s := range sm.sessions {
		candidates = append(candidates, s)
	}
	sm.mu.RUnlock()

	var expired []*activeSession
	for _, sess := range candidates {
		sess.mu.Lock()
		if sess.state == sessionUploading && now.Sub(sess.updatedAt) > sm.cfg.SessionTTL {
			sess.state = sessionClosed
			dir := sess.dir
			id := sess.meta.SessionID
			sess.mu.Unlock()

			if err := removeSessionDirSafely(dir); err != nil {
				log.Printf("[warn] cleanup expired session %q: %v", id, err)
			} else {
				log.Printf("[session] cleaned up expired session %q", id)
			}
			expired = append(expired, sess)
		} else {
			sess.mu.Unlock()
		}
	}

	sm.mu.Lock()
	for _, sess := range expired {
		if sm.sessions[sess.meta.SessionID] == sess {
			delete(sm.sessions, sess.meta.SessionID)
		}
	}
	for id, rec := range sm.completed {
		if !now.Before(rec.expiresAt) {
			delete(sm.completed, id)
		}
	}
	sm.mu.Unlock()

	return len(expired)
}

func (s *activeSession) sortedReceivedLocked() []int {
	res := make([]int, 0, s.receivedCount)
	for i := 0; i < s.meta.TotalChunks; i++ {
		if hasBit(s.bitset, i) {
			res = append(res, i)
		}
	}
	return res
}

func (s *activeSession) statusLocked() *SessionStatusPayload {
	statusStr := "uploading"
	if s.state == sessionCompleting {
		statusStr = "completing"
	}
	return &SessionStatusPayload{
		SessionID:      s.meta.SessionID,
		Status:         statusStr,
		VaultName:      s.meta.VaultName,
		TotalSize:      s.meta.TotalSize,
		ChunkSize:      s.meta.ChunkSize,
		TotalChunks:    s.meta.TotalChunks,
		ReceivedChunks: s.sortedReceivedLocked(),
	}
}

func fileSHA256Hex(ctx context.Context, p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	buf := make([]byte, 128*1024)
	for {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		n, err := f.Read(buf)
		if n > 0 {
			_, _ = h.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
