package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"
)

const (
	KDFSalt       = "obsidian-encrypted-backup:kdf:v1"
	KDFIterations = 600000
	KeyLength     = 32

	AuthInfo       = "obsidian-encrypted-backup:auth:v1"
	PingEncInfo    = "obsidian-encrypted-backup:ping:v1"
	SessionEncPref = "obsidian-encrypted-backup:session-enc:v1:"

	GCMNonceSize = 12
	GCMTagSize   = 16

	MaxClockSkew = 5 * time.Minute
	// NonceCacheTTL exceeds 2*MaxClockSkew + max slow-body read window to prevent slow-trickle replay.
	NonceCacheTTL        = 25 * time.Minute
	MaxNonceCacheEntries = 250000

	HeaderTimestamp = "X-OEB-Timestamp"
	HeaderNonce     = "X-OEB-Nonce"
	HeaderSignature = "X-OEB-Signature"
)

var (
	ErrDecryptFailed = errors.New("decryption or authentication failed")
	ErrNonceFull     = errors.New("nonce replay cache capacity reached")
)

// CryptoEngine holds keys derived from the shared password.
type CryptoEngine struct {
	masterKey  []byte
	authKey    []byte
	pingEncKey []byte
}

// NewCryptoEngine derives master, auth, and ping keys from password.
func NewCryptoEngine(password string) (*CryptoEngine, error) {
	if password == "" {
		return nil, errors.New("password must not be empty")
	}

	masterKey, err := pbkdf2.Key(sha256.New, password, []byte(KDFSalt), KDFIterations, KeyLength)
	if err != nil {
		return nil, fmt.Errorf("derive master key: %w", err)
	}

	authKey, err := hkdf.Key(sha256.New, masterKey, nil, AuthInfo, KeyLength)
	if err != nil {
		return nil, fmt.Errorf("derive auth key: %w", err)
	}

	pingEncKey, err := hkdf.Key(sha256.New, masterKey, nil, PingEncInfo, KeyLength)
	if err != nil {
		return nil, fmt.Errorf("derive ping key: %w", err)
	}

	return &CryptoEngine{
		masterKey:  masterKey,
		authKey:    authKey,
		pingEncKey: pingEncKey,
	}, nil
}

// DeriveSessionKey derives a per-session AES-256 key from masterKey, sessionSalt, and sessionID.
func (ce *CryptoEngine) DeriveSessionKey(sessionSalt []byte, sessionID string) ([]byte, error) {
	if len(sessionSalt) != 32 {
		return nil, fmt.Errorf("session salt must be 32 bytes, got %d", len(sessionSalt))
	}
	if sessionID == "" {
		return nil, errors.New("session ID must not be empty")
	}
	return hkdf.Key(sha256.New, ce.masterKey, sessionSalt, SessionEncPref+sessionID, KeyLength)
}

// ComputeRequestSignature calculates HMAC-SHA256 over the canonical request fields.
func (ce *CryptoEngine) ComputeRequestSignature(method, path, timestamp, nonce string, body []byte) string {
	bodySum := sha256.Sum256(body)
	canonical := method + "\n" + path + "\n" + timestamp + "\n" + nonce + "\n" + hex.EncodeToString(bodySum[:])
	mac := hmac.New(sha256.New, ce.authKey)
	mac.Write([]byte(canonical))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyRequestSignature validates HMAC signature using constant-time comparison.
func (ce *CryptoEngine) VerifyRequestSignature(method, path, timestamp, nonce string, body []byte, providedHex string) bool {
	if len(providedHex) != sha256.Size*2 {
		return false
	}
	provided, err := hex.DecodeString(providedHex)
	if err != nil || len(provided) != sha256.Size {
		return false
	}
	expectedHex := ce.ComputeRequestSignature(method, path, timestamp, nonce, body)
	expected, _ := hex.DecodeString(expectedHex)
	return hmac.Equal(provided, expected)
}

// EncryptAESGCM encrypts plaintext into: nonce (12 bytes) || ciphertext || tag (16 bytes).
func EncryptAESGCM(key, plaintext, aad []byte) ([]byte, error) {
	if len(key) != KeyLength {
		return nil, fmt.Errorf("AES-256 key must be %d bytes, got %d", KeyLength, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, GCMNonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return SealWithNonce(gcm, nonce, plaintext, aad)
}

// SealWithNonce is separated for deterministic test vectors.
func SealWithNonce(gcm cipher.AEAD, nonce, plaintext, aad []byte) ([]byte, error) {
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid nonce length %d (want %d)", len(nonce), gcm.NonceSize())
	}
	out := make([]byte, len(nonce), len(nonce)+len(plaintext)+gcm.Overhead())
	copy(out, nonce)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

// DecryptAESGCM decrypts data formatted as: nonce (12 bytes) || ciphertext || tag (16 bytes).
func DecryptAESGCM(key, sealed, aad []byte) ([]byte, error) {
	if len(key) != KeyLength {
		return nil, fmt.Errorf("%w: invalid key size", ErrDecryptFailed)
	}
	if len(sealed) < GCMNonceSize+GCMTagSize {
		return nil, fmt.Errorf("%w: ciphertext too short", ErrDecryptFailed)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := sealed[:GCMNonceSize]
	ctAndTag := sealed[GCMNonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ctAndTag, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

type nonceItem struct {
	nonce string
	exp   time.Time
}

// NonceCache tracks recently seen request nonces in O(1) amortized time using a FIFO expiry queue.
type NonceCache struct {
	mu         sync.Mutex
	entries    map[string]time.Time
	queue      []nonceItem
	head       int
	ttl        time.Duration
	maxEntries int
	peakSize   int
}

func NewNonceCache(ttl time.Duration) *NonceCache {
	return NewNonceCacheWithLimit(ttl, MaxNonceCacheEntries)
}

func NewNonceCacheWithLimit(ttl time.Duration, maxEntries int) *NonceCache {
	if maxEntries <= 0 {
		maxEntries = MaxNonceCacheEntries
	}
	return &NonceCache{
		entries:    make(map[string]time.Time),
		ttl:        ttl,
		maxEntries: maxEntries,
	}
}

func (nc *NonceCache) evictExpiredLocked(now time.Time) {
	for nc.head < len(nc.queue) {
		item := nc.queue[nc.head]
		if !now.After(item.exp) {
			break
		}
		if curExp, ok := nc.entries[item.nonce]; ok && curExp.Equal(item.exp) {
			delete(nc.entries, item.nonce)
		}
		nc.queue[nc.head] = nonceItem{}
		nc.head++
	}

	// Compact queue slice when head advances past half or reaches end.
	if nc.head > 0 && (nc.head == len(nc.queue) || nc.head*2 >= len(nc.queue)) {
		remaining := len(nc.queue) - nc.head
		if remaining == 0 {
			nc.queue = nil
			nc.head = 0
		} else {
			compacted := make([]nonceItem, remaining)
			copy(compacted, nc.queue[nc.head:])
			nc.queue = compacted
			nc.head = 0
		}
	}

	// Reclaim Go map backing buckets after large bursts drain.
	if len(nc.entries) == 0 && nc.peakSize > 4096 {
		nc.entries = make(map[string]time.Time)
		nc.peakSize = 0
	}
}

// CheckAndRecord returns (false, nil) on replay, (false, ErrNonceFull) if cache is saturated,
// or records nonce with expiry now+ttl and returns (true, nil).
func (nc *NonceCache) CheckAndRecord(nonce string, now time.Time) (bool, error) {
	nc.mu.Lock()
	defer nc.mu.Unlock()

	nc.evictExpiredLocked(now)

	// Closed boundary: reject whenever now <= exp (!now.After(exp)).
	if exp, exists := nc.entries[nonce]; exists && !now.After(exp) {
		return false, nil
	}

	if len(nc.entries) >= nc.maxEntries {
		return false, ErrNonceFull
	}

	exp := now.Add(nc.ttl)
	nc.entries[nonce] = exp
	nc.queue = append(nc.queue, nonceItem{nonce: nonce, exp: exp})
	if len(nc.entries) > nc.peakSize {
		nc.peakSize = len(nc.entries)
	}
	return true, nil
}

// Cleanup removes expired entries and reclaims memory.
func (nc *NonceCache) Cleanup(now time.Time) {
	nc.mu.Lock()
	defer nc.mu.Unlock()
	nc.evictExpiredLocked(now)
}

// ValidateTimestamp checks that the Unix timestamp string is within [-MaxClockSkew, +MaxClockSkew] of now.
// Uses time.Time comparisons directly to avoid signed int64 duration overflow on far-future timestamps.
func ValidateTimestamp(tsStr string, now time.Time) error {
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return errors.New("invalid timestamp")
	}
	if ts <= 0 {
		return errors.New("timestamp out of range")
	}
	reqTime := time.Unix(ts, 0)
	earliest := now.Add(-MaxClockSkew)
	latest := now.Add(MaxClockSkew)
	if reqTime.Before(earliest) || reqTime.After(latest) {
		return fmt.Errorf("timestamp skew exceeds allowed %v", MaxClockSkew)
	}
	return nil
}
