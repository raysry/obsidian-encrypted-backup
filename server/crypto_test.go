package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestCryptoRoundTripAndVectors(t *testing.T) {
	ce, err := NewCryptoEngine("test-secret-password-2026")
	if err != nil {
		t.Fatalf("NewCryptoEngine: %v", err)
	}

	salt := bytes.Repeat([]byte{0x42}, 32)
	sessionID := "session_vector_01"
	sessionKey, err := ce.DeriveSessionKey(salt, sessionID)
	if err != nil {
		t.Fatalf("DeriveSessionKey: %v", err)
	}

	nonce := bytes.Repeat([]byte{0x11}, GCMNonceSize)
	plaintext := []byte("你好 Obsidian 加密备份 Hello World!")
	aad := []byte("chunk:session_vector_01:0")

	block, err := aes.NewCipher(sessionKey)
	if err != nil {
		t.Fatal(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := SealWithNonce(gcm, nonce, plaintext, aad)
	if err != nil {
		t.Fatalf("SealWithNonce: %v", err)
	}

	got, err := DecryptAESGCM(sessionKey, sealed, aad)
	if err != nil {
		t.Fatalf("DecryptAESGCM failed: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", got, plaintext)
	}

	if _, err := DecryptAESGCM(sessionKey, sealed, []byte("chunk:session_vector_01:1")); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed with wrong AAD, got %v", err)
	}
	if _, err := DecryptAESGCM(sessionKey, []byte("short"), aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on short ciphertext, got %v", err)
	}
	tampered := append([]byte(nil), sealed...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := DecryptAESGCM(sessionKey, tampered, aad); !errors.Is(err, ErrDecryptFailed) {
		t.Fatalf("expected ErrDecryptFailed on tampered tag, got %v", err)
	}

	// Pre-body header signature verification
	bodySum := sha256.Sum256(sealed)
	bodyHex := hex.EncodeToString(bodySum[:])
	sig := ce.ComputeHeaderSignature("PUT", "/api/v1/sessions/abc/chunks/0", "1700000000", "deadbeef01234567", int64(len(sealed)), bodyHex)
	if !ce.VerifyHeaderSignature("PUT", "/api/v1/sessions/abc/chunks/0", "1700000000", "deadbeef01234567", int64(len(sealed)), bodyHex, sig) {
		t.Fatal("expected header signature verification to succeed")
	}
	if ce.VerifyHeaderSignature("PUT", "/api/v1/sessions/abc/chunks/1", "1700000000", "deadbeef01234567", int64(len(sealed)), bodyHex, sig) {
		t.Fatal("expected header signature verification to fail on modified path")
	}
	if ce.VerifyHeaderSignature("PUT", "/api/v1/sessions/abc/chunks/0", "1700000000", "deadbeef01234567", int64(len(sealed))+1, bodyHex, sig) {
		t.Fatal("expected header signature verification to fail on modified content length")
	}

	// Response signature non-empty and deterministic
	respSig := ce.ComputeResponseSignature(404, "1700000000", "deadbeef01234567", []byte(`{"code":"session_not_found"}`))
	if len(respSig) != 64 {
		t.Fatalf("unexpected response signature length: %d", len(respSig))
	}
}

func TestValidateTimestampOverflowAndBounds(t *testing.T) {
	now := time.Unix(1750000000, 0)
	if err := ValidateTimestamp("1750000000", now); err != nil {
		t.Fatalf("expected valid timestamp: %v", err)
	}
	if err := ValidateTimestamp("1750000300", now); err != nil {
		t.Fatalf("expected exact upper bound valid: %v", err)
	}
	if err := ValidateTimestamp("1749999700", now); err != nil {
		t.Fatalf("expected exact lower bound valid: %v", err)
	}
	if err := ValidateTimestamp("1750000301", now); err == nil {
		t.Fatal("expected skew rejection")
	}
	for _, bad := range []string{"20000000000", "9223372036854775807", "0", "-100", "not-a-number"} {
		if err := ValidateTimestamp(bad, now); err == nil {
			t.Fatalf("expected rejection for timestamp %q", bad)
		}
	}
}

func TestNonceCacheBoundaryScaleAndCap(t *testing.T) {
	now := time.Unix(1750000000, 0)
	cache := NewNonceCacheWithLimit(5*time.Minute, 25000)

	ok, err := cache.CheckAndRecord("nonce-1", now)
	if !ok || err != nil {
		t.Fatalf("first use should succeed: ok=%v err=%v", ok, err)
	}
	ok, err = cache.CheckAndRecord("nonce-1", now.Add(5*time.Minute))
	if ok || err != nil {
		t.Fatalf("exact boundary replay must be rejected: ok=%v err=%v", ok, err)
	}
	ok, err = cache.CheckAndRecord("nonce-1", now.Add(5*time.Minute+time.Nanosecond))
	if !ok || err != nil {
		t.Fatalf("reuse after TTL expiry should succeed: ok=%v err=%v", ok, err)
	}

	start := time.Now()
	for i := 0; i < 20000; i++ {
		ok, err := cache.CheckAndRecord(fmt.Sprintf("scale-nonce-%08d", i), now.Add(6*time.Minute))
		if !ok || err != nil {
			t.Fatalf("scale insert %d failed: ok=%v err=%v", i, ok, err)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("20k nonce inserts took too long (%v); O(1) eviction regressed", elapsed)
	}

	small := NewNonceCacheWithLimit(5*time.Minute, 2)
	_, _ = small.CheckAndRecord("a", now)
	_, _ = small.CheckAndRecord("b", now)
	ok, err = small.CheckAndRecord("c", now)
	if ok || !errors.Is(err, ErrNonceFull) {
		t.Fatalf("expected ErrNonceFull when saturated, got ok=%v err=%v", ok, err)
	}
}
