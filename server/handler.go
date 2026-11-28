package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	MaxControlBodyBytes    = 1 * 1024 * 1024 // 1 MiB for JSON control requests
	MaxChunkWireBytes      = MaxChunkSize + GCMNonceSize + GCMTagSize + 1024
	MaxConcurrentChunks    = 16
	MaxConcurrentControl   = 32
	BodyReadIdleTimeout    = 45 * time.Second
	ControlReadTotalLimit  = 30 * time.Second
	MaxChunkReadTotalLimit = 20 * time.Minute
	ResponseWriteTimeout   = 30 * time.Second
)

var (
	errBodyTooLarge      = errors.New("request body exceeds limit")
	errBodyLengthInvalid = errors.New("request body length mismatch")
)

type routeKind int

const (
	routeUnknown routeKind = iota
	routePing
	routeInitSession
	routeSessionStatus
	routePutChunk
	routeCompleteSession
	routeAbortSession
)

type parsedRoute struct {
	kind       routeKind
	sessionID  string
	chunkIndex int
	maxBody    int64
	totalLimit time.Duration
}

func matchAPIRoute(method, path string) parsedRoute {
	switch {
	case method == http.MethodPost && path == "/api/v1/ping":
		return parsedRoute{kind: routePing, maxBody: MaxControlBodyBytes, totalLimit: ControlReadTotalLimit}
	case method == http.MethodPost && path == "/api/v1/sessions":
		return parsedRoute{kind: routeInitSession, maxBody: MaxControlBodyBytes, totalLimit: ControlReadTotalLimit}
	case strings.HasPrefix(path, "/api/v1/sessions/"):
		rest := strings.TrimPrefix(path, "/api/v1/sessions/")
		parts := strings.Split(rest, "/")
		sessionID := parts[0]
		if !sessionIDRe.MatchString(sessionID) {
			return parsedRoute{kind: routeUnknown}
		}
		switch {
		case len(parts) == 1 && method == http.MethodDelete:
			return parsedRoute{kind: routeAbortSession, sessionID: sessionID, maxBody: 0, totalLimit: 5 * time.Second}
		case len(parts) == 2 && parts[1] == "status" && method == http.MethodGet:
			return parsedRoute{kind: routeSessionStatus, sessionID: sessionID, maxBody: 0, totalLimit: 5 * time.Second}
		case len(parts) == 2 && parts[1] == "complete" && method == http.MethodPost:
			return parsedRoute{kind: routeCompleteSession, sessionID: sessionID, maxBody: 0, totalLimit: 5 * time.Second}
		case len(parts) == 3 && parts[1] == "chunks" && method == http.MethodPut:
			idx, err := strconv.Atoi(parts[2])
			// Require canonical base-10 integer (reject "+0", "00", negative).
			if err != nil || idx < 0 || parts[2] != strconv.Itoa(idx) {
				return parsedRoute{kind: routeUnknown}
			}
			return parsedRoute{kind: routePutChunk, sessionID: sessionID, chunkIndex: idx, maxBody: MaxChunkWireBytes, totalLimit: MaxChunkReadTotalLimit}
		}
	}
	return parsedRoute{kind: routeUnknown}
}

// Server wires HTTP handlers, crypto verification, and session storage.
type Server struct {
	cfg        *Config
	crypto     *CryptoEngine
	nonces     *NonceCache
	sessions   *SessionManager
	chunkSem   chan struct{}
	controlSem chan struct{}
	nowFunc    func() time.Time
}

func NewServer(cfg *Config) (*Server, error) {
	ce, err := NewCryptoEngine(cfg.Password)
	if err != nil {
		return nil, err
	}
	// Clear plaintext password from Config heap memory immediately after deriving keys.
	cfg.Password = ""

	sm, err := NewSessionManager(cfg, ce)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:        cfg,
		crypto:     ce,
		nonces:     NewNonceCache(NonceCacheTTL),
		sessions:   sm,
		chunkSem:   make(chan struct{}, MaxConcurrentChunks),
		controlSem: make(chan struct{}, MaxConcurrentControl),
		nowFunc:    time.Now,
	}, nil
}

// Handler returns the root http.Handler for all endpoints.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.route)
}

func readAuthenticatedBody(w http.ResponseWriter, r *http.Request, expectedLen int64, totalLimit time.Duration) ([]byte, error) {
	rc := http.NewResponseController(w)

	if expectedLen == 0 {
		_ = rc.SetReadDeadline(time.Now().Add(5 * time.Second))
		defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
		var probe [1]byte
		n, err := r.Body.Read(probe[:])
		if n > 0 {
			return nil, errBodyTooLarge
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		return nil, nil
	}

	totalDeadline := time.Now().Add(totalLimit)
	var buf bytes.Buffer
	// Cap initial pre-allocation to 64 KiB (even after auth, avoid large eager allocations on spoofed lengths).
	initCap := int(min(expectedLen, 64*1024))
	if initCap > 0 {
		buf.Grow(initCap)
	}

	tmp := make([]byte, 32*1024)
	limited := io.LimitReader(r.Body, expectedLen+1)
	for {
		nextDeadline := time.Now().Add(BodyReadIdleTimeout)
		if nextDeadline.After(totalDeadline) {
			nextDeadline = totalDeadline
		}
		_ = rc.SetReadDeadline(nextDeadline)

		n, err := limited.Read(tmp)
		if n > 0 {
			if int64(buf.Len()+n) > expectedLen {
				return nil, errBodyTooLarge
			}
			_, _ = buf.Write(tmp[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	_ = rc.SetReadDeadline(time.Time{})

	if int64(buf.Len()) != expectedLen {
		return nil, errBodyLengthInvalid
	}
	return buf.Bytes(), nil
}

type authCtx struct {
	ts            string
	nonce         string
	authenticated bool
}

func (s *Server) writeErrorCtx(w http.ResponseWriter, ac authCtx, statusCode int, code, message string) {
	w.Header().Set("X-OEB-Error", code)
	payload, _ := json.Marshal(map[string]any{
		"ok":    false,
		"code":  code,
		"error": message,
	})
	if ac.authenticated {
		w.Header().Set(HeaderRespSignature, s.crypto.ComputeResponseSignature(statusCode, ac.ts, ac.nonce, payload))
	}
	writeRawJSON(w, statusCode, payload)
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	// Reject browser cross-origin / DNS-rebinding Origin headers (native desktop API only).
	if r.Header.Get("Origin") != "" {
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusForbidden, "origin_forbidden", "cross-origin browser requests are disallowed")
		return
	}

	// Public health check (reveals no private info)
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" && r.URL.RawQuery == "" && !r.URL.ForceQuery && r.URL.RawPath == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
		s.writeErrorCtx(w, authCtx{}, http.StatusNotFound, "not_found", "endpoint not found")
		return
	}
	// Reject percent-encoded paths and query strings so reverse-proxy ACLs and HMAC path never diverge.
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusBadRequest, "invalid_uri", "encoded paths and query parameters are not permitted")
		return
	}

	// 1. Strictly match exact route BEFORE any allocation or concurrency slot acquisition.
	rt := matchAPIRoute(r.Method, r.URL.Path)
	if rt.kind == routeUnknown {
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusNotFound, "not_found", "endpoint not found")
		return
	}

	// 2. Require explicit, bounded Content-Length (rejects chunked encoding & pre-auth infinite body hangs).
	if r.ContentLength < 0 || r.ContentLength > rt.maxBody {
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusRequestEntityTooLarge, "body_too_large", "explicit valid Content-Length required within route limit")
		return
	}

	// 3. Validate auth header format, timestamp, HMAC header signature, AND anti-replay nonce
	//    BEFORE reading a single byte of r.Body or acquiring any concurrency semaphore!
	ts := r.Header.Get(HeaderTimestamp)
	nonce := r.Header.Get(HeaderNonce)
	bodySHA := strings.ToLower(r.Header.Get(HeaderContentSHA256))
	sig := r.Header.Get(HeaderSignature)

	if ts == "" || nonce == "" || bodySHA == "" || sig == "" {
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusUnauthorized, "missing_auth", "missing authentication headers")
		return
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusUnauthorized, "invalid_nonce", "invalid nonce format")
		return
	}
	if !sha256HexRe.MatchString(bodySHA) || len(sig) != 64 {
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusUnauthorized, "invalid_signature", "invalid signature or content hash format")
		return
	}

	now := s.nowFunc()
	if err := ValidateTimestamp(ts, now); err != nil {
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusUnauthorized, "clock_skew", err.Error())
		return
	}
	if !s.crypto.VerifyHeaderSignature(r.Method, r.URL.Path, ts, nonce, r.ContentLength, bodySHA, sig) {
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusUnauthorized, "invalid_signature", "authentication failed: wrong password or tampered request")
		return
	}
	ok, cacheErr := s.nonces.CheckAndRecord(nonce, now)
	if cacheErr != nil {
		w.Header().Set("Retry-After", "5")
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusTooManyRequests, "rate_limited", "server replay cache temporarily saturated")
		return
	}
	if !ok {
		w.Header().Set("Connection", "close")
		s.writeErrorCtx(w, authCtx{}, http.StatusUnauthorized, "replay_detected", "duplicate nonce detected")
		return
	}

	// Request headers are now cryptographically authenticated!
	ac := authCtx{ts: ts, nonce: nonce, authenticated: true}

	// 4. Acquire bounded concurrency slot AFTER authentication (prevents pre-auth semaphore starvation).
	if rt.kind == routePutChunk {
		select {
		case s.chunkSem <- struct{}{}:
			defer func() { <-s.chunkSem }()
		default:
			w.Header().Set("Retry-After", "2")
			s.writeErrorCtx(w, ac, http.StatusServiceUnavailable, "server_busy", "too many concurrent chunk uploads")
			return
		}
		if err := s.sessions.ValidateChunkTarget(rt.sessionID, rt.chunkIndex); err != nil {
			switch {
			case errors.Is(err, ErrSessionNotFound):
				s.writeErrorCtx(w, ac, http.StatusNotFound, "session_not_found", "session not found or expired")
			case errors.Is(err, ErrSessionCompleting):
				s.writeErrorCtx(w, ac, http.StatusConflict, "session_completing", "session is currently finalizing")
			case errors.Is(err, ErrChunkOutOfRange):
				s.writeErrorCtx(w, ac, http.StatusBadRequest, "invalid_chunk", err.Error())
			default:
				s.writeErrorCtx(w, ac, http.StatusInternalServerError, "chunk_check_failed", "failed to validate chunk target")
			}
			return
		}
	} else {
		select {
		case s.controlSem <- struct{}{}:
			defer func() { <-s.controlSem }()
		default:
			w.Header().Set("Retry-After", "2")
			s.writeErrorCtx(w, ac, http.StatusServiceUnavailable, "server_busy", "too many concurrent control requests")
			return
		}
	}

	// 5. Read body with per-read idle deadline and verify exact SHA-256 against authenticated header hash.
	body, err := readAuthenticatedBody(w, r, r.ContentLength, rt.totalLimit)
	if err != nil {
		w.Header().Set("Connection", "close")
		if errors.Is(err, errBodyTooLarge) {
			s.writeErrorCtx(w, ac, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds limit")
			return
		}
		s.writeErrorCtx(w, ac, http.StatusBadRequest, "read_failed", "failed to read request body")
		return
	}

	actualBodySum := sha256.Sum256(body)
	actualBodyHex := hex.EncodeToString(actualBodySum[:])
	if subtle.ConstantTimeCompare([]byte(actualBodyHex), []byte(bodySHA)) != 1 {
		s.writeErrorCtx(w, ac, http.StatusUnauthorized, "body_hash_mismatch", "request body hash does not match signed header")
		return
	}

	// 6. Dispatch authenticated API routes.
	switch rt.kind {
	case routePing:
		s.handlePing(w, ac, body)
	case routeInitSession:
		s.handleInitSession(w, ac, body)
	case routeSessionStatus:
		s.handleSessionStatus(w, ac, rt.sessionID)
	case routePutChunk:
		s.handlePutChunk(w, ac, rt.sessionID, rt.chunkIndex, body)
	case routeCompleteSession:
		s.handleCompleteSession(w, r, ac, rt.sessionID)
	case routeAbortSession:
		s.handleAbortSession(w, ac, rt.sessionID)
	}
}

type pingRequest struct {
	Echo string `json:"echo"`
}

type pingResponse struct {
	OK           bool   `json:"ok"`
	Echo         string `json:"echo"`
	Version      string `json:"version"`
	MaxSnapshots int    `json:"max_snapshots"`
	ServerTime   string `json:"server_time"`
}

func (s *Server) handlePing(w http.ResponseWriter, ac authCtx, body []byte) {
	aadReq := []byte("ping:" + ac.ts + ":" + ac.nonce)
	plaintext, err := DecryptAESGCM(s.crypto.pingEncKey, body, aadReq)
	if err != nil {
		s.writeErrorCtx(w, ac, http.StatusUnauthorized, "decrypt_failed", "failed to decrypt ping payload")
		return
	}

	var req pingRequest
	if err := json.Unmarshal(plaintext, &req); err != nil {
		s.writeErrorCtx(w, ac, http.StatusBadRequest, "invalid_payload", "invalid ping JSON")
		return
	}

	respObj := pingResponse{
		OK:           true,
		Echo:         req.Echo,
		Version:      ServerVersion,
		MaxSnapshots: s.cfg.MaxSnapshots,
		ServerTime:   s.nowFunc().UTC().Format(time.RFC3339),
	}
	respPlain, err := json.Marshal(respObj)
	if err != nil {
		s.writeErrorCtx(w, ac, http.StatusInternalServerError, "encode_error", "internal error")
		return
	}

	aadResp := []byte("ping-resp:" + ac.ts + ":" + ac.nonce)
	sealed, err := EncryptAESGCM(s.crypto.pingEncKey, respPlain, aadResp)
	if err != nil {
		s.writeErrorCtx(w, ac, http.StatusInternalServerError, "encrypt_error", "internal error")
		return
	}

	setSecurityHeaders(w)
	setWriteDeadline(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set(HeaderRespSignature, s.crypto.ComputeResponseSignature(http.StatusOK, ac.ts, ac.nonce, sealed))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sealed)
}

type initSessionEnvelope struct {
	SessionID  string `json:"session_id"`
	Salt       string `json:"salt"`
	Ciphertext string `json:"ciphertext"`
}

type encryptedEnvelope struct {
	Ciphertext string `json:"ciphertext"`
}

func (s *Server) handleInitSession(w http.ResponseWriter, ac authCtx, body []byte) {
	var env initSessionEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		s.writeErrorCtx(w, ac, http.StatusBadRequest, "invalid_json", "invalid init envelope")
		return
	}
	if !sessionIDRe.MatchString(env.SessionID) {
		s.writeErrorCtx(w, ac, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
		return
	}

	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != 32 {
		s.writeErrorCtx(w, ac, http.StatusBadRequest, "invalid_salt", "salt must be base64-encoded 32 bytes")
		return
	}

	sealed, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		s.writeErrorCtx(w, ac, http.StatusBadRequest, "invalid_ciphertext", "ciphertext must be valid base64")
		return
	}

	sessionKey, err := s.crypto.DeriveSessionKey(salt, env.SessionID)
	if err != nil {
		s.writeErrorCtx(w, ac, http.StatusInternalServerError, "kdf_error", "failed to derive session key")
		return
	}

	plain, err := DecryptAESGCM(sessionKey, sealed, []byte("init:"+env.SessionID))
	if err != nil {
		s.writeErrorCtx(w, ac, http.StatusUnauthorized, "decrypt_failed", "failed to decrypt init payload")
		return
	}

	var payload InitPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		s.writeErrorCtx(w, ac, http.StatusBadRequest, "invalid_payload", "invalid init payload JSON")
		return
	}

	status, encKey, err := s.sessions.InitSession(env.SessionID, salt, payload)
	if err != nil {
		switch {
		case errors.Is(err, ErrSessionConflict):
			s.writeErrorCtx(w, ac, http.StatusConflict, "session_conflict", err.Error())
		case errors.Is(err, ErrSessionCompleting):
			s.writeErrorCtx(w, ac, http.StatusConflict, "session_completing", err.Error())
		case errors.Is(err, ErrInvalidSession):
			s.writeErrorCtx(w, ac, http.StatusBadRequest, "invalid_session", err.Error())
		case errors.Is(err, ErrStorageQuota):
			s.writeErrorCtx(w, ac, http.StatusInsufficientStorage, "storage_quota_exceeded", err.Error())
		default:
			log.Printf("[error] init session %q failed: %v", env.SessionID, err)
			s.writeErrorCtx(w, ac, http.StatusInternalServerError, "init_failed", "failed to initialize session")
		}
		return
	}

	log.Printf("[backup] init session=%q vault=%q size=%d chunks=%d files=%d",
		env.SessionID, SanitizeVaultName(payload.VaultName), payload.TotalSize, payload.TotalChunks, payload.FileCount)

	aad := []byte("init-resp:" + env.SessionID + ":" + ac.ts + ":" + ac.nonce)
	s.writeEncryptedJSON(w, ac, http.StatusOK, encKey, aad, status)
}

func (s *Server) handleSessionStatus(w http.ResponseWriter, ac authCtx, sessionID string) {
	status, encKey, err := s.sessions.GetStatus(sessionID)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			s.writeErrorCtx(w, ac, http.StatusNotFound, "session_not_found", "session not found or expired")
			return
		}
		log.Printf("[error] status session %q failed: %v", sessionID, err)
		s.writeErrorCtx(w, ac, http.StatusInternalServerError, "status_failed", "failed to read session status")
		return
	}
	aad := []byte("status:" + sessionID + ":" + ac.ts + ":" + ac.nonce)
	s.writeEncryptedJSON(w, ac, http.StatusOK, encKey, aad, status)
}

func (s *Server) handlePutChunk(w http.ResponseWriter, ac authCtx, sessionID string, chunkIndex int, body []byte) {
	encKey, err := s.sessions.PutChunk(sessionID, chunkIndex, body)
	if err != nil {
		switch {
		case errors.Is(err, ErrSessionNotFound):
			s.writeErrorCtx(w, ac, http.StatusNotFound, "session_not_found", "session not found or expired")
		case errors.Is(err, ErrSessionCompleting):
			s.writeErrorCtx(w, ac, http.StatusConflict, "session_completing", "session is currently finalizing")
		case errors.Is(err, ErrChunkOutOfRange), errors.Is(err, ErrChunkSizeInvalid):
			s.writeErrorCtx(w, ac, http.StatusBadRequest, "invalid_chunk", err.Error())
		case errors.Is(err, ErrDecryptFailed):
			s.writeErrorCtx(w, ac, http.StatusUnauthorized, "chunk_decrypt_failed", "failed to decrypt chunk")
		default:
			log.Printf("[error] write chunk %d session %q failed: %v", chunkIndex, sessionID, err)
			s.writeErrorCtx(w, ac, http.StatusInternalServerError, "chunk_write_failed", "failed to persist chunk")
		}
		return
	}
	aad := []byte("chunk-resp:" + sessionID + ":" + strconv.Itoa(chunkIndex) + ":" + ac.ts + ":" + ac.nonce)
	s.writeEncryptedJSON(w, ac, http.StatusOK, encKey, aad, map[string]any{
		"ok":          true,
		"chunk_index": chunkIndex,
	})
}

func (s *Server) handleCompleteSession(w http.ResponseWriter, r *http.Request, ac authCtx, sessionID string) {
	res, encKey, err := s.sessions.CompleteSession(r.Context(), sessionID)
	if err != nil {
		switch {
		case errors.Is(err, ErrSessionNotFound):
			s.writeErrorCtx(w, ac, http.StatusNotFound, "session_not_found", "session not found or expired")
		case errors.Is(err, ErrSessionCompleting):
			s.writeErrorCtx(w, ac, http.StatusConflict, "session_completing", "session is already finalizing")
		case errors.Is(err, ErrIncompleteChunks):
			s.writeErrorCtx(w, ac, http.StatusConflict, "incomplete_chunks", err.Error())
		case errors.Is(err, ErrChecksumMismatch):
			s.writeErrorCtx(w, ac, http.StatusUnprocessableEntity, "checksum_mismatch", "assembled archive checksum mismatch")
		case errors.Is(err, ErrInvalidArchive):
			s.writeErrorCtx(w, ac, http.StatusUnprocessableEntity, "invalid_archive", err.Error())
		default:
			log.Printf("[error] complete session %q failed: %v", sessionID, err)
			s.writeErrorCtx(w, ac, http.StatusInternalServerError, "complete_failed", "failed to finalize snapshot")
		}
		return
	}

	log.Printf("[backup] completed session=%q snapshot=%q/%q files=%d bytes=%d pruned=%d",
		sessionID, res.VaultDir, res.SnapshotName, res.FilesExtracted, res.BytesExtracted, len(res.PrunedSnapshots))

	aad := []byte("complete:" + sessionID + ":" + ac.ts + ":" + ac.nonce)
	s.writeEncryptedJSON(w, ac, http.StatusOK, encKey, aad, res)
}

func (s *Server) handleAbortSession(w http.ResponseWriter, ac authCtx, sessionID string) {
	err := s.sessions.AbortSession(sessionID)
	if err != nil && !errors.Is(err, ErrSessionNotFound) {
		if errors.Is(err, ErrSessionCompleting) {
			s.writeErrorCtx(w, ac, http.StatusConflict, "session_completing", "session is currently finalizing")
			return
		}
		if errors.Is(err, ErrInvalidSession) {
			s.writeErrorCtx(w, ac, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
			return
		}
		log.Printf("[error] abort session %q failed: %v", sessionID, err)
		s.writeErrorCtx(w, ac, http.StatusInternalServerError, "abort_failed", "failed to abort session")
		return
	}
	log.Printf("[backup] aborted session=%q", sessionID)
	aad := []byte("abort-resp:" + sessionID + ":" + ac.ts + ":" + ac.nonce)
	s.writeEncryptedJSON(w, ac, http.StatusOK, s.crypto.pingEncKey, aad, map[string]any{"ok": true})
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
}

func setWriteDeadline(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(ResponseWriteTimeout))
}

func (s *Server) writeEncryptedJSON(w http.ResponseWriter, ac authCtx, statusCode int, key, aad []byte, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		s.writeErrorCtx(w, ac, http.StatusInternalServerError, "encode_error", "internal error")
		return
	}
	sealed, err := EncryptAESGCM(key, raw, aad)
	if err != nil {
		s.writeErrorCtx(w, ac, http.StatusInternalServerError, "encrypt_error", "internal error")
		return
	}
	body, err := json.Marshal(encryptedEnvelope{
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
	})
	if err != nil {
		s.writeErrorCtx(w, ac, http.StatusInternalServerError, "encode_error", "internal error")
		return
	}
	w.Header().Set(HeaderRespSignature, s.crypto.ComputeResponseSignature(statusCode, ac.ts, ac.nonce, body))
	writeRawJSON(w, statusCode, body)
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	writeRawJSON(w, statusCode, body)
}

func writeRawJSON(w http.ResponseWriter, statusCode int, body []byte) {
	setSecurityHeaders(w)
	setWriteDeadline(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)
	_, _ = w.Write(body)
}
