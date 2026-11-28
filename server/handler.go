package main

import (
	"bytes"
	"encoding/base64"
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
	BodyReadIdleTimeout    = 45 * time.Second
	ResponseWriteTimeout   = 30 * time.Second
	MaxChunkReadTotalLimit = 20 * time.Minute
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
}

func matchAPIRoute(method, path string) parsedRoute {
	switch {
	case method == http.MethodPost && path == "/api/v1/ping":
		return parsedRoute{kind: routePing, maxBody: MaxControlBodyBytes}
	case method == http.MethodPost && path == "/api/v1/sessions":
		return parsedRoute{kind: routeInitSession, maxBody: MaxControlBodyBytes}
	case strings.HasPrefix(path, "/api/v1/sessions/"):
		rest := strings.TrimPrefix(path, "/api/v1/sessions/")
		parts := strings.Split(rest, "/")
		sessionID := parts[0]
		if !sessionIDRe.MatchString(sessionID) {
			return parsedRoute{kind: routeUnknown}
		}
		switch {
		case len(parts) == 1 && method == http.MethodDelete:
			return parsedRoute{kind: routeAbortSession, sessionID: sessionID, maxBody: 0}
		case len(parts) == 2 && parts[1] == "status" && method == http.MethodGet:
			return parsedRoute{kind: routeSessionStatus, sessionID: sessionID, maxBody: 0}
		case len(parts) == 2 && parts[1] == "complete" && method == http.MethodPost:
			return parsedRoute{kind: routeCompleteSession, sessionID: sessionID, maxBody: 0}
		case len(parts) == 3 && parts[1] == "chunks" && method == http.MethodPut:
			idx, err := strconv.Atoi(parts[2])
			if err != nil || idx < 0 {
				return parsedRoute{kind: routeUnknown}
			}
			return parsedRoute{kind: routePutChunk, sessionID: sessionID, chunkIndex: idx, maxBody: MaxChunkWireBytes}
		}
	}
	return parsedRoute{kind: routeUnknown}
}

// Server wires HTTP handlers, crypto verification, and session storage.
type Server struct {
	cfg      *Config
	crypto   *CryptoEngine
	nonces   *NonceCache
	sessions *SessionManager
	chunkSem chan struct{}
	nowFunc  func() time.Time
}

func NewServer(cfg *Config) (*Server, error) {
	ce, err := NewCryptoEngine(cfg.Password)
	if err != nil {
		return nil, err
	}
	sm, err := NewSessionManager(cfg, ce)
	if err != nil {
		return nil, err
	}
	return &Server{
		cfg:      cfg,
		crypto:   ce,
		nonces:   NewNonceCache(NonceCacheTTL),
		sessions: sm,
		chunkSem: make(chan struct{}, MaxConcurrentChunks),
		nowFunc:  time.Now,
	}, nil
}

// Handler returns the root http.Handler for all endpoints.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.route)
}

func readBodyWithIdleDeadline(w http.ResponseWriter, r *http.Request, maxBody int64) ([]byte, error) {
	if maxBody == 0 {
		if r.ContentLength > 0 {
			return nil, errBodyTooLarge
		}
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

	if r.ContentLength > maxBody {
		return nil, errBodyTooLarge
	}

	rc := http.NewResponseController(w)
	totalDeadline := time.Now().Add(MaxChunkReadTotalLimit)

	var buf bytes.Buffer
	if r.ContentLength > 0 && r.ContentLength <= maxBody {
		buf.Grow(int(r.ContentLength))
	}

	tmp := make([]byte, 32*1024)
	limited := io.LimitReader(r.Body, maxBody+1)
	for {
		nextDeadline := time.Now().Add(BodyReadIdleTimeout)
		if nextDeadline.After(totalDeadline) {
			nextDeadline = totalDeadline
		}
		_ = rc.SetReadDeadline(nextDeadline)

		n, err := limited.Read(tmp)
		if n > 0 {
			if int64(buf.Len()+n) > maxBody {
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
	// Clear read deadline once body is fully consumed.
	_ = rc.SetReadDeadline(time.Time{})
	return buf.Bytes(), nil
}

var errBodyTooLarge = errors.New("request body exceeds limit")

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	// Public health check (reveals no private info)
	if r.Method == http.MethodGet && r.URL.Path == "/healthz" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	if !strings.HasPrefix(r.URL.Path, "/api/v1/") {
		writeError(w, http.StatusNotFound, "not_found", "endpoint not found")
		return
	}
	if r.URL.RawQuery != "" {
		writeError(w, http.StatusBadRequest, "query_not_allowed", "query parameters are not permitted")
		return
	}

	// 1. Validate auth header format and timestamp skew BEFORE reading potentially large bodies.
	ts := r.Header.Get(HeaderTimestamp)
	nonce := r.Header.Get(HeaderNonce)
	sig := r.Header.Get(HeaderSignature)
	if ts == "" || nonce == "" || sig == "" {
		writeError(w, http.StatusUnauthorized, "missing_auth", "missing authentication headers")
		return
	}
	if len(nonce) < 16 || len(nonce) > 128 {
		writeError(w, http.StatusUnauthorized, "invalid_nonce", "invalid nonce format")
		return
	}
	if len(sig) != 64 {
		writeError(w, http.StatusUnauthorized, "invalid_signature", "invalid signature format")
		return
	}

	arrivalTime := s.nowFunc()
	if err := ValidateTimestamp(ts, arrivalTime); err != nil {
		writeError(w, http.StatusUnauthorized, "clock_skew", err.Error())
		return
	}

	// 2. Match exact route BEFORE allocating body buffers.
	rt := matchAPIRoute(r.Method, r.URL.Path)
	if rt.kind == routeUnknown {
		writeError(w, http.StatusNotFound, "not_found", "endpoint not found")
		return
	}

	// 3. For chunk uploads, acquire bounded concurrency slot and check target session before reading up to 16 MiB.
	if rt.kind == routePutChunk {
		select {
		case s.chunkSem <- struct{}{}:
			defer func() { <-s.chunkSem }()
		default:
			w.Header().Set("Retry-After", "2")
			writeError(w, http.StatusServiceUnavailable, "server_busy", "too many concurrent chunk uploads")
			return
		}
		if err := s.sessions.ValidateChunkTarget(rt.sessionID, rt.chunkIndex); err != nil {
			// Avoid leaking unauthenticated session existence? Wait: we only reach here with valid ts/format;
			// actually we MUST verify HMAC before revealing session existence on non-huge bodies, OR reject
			// early ONLY if ContentLength > MaxControlBodyBytes to stop unauthenticated 16 MiB OOM while
			// preserving zero-oracle for small probes.
			if r.ContentLength < 0 || r.ContentLength > MaxControlBodyBytes {
				switch {
				case errors.Is(err, ErrSessionNotFound):
					writeError(w, http.StatusNotFound, "session_not_found", "session not found or expired")
					return
				case errors.Is(err, ErrSessionCompleting):
					writeError(w, http.StatusConflict, "session_completing", "session is currently finalizing")
					return
				case errors.Is(err, ErrChunkOutOfRange):
					writeError(w, http.StatusBadRequest, "invalid_chunk", err.Error())
					return
				}
			}
		}
	}

	// 4. Read request body with per-read idle deadline and strict size cap.
	body, err := readBodyWithIdleDeadline(w, r, rt.maxBody)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds limit")
			return
		}
		writeError(w, http.StatusBadRequest, "read_failed", "failed to read request body")
		return
	}

	// 5. Verify HMAC signature (constant-time) and anti-replay nonce cache using arrivalTime.
	if !s.crypto.VerifyRequestSignature(r.Method, r.URL.Path, ts, nonce, body, sig) {
		writeError(w, http.StatusUnauthorized, "invalid_signature", "authentication failed: wrong password or tampered request")
		return
	}
	ok, cacheErr := s.nonces.CheckAndRecord(nonce, arrivalTime)
	if cacheErr != nil {
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, "rate_limited", "server replay cache temporarily saturated")
		return
	}
	if !ok {
		writeError(w, http.StatusUnauthorized, "replay_detected", "duplicate nonce detected")
		return
	}

	// 6. Dispatch authenticated API routes.
	switch rt.kind {
	case routePing:
		s.handlePing(w, ts, nonce, body)
	case routeInitSession:
		s.handleInitSession(w, ts, nonce, body)
	case routeSessionStatus:
		s.handleSessionStatus(w, rt.sessionID, ts, nonce)
	case routePutChunk:
		s.handlePutChunk(w, rt.sessionID, rt.chunkIndex, ts, nonce, body)
	case routeCompleteSession:
		s.handleCompleteSession(w, r, rt.sessionID, ts, nonce)
	case routeAbortSession:
		s.handleAbortSession(w, rt.sessionID, ts, nonce)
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

func (s *Server) handlePing(w http.ResponseWriter, ts, nonce string, body []byte) {
	aadReq := []byte("ping:" + ts + ":" + nonce)
	plaintext, err := DecryptAESGCM(s.crypto.pingEncKey, body, aadReq)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "decrypt_failed", "failed to decrypt ping payload")
		return
	}

	var req pingRequest
	if err := json.Unmarshal(plaintext, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_payload", "invalid ping JSON")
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
		writeError(w, http.StatusInternalServerError, "encode_error", "internal error")
		return
	}

	aadResp := []byte("ping-resp:" + ts + ":" + nonce)
	sealed, err := EncryptAESGCM(s.crypto.pingEncKey, respPlain, aadResp)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encrypt_error", "internal error")
		return
	}

	setWriteDeadline(w)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sealed)
}

type initSessionEnvelope struct {
	SessionID  string `json:"session_id"`
	Salt       string `json:"salt"`       // base64 of 32-byte session salt
	Ciphertext string `json:"ciphertext"` // base64 of AES-GCM sealed InitPayload
}

type encryptedEnvelope struct {
	Ciphertext string `json:"ciphertext"`
}

func (s *Server) handleInitSession(w http.ResponseWriter, ts, nonce string, body []byte) {
	var env initSessionEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid init envelope")
		return
	}
	if !sessionIDRe.MatchString(env.SessionID) {
		writeError(w, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
		return
	}

	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) != 32 {
		writeError(w, http.StatusBadRequest, "invalid_salt", "salt must be base64-encoded 32 bytes")
		return
	}

	sealed, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_ciphertext", "ciphertext must be valid base64")
		return
	}

	sessionKey, err := s.crypto.DeriveSessionKey(salt, env.SessionID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "kdf_error", "failed to derive session key")
		return
	}

	plain, err := DecryptAESGCM(sessionKey, sealed, []byte("init:"+env.SessionID))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "decrypt_failed", "failed to decrypt init payload")
		return
	}

	var payload InitPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_payload", "invalid init payload JSON")
		return
	}

	status, encKey, err := s.sessions.InitSession(env.SessionID, salt, payload)
	if err != nil {
		switch {
		case errors.Is(err, ErrSessionConflict):
			writeError(w, http.StatusConflict, "session_conflict", err.Error())
		case errors.Is(err, ErrSessionCompleting):
			writeError(w, http.StatusConflict, "session_completing", err.Error())
		case errors.Is(err, ErrInvalidSession):
			writeError(w, http.StatusBadRequest, "invalid_session", err.Error())
		case errors.Is(err, ErrStorageQuota):
			writeError(w, http.StatusInsufficientStorage, "storage_quota_exceeded", err.Error())
		default:
			log.Printf("[error] init session %q failed: %v", env.SessionID, err)
			writeError(w, http.StatusInternalServerError, "init_failed", "failed to initialize session")
		}
		return
	}

	log.Printf("[backup] init session=%q vault=%q size=%d chunks=%d files=%d",
		env.SessionID, SanitizeVaultName(payload.VaultName), payload.TotalSize, payload.TotalChunks, payload.FileCount)

	aad := []byte("init-resp:" + env.SessionID + ":" + ts + ":" + nonce)
	writeEncryptedJSON(w, http.StatusOK, encKey, aad, status)
}

func (s *Server) handleSessionStatus(w http.ResponseWriter, sessionID, ts, nonce string) {
	status, encKey, err := s.sessions.GetStatus(sessionID)
	if err != nil {
		if errors.Is(err, ErrSessionNotFound) {
			writeError(w, http.StatusNotFound, "session_not_found", "session not found or expired")
			return
		}
		log.Printf("[error] status session %q failed: %v", sessionID, err)
		writeError(w, http.StatusInternalServerError, "status_failed", "failed to read session status")
		return
	}
	aad := []byte("status:" + sessionID + ":" + ts + ":" + nonce)
	writeEncryptedJSON(w, http.StatusOK, encKey, aad, status)
}

func (s *Server) handlePutChunk(w http.ResponseWriter, sessionID string, chunkIndex int, ts, nonce string, body []byte) {
	encKey, err := s.sessions.PutChunk(sessionID, chunkIndex, body)
	if err != nil {
		switch {
		case errors.Is(err, ErrSessionNotFound):
			writeError(w, http.StatusNotFound, "session_not_found", "session not found or expired")
		case errors.Is(err, ErrSessionCompleting):
			writeError(w, http.StatusConflict, "session_completing", "session is currently finalizing")
		case errors.Is(err, ErrChunkOutOfRange), errors.Is(err, ErrChunkSizeInvalid):
			writeError(w, http.StatusBadRequest, "invalid_chunk", err.Error())
		case errors.Is(err, ErrDecryptFailed):
			writeError(w, http.StatusUnauthorized, "chunk_decrypt_failed", "failed to decrypt chunk")
		default:
			log.Printf("[error] write chunk %d session %q failed: %v", chunkIndex, sessionID, err)
			writeError(w, http.StatusInternalServerError, "chunk_write_failed", "failed to persist chunk")
		}
		return
	}
	aad := []byte("chunk-resp:" + sessionID + ":" + strconv.Itoa(chunkIndex) + ":" + ts + ":" + nonce)
	writeEncryptedJSON(w, http.StatusOK, encKey, aad, map[string]any{
		"ok":          true,
		"chunk_index": chunkIndex,
	})
}

func (s *Server) handleCompleteSession(w http.ResponseWriter, r *http.Request, sessionID, ts, nonce string) {
	res, encKey, err := s.sessions.CompleteSession(r.Context(), sessionID)
	if err != nil {
		switch {
		case errors.Is(err, ErrSessionNotFound):
			writeError(w, http.StatusNotFound, "session_not_found", "session not found or expired")
		case errors.Is(err, ErrSessionCompleting):
			writeError(w, http.StatusConflict, "session_completing", "session is already finalizing")
		case errors.Is(err, ErrIncompleteChunks):
			writeError(w, http.StatusConflict, "incomplete_chunks", err.Error())
		case errors.Is(err, ErrChecksumMismatch):
			writeError(w, http.StatusUnprocessableEntity, "checksum_mismatch", "assembled archive checksum mismatch")
		case errors.Is(err, ErrInvalidArchive):
			writeError(w, http.StatusUnprocessableEntity, "invalid_archive", err.Error())
		default:
			log.Printf("[error] complete session %q failed: %v", sessionID, err)
			writeError(w, http.StatusInternalServerError, "complete_failed", "failed to finalize snapshot")
		}
		return
	}

	log.Printf("[backup] completed session=%q snapshot=%q/%q files=%d bytes=%d pruned=%d",
		sessionID, res.VaultDir, res.SnapshotName, res.FilesExtracted, res.BytesExtracted, len(res.PrunedSnapshots))

	aad := []byte("complete:" + sessionID + ":" + ts + ":" + nonce)
	writeEncryptedJSON(w, http.StatusOK, encKey, aad, res)
}

func (s *Server) handleAbortSession(w http.ResponseWriter, sessionID, ts, nonce string) {
	err := s.sessions.AbortSession(sessionID)
	if err != nil && !errors.Is(err, ErrSessionNotFound) {
		if errors.Is(err, ErrSessionCompleting) {
			writeError(w, http.StatusConflict, "session_completing", "session is currently finalizing")
			return
		}
		if errors.Is(err, ErrInvalidSession) {
			writeError(w, http.StatusBadRequest, "invalid_session_id", "invalid session_id format")
			return
		}
		log.Printf("[error] abort session %q failed: %v", sessionID, err)
		writeError(w, http.StatusInternalServerError, "abort_failed", "failed to abort session")
		return
	}
	log.Printf("[backup] aborted session=%q", sessionID)
	aad := []byte("abort-resp:" + sessionID + ":" + ts + ":" + nonce)
	writeEncryptedJSON(w, http.StatusOK, s.crypto.pingEncKey, aad, map[string]any{"ok": true})
}

func setWriteDeadline(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(ResponseWriteTimeout))
}

func writeEncryptedJSON(w http.ResponseWriter, statusCode int, key, aad []byte, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encode_error", "internal error")
		return
	}
	sealed, err := EncryptAESGCM(key, raw, aad)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "encrypt_error", "internal error")
		return
	}
	writeJSON(w, statusCode, encryptedEnvelope{
		Ciphertext: base64.StdEncoding.EncodeToString(sealed),
	})
}

func writeJSON(w http.ResponseWriter, statusCode int, payload any) {
	setWriteDeadline(w)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, statusCode int, code, message string) {
	w.Header().Set("X-OEB-Error", code)
	writeJSON(w, statusCode, map[string]any{
		"ok":    false,
		"code":  code,
		"error": message,
	})
}
