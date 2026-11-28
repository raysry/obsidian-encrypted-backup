package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"
)

func signedRequest(t *testing.T, ce *CryptoEngine, method, url, apiPath string, body []byte, ts, nonce string) (*http.Request, string, string) {
	t.Helper()
	if ts == "" {
		ts = strconv.FormatInt(time.Now().Unix(), 10)
	}
	if nonce == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		nonce = hex.EncodeToString(b)
	}
	sum := sha256.Sum256(body)
	bodyHex := hex.EncodeToString(sum[:])
	sig := ce.ComputeHeaderSignature(method, apiPath, ts, nonce, int64(len(body)), bodyHex)
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(body))
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderNonce, nonce)
	req.Header.Set(HeaderContentSHA256, bodyHex)
	req.Header.Set(HeaderSignature, sig)
	return req, ts, nonce
}

func makeRandomArchive(t *testing.T, noteContent string, randBytes int) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	payload := make([]byte, randBytes)
	_, _ = rand.Read(payload)

	files := map[string][]byte{
		"中文笔记/测试.md":  []byte(noteContent),
		"assets/img.bin": payload,
	}
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Typeflag: tar.TypeReg,
			Mode:     0o644,
			Size:     int64(len(content)),
			ModTime:  time.Now().Truncate(time.Second),
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func decryptEnvelopeJSON(t *testing.T, raw []byte, key, aad []byte, dst any) {
	t.Helper()
	var env encryptedEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("decode encrypted envelope: %v (raw=%s)", err, string(raw))
	}
	sealed, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		t.Fatalf("base64 ciphertext: %v", err)
	}
	plain, err := DecryptAESGCM(key, sealed, aad)
	if err != nil {
		t.Fatalf("decrypt response envelope: %v", err)
	}
	if err := json.Unmarshal(plain, dst); err != nil {
		t.Fatalf("unmarshal decrypted payload: %v", err)
	}
}

func TestConfigStrictEnvPrecedenceAndMinPassword(t *testing.T) {
	pwdFile := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(pwdFile, []byte("from-file-secret-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Short password rejected
	if _, err := LoadConfig([]string{"-password", "short"}); err == nil {
		t.Fatal("expected error for password shorter than MinPasswordLength")
	}

	// Invalid env var must error instead of silently falling back
	t.Setenv("OEB_MAX_SNAPSHOTS", "unlimited")
	t.Setenv("OEB_PASSWORD", "valid-password-123")
	if _, err := LoadConfig([]string{}); err == nil {
		t.Fatal("expected error for invalid OEB_MAX_SNAPSHOTS")
	}

	// Explicit CLI flag overrides bad env var; explicit -password overrides OEB_PASSWORD_FILE
	t.Setenv("OEB_PASSWORD_FILE", pwdFile)
	cfg, err := LoadConfig([]string{"-password", "from-cli-secret", "-max-snapshots", "0"})
	if err != nil {
		t.Fatalf("expected valid config with explicit CLI flags: %v", err)
	}
	if cfg.Password != "from-cli-secret" || cfg.MaxSnapshots != 0 {
		t.Fatalf("unexpected precedence result: password=%q max=%d", cfg.Password, cfg.MaxSnapshots)
	}
}

func TestServerSecurityHardeningGates(t *testing.T) {
	cfg := &Config{
		Addr:              ":0",
		Password:          "correct-horse-battery",
		BackupDir:         t.TempDir(),
		MaxSnapshots:      5,
		SessionTTL:        time.Hour,
		MaxArchiveMB:      100,
		MaxExtractedMB:    200,
		MaxFiles:          1000,
		MaxActiveSessions: 16,
		MaxStagingMB:      512,
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// MEDIUM-6: plaintext password must be wiped from Config after NewServer
	if cfg.Password != "" {
		t.Fatalf("expected cfg.Password to be cleared after NewServer, got %q", cfg.Password)
	}

	tsSrv := httptest.NewServer(srv.Handler())
	defer tsSrv.Close()

	// 1. Browser Origin header rejected with 403 (DNS rebinding defense)
	oReq, _, _ := signedRequest(t, srv.crypto, http.MethodPost, tsSrv.URL+"/api/v1/ping", "/api/v1/ping", nil, "", "")
	oReq.Header.Set("Origin", "https://evil.example")
	oResp, err := http.DefaultClient.Do(oReq)
	if err != nil {
		t.Fatal(err)
	}
	oResp.Body.Close()
	if oResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on Origin header, got %d", oResp.StatusCode)
	}

	// 2. Query string & percent-encoded path rejected with 400
	qReq, _, _ := signedRequest(t, srv.crypto, http.MethodPost, tsSrv.URL+"/api/v1/ping?foo=1", "/api/v1/ping", nil, "", "")
	qResp, err := http.DefaultClient.Do(qReq)
	if err != nil {
		t.Fatal(err)
	}
	qResp.Body.Close()
	if qResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on query param, got %d", qResp.StatusCode)
	}

	encReq, err := http.NewRequest(http.MethodPost, tsSrv.URL+"/api/v1/%70ing", nil)
	if err != nil {
		t.Fatal(err)
	}
	encResp, err := http.DefaultClient.Do(encReq)
	if err != nil {
		t.Fatal(err)
	}
	encResp.Body.Close()
	if encResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on percent-encoded path, got %d", encResp.StatusCode)
	}

	// 3. Unauthenticated chunk probe must return 401 (ZERO pre-auth session oracle!)
	wrongCrypto, _ := NewCryptoEngine("wrong-password-12345")
	probePath := "/api/v1/sessions/nonexistent0001/chunks/0"
	pReq, _, _ := signedRequest(t, wrongCrypto, http.MethodPut, tsSrv.URL+probePath, probePath, bytes.Repeat([]byte("A"), 2*1024*1024), "", "")
	pResp, err := http.DefaultClient.Do(pReq)
	if err != nil {
		t.Fatal(err)
	}
	pResp.Body.Close()
	if pResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 (no pre-auth session oracle), got %d", pResp.StatusCode)
	}

	// 4. Chunked transfer encoding (ContentLength == -1) rejected immediately with 413
	chunkedReq, err := http.NewRequest(http.MethodPut, tsSrv.URL+probePath, io.NopCloser(bytes.NewReader([]byte("x"))))
	if err != nil {
		t.Fatal(err)
	}
	chunkedReq.ContentLength = -1
	chunkedResp, err := http.DefaultClient.Do(chunkedReq)
	if err != nil {
		t.Fatal(err)
	}
	chunkedResp.Body.Close()
	if chunkedResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 on unknown Content-Length/chunked encoding, got %d", chunkedResp.StatusCode)
	}

	// 5. Valid ping + security headers + replay rejection
	nowStr := strconv.FormatInt(time.Now().Unix(), 10)
	nonce := "0123456789abcdef0123456789abcdef"
	plainReq := []byte(`{"echo":"hello-123"}`)
	sealedReq, err := EncryptAESGCM(srv.crypto.pingEncKey, plainReq, []byte("ping:"+nowStr+":"+nonce))
	if err != nil {
		t.Fatal(err)
	}

	req, _, _ := signedRequest(t, srv.crypto, http.MethodPost, tsSrv.URL+"/api/v1/ping", "/api/v1/ping", sealedReq, nowStr, nonce)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	respBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(respBody))
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %v", resp.Header)
	}
	expectedRespSig := srv.crypto.ComputeResponseSignature(http.StatusOK, nowStr, nonce, respBody)
	if resp.Header.Get(HeaderRespSignature) != expectedRespSig {
		t.Fatal("missing or invalid X-OEB-Resp-Signature on ping response")
	}

	decrypted, err := DecryptAESGCM(srv.crypto.pingEncKey, respBody, []byte("ping-resp:"+nowStr+":"+nonce))
	if err != nil {
		t.Fatalf("failed to decrypt ping response: %v", err)
	}
	var pr pingResponse
	if err := json.Unmarshal(decrypted, &pr); err != nil || !pr.OK || pr.Echo != "hello-123" {
		t.Fatalf("unexpected ping response: %+v", pr)
	}

	// Replay same nonce must fail with 401
	replayReq, _, _ := signedRequest(t, srv.crypto, http.MethodPost, tsSrv.URL+"/api/v1/ping", "/api/v1/ping", sealedReq, nowStr, nonce)
	replayResp, err := http.DefaultClient.Do(replayReq)
	if err != nil {
		t.Fatal(err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replay, got %d", replayResp.StatusCode)
	}
}

func TestServerChunkedUploadResumeRestartIdempotentCompleteAndReplayBlock(t *testing.T) {
	backupDir := t.TempDir()
	makeCfg := func() *Config {
		return &Config{
			Addr:              ":0",
			Password:          "my-vault-pass-999",
			BackupDir:         backupDir,
			MaxSnapshots:      3,
			SessionTTL:        time.Hour,
			MaxArchiveMB:      100,
			MaxExtractedMB:    200,
			MaxFiles:          1000,
			MaxActiveSessions: 16,
			MaxStagingMB:      512,
		}
	}

	srv1, err := NewServer(makeCfg())
	if err != nil {
		t.Fatal(err)
	}
	ts1 := httptest.NewServer(srv1.Handler())

	archive := makeRandomArchive(t, "内容 ok", 12000)
	chunkSize := 4096
	totalChunks := (len(archive) + chunkSize - 1) / chunkSize
	sum := sha256.Sum256(archive)
	archiveHash := hex.EncodeToString(sum[:])

	sessionID := "resumesess0011223344"
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	sessionKey, err := srv1.crypto.DeriveSessionKey(salt, sessionID)
	if err != nil {
		t.Fatal(err)
	}

	initPayload, _ := json.Marshal(InitPayload{
		VaultName:     "PersonalNotes",
		TotalSize:     int64(len(archive)),
		ChunkSize:     chunkSize,
		TotalChunks:   totalChunks,
		ArchiveSHA256: archiveHash,
		FileCount:     2,
		CreatedAt:     time.Now().Format(time.RFC3339),
	})
	sealedInit, _ := EncryptAESGCM(sessionKey, initPayload, []byte("init:"+sessionID))
	initBody, _ := json.Marshal(initSessionEnvelope{
		SessionID:  sessionID,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Ciphertext: base64.StdEncoding.EncodeToString(sealedInit),
	})

	req, reqTS, reqNonce := signedRequest(t, srv1.crypto, http.MethodPost, ts1.URL+"/api/v1/sessions", "/api/v1/sessions", initBody, "", "")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("init failed: err=%v status=%v", err, resp)
	}
	initRespBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	var initStatus SessionStatusPayload
	decryptEnvelopeJSON(t, initRespBody, sessionKey, []byte("init-resp:"+sessionID+":"+reqTS+":"+reqNonce), &initStatus)

	// Short/truncated chunk body must return 401 (with authenticated response signature)
	shortPath := fmt.Sprintf("/api/v1/sessions/%s/chunks/0", sessionID)
	shortReq, sTS, sN := signedRequest(t, srv1.crypto, http.MethodPut, ts1.URL+shortPath, shortPath, []byte("too-short"), "", "")
	shortResp, err := http.DefaultClient.Do(shortReq)
	if err != nil {
		t.Fatal(err)
	}
	shortBody, _ := io.ReadAll(shortResp.Body)
	shortResp.Body.Close()
	if shortResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for truncated chunk ciphertext, got %d", shortResp.StatusCode)
	}
	if shortResp.Header.Get(HeaderRespSignature) != srv1.crypto.ComputeResponseSignature(401, sTS, sN, shortBody) {
		t.Fatal("expected authenticated response signature on 401 error")
	}

	uploadChunk := func(baseURL string, ce *CryptoEngine, idx int) {
		start := idx * chunkSize
		end := min(start+chunkSize, len(archive))
		sealed, err := EncryptAESGCM(sessionKey, archive[start:end], []byte(fmt.Sprintf("chunk:%s:%d", sessionID, idx)))
		if err != nil {
			t.Fatal(err)
		}
		apiPath := fmt.Sprintf("/api/v1/sessions/%s/chunks/%d", sessionID, idx)
		r, ts, n := signedRequest(t, ce, http.MethodPut, baseURL+apiPath, apiPath, sealed, "", "")
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("chunk %d upload failed (%d): %s", idx, res.StatusCode, string(b))
		}
		var ack struct {
			OK         bool `json:"ok"`
			ChunkIndex int  `json:"chunk_index"`
		}
		decryptEnvelopeJSON(t, b, sessionKey, []byte(fmt.Sprintf("chunk-resp:%s:%d:%s:%s", sessionID, idx, ts, n)), &ack)
		if !ack.OK || ack.ChunkIndex != idx {
			t.Fatalf("unexpected chunk ack: %+v", ack)
		}
	}

	uploadChunk(ts1.URL, srv1.crypto, 0)
	ts1.Close()

	// Restart server
	srv2, err := NewServer(makeCfg())
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(srv2.Handler())

	statusPath := fmt.Sprintf("/api/v1/sessions/%s/status", sessionID)
	sReq, stTS, stNonce := signedRequest(t, srv2.crypto, http.MethodGet, ts2.URL+statusPath, statusPath, nil, "", "")
	sResp, err := http.DefaultClient.Do(sReq)
	if err != nil || sResp.StatusCode != http.StatusOK {
		t.Fatalf("status after restart failed: err=%v status=%v", err, sResp)
	}
	sBody, _ := io.ReadAll(sResp.Body)
	sResp.Body.Close()
	var st SessionStatusPayload
	decryptEnvelopeJSON(t, sBody, sessionKey, []byte("status:"+sessionID+":"+stTS+":"+stNonce), &st)
	if len(st.ReceivedChunks) != 1 || st.ReceivedChunks[0] != 0 {
		t.Fatalf("expected received_chunks [0] after restart, got %v", st.ReceivedChunks)
	}

	for i := 1; i < totalChunks; i++ {
		uploadChunk(ts2.URL, srv2.crypto, i)
	}

	compPath := fmt.Sprintf("/api/v1/sessions/%s/complete", sessionID)
	var comp1, comp2 CompletePayload
	for attempt := 0; attempt < 2; attempt++ {
		cReq, cTS, cNonce := signedRequest(t, srv2.crypto, http.MethodPost, ts2.URL+compPath, compPath, nil, "", "")
		cResp, err := http.DefaultClient.Do(cReq)
		if err != nil {
			t.Fatal(err)
		}
		cBody, _ := io.ReadAll(cResp.Body)
		cResp.Body.Close()
		if cResp.StatusCode != http.StatusOK {
			t.Fatalf("complete attempt %d failed (%d): %s", attempt, cResp.StatusCode, string(cBody))
		}
		target := &comp1
		if attempt == 1 {
			target = &comp2
		}
		decryptEnvelopeJSON(t, cBody, sessionKey, []byte("complete:"+sessionID+":"+cTS+":"+cNonce), target)
	}
	if comp1.SnapshotName != comp2.SnapshotName {
		t.Fatalf("idempotent complete retry mismatch: %+v vs %+v", comp1, comp2)
	}
	ts2.Close()

	// HIGH-6 regression: Restart server a 3rd time and attempt to replay the completed sessionID!
	srv3, err := NewServer(makeCfg())
	if err != nil {
		t.Fatal(err)
	}
	ts3 := httptest.NewServer(srv3.Handler())
	defer ts3.Close()

	reInitReq, _, _ := signedRequest(t, srv3.crypto, http.MethodPost, ts3.URL+"/api/v1/sessions", "/api/v1/sessions", initBody, "", "")
	reInitResp, err := http.DefaultClient.Do(reInitReq)
	if err != nil {
		t.Fatal(err)
	}
	reInitResp.Body.Close()
	if reInitResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 conflict blocking post-restart replay of completed sessionID, got %d", reInitResp.StatusCode)
	}

	notePath := filepath.Join(backupDir, comp1.VaultDir, comp1.SnapshotName, "中文笔记", "测试.md")
	gotNote, err := os.ReadFile(notePath)
	if err != nil || string(gotNote) != "内容 ok" {
		t.Fatalf("expected plaintext file at %s, got %q err=%v", notePath, string(gotNote), err)
	}
}

func TestServerConcurrencyDeadlockAndSameVaultPublishStress(t *testing.T) {
	backupDir := t.TempDir()
	cfg := &Config{
		Addr:              ":0",
		Password:          "stress-password-2026",
		BackupDir:         backupDir,
		MaxSnapshots:      3,
		SessionTTL:        time.Hour,
		MaxArchiveMB:      100,
		MaxExtractedMB:    200,
		MaxFiles:          1000,
		MaxActiveSessions: 16,
		MaxStagingMB:      512,
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	tsSrv := httptest.NewServer(srv.Handler())
	defer tsSrv.Close()

	stopCleaner := make(chan struct{})
	var cleanWG sync.WaitGroup
	cleanWG.Add(1)
	go func() {
		defer cleanWG.Done()
		for {
			select {
			case <-stopCleaner:
				return
			default:
				srv.sessions.CleanupExpired()
				time.Sleep(5 * time.Millisecond)
			}
		}
	}()

	const workers = 6
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			archive := makeRandomArchive(t, fmt.Sprintf("worker-%d", workerID), 9000)
			chunkSize := 4096
			totalChunks := (len(archive) + chunkSize - 1) / chunkSize
			sum := sha256.Sum256(archive)
			sessionID := fmt.Sprintf("stress_worker_%02d_abcd", workerID)
			salt := make([]byte, 32)
			_, _ = rand.Read(salt)
			sKey, err := srv.crypto.DeriveSessionKey(salt, sessionID)
			if err != nil {
				errCh <- err
				return
			}

			initPayload, _ := json.Marshal(InitPayload{
				VaultName:     "SharedVault",
				TotalSize:     int64(len(archive)),
				ChunkSize:     chunkSize,
				TotalChunks:   totalChunks,
				ArchiveSHA256: hex.EncodeToString(sum[:]),
				FileCount:     2,
				CreatedAt:     time.Now().Format(time.RFC3339),
			})
			sealedInit, _ := EncryptAESGCM(sKey, initPayload, []byte("init:"+sessionID))
			initBody, _ := json.Marshal(initSessionEnvelope{
				SessionID:  sessionID,
				Salt:       base64.StdEncoding.EncodeToString(salt),
				Ciphertext: base64.StdEncoding.EncodeToString(sealedInit),
			})
			req, _, _ := signedRequest(t, srv.crypto, http.MethodPost, tsSrv.URL+"/api/v1/sessions", "/api/v1/sessions", initBody, "", "")
			resp, err := http.DefaultClient.Do(req)
			if err != nil || resp.StatusCode != http.StatusOK {
				errCh <- fmt.Errorf("worker %d init failed: err=%v resp=%v", workerID, err, resp)
				return
			}
			resp.Body.Close()

			for i := 0; i < totalChunks; i++ {
				start := i * chunkSize
				end := min(start+chunkSize, len(archive))
				sealed, _ := EncryptAESGCM(sKey, archive[start:end], []byte(fmt.Sprintf("chunk:%s:%d", sessionID, i)))
				apiPath := fmt.Sprintf("/api/v1/sessions/%s/chunks/%d", sessionID, i)
				cReq, _, _ := signedRequest(t, srv.crypto, http.MethodPut, tsSrv.URL+apiPath, apiPath, sealed, "", "")
				cResp, err := http.DefaultClient.Do(cReq)
				if err != nil || cResp.StatusCode != http.StatusOK {
					errCh <- fmt.Errorf("worker %d chunk %d failed: err=%v resp=%v", workerID, i, err, cResp)
					return
				}
				cResp.Body.Close()
			}

			compPath := fmt.Sprintf("/api/v1/sessions/%s/complete", sessionID)
			fReq, _, _ := signedRequest(t, srv.crypto, http.MethodPost, tsSrv.URL+compPath, compPath, nil, "", "")
			fResp, err := http.DefaultClient.Do(fReq)
			if err != nil || fResp.StatusCode != http.StatusOK {
				b := ""
				if fResp != nil {
					raw, _ := io.ReadAll(fResp.Body)
					b = string(raw)
					fResp.Body.Close()
				}
				errCh <- fmt.Errorf("worker %d complete failed: err=%v body=%s", workerID, err, b)
				return
			}
			fResp.Body.Close()
		}(w)
	}

	wg.Wait()
	close(stopCleaner)
	cleanWG.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrency stress failure: %v", err)
	}

	entries, err := os.ReadDir(filepath.Join(backupDir, "SharedVault"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected exactly 3 snapshots after concurrent stress, got %d", len(entries))
	}
}
