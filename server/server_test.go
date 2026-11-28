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
	sig := ce.ComputeRequestSignature(method, apiPath, ts, nonce, body)
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(HeaderTimestamp, ts)
	req.Header.Set(HeaderNonce, nonce)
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

func TestConfigStrictEnvAndPrecedence(t *testing.T) {
	pwdFile := filepath.Join(t.TempDir(), "pw.txt")
	if err := os.WriteFile(pwdFile, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Invalid env var must error instead of silently falling back
	t.Setenv("OEB_MAX_SNAPSHOTS", "unlimited")
	t.Setenv("OEB_PASSWORD", "abc")
	if _, err := LoadConfig([]string{}); err == nil {
		t.Fatal("expected error for invalid OEB_MAX_SNAPSHOTS")
	}

	// Explicit CLI flag overrides bad env var; explicit -password overrides OEB_PASSWORD_FILE
	t.Setenv("OEB_PASSWORD_FILE", pwdFile)
	cfg, err := LoadConfig([]string{"-password", "from-cli", "-max-snapshots", "0"})
	if err != nil {
		t.Fatalf("expected valid config with explicit CLI flags: %v", err)
	}
	if cfg.Password != "from-cli" || cfg.MaxSnapshots != 0 {
		t.Fatalf("unexpected precedence result: password=%q max=%d", cfg.Password, cfg.MaxSnapshots)
	}
}

func TestServerPingAuthReplayAndShortChunkErrorCode(t *testing.T) {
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
	tsSrv := httptest.NewServer(srv.Handler())
	defer tsSrv.Close()

	// 1. Query parameters rejected with 400
	qReq, _, _ := signedRequest(t, srv.crypto, http.MethodPost, tsSrv.URL+"/api/v1/ping?foo=1", "/api/v1/ping", nil, "", "")
	qResp, err := http.DefaultClient.Do(qReq)
	if err != nil {
		t.Fatal(err)
	}
	qResp.Body.Close()
	if qResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on query param, got %d", qResp.StatusCode)
	}

	// 2. Valid ping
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

	decrypted, err := DecryptAESGCM(srv.crypto.pingEncKey, respBody, []byte("ping-resp:"+nowStr+":"+nonce))
	if err != nil {
		t.Fatalf("failed to decrypt ping response: %v", err)
	}
	var pr pingResponse
	if err := json.Unmarshal(decrypted, &pr); err != nil || !pr.OK || pr.Echo != "hello-123" {
		t.Fatalf("unexpected ping response: %+v", pr)
	}

	// 3. Replay same nonce must fail with 401
	replayReq, _, _ := signedRequest(t, srv.crypto, http.MethodPost, tsSrv.URL+"/api/v1/ping", "/api/v1/ping", sealedReq, nowStr, nonce)
	replayResp, err := http.DefaultClient.Do(replayReq)
	if err != nil {
		t.Fatal(err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replay, got %d", replayResp.StatusCode)
	}

	// 4. Wrong password must fail with 401
	wrongCrypto, err := NewCryptoEngine("wrong-password")
	if err != nil {
		t.Fatal(err)
	}
	wrongReq, _, _ := signedRequest(t, wrongCrypto, http.MethodPost, tsSrv.URL+"/api/v1/ping", "/api/v1/ping", sealedReq, "", "")
	wrongResp, err := http.DefaultClient.Do(wrongReq)
	if err != nil {
		t.Fatal(err)
	}
	wrongResp.Body.Close()
	if wrongResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong password, got %d", wrongResp.StatusCode)
	}
}

func TestServerChunkedUploadResumeRestartAndIdempotentComplete(t *testing.T) {
	backupDir := t.TempDir()
	cfg := &Config{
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

	srv1, err := NewServer(cfg)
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

	// 1. Init session on srv1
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

	// Short/truncated chunk body must return 401 (NOT 500!)
	shortPath := fmt.Sprintf("/api/v1/sessions/%s/chunks/0", sessionID)
	shortReq, _, _ := signedRequest(t, srv1.crypto, http.MethodPut, ts1.URL+shortPath, shortPath, []byte("too-short"), "", "")
	shortResp, err := http.DefaultClient.Do(shortReq)
	if err != nil {
		t.Fatal(err)
	}
	shortResp.Body.Close()
	if shortResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for truncated chunk ciphertext, got %d", shortResp.StatusCode)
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

	// 2. Upload chunk 0 only, then restart server!
	uploadChunk(ts1.URL, srv1.crypto, 0)
	ts1.Close()

	// 3. Boot new Server instance pointing to same backupDir
	srv2, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(srv2.Handler())
	defer ts2.Close()

	statusPath := fmt.Sprintf("/api/v1/sessions/%s/status", sessionID)
	sReq, sTS, sNonce := signedRequest(t, srv2.crypto, http.MethodGet, ts2.URL+statusPath, statusPath, nil, "", "")
	sResp, err := http.DefaultClient.Do(sReq)
	if err != nil || sResp.StatusCode != http.StatusOK {
		t.Fatalf("status after restart failed: err=%v status=%v", err, sResp)
	}
	sBody, _ := io.ReadAll(sResp.Body)
	sResp.Body.Close()
	var st SessionStatusPayload
	decryptEnvelopeJSON(t, sBody, sessionKey, []byte("status:"+sessionID+":"+sTS+":"+sNonce), &st)
	if len(st.ReceivedChunks) != 1 || st.ReceivedChunks[0] != 0 {
		t.Fatalf("expected received_chunks [0] after restart, got %v", st.ReceivedChunks)
	}

	// 4. Upload remaining chunks on srv2
	for i := 1; i < totalChunks; i++ {
		uploadChunk(ts2.URL, srv2.crypto, i)
	}

	// 5. Complete session AND test idempotent retry of /complete!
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
	if comp1.SnapshotName != comp2.SnapshotName || comp1.FilesExtracted != comp2.FilesExtracted {
		t.Fatalf("idempotent complete retry mismatch: %+v vs %+v", comp1, comp2)
	}

	// Verify plaintext extracted snapshot exists on disk!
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

	// Continuously hammer CleanupExpired concurrently with 6 simultaneous backups to the SAME vault!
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

	// Verify exactly MaxSnapshots=3 clean snapshots remain on disk with zero .tmp-/.deleting- leftovers
	entries, err := os.ReadDir(filepath.Join(backupDir, "SharedVault"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("expected exactly 3 snapshots after concurrent stress, got %d", len(entries))
	}
}
