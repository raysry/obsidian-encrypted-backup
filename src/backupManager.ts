import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { BackupClient, BackupClientError } from "./client.ts";
import { getCachedCryptoEngine, randomSalt, randomSessionId } from "./crypto.ts";
import { IgnoreMatcher } from "./ignore.ts";
import { AbortError, RateLimiter, cancellableSleep } from "./ratelimiter.ts";
import { packVaultToTarGz, scanVaultDirectory } from "./tar.ts";
import {
  DEFAULT_PLUGIN_ID,
  type BackupProgress,
  type BackupResult,
  type BackupSettings,
  type PingResult,
  type ResumableInfo,
  type ResumeState,
  type SessionStatusPayload,
} from "./types.ts";

export interface ResumeStateStore {
  getResumeState(): ResumeState | null;
  saveResumeState(state: ResumeState | null): Promise<void>;
}

export interface BackupRunOptions {
  vaultRoot: string;
  vaultName: string;
  configDir: string;
  pluginId?: string;
  pluginDir?: string;
  settings: BackupSettings;
  store: ResumeStateStore;
  stagingRootDir?: string;
  mode: "fresh" | "resume";
  onProgress?: (progress: BackupProgress) => void;
  signal?: AbortSignal;
  maxChunkRetries?: number;
}

/**
 * Anchored sliding-window throughput estimator with attempt rollback support.
 * Avoids fencepost double-counting and single-sample spikes on slow uplinks.
 */
class SpeedTracker {
  private readonly samples: Array<{ t: number; bytes: number; attemptId: number }> = [];
  private readonly windowMs = 5000;
  private startMs: number | null = null;
  private nextAttemptId = 1;

  beginAttempt(): number {
    const now = performance.now();
    if (this.startMs === null) {
      this.startMs = now;
    }
    return this.nextAttemptId++;
  }

  record(bytes: number, attemptId: number): void {
    const now = performance.now();
    if (this.startMs === null) {
      this.startMs = now;
    }
    this.samples.push({ t: now, bytes, attemptId });
    this.prune(now);
  }

  discardAttempt(attemptId: number): void {
    for (let i = this.samples.length - 1; i >= 0; i--) {
      if (this.samples[i].attemptId === attemptId) {
        this.samples.splice(i, 1);
      }
    }
  }

  getSpeedBps(): number {
    const now = performance.now();
    this.prune(now);
    if (this.samples.length === 0 || this.startMs === null) {
      return 0;
    }
    let total = 0;
    for (const s of this.samples) {
      total += s.bytes;
    }
    const elapsedSinceStart = now - this.startMs;
    const spanMs = Math.max(500, Math.min(this.windowMs, elapsedSinceStart));
    return (total / spanMs) * 1000;
  }

  private prune(now: number): void {
    const cutoff = now - this.windowMs;
    while (this.samples.length > 0 && this.samples[0].t < cutoff) {
      this.samples.shift();
    }
  }
}

export function getDefaultStagingDir(vaultRoot: string, pluginId = DEFAULT_PLUGIN_ID): string {
  const hash = crypto.createHash("sha256").update(vaultRoot).digest("hex").slice(0, 12);
  return path.join(os.tmpdir(), pluginId || DEFAULT_PLUGIN_ID, hash);
}

export function normalizeRateLimitBytesPerSec(rateLimitKBps: number): number {
  if (!Number.isFinite(rateLimitKBps) || rateLimitKBps <= 0) {
    return 0;
  }
  // Minimum active rate limit is 1 KB/s (1024 B/s) to prevent tiny floats flooring to 0 (unlimited).
  return Math.max(1024, Math.floor(rateLimitKBps * 1024));
}

export function normalizeChunkSizeBytes(chunkSizeKB: number, rateBytesPerSec = 0): number {
  let clampedKB = Math.max(16, Math.min(1024, Math.floor(chunkSizeKB || 64)));
  // At very low transfer speeds, cap effective chunk size so each chunk finishes within ~90s.
  if (rateBytesPerSec > 0) {
    const maxChunkKBForRate = Math.max(16, Math.floor((rateBytesPerSec * 90) / 1024));
    clampedKB = Math.min(clampedKB, maxChunkKBForRate);
  }
  return clampedKB * 1024;
}

/**
 * Sweeps crash-orphaned .tar.gz archives in stagingDir that are not referenced by activeArchivePath.
 */
export async function cleanupOrphanStagingFiles(
  stagingDir: string,
  activeArchivePath?: string | null
): Promise<void> {
  let entries: fs.Dirent[];
  try {
    entries = await fs.promises.readdir(stagingDir, { withFileTypes: true });
  } catch {
    return;
  }
  const activeResolved = activeArchivePath ? path.resolve(activeArchivePath) : null;
  for (const e of entries) {
    if (!e.isFile() || !e.name.endsWith(".tar.gz")) {
      continue;
    }
    const full = path.resolve(stagingDir, e.name);
    if (activeResolved && full === activeResolved) {
      continue;
    }
    await fs.promises.unlink(full).catch(() => {});
  }
}

async function computeFileSha256Hex(filePath: string, signal?: AbortSignal): Promise<string> {
  const h = crypto.createHash("sha256");
  const fh = await fs.promises.open(filePath, "r");
  try {
    const buf = Buffer.allocUnsafe(128 * 1024);
    let offset = 0;
    while (true) {
      if (signal?.aborted) {
        throw new AbortError(String(signal.reason ?? "aborted"));
      }
      const { bytesRead } = await fh.read(buf, 0, buf.length, offset);
      if (bytesRead === 0) break;
      h.update(buf.subarray(0, bytesRead));
      offset += bytesRead;
    }
    return h.digest("hex");
  } finally {
    await fh.close();
  }
}

function isValidResumeStateSchema(state: ResumeState | null): state is ResumeState {
  if (!state || typeof state !== "object") return false;
  if (typeof state.sessionId !== "string" || !/^[a-zA-Z0-9_-]{8,64}$/.test(state.sessionId)) {
    return false;
  }
  if (typeof state.sessionSaltB64 !== "string" || Buffer.from(state.sessionSaltB64, "base64").length !== 32) {
    return false;
  }
  if (typeof state.serverUrl !== "string" || !state.serverUrl.trim()) return false;
  if (typeof state.archivePath !== "string" || !state.archivePath) return false;
  if (typeof state.archiveSha256 !== "string" || !/^[0-9a-f]{64}$/i.test(state.archiveSha256)) {
    return false;
  }
  if (!Number.isSafeInteger(state.totalSize) || state.totalSize <= 0) return false;
  if (!Number.isSafeInteger(state.chunkSize) || state.chunkSize < 4096) return false;
  if (!Number.isSafeInteger(state.totalChunks) || state.totalChunks <= 0) return false;
  return true;
}

function isDiscardSignal(err: unknown, signal?: AbortSignal): boolean {
  if (err instanceof AbortError && err.reason === "discard") return true;
  if (signal?.aborted && String(signal.reason) === "discard") return true;
  return false;
}

async function withControlRetry<T>(
  fn: () => Promise<T>,
  signal?: AbortSignal,
  maxRetries = 2
): Promise<T> {
  let attempt = 0;
  while (true) {
    try {
      return await fn();
    } catch (err) {
      if (err instanceof AbortError || signal?.aborted) {
        throw err instanceof AbortError ? err : new AbortError(String(signal?.reason ?? "aborted"));
      }
      const retryable = err instanceof BackupClientError ? err.retryable : false;
      attempt++;
      if (!retryable || attempt > maxRetries) {
        throw err;
      }
      const delayMs = 1000 * attempt + Math.floor(Math.random() * 300);
      await cancellableSleep(delayMs, signal);
    }
  }
}

export async function testServerConnection(
  settings: BackupSettings,
  signal?: AbortSignal
): Promise<PingResult> {
  if (!settings.password) {
    throw new BackupClientError("Please enter your encryption password first.", "missing_password", 0, false);
  }
  const engine = await getCachedCryptoEngine(settings.password);
  const client = new BackupClient({
    serverUrl: settings.serverUrl,
    crypto: engine,
    allowInsecureTLS: settings.allowInsecureTLS,
  });
  try {
    return await client.ping(signal);
  } finally {
    client.destroy();
  }
}

function validateServerStatusMatchesLocal(
  state: ResumeState,
  status: SessionStatusPayload
): number[] {
  if (
    status.total_size !== state.totalSize ||
    status.chunk_size !== state.chunkSize ||
    status.total_chunks !== state.totalChunks
  ) {
    throw new BackupClientError(
      "Server session metadata does not match local resume state.",
      "session_mismatch",
      0,
      false
    );
  }
  const clean: number[] = [];
  const seen = new Set<number>();
  for (const idx of status.received_chunks ?? []) {
    if (Number.isInteger(idx) && idx >= 0 && idx < state.totalChunks && !seen.has(idx)) {
      seen.add(idx);
      clean.push(idx);
    }
  }
  return clean;
}

/**
 * Checks whether an existing local ResumeState is still valid both locally and on the server.
 */
export async function checkResumableBackup(
  settings: BackupSettings,
  store: ResumeStateStore,
  expectedVaultName?: string,
  signal?: AbortSignal
): Promise<ResumableInfo | null> {
  const state = store.getResumeState();
  if (!state) return null;

  if (!isValidResumeStateSchema(state)) {
    await cleanupLocalResume(store, state);
    return null;
  }

  const normCurrentUrl = settings.serverUrl.trim().replace(/\/+$/, "");
  const normStateUrl = state.serverUrl.trim().replace(/\/+$/, "");
  if (normCurrentUrl !== normStateUrl) {
    return null;
  }

  const desiredVault = settings.vaultBackupName.trim() || expectedVaultName || "";
  if (desiredVault && state.vaultName && desiredVault !== state.vaultName) {
    return null;
  }

  // Verify local staged archive exists with expected size
  try {
    const st = await fs.promises.stat(state.archivePath);
    if (!st.isFile() || st.size !== state.totalSize) {
      await cleanupLocalResume(store, state);
      return null;
    }
  } catch {
    await cleanupLocalResume(store, state);
    return null;
  }

  if (!settings.password) {
    return null;
  }

  const engine = await getCachedCryptoEngine(settings.password);
  const client = new BackupClient({
    serverUrl: settings.serverUrl,
    crypto: engine,
    allowInsecureTLS: settings.allowInsecureTLS,
  });

  try {
    let sessionKey: Buffer;
    try {
      const salt = Buffer.from(state.sessionSaltB64, "base64");
      sessionKey = engine.deriveSessionKey(salt, state.sessionId);
    } catch {
      await cleanupLocalResume(store, state);
      return null;
    }

    const status = await withControlRetry(
      () => client.getSessionStatus(state.sessionId, sessionKey, signal),
      signal
    );
    if (!status) {
      await cleanupLocalResume(store, state);
      return null;
    }

    const receivedChunks = validateServerStatusMatchesLocal(state, status);
    return {
      resumeState: state,
      receivedChunks,
      totalChunks: status.total_chunks,
    };
  } catch (err) {
    if (
      err instanceof BackupClientError &&
      ((err.statusCode === 404 && err.code === "session_not_found") ||
        err.code === "session_mismatch")
    ) {
      await cleanupLocalResume(store, state);
      return null;
    }
    throw err;
  } finally {
    client.destroy();
  }
}

export async function discardResumableBackup(
  settings: BackupSettings,
  store: ResumeStateStore
): Promise<void> {
  const state = store.getResumeState();
  if (!state) return;

  // Target the original session's server URL, falling back to current settings.
  const targetUrl = (state.serverUrl || settings.serverUrl || "").trim();
  if (settings.password && targetUrl && /^[a-zA-Z0-9_-]{8,64}$/.test(state.sessionId)) {
    const engine = await getCachedCryptoEngine(settings.password).catch(() => null);
    if (engine) {
      let client: BackupClient | null = null;
      try {
        client = new BackupClient({
          serverUrl: targetUrl,
          crypto: engine,
          allowInsecureTLS: settings.allowInsecureTLS,
        });
        await client.abortSession(state.sessionId);
      } catch {
        // Best-effort server cleanup
      } finally {
        client?.destroy();
      }
    }
  }

  await cleanupLocalResume(store, state);
}

async function cleanupLocalResume(store: ResumeStateStore, state: ResumeState): Promise<void> {
  if (state.archivePath) {
    await fs.promises.unlink(state.archivePath).catch(() => {});
  }
  await store.saveResumeState(null);
}

/**
 * Runs a full fresh backup or resumes a paused/interrupted backup session.
 */
export async function runBackup(options: BackupRunOptions): Promise<BackupResult> {
  const {
    vaultRoot,
    vaultName,
    configDir,
    pluginId = DEFAULT_PLUGIN_ID,
    pluginDir,
    store,
    mode,
    onProgress,
    signal,
    maxChunkRetries = 5,
  } = options;

  // Snapshot settings so mid-backup UI edits cannot mutate this run's parameters.
  const settings: BackupSettings = { ...options.settings };

  if (!settings.serverUrl.trim()) {
    throw new BackupClientError("Please configure the backup server URL in settings.", "missing_url", 0, false);
  }
  if (!settings.password) {
    throw new BackupClientError("Please configure the encryption password in settings.", "missing_password", 0, false);
  }

  const startTime = performance.now();
  const engine = await getCachedCryptoEngine(settings.password);
  const client = new BackupClient({
    serverUrl: settings.serverUrl,
    crypto: engine,
    allowInsecureTLS: settings.allowInsecureTLS,
  });

  const targetVaultName = settings.vaultBackupName.trim() || vaultName || "obsidian-vault";
  const stagingDir = options.stagingRootDir ?? getDefaultStagingDir(vaultRoot, pluginId);

  const emit = (p: Partial<BackupProgress> & { phase: BackupProgress["phase"]; message: string }) => {
    onProgress?.({
      filesScanned: 0,
      totalFiles: 0,
      bytesSent: 0,
      totalBytes: 0,
      chunksCompleted: 0,
      totalChunks: 0,
      currentSpeedBps: 0,
      etaSeconds: null,
      ...p,
    });
  };

  let state: ResumeState | null = null;
  let sessionKey: Buffer;
  let receivedSet = new Set<number>();
  let resumed = false;
  let skippedFiles = 0;

  try {
    if (mode === "resume") {
      const existing = store.getResumeState();
      if (!isValidResumeStateSchema(existing)) {
        if (existing) await cleanupLocalResume(store, existing);
        throw new BackupClientError("No valid resumable backup state was found.", "invalid_resume", 0, false);
      }
      const normCurrentUrl = settings.serverUrl.trim().replace(/\/+$/, "");
      const normStateUrl = existing.serverUrl.trim().replace(/\/+$/, "");
      if (normCurrentUrl !== normStateUrl) {
        throw new BackupClientError(
          "Server URL changed since this backup was paused. Start a fresh backup instead.",
          "url_mismatch",
          0,
          false
        );
      }

      state = existing;
      const salt = Buffer.from(state.sessionSaltB64, "base64");
      sessionKey = engine.deriveSessionKey(salt, state.sessionId);

      emit({
        phase: "initializing",
        message: "Checking server resume progress...",
        totalFiles: state.fileCount,
        totalBytes: state.totalSize,
        totalChunks: state.totalChunks,
      });

      const status = await withControlRetry(
        () => client.getSessionStatus(state!.sessionId, sessionKey, signal),
        signal
      );
      if (!status) {
        await cleanupLocalResume(store, state);
        throw new BackupClientError(
          "Server upload session expired or was removed. Please start a fresh backup.",
          "session_not_found",
          404,
          false
        );
      }
      const validReceived = validateServerStatusMatchesLocal(state, status);
      receivedSet = new Set<number>(validReceived);

      // Verify local archive integrity before uploading remaining chunks so corruption never loops 422.
      if (receivedSet.size < state.totalChunks) {
        emit({
          phase: "initializing",
          message: "Verifying local staged archive checksum...",
          totalFiles: state.fileCount,
          totalBytes: state.totalSize,
          chunksCompleted: receivedSet.size,
          totalChunks: state.totalChunks,
        });
        let localOk = false;
        try {
          const st = await fs.promises.stat(state.archivePath);
          if (st.isFile() && st.size === state.totalSize) {
            const actualHash = await computeFileSha256Hex(state.archivePath, signal);
            localOk = actualHash === state.archiveSha256.toLowerCase();
          }
        } catch (err) {
          if (err instanceof AbortError) throw err;
          localOk = false;
        }
        if (!localOk) {
          await discardResumableBackup(settings, store);
          throw new BackupClientError(
            "Local staged archive is missing or corrupted. Cleared stale resume state; please start a fresh backup.",
            "local_archive_corrupt",
            0,
            false
          );
        }
      }
      resumed = true;
    } else {
      // Discard any previous resume state and sweep orphaned temp archives
      const prev = store.getResumeState();
      if (prev) {
        await discardResumableBackup(settings, store);
      }
      await cleanupOrphanStagingFiles(stagingDir, null);

      // 1. Scan Vault
      emit({ phase: "scanning", message: "Scanning vault files..." });
      const matcher = new IgnoreMatcher({
        configDir,
        includeConfigDir: settings.includeConfigDir,
        patternsText: settings.ignorePatterns,
        pluginId,
        pluginDir,
      });
      const scan = await scanVaultDirectory(
        vaultRoot,
        matcher,
        (count) => {
          emit({
            phase: "scanning",
            message: `Scanning vault files... ${count} files found`,
            filesScanned: count,
          });
        },
        signal
      );

      // 2. Pack into temporary .tar.gz archive
      const sessionId = randomSessionId();
      const archivePath = path.join(stagingDir, `${sessionId}.tar.gz`);
      emit({
        phase: "packing",
        message: `Compressing ${scan.fileCount} files...`,
        filesScanned: 0,
        totalFiles: scan.fileCount,
      });

      const pack = await packVaultToTarGz(
        scan,
        archivePath,
        (packed, total) => {
          emit({
            phase: "packing",
            message: `Compressing vault (${packed} / ${total})...`,
            filesScanned: packed,
            totalFiles: total,
          });
        },
        signal
      );
      skippedFiles = pack.skippedFiles;

      // 3. Init upload session with fresh random salt
      const rateBytesPerSec = normalizeRateLimitBytesPerSec(settings.rateLimitKBps);
      const chunkSize = normalizeChunkSizeBytes(settings.chunkSizeKB, rateBytesPerSec);
      const totalChunks = Math.ceil(pack.totalSize / chunkSize);
      const salt = randomSalt();
      const createdAt = new Date().toISOString();

      emit({
        phase: "initializing",
        message: "Initializing encrypted upload session...",
        totalFiles: pack.fileCount,
        totalBytes: pack.totalSize,
        totalChunks,
      });

      try {
        const initRes = await withControlRetry(
          () =>
            client.initSession(
              sessionId,
              salt,
              {
                vault_name: targetVaultName,
                total_size: pack.totalSize,
                chunk_size: chunkSize,
                total_chunks: totalChunks,
                archive_sha256: pack.sha256,
                file_count: pack.fileCount,
                created_at: createdAt,
              },
              signal
            ),
          signal
        );
        sessionKey = initRes.sessionKey;
        receivedSet = new Set<number>(initRes.status.received_chunks ?? []);
      } catch (err) {
        await fs.promises.unlink(archivePath).catch(() => {});
        throw err;
      }

      state = {
        sessionId,
        sessionSaltB64: salt.toString("base64"),
        serverUrl: settings.serverUrl.trim().replace(/\/+$/, ""),
        vaultName: targetVaultName,
        archivePath,
        archiveSha256: pack.sha256,
        totalSize: pack.totalSize,
        chunkSize,
        totalChunks,
        fileCount: pack.fileCount,
        createdAt,
        uploadedChunks: receivedSet.size,
      };
      await store.saveResumeState(state);
    }

    // 4. Upload missing chunks with rate limiting and retry
    const rateBytesPerSec = normalizeRateLimitBytesPerSec(settings.rateLimitKBps);
    const rateLimiter = new RateLimiter(rateBytesPerSec);
    const speedTracker = new SpeedTracker();

    let alreadyUploadedBytes = 0;
    for (const idx of receivedSet) {
      const startOff = idx * state.chunkSize;
      const len = Math.min(state.chunkSize, state.totalSize - startOff);
      if (len > 0) alreadyUploadedBytes += len;
    }

    let completedChunks = receivedSet.size;
    let bytesSentSoFar = alreadyUploadedBytes;
    let lastResumeSaveMs = performance.now();
    let chunksSinceLastSave = 0;

    const emitUploadProgress = (extraMsg?: string) => {
      const speed = speedTracker.getSpeedBps();
      const remaining = Math.max(0, state!.totalSize - bytesSentSoFar);
      const eta = speed > 100 ? Math.ceil(remaining / speed) : null;
      emit({
        phase: "uploading",
        message:
          extraMsg ??
          `Uploading encrypted chunks (${completedChunks} / ${state!.totalChunks})...`,
        totalFiles: state!.fileCount,
        bytesSent: Math.min(bytesSentSoFar, state!.totalSize),
        totalBytes: state!.totalSize,
        chunksCompleted: completedChunks,
        totalChunks: state!.totalChunks,
        currentSpeedBps: speed,
        etaSeconds: eta,
      });
    };

    emitUploadProgress();

    // Only open staged archive when there are remaining chunks to upload.
    if (receivedSet.size < state.totalChunks) {
      const fh = await fs.promises.open(state.archivePath, "r");
      try {
        for (let idx = 0; idx < state.totalChunks; idx++) {
          if (receivedSet.has(idx)) {
            continue;
          }
          if (signal?.aborted) {
            throw new AbortError(String(signal.reason ?? "paused"));
          }

          const offset = idx * state.chunkSize;
          const chunkLen = Math.min(state.chunkSize, state.totalSize - offset);
          const chunkBuf = Buffer.allocUnsafe(chunkLen);
          let readTotal = 0;
          while (readTotal < chunkLen) {
            const { bytesRead } = await fh.read(
              chunkBuf,
              readTotal,
              chunkLen - readTotal,
              offset + readTotal
            );
            if (bytesRead === 0) {
              throw new Error(`Failed to read chunk ${idx} from local staged archive (file truncated).`);
            }
            readTotal += bytesRead;
          }

          let attempt = 0;
          while (true) {
            let attemptWireBytes = 0;
            const baseBytesBeforeChunk = bytesSentSoFar;
            const attemptId = speedTracker.beginAttempt();
            try {
              await client.uploadChunk(
                state.sessionId,
                sessionKey,
                idx,
                chunkBuf,
                rateLimiter,
                (delta) => {
                  attemptWireBytes += delta;
                  speedTracker.record(delta, attemptId);
                  bytesSentSoFar = Math.min(
                    state!.totalSize,
                    baseBytesBeforeChunk + Math.min(attemptWireBytes, chunkLen)
                  );
                  emitUploadProgress();
                },
                signal
              );
              bytesSentSoFar = baseBytesBeforeChunk + chunkLen;
              break;
            } catch (err) {
              bytesSentSoFar = baseBytesBeforeChunk;
              speedTracker.discardAttempt(attemptId);

              if (err instanceof AbortError || signal?.aborted) {
                throw err instanceof AbortError
                  ? err
                  : new AbortError(String(signal?.reason ?? "aborted"));
              }
              if (
                err instanceof BackupClientError &&
                err.statusCode === 404 &&
                err.code === "session_not_found"
              ) {
                await cleanupLocalResume(store, state);
                throw err;
              }
              const retryable = err instanceof BackupClientError ? err.retryable : true;
              attempt++;
              if (!retryable || attempt > maxChunkRetries) {
                throw err;
              }
              const backoffMs =
                Math.min(10_000, 1000 * Math.pow(2, attempt - 1)) +
                Math.floor(Math.random() * 400);
              emitUploadProgress(
                `Chunk ${idx + 1}/${state.totalChunks} failed transiently; retrying in ${(backoffMs / 1000).toFixed(1)}s (attempt ${attempt}/${maxChunkRetries})...`
              );
              await cancellableSleep(backoffMs, signal);
            }
          }

          completedChunks++;
          state.uploadedChunks = completedChunks;
          chunksSinceLastSave++;

          // Throttle local data.json resume saves (server bitset is source of truth).
          const nowMs = performance.now();
          if (chunksSinceLastSave >= 20 || nowMs - lastResumeSaveMs >= 5000) {
            chunksSinceLastSave = 0;
            lastResumeSaveMs = nowMs;
            await store.saveResumeState(state).catch(() => {});
          }
          emitUploadProgress();
        }
      } finally {
        // Always close file handle BEFORE outer catch can unlink on Windows!
        await fh.close();
      }
    }

    if (signal?.aborted) {
      throw new AbortError(String(signal.reason ?? "paused"));
    }

    // Persist final chunk count before finalizing
    state.uploadedChunks = state.totalChunks;
    await store.saveResumeState(state).catch(() => {});

    // 5. Finalize on server (idempotent receipt cache allows safe retry on transient errors)
    emit({
      phase: "finalizing",
      message: "Upload complete. Server is verifying checksum and extracting plaintext snapshot...",
      totalFiles: state.fileCount,
      bytesSent: state.totalSize,
      totalBytes: state.totalSize,
      chunksCompleted: state.totalChunks,
      totalChunks: state.totalChunks,
      currentSpeedBps: 0,
      etaSeconds: 0,
    });

    let completeRes;
    try {
      completeRes = await withControlRetry(
        () => client.completeSession(state!.sessionId, sessionKey, signal),
        signal,
        2
      );
    } catch (err) {
      if (err instanceof BackupClientError) {
        if (err.statusCode === 404 && err.code === "session_not_found") {
          await cleanupLocalResume(store, state);
        } else if (
          err.statusCode === 422 &&
          (err.code === "checksum_mismatch" || err.code === "invalid_archive")
        ) {
          await discardResumableBackup(settings, store);
        }
      }
      throw err;
    }

    // 6. Cleanup local staged archive and resume state
    await cleanupLocalResume(store, state);

    const result: BackupResult = {
      snapshotName: completeRes.snapshot_name,
      vaultDir: completeRes.vault_dir,
      filesExtracted: completeRes.files_extracted,
      bytesExtracted: completeRes.bytes_extracted,
      prunedSnapshots: completeRes.pruned_snapshots ?? [],
      skippedFiles,
      elapsedMs: Math.round(performance.now() - startTime),
      resumed,
    };

    emit({
      phase: "completed",
      message: `Backup completed! Snapshot: ${result.vaultDir}/${result.snapshotName} (${result.filesExtracted} files)`,
      totalFiles: result.filesExtracted,
      bytesSent: state.totalSize,
      totalBytes: state.totalSize,
      chunksCompleted: state.totalChunks,
      totalChunks: state.totalChunks,
      currentSpeedBps: 0,
      etaSeconds: 0,
    });

    return result;
  } catch (err) {
    // Handle discard cleanup uniformly across ALL phases after fh is guaranteed closed.
    if (isDiscardSignal(err, signal)) {
      if (state) {
        await discardResumableBackup(settings, store);
      }
      throw err instanceof AbortError ? err : new AbortError("discard");
    }
    if (signal?.aborted && !(err instanceof AbortError)) {
      throw new AbortError(String(signal.reason ?? "paused"));
    }
    throw err;
  } finally {
    client.destroy();
  }
}
