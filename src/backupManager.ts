import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { BackupClient, BackupClientError, normalizeServerBaseUrl } from "./client.ts";
import { getCachedCryptoEngine, randomSalt, randomSessionId } from "./crypto.ts";
import { IgnoreMatcher } from "./ignore.ts";
import { AbortError, RateLimiter, cancellableSleep } from "./ratelimiter.ts";
import {
  ensurePrivateDirectory,
  fileIdentityKey,
  packVaultToTarGz,
  scanVaultDirectory,
} from "./tar.ts";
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

const SAFE_SESSION_ID_RE = /^[a-zA-Z0-9_-]{8,64}$/;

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

/**
 * Uses a user-private staging directory (not shared /tmp) to prevent symlink hijacking
 * and world-readable session/archive exposure on multi-user systems.
 */
export function getDefaultStagingDir(vaultRoot: string, pluginId = DEFAULT_PLUGIN_ID): string {
  const hash = crypto.createHash("sha256").update(vaultRoot).digest("hex").slice(0, 12);
  const safeId = (pluginId || DEFAULT_PLUGIN_ID).replace(/[^a-zA-Z0-9_-]/g, "_");
  if (process.platform === "win32") {
    const base = process.env.LOCALAPPDATA || os.tmpdir();
    return path.join(base, safeId, "staging", hash);
  }
  const home = os.homedir();
  if (home) {
    return path.join(home, ".cache", safeId, hash);
  }
  const uid = typeof process.getuid === "function" ? String(process.getuid()) : "user";
  return path.join(os.tmpdir(), `${safeId}-${uid}`, hash);
}

/**
 * Deterministically derives and confines a staged archive path strictly inside stagingDir.
 * Never trusts an arbitrary archivePath string persisted in data.json!
 */
export function resolveConfinedArchivePath(stagingDir: string, sessionId: string): string | null {
  if (!SAFE_SESSION_ID_RE.test(sessionId)) {
    return null;
  }
  const resolvedDir = path.resolve(stagingDir);
  const candidate = path.resolve(resolvedDir, `${sessionId}.tar.gz`);
  if (path.dirname(candidate) !== resolvedDir) {
    return null;
  }
  return candidate;
}

export function normalizeRateLimitBytesPerSec(rateLimitKBps: number): number {
  if (!Number.isFinite(rateLimitKBps) || rateLimitKBps <= 0) {
    return 0;
  }
  return Math.max(1024, Math.floor(rateLimitKBps * 1024));
}

export function normalizeChunkSizeBytes(chunkSizeKB: number, rateBytesPerSec = 0): number {
  let clampedKB = Math.max(16, Math.min(1024, Math.floor(chunkSizeKB || 64)));
  if (rateBytesPerSec > 0) {
    const maxChunkKBForRate = Math.max(16, Math.floor((rateBytesPerSec * 90) / 1024));
    clampedKB = Math.min(clampedKB, maxChunkKBForRate);
  }
  return clampedKB * 1024;
}

function sameNormalizedServerUrl(a: string, b: string): boolean {
  try {
    const ua = normalizeServerBaseUrl(a);
    const ub = normalizeServerBaseUrl(b);
    return ua.origin === ub.origin && ua.pathname.replace(/\/+$/, "") === ub.pathname.replace(/\/+$/, "");
  } catch {
    return false;
  }
}

async function collectProtectedSecretFileIds(
  vaultRoot: string,
  configDir: string,
  pluginId: string,
  pluginDir?: string
): Promise<Set<string>> {
  const ids = new Set<string>();
  const dirs = new Set<string>();
  const cleanConfig = configDir.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
  if (cleanConfig) {
    dirs.add(path.join(vaultRoot, ...cleanConfig.split("/"), "plugins", pluginId));
  }
  if (pluginDir) {
    const cleanPDir = pluginDir.replace(/\\/g, "/").replace(/^\/+|\/+$/g, "");
    if (cleanPDir) {
      dirs.add(path.join(vaultRoot, ...cleanPDir.split("/")));
    }
  }

  for (const dir of dirs) {
    let entries: fs.Dirent[];
    try {
      entries = await fs.promises.readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const e of entries) {
      if (!/^(?:data|resume)(?:$|[.\s_-])/i.test(e.name)) continue;
      try {
        const st = await fs.promises.lstat(path.join(dir, e.name));
        if (st.isFile()) {
          const id = fileIdentityKey(st);
          if (id) ids.add(id);
        }
      } catch {
        // ignore missing
      }
    }
  }
  return ids;
}

/**
 * Safely sweeps crash-orphaned .tar.gz archives inside a verified private stagingDir.
 */
export async function cleanupOrphanStagingFiles(
  stagingDir: string,
  activeSessionId?: string | null
): Promise<void> {
  let lst: fs.Stats;
  try {
    lst = await fs.promises.lstat(stagingDir);
  } catch {
    return;
  }
  if (lst.isSymbolicLink() || !lst.isDirectory()) {
    return;
  }
  if (typeof process.getuid === "function" && lst.uid !== process.getuid()) {
    return;
  }

  let entries: fs.Dirent[];
  try {
    entries = await fs.promises.readdir(stagingDir, { withFileTypes: true });
  } catch {
    return;
  }

  const activeName =
    activeSessionId && SAFE_SESSION_ID_RE.test(activeSessionId)
      ? `${activeSessionId}.tar.gz`
      : null;

  for (const e of entries) {
    if (!e.name.endsWith(".tar.gz") || e.name === activeName) {
      continue;
    }
    const full = path.join(stagingDir, e.name);
    try {
      const fstat = await fs.promises.lstat(full);
      if (fstat.isSymbolicLink() || !fstat.isFile()) {
        continue;
      }
      await fs.promises.unlink(full);
    } catch {
      // ignore
    }
  }
}

async function openArchiveReadSafe(archivePath: string): Promise<{ fh: fs.promises.FileHandle; st: fs.Stats }> {
  const flags =
    fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW ?? 0) |
    (fs.constants.O_NONBLOCK ?? 0);
  const fh = await fs.promises.open(archivePath, flags);
  try {
    const st = await fh.stat();
    if (!st.isFile()) {
      await fh.close();
      throw new Error("Staged archive is not a regular file");
    }
    return { fh, st };
  } catch (err) {
    await fh.close().catch(() => {});
    throw err;
  }
}

async function computeFileSha256Hex(filePath: string, signal?: AbortSignal): Promise<string> {
  const h = crypto.createHash("sha256");
  const { fh } = await openArchiveReadSafe(filePath);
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

export function isValidResumeStateSchema(state: unknown): state is ResumeState {
  if (!state || typeof state !== "object") return false;
  const s = state as Partial<ResumeState>;
  if (typeof s.sessionId !== "string" || !SAFE_SESSION_ID_RE.test(s.sessionId)) {
    return false;
  }
  if (typeof s.sessionSaltB64 !== "string" || Buffer.from(s.sessionSaltB64, "base64").length !== 32) {
    return false;
  }
  if (typeof s.serverUrl !== "string" || !s.serverUrl.trim()) return false;
  if (typeof s.archiveSha256 !== "string" || !/^[0-9a-f]{64}$/i.test(s.archiveSha256)) {
    return false;
  }
  if (!Number.isSafeInteger(s.totalSize) || (s.totalSize ?? 0) <= 0) return false;
  if (!Number.isSafeInteger(s.chunkSize) || (s.chunkSize ?? 0) < 4096) return false;
  if (!Number.isSafeInteger(s.totalChunks) || (s.totalChunks ?? 0) <= 0) return false;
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
  engine.zeroize();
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
      false,
      true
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

async function cleanupLocalResumeSafe(
  store: ResumeStateStore,
  stagingDir: string,
  state: ResumeState | null
): Promise<void> {
  if (state && SAFE_SESSION_ID_RE.test(state.sessionId)) {
    // Only ever unlink the confined archive inside stagingDir — NEVER an arbitrary state.archivePath!
    const safePath = resolveConfinedArchivePath(stagingDir, state.sessionId);
    if (safePath) {
      try {
        const lst = await fs.promises.lstat(safePath);
        if (!lst.isSymbolicLink() && lst.isFile()) {
          await fs.promises.unlink(safePath);
        }
      } catch {
        // ignore missing
      }
    }
  }
  await store.saveResumeState(null);
}

/**
 * Checks whether an existing local ResumeState is still valid both locally and on the server.
 */
export async function checkResumableBackup(
  settings: BackupSettings,
  store: ResumeStateStore,
  stagingDir: string,
  expectedVaultName?: string,
  signal?: AbortSignal
): Promise<ResumableInfo | null> {
  const state = store.getResumeState();
  if (!state) return null;

  if (!isValidResumeStateSchema(state)) {
    // Never unlink untrusted paths when schema fails; just clear stored state.
    await store.saveResumeState(null);
    return null;
  }

  if (!sameNormalizedServerUrl(settings.serverUrl, state.serverUrl)) {
    return null;
  }

  const desiredVault = settings.vaultBackupName.trim() || expectedVaultName || "";
  if (desiredVault && state.vaultName && desiredVault !== state.vaultName) {
    return null;
  }

  const confinedPath = resolveConfinedArchivePath(stagingDir, state.sessionId);
  if (!confinedPath) {
    await store.saveResumeState(null);
    return null;
  }

  try {
    const lst = await fs.promises.lstat(confinedPath);
    if (lst.isSymbolicLink() || !lst.isFile() || lst.size !== state.totalSize) {
      await cleanupLocalResumeSafe(store, stagingDir, state);
      return null;
    }
  } catch {
    await cleanupLocalResumeSafe(store, stagingDir, state);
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

  let sessionKey: Buffer | null = null;
  try {
    try {
      const salt = Buffer.from(state.sessionSaltB64, "base64");
      sessionKey = engine.deriveSessionKey(salt, state.sessionId);
    } catch {
      await cleanupLocalResumeSafe(store, stagingDir, state);
      return null;
    }

    const status = await withControlRetry(
      () => client.getSessionStatus(state.sessionId, sessionKey!, signal),
      signal
    );
    if (!status) {
      await cleanupLocalResumeSafe(store, stagingDir, state);
      return null;
    }

    const receivedChunks = validateServerStatusMatchesLocal(state, status);
    return {
      resumeState: { ...state, archivePath: confinedPath },
      receivedChunks,
      totalChunks: status.total_chunks,
    };
  } catch (err) {
    if (
      err instanceof BackupClientError &&
      err.authenticated &&
      ((err.statusCode === 404 && err.code === "session_not_found") ||
        err.code === "session_mismatch")
    ) {
      await cleanupLocalResumeSafe(store, stagingDir, state);
      return null;
    }
    throw err;
  } finally {
    sessionKey?.fill(0);
    engine.zeroize();
    client.destroy();
  }
}

/**
 * Discards local checkpoint safely. Only sends an authenticated DELETE to the server when
 * state.serverUrl matches the current configured settings.serverUrl (prevents SSRF & HMAC exfiltration).
 */
export async function discardResumableBackup(
  settings: BackupSettings,
  store: ResumeStateStore,
  stagingDir: string
): Promise<void> {
  const state = store.getResumeState();
  if (!state) return;

  if (
    isValidResumeStateSchema(state) &&
    settings.password &&
    sameNormalizedServerUrl(settings.serverUrl, state.serverUrl)
  ) {
    const engine = await getCachedCryptoEngine(settings.password).catch(() => null);
    if (engine) {
      let client: BackupClient | null = null;
      try {
        client = new BackupClient({
          serverUrl: settings.serverUrl,
          crypto: engine,
          allowInsecureTLS: settings.allowInsecureTLS,
        });
        await client.abortSession(state.sessionId);
      } catch {
        // Best-effort server cleanup
      } finally {
        engine.zeroize();
        client?.destroy();
      }
    }
  }

  await cleanupLocalResumeSafe(store, stagingDir, isValidResumeStateSchema(state) ? state : null);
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
  let sessionKey: Buffer | null = null;
  let receivedSet = new Set<number>();
  let resumed = false;
  let skippedFiles = 0;

  try {
    if (mode === "resume") {
      const existing = store.getResumeState();
      if (!isValidResumeStateSchema(existing)) {
        await store.saveResumeState(null);
        throw new BackupClientError("No valid resumable backup state was found.", "invalid_resume", 0, false);
      }
      if (!sameNormalizedServerUrl(settings.serverUrl, existing.serverUrl)) {
        throw new BackupClientError(
          "Server URL changed since this backup was paused. Start a fresh backup instead.",
          "url_mismatch",
          0,
          false
        );
      }
      const confinedArchivePath = resolveConfinedArchivePath(stagingDir, existing.sessionId);
      if (!confinedArchivePath) {
        await store.saveResumeState(null);
        throw new BackupClientError("Invalid staged archive location.", "invalid_resume", 0, false);
      }

      state = { ...existing, archivePath: confinedArchivePath };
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
        () => client.getSessionStatus(state!.sessionId, sessionKey!, signal),
        signal
      );
      if (!status) {
        await cleanupLocalResumeSafe(store, stagingDir, state);
        throw new BackupClientError(
          "Server upload session expired or was removed. Please start a fresh backup.",
          "session_not_found",
          404,
          false,
          true
        );
      }
      const validReceived = validateServerStatusMatchesLocal(state, status);
      receivedSet = new Set<number>(validReceived);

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
          const lst = await fs.promises.lstat(confinedArchivePath);
          if (!lst.isSymbolicLink() && lst.isFile() && lst.size === state.totalSize) {
            const actualHash = await computeFileSha256Hex(confinedArchivePath, signal);
            localOk = actualHash === state.archiveSha256.toLowerCase();
          }
        } catch (err) {
          if (err instanceof AbortError) throw err;
          localOk = false;
        }
        if (!localOk) {
          await discardResumableBackup(settings, store, stagingDir);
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
      const prev = store.getResumeState();
      if (prev) {
        await discardResumableBackup(settings, store, stagingDir);
      }
      await ensurePrivateDirectory(stagingDir);
      await cleanupOrphanStagingFiles(stagingDir, null);

      // 1. Scan Vault (including inode-level hardlink protection for own data.json / resume.json)
      emit({ phase: "scanning", message: "Scanning vault files..." });
      const forbiddenFileIds = await collectProtectedSecretFileIds(
        vaultRoot,
        configDir,
        pluginId,
        pluginDir
      );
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
        signal,
        forbiddenFileIds
      );

      // 2. Pack into exclusively created temporary .tar.gz inside private stagingDir
      const sessionId = randomSessionId();
      const archivePath = resolveConfinedArchivePath(stagingDir, sessionId);
      if (!archivePath) {
        throw new Error("Failed to construct confined archive path");
      }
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

    if (receivedSet.size < state.totalChunks) {
      const { fh } = await openArchiveReadSafe(state.archivePath);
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
                err.authenticated &&
                err.statusCode === 404 &&
                err.code === "session_not_found"
              ) {
                await cleanupLocalResumeSafe(store, stagingDir, state);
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

          const nowMs = performance.now();
          if (chunksSinceLastSave >= 20 || nowMs - lastResumeSaveMs >= 5000) {
            chunksSinceLastSave = 0;
            lastResumeSaveMs = nowMs;
            await store.saveResumeState(state).catch(() => {});
          }
          emitUploadProgress();
        }
      } finally {
        await fh.close();
      }
    }

    if (signal?.aborted) {
      throw new AbortError(String(signal.reason ?? "paused"));
    }

    state.uploadedChunks = state.totalChunks;
    await store.saveResumeState(state).catch(() => {});

    // 5. Finalize on server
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
        () => client.completeSession(state!.sessionId, sessionKey!, signal),
        signal,
        2
      );
    } catch (err) {
      // Only wipe local/remote checkpoint on cryptographically AUTHENTICATED server errors!
      if (err instanceof BackupClientError && err.authenticated) {
        if (err.statusCode === 404 && err.code === "session_not_found") {
          await cleanupLocalResumeSafe(store, stagingDir, state);
        } else if (
          err.statusCode === 422 &&
          (err.code === "checksum_mismatch" || err.code === "invalid_archive")
        ) {
          await discardResumableBackup(settings, store, stagingDir);
        }
      }
      throw err;
    }

    // 6. Cleanup local staged archive and resume state
    await cleanupLocalResumeSafe(store, stagingDir, state);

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
    if (isDiscardSignal(err, signal)) {
      if (state) {
        await discardResumableBackup(settings, store, stagingDir);
      }
      throw err instanceof AbortError ? err : new AbortError("discard");
    }
    if (signal?.aborted && !(err instanceof AbortError)) {
      throw new AbortError(String(signal.reason ?? "paused"));
    }
    throw err;
  } finally {
    sessionKey?.fill(0);
    engine.zeroize();
    client.destroy();
  }
}
