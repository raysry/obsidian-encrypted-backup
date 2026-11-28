export const DEFAULT_PLUGIN_ID = "encrypted-backup";

export interface BackupSettings {
  serverUrl: string;
  password: string;
  rateLimitKBps: number;
  chunkSizeKB: number;
  vaultBackupName: string;
  includeConfigDir: boolean;
  ignorePatterns: string;
  allowInsecureTLS: boolean;
}

export function getDefaultIgnorePatterns(configDir: string): string {
  const cleanDir = configDir.replace(/\\/g, "/").replace(/^(?:\.\/)+/, "").replace(/^\/+|\/+$/g, "");
  const lines = [
    "# Default ignored temporary and noise files (one rule per line)",
    ".trash/",
    ".git/",
    ".DS_Store",
    "Thumbs.db",
  ];
  if (cleanDir) {
    lines.push(
      `${cleanDir}/workspace.json`,
      `${cleanDir}/workspace-mobile.json`,
      `${cleanDir}/cache/`
    );
  }
  return lines.join("\n");
}

export function createDefaultSettings(configDir: string): BackupSettings {
  return {
    serverUrl: "http://127.0.0.1:8765",
    password: "",
    rateLimitKBps: 50,
    chunkSizeKB: 64,
    vaultBackupName: "",
    includeConfigDir: true,
    ignorePatterns: getDefaultIgnorePatterns(configDir),
    allowInsecureTLS: false,
  };
}

export interface ResumeState {
  sessionId: string;
  sessionSaltB64: string;
  serverUrl: string;
  vaultName: string;
  archivePath: string;
  archiveSha256: string;
  totalSize: number;
  chunkSize: number;
  totalChunks: number;
  fileCount: number;
  createdAt: string;
  uploadedChunks: number;
}

export interface PluginPersistedData {
  settings: BackupSettings;
  resumeState: ResumeState | null;
}

export type BackupPhase =
  | "scanning"
  | "packing"
  | "initializing"
  | "uploading"
  | "finalizing"
  | "completed"
  | "paused"
  | "cancelled"
  | "error";

export interface BackupProgress {
  phase: BackupPhase;
  message: string;
  filesScanned: number;
  totalFiles: number;
  bytesSent: number;
  totalBytes: number;
  chunksCompleted: number;
  totalChunks: number;
  currentSpeedBps: number;
  etaSeconds: number | null;
}

export interface PingResult {
  ok: boolean;
  version: string;
  maxSnapshots: number;
  serverTime: string;
  latencyMs: number;
}

export interface SessionStatusPayload {
  session_id: string;
  status: string;
  vault_name: string;
  total_size: number;
  chunk_size: number;
  total_chunks: number;
  received_chunks: number[];
}

export interface CompletePayload {
  snapshot_name: string;
  vault_dir: string;
  files_extracted: number;
  bytes_extracted: number;
  pruned_snapshots: string[] | null;
}

export interface BackupResult {
  snapshotName: string;
  vaultDir: string;
  filesExtracted: number;
  bytesExtracted: number;
  prunedSnapshots: string[];
  skippedFiles: number;
  elapsedMs: number;
  resumed: boolean;
}

export interface ResumableInfo {
  resumeState: ResumeState;
  receivedChunks: number[];
  totalChunks: number;
}
