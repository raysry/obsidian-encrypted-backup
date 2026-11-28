import { FileSystemAdapter, Notice, Plugin } from "obsidian";
import {
  checkResumableBackup,
  cleanupOrphanStagingFiles,
  getDefaultStagingDir,
  isValidResumeStateSchema,
  runBackup,
  testServerConnection,
  type ResumeStateStore,
} from "./backupManager.ts";
import { clearCachedCryptoEngine } from "./crypto.ts";
import { BackupProgressModal, ResumeChoiceModal } from "./progressModal.ts";
import { AbortError } from "./ratelimiter.ts";
import { BackupSettingTab } from "./settings.ts";
import {
  createDefaultSettings,
  type BackupProgress,
  type BackupSettings,
  type PluginPersistedData,
  type ResumeState,
} from "./types.ts";

function sanitizeLoadedSettings(
  raw: Partial<BackupSettings> | undefined,
  configDir: string
): BackupSettings {
  const defaults = createDefaultSettings(configDir);
  if (!raw || typeof raw !== "object") {
    return defaults;
  }

  const rate =
    typeof raw.rateLimitKBps === "number" &&
    Number.isFinite(raw.rateLimitKBps) &&
    (raw.rateLimitKBps === 0 || raw.rateLimitKBps >= 1)
      ? raw.rateLimitKBps
      : defaults.rateLimitKBps;

  const chunk =
    typeof raw.chunkSizeKB === "number" &&
    Number.isSafeInteger(raw.chunkSizeKB) &&
    raw.chunkSizeKB >= 16 &&
    raw.chunkSizeKB <= 1024
      ? raw.chunkSizeKB
      : defaults.chunkSizeKB;

  return {
    serverUrl: typeof raw.serverUrl === "string" ? raw.serverUrl : defaults.serverUrl,
    password: typeof raw.password === "string" ? raw.password : defaults.password,
    rateLimitKBps: rate,
    chunkSizeKB: chunk,
    vaultBackupName:
      typeof raw.vaultBackupName === "string" ? raw.vaultBackupName : defaults.vaultBackupName,
    includeConfigDir:
      typeof raw.includeConfigDir === "boolean" ? raw.includeConfigDir : defaults.includeConfigDir,
    ignorePatterns:
      typeof raw.ignorePatterns === "string" ? raw.ignorePatterns : defaults.ignorePatterns,
    allowInsecureTLS:
      typeof raw.allowInsecureTLS === "boolean" ? raw.allowInsecureTLS : defaults.allowInsecureTLS,
  };
}

export default class EncryptedBackupPlugin extends Plugin implements ResumeStateStore {
  settings: BackupSettings = createDefaultSettings("");
  private resumeState: ResumeState | null = null;

  private isRunning = false;
  private isUnloaded = false;
  private saveQueue: Promise<void> = Promise.resolve();
  private abortController: AbortController | null = null;
  private pingAbortController: AbortController | null = null;
  private progressModal: BackupProgressModal | null = null;
  private resumeChoiceModal: ResumeChoiceModal | null = null;
  private statusBarEl: HTMLElement | null = null;

  async onload(): Promise<void> {
    this.isUnloaded = false;
    await this.loadPluginData();

    const adapter = this.app.vault.adapter;
    if (adapter instanceof FileSystemAdapter) {
      const stagingDir = getDefaultStagingDir(adapter.getBasePath(), this.manifest.id);
      void cleanupOrphanStagingFiles(stagingDir, this.resumeState?.sessionId ?? null);
    }

    this.addRibbonIcon("cloud-upload", "Run one-shot vault backup", () => {
      void this.triggerBackup();
    });

    this.addCommand({
      id: "run-backup",
      name: "Run one-shot vault backup",
      callback: () => {
        void this.triggerBackup();
      },
    });

    this.addCommand({
      id: "test-server-connection",
      name: "Test backup server connection",
      callback: () => {
        void this.runQuickConnectionTest();
      },
    });

    this.statusBarEl = this.addStatusBarItem();
    this.statusBarEl.addClass("oeb-status-bar", "oeb-hidden");
    this.registerDomEvent(this.statusBarEl, "click", () => {
      if (this.isRunning && this.progressModal) {
        this.progressModal.openIfClosed();
      }
    });

    this.addSettingTab(new BackupSettingTab(this.app, this));
  }

  onunload(): void {
    this.isUnloaded = true;
    if (this.abortController) {
      this.abortController.abort("paused");
      this.abortController = null;
    }
    if (this.pingAbortController) {
      this.pingAbortController.abort("unloaded");
      this.pingAbortController = null;
    }
    this.resumeChoiceModal?.close();
    this.resumeChoiceModal = null;
    this.progressModal?.close();
    this.progressModal = null;
    this.statusBarEl = null;
    // Clear in-memory password reference and zeroize cached derived keys on unload.
    this.settings.password = "";
    clearCachedCryptoEngine();
  }

  isBackupRunning(): boolean {
    return this.isRunning;
  }

  getResumeState(): ResumeState | null {
    return this.resumeState;
  }

  async saveResumeState(state: ResumeState | null): Promise<void> {
    this.resumeState = state;
    await this.savePluginData();
  }

  async loadPluginData(): Promise<void> {
    const loaded = (await this.loadData()) as Partial<PluginPersistedData> | null;
    this.settings = sanitizeLoadedSettings(loaded?.settings, this.app.vault.configDir);
    this.resumeState = isValidResumeStateSchema(loaded?.resumeState) ? loaded.resumeState : null;
  }

  savePluginData(): Promise<void> {
    const next = this.saveQueue.then(async () => {
      if (this.isUnloaded) return;
      const payload: PluginPersistedData = {
        settings: { ...this.settings },
        resumeState: this.resumeState ? { ...this.resumeState } : null,
      };
      await this.saveData(payload);
    });
    this.saveQueue = next.catch(() => {});
    return next;
  }

  private async runQuickConnectionTest(): Promise<void> {
    this.pingAbortController?.abort("restarted");
    const ac = new AbortController();
    this.pingAbortController = ac;

    new Notice("Testing backup server connection...");
    try {
      const res = await testServerConnection(this.settings, ac.signal);
      if (this.isUnloaded) return;
      new Notice(`Backup server connected (v${res.version}, ${res.latencyMs}ms).`, 5000);
    } catch (err) {
      if (this.isUnloaded || ac.signal.aborted) return;
      const msg = err instanceof Error ? err.message : String(err);
      new Notice(`Connection test failed: ${msg}`, 6000);
    } finally {
      if (this.pingAbortController === ac) {
        this.pingAbortController = null;
      }
    }
  }

  private updateStatusBar(p: BackupProgress): void {
    if (!this.statusBarEl || this.isUnloaded) return;
    const finished =
      p.phase === "completed" ||
      p.phase === "paused" ||
      p.phase === "cancelled" ||
      p.phase === "error";
    if (finished) {
      this.statusBarEl.addClass("oeb-hidden");
      this.statusBarEl.setText("");
      return;
    }
    this.statusBarEl.removeClass("oeb-hidden");
    if (p.phase === "uploading" && p.totalBytes > 0) {
      const pct = Math.min(99, Math.round((p.bytesSent / p.totalBytes) * 100));
      const speedStr =
        p.currentSpeedBps > 0 ? ` · ${(p.currentSpeedBps / 1024).toFixed(1)} KB/s` : "";
      this.statusBarEl.setText(`Encrypted backup ${pct}%${speedStr}`);
    } else {
      const label = p.phase === "packing" ? "packing" : p.phase === "finalizing" ? "finalizing" : "working";
      this.statusBarEl.setText(`Encrypted backup: ${label}`);
    }
  }

  async triggerBackup(): Promise<void> {
    if (this.isUnloaded) return;

    if (this.isRunning) {
      if (this.progressModal) {
        this.progressModal.openIfClosed();
      } else {
        new Notice("A backup operation is already in progress.");
      }
      return;
    }

    if (!this.settings.serverUrl.trim() || !this.settings.password) {
      new Notice("Please configure the server URL and encryption password in plugin settings.", 5000);
      return;
    }

    const adapter = this.app.vault.adapter;
    if (!(adapter instanceof FileSystemAdapter)) {
      new Notice("Local filesystem adapter is unavailable (desktop only).", 5000);
      return;
    }

    this.isRunning = true;
    const ac = new AbortController();
    this.abortController = ac;

    const stagingDir = getDefaultStagingDir(adapter.getBasePath(), this.manifest.id);

    let lastProgress: BackupProgress = {
      phase: "scanning",
      message: "Preparing...",
      filesScanned: 0,
      totalFiles: 0,
      bytesSent: 0,
      totalBytes: 0,
      chunksCompleted: 0,
      totalChunks: 0,
      currentSpeedBps: 0,
      etaSeconds: null,
    };

    try {
      let mode: "fresh" | "resume" = "fresh";
      if (this.resumeState) {
        const resumable = await checkResumableBackup(
          this.settings,
          this,
          stagingDir,
          this.app.vault.getName(),
          ac.signal
        );
        if (this.isUnloaded || ac.signal.aborted) {
          return;
        }
        if (resumable) {
          const choice = await new Promise<"resume" | "fresh" | "cancel">((resolve) => {
            const modal = new ResumeChoiceModal(this.app, resumable, resolve);
            this.resumeChoiceModal = modal;
            modal.open();
          });
          this.resumeChoiceModal = null;
          if (this.isUnloaded || ac.signal.aborted || choice === "cancel") {
            return;
          }
          mode = choice;
        }
      }

      const progressModal = new BackupProgressModal(
        this.app,
        () => ac.abort("paused"),
        () => ac.abort("discard")
      );
      this.progressModal = progressModal;
      progressModal.open();

      const result = await runBackup({
        vaultRoot: adapter.getBasePath(),
        vaultName: this.app.vault.getName(),
        configDir: this.app.vault.configDir,
        pluginId: this.manifest.id,
        pluginDir: this.manifest.dir,
        settings: this.settings,
        store: this,
        stagingRootDir: stagingDir,
        mode,
        signal: ac.signal,
        onProgress: (p) => {
          lastProgress = p;
          if (!this.isUnloaded) {
            progressModal.updateProgress(p);
            this.updateStatusBar(p);
          }
        },
      });

      if (!this.isUnloaded) {
        const prunedNote =
          result.prunedSnapshots.length > 0
            ? `, pruned ${result.prunedSnapshots.length} old snapshot(s)`
            : "";
        const skippedNote =
          result.skippedFiles > 0 ? `, skipped ${result.skippedFiles} transient/unreadable file(s)` : "";
        new Notice(
          `Backup succeeded: ${result.vaultDir}/${result.snapshotName} (${result.filesExtracted} files${prunedNote}${skippedNote}).`,
          7000
        );
      }
    } catch (err) {
      if (this.isUnloaded) {
        return;
      }

      if (err instanceof AbortError) {
        const isDiscard = err.reason === "discard";
        const phase = isDiscard ? "cancelled" : "paused";
        const msg = isDiscard
          ? "Backup cancelled and temporary files / server checkpoint were cleaned up."
          : this.resumeState
            ? "Backup paused. Local archive and server progress were preserved for resuming."
            : "Backup stopped before upload began.";
        const finalProgress: BackupProgress = {
          ...lastProgress,
          phase,
          message: msg,
          currentSpeedBps: 0,
          etaSeconds: null,
        };
        this.progressModal?.updateProgress(finalProgress);
        this.updateStatusBar(finalProgress);
        new Notice(msg, 5000);
      } else {
        const msg = err instanceof Error ? err.message : String(err);
        const resumeHint = this.resumeState
          ? " Checkpoint preserved so you can resume once connectivity is restored."
          : "";
        const finalProgress: BackupProgress = {
          ...lastProgress,
          phase: "error",
          message: `Backup failed: ${msg}${resumeHint}`,
          currentSpeedBps: 0,
          etaSeconds: null,
        };
        this.progressModal?.updateProgress(finalProgress);
        this.updateStatusBar(finalProgress);
        new Notice(`Encrypted backup failed: ${msg}`, 7000);
      }
    } finally {
      this.isRunning = false;
      this.abortController = null;
      this.resumeChoiceModal = null;
      this.progressModal = null;
      if (this.statusBarEl && !this.isUnloaded) {
        this.statusBarEl.addClass("oeb-hidden");
        this.statusBarEl.setText("");
      }
    }
  }
}
