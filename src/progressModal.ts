import { App, Modal } from "obsidian";
import type { BackupProgress, ResumableInfo } from "./types.ts";

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatDuration(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds)) return "--";
  const totalSecs = Math.max(0, Math.round(seconds));
  if (totalSecs < 60) return `${totalSecs}s`;
  const mins = Math.floor(totalSecs / 60);
  const secs = totalSecs % 60;
  if (mins < 60) return `${mins}m ${secs}s`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hrs}h ${remMins}m`;
}

export class ResumeChoiceModal extends Modal {
  private readonly info: ResumableInfo;
  private readonly onChoice: (choice: "resume" | "fresh" | "cancel") => void;
  private decided = false;

  constructor(
    app: App,
    info: ResumableInfo,
    onChoice: (choice: "resume" | "fresh" | "cancel") => void
  ) {
    super(app);
    this.info = info;
    this.onChoice = onChoice;
  }

  onOpen(): void {
    const { contentEl } = this;
    contentEl.empty();
    this.titleEl.setText("Unfinished backup found");

    const done = this.info.receivedChunks.length;
    const total = this.info.totalChunks;
    const pct = total > 0 ? ((done / total) * 100).toFixed(1) : "0";

    const box = contentEl.createDiv({ cls: "oeb-resume-box" });
    box.createDiv({
      text: `Created: ${new Date(this.info.resumeState.createdAt).toLocaleString()}`,
    });
    box.createDiv({
      text: `Archive size: ${formatBytes(this.info.resumeState.totalSize)} (${this.info.resumeState.fileCount} files)`,
    });
    box.createDiv({
      text: `Uploaded progress: ${done} / ${total} chunks (${pct}%)`,
    });

    const row = contentEl.createDiv({ cls: "oeb-button-row" });

    const resumeBtn = row.createEl("button", {
      text: "Resume upload",
      cls: "mod-cta",
    });
    resumeBtn.addEventListener("click", () => {
      this.decided = true;
      this.close();
      this.onChoice("resume");
    });

    const freshBtn = row.createEl("button", {
      text: "Discard and start fresh",
    });
    freshBtn.addEventListener("click", () => {
      this.decided = true;
      this.close();
      this.onChoice("fresh");
    });

    const cancelBtn = row.createEl("button", { text: "Cancel" });
    cancelBtn.addEventListener("click", () => {
      this.decided = true;
      this.close();
      this.onChoice("cancel");
    });
  }

  onClose(): void {
    if (!this.decided) {
      this.decided = true;
      this.onChoice("cancel");
    }
    this.contentEl.empty();
  }
}

export class BackupProgressModal extends Modal {
  private phaseEl: HTMLElement | null = null;
  private barFillEl: HTMLElement | null = null;
  private progressMetricEl: HTMLElement | null = null;
  private speedMetricEl: HTMLElement | null = null;
  private chunksMetricEl: HTMLElement | null = null;
  private etaMetricEl: HTMLElement | null = null;
  private detailEl: HTMLElement | null = null;
  private pauseBtn: HTMLButtonElement | null = null;
  private discardBtn: HTMLButtonElement | null = null;
  private bgBtn: HTMLButtonElement | null = null;
  private closeBtn: HTMLButtonElement | null = null;

  private readonly onPause: () => void;
  private readonly onDiscard: () => void;
  private lastProgress: BackupProgress | null = null;
  private isOpen = false;
  private abortActionPending = false;

  constructor(app: App, onPause: () => void, onDiscard: () => void) {
    super(app);
    this.onPause = onPause;
    this.onDiscard = onDiscard;
  }

  openIfClosed(): void {
    if (!this.isOpen) {
      this.open();
    }
  }

  onOpen(): void {
    this.isOpen = true;
    const { contentEl } = this;
    contentEl.empty();
    this.titleEl.setText("Encrypted backup progress");

    const container = contentEl.createDiv({ cls: "oeb-progress-container" });
    this.phaseEl = container.createDiv({ cls: "oeb-phase-text", text: "Preparing..." });

    const track = container.createDiv({ cls: "oeb-progress-bar-track" });
    this.barFillEl = track.createDiv({ cls: "oeb-progress-bar-fill" });

    const grid = container.createDiv({ cls: "oeb-metrics-grid" });
    this.progressMetricEl = grid.createDiv({ text: "Uploaded: --" });
    this.speedMetricEl = grid.createDiv({ text: "Speed: --" });
    this.chunksMetricEl = grid.createDiv({ text: "Chunks: --" });
    this.etaMetricEl = grid.createDiv({ text: "ETA: --" });

    this.detailEl = container.createDiv({ cls: "oeb-detail-message", text: "" });

    const btnRow = contentEl.createDiv({ cls: "oeb-button-row" });

    this.bgBtn = btnRow.createEl("button", { text: "Run in background" });
    this.bgBtn.addEventListener("click", () => this.close());

    this.pauseBtn = btnRow.createEl("button", { text: "Pause (keep checkpoint)" });
    this.pauseBtn.disabled = this.abortActionPending;
    this.pauseBtn.addEventListener("click", () => {
      if (this.abortActionPending) return;
      this.abortActionPending = true;
      if (this.pauseBtn) this.pauseBtn.disabled = true;
      if (this.discardBtn) this.discardBtn.disabled = true;
      this.onPause();
    });

    this.discardBtn = btnRow.createEl("button", {
      text: "Cancel and discard",
      cls: "mod-warning",
    });
    this.discardBtn.disabled = this.abortActionPending;
    this.discardBtn.addEventListener("click", () => {
      if (this.abortActionPending) return;
      this.abortActionPending = true;
      if (this.pauseBtn) this.pauseBtn.disabled = true;
      if (this.discardBtn) this.discardBtn.disabled = true;
      this.onDiscard();
    });

    this.closeBtn = btnRow.createEl("button", { text: "Close", cls: "mod-cta oeb-hidden" });
    this.closeBtn.addEventListener("click", () => this.close());

    if (this.lastProgress) {
      this.renderProgress(this.lastProgress);
    }
  }

  updateProgress(progress: BackupProgress): void {
    this.lastProgress = progress;
    if (this.isOpen) {
      this.renderProgress(progress);
    }
  }

  private renderProgress(p: BackupProgress): void {
    if (
      !this.phaseEl ||
      !this.barFillEl ||
      !this.progressMetricEl ||
      !this.speedMetricEl ||
      !this.chunksMetricEl ||
      !this.etaMetricEl ||
      !this.detailEl ||
      !this.bgBtn ||
      !this.pauseBtn ||
      !this.discardBtn ||
      !this.closeBtn
    ) {
      return;
    }

    const phaseLabels: Record<BackupProgress["phase"], string> = {
      scanning: "1/4 Scanning vault files",
      packing: "2/4 Compressing archive",
      initializing: "3/4 Establishing encrypted session",
      uploading: "3/4 Uploading encrypted chunks",
      finalizing: "4/4 Verifying and extracting snapshot on server",
      completed: "Backup completed",
      paused: "Backup paused (checkpoint preserved)",
      cancelled: "Backup cancelled",
      error: "Backup failed",
    };

    this.phaseEl.setText(phaseLabels[p.phase] || p.phase);

    let pct = 0;
    if (p.phase === "completed") {
      pct = 100;
    } else if (p.phase === "packing" && p.totalFiles > 0) {
      pct = Math.round((p.filesScanned / p.totalFiles) * 15);
    } else if (p.totalBytes > 0) {
      pct = Math.min(99, Math.round((p.bytesSent / p.totalBytes) * 100));
    }
    this.barFillEl.setCssProps({ "--oeb-progress": `${pct}%` });

    this.progressMetricEl.setText(
      p.totalBytes > 0
        ? `Uploaded: ${formatBytes(p.bytesSent)} / ${formatBytes(p.totalBytes)} (${pct}%)`
        : `Files: ${p.filesScanned}${p.totalFiles > 0 ? ` / ${p.totalFiles}` : ""}`
    );
    this.speedMetricEl.setText(
      p.currentSpeedBps > 0 ? `Speed: ${(p.currentSpeedBps / 1024).toFixed(1)} KB/s` : "Speed: --"
    );
    this.chunksMetricEl.setText(
      p.totalChunks > 0 ? `Chunks: ${p.chunksCompleted} / ${p.totalChunks}` : "Chunks: --"
    );
    this.etaMetricEl.setText(`ETA: ${formatDuration(p.etaSeconds)}`);

    this.detailEl.setText(p.message);
    this.detailEl.removeClass("oeb-error", "oeb-success");
    if (p.phase === "error") {
      this.detailEl.addClass("oeb-error");
    } else if (p.phase === "completed") {
      this.detailEl.addClass("oeb-success");
    }

    const finished =
      p.phase === "completed" ||
      p.phase === "paused" ||
      p.phase === "cancelled" ||
      p.phase === "error";
    const finalizing = p.phase === "finalizing";

    this.bgBtn.toggleClass("oeb-hidden", finished);
    this.pauseBtn.toggleClass("oeb-hidden", finished);
    this.discardBtn.toggleClass("oeb-hidden", finished);
    this.closeBtn.toggleClass("oeb-hidden", !finished);

    this.pauseBtn.disabled = this.abortActionPending || finalizing;
    this.discardBtn.disabled = this.abortActionPending || finalizing;
  }

  onClose(): void {
    this.isOpen = false;
    this.phaseEl = null;
    this.barFillEl = null;
    this.progressMetricEl = null;
    this.speedMetricEl = null;
    this.chunksMetricEl = null;
    this.etaMetricEl = null;
    this.detailEl = null;
    this.pauseBtn = null;
    this.discardBtn = null;
    this.bgBtn = null;
    this.closeBtn = null;
    this.contentEl.empty();
  }
}
