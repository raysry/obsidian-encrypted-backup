import { App, Notice, PluginSettingTab, Setting } from "obsidian";
import { discardResumableBackup, testServerConnection } from "./backupManager.ts";
import { formatBytes } from "./progressModal.ts";
import { getDefaultIgnorePatterns } from "./types.ts";
import type EncryptedBackupPlugin from "./main.ts";

const POSITIVE_DECIMAL_RE = /^\d+(?:\.\d+)?$/;
const POSITIVE_INT_RE = /^\d+$/;

export class BackupSettingTab extends PluginSettingTab {
  private readonly plugin: EncryptedBackupPlugin;
  private isMounted = false;
  private pendingDebounceTimer: number | null = null;
  private pendingIgnoreDraft: string | null = null;
  private pingAbort: AbortController | null = null;
  private isDiscarding = false;

  constructor(app: App, plugin: EncryptedBackupPlugin) {
    super(app, plugin);
    this.plugin = plugin;
  }

  private scheduleSave(): void {
    if (this.pendingDebounceTimer !== null) {
      window.clearTimeout(this.pendingDebounceTimer);
    }
    this.pendingDebounceTimer = window.setTimeout(() => {
      this.pendingDebounceTimer = null;
      void this.plugin.savePluginData();
    }, 300);
  }

  hide(): void {
    this.isMounted = false;
    if (this.pingAbort) {
      this.pingAbort.abort("settings_closed");
      this.pingAbort = null;
    }
    if (this.pendingIgnoreDraft !== null) {
      this.plugin.settings.ignorePatterns = this.pendingIgnoreDraft;
      this.pendingIgnoreDraft = null;
    }
    if (this.pendingDebounceTimer !== null) {
      window.clearTimeout(this.pendingDebounceTimer);
      this.pendingDebounceTimer = null;
    }
    void this.plugin.savePluginData();
  }

  display(): void {
    this.isMounted = true;
    const { containerEl } = this;
    containerEl.empty();

    const configDir = this.app.vault.configDir;
    const pluginId = this.plugin.manifest.id;

    // Server URL
    new Setting(containerEl)
      .setName("Server URL")
      .setDesc(
        "HTTP or HTTPS address of your self-hosted Go backup server (reverse-proxy subpaths such as https://nas.local/backup are supported)."
      )
      .addText((text) =>
        text
          .setPlaceholder("http://192.168.1.100:8765")
          .setValue(this.plugin.settings.serverUrl)
          .onChange((value) => {
            this.plugin.settings.serverUrl = value.trim();
            this.scheduleSave();
          })
      );

    // Encryption Password (with show/hide toggle)
    let pwdInputEl: HTMLInputElement | null = null;
    new Setting(containerEl)
      .setName("Encryption password")
      .setDesc(
        `Shared password configured on your Go server for end-to-end AES-256-GCM encryption and HMAC signing. This plugin's own ${configDir}/plugins/${pluginId}/data.json is always excluded from backups.`
      )
      .addText((text) => {
        pwdInputEl = text.inputEl;
        text.inputEl.type = "password";
        text.inputEl.autocomplete = "off";
        text
          .setPlaceholder("Enter shared encryption password")
          .setValue(this.plugin.settings.password)
          .onChange((value) => {
            this.plugin.settings.password = value;
            this.scheduleSave();
          });
      })
      .addExtraButton((btn) => {
        let visible = false;
        btn
          .setIcon("eye")
          .setTooltip("Show or hide password")
          .onClick(() => {
            visible = !visible;
            if (pwdInputEl) {
              pwdInputEl.type = visible ? "text" : "password";
            }
            btn.setIcon(visible ? "eye-off" : "eye");
          });
      });

    // Test Connection & Password Verification
    const testSetting = new Setting(containerEl)
      .setName("Connection and password test")
      .setDesc("Verify server reachability and mutual password authentication.");
    const testResultEl = testSetting.descEl.createDiv({ cls: "oeb-test-result" });

    testSetting.addButton((btn) => {
      btn.setButtonText("Test connection").onClick(() => {
        void (async () => {
          this.pingAbort?.abort("restarted");
          const ac = new AbortController();
          this.pingAbort = ac;

          btn.setDisabled(true);
          btn.setButtonText("Testing...");
          testResultEl.removeClass("oeb-ok", "oeb-fail");
          testResultEl.setText("Deriving keys and verifying handshake...");
          try {
            const res = await testServerConnection(this.plugin.settings, ac.signal);
            if (!this.isMounted) return;
            const retentionText =
              res.maxSnapshots > 0
                ? `retains up to ${res.maxSnapshots} snapshots`
                : "unlimited snapshots";
            const msg = `Connected and authenticated (server v${res.version}, ${res.latencyMs}ms, ${retentionText}).`;
            testResultEl.addClass("oeb-ok");
            testResultEl.setText(msg);
            new Notice(msg, 5000);
          } catch (err) {
            if (!this.isMounted || ac.signal.aborted) return;
            const msg = err instanceof Error ? err.message : String(err);
            testResultEl.addClass("oeb-fail");
            testResultEl.setText(`Verification failed: ${msg}`);
            new Notice(`Connection test failed: ${msg}`, 6000);
          } finally {
            if (this.pingAbort === ac) {
              this.pingAbort = null;
            }
            if (this.isMounted) {
              btn.setDisabled(false);
              btn.setButtonText("Test connection");
            }
          }
        })();
      });
    });

    // Rate limit (KB/s)
    const rateSetting = new Setting(containerEl)
      .setName("Upload rate limit (KB/s)")
      .setDesc("Default 50 KB/s (kilobytes per second). Enter 0 for unlimited, or at least 1 KB/s.");
    const rateErrEl = rateSetting.descEl.createDiv({ cls: "oeb-input-error oeb-hidden" });

    rateSetting.addText((text) => {
      text.setPlaceholder("50").setValue(String(this.plugin.settings.rateLimitKBps));
      text.onChange((raw) => {
        const trimmed = raw.trim();
        if (!POSITIVE_DECIMAL_RE.test(trimmed)) {
          text.inputEl.addClass("oeb-input-invalid");
          rateErrEl.removeClass("oeb-hidden");
          rateErrEl.setText("Enter 0 (unlimited) or a number >= 1.");
          return;
        }
        const parsed = Number(trimmed);
        if (!Number.isFinite(parsed) || (parsed > 0 && parsed < 1)) {
          text.inputEl.addClass("oeb-input-invalid");
          rateErrEl.removeClass("oeb-hidden");
          rateErrEl.setText("Enter 0 (unlimited) or a number >= 1.");
          return;
        }
        text.inputEl.removeClass("oeb-input-invalid");
        rateErrEl.addClass("oeb-hidden");
        this.plugin.settings.rateLimitKBps = parsed;
        this.scheduleSave();
      });
      text.inputEl.addEventListener("blur", () => {
        text.setValue(String(this.plugin.settings.rateLimitKBps));
        text.inputEl.removeClass("oeb-input-invalid");
        rateErrEl.addClass("oeb-hidden");
      });
    });

    // Chunk size (KB)
    const chunkSetting = new Setting(containerEl)
      .setName("Chunk size (KB)")
      .setDesc("Size of each encrypted upload chunk (16 to 1024 KB, default 64 KB).");
    const chunkErrEl = chunkSetting.descEl.createDiv({ cls: "oeb-input-error oeb-hidden" });

    chunkSetting.addText((text) => {
      text.setPlaceholder("64").setValue(String(this.plugin.settings.chunkSizeKB));
      text.onChange((raw) => {
        const trimmed = raw.trim();
        if (!POSITIVE_INT_RE.test(trimmed)) {
          text.inputEl.addClass("oeb-input-invalid");
          chunkErrEl.removeClass("oeb-hidden");
          chunkErrEl.setText("Enter an integer between 16 and 1024.");
          return;
        }
        const parsed = Number(trimmed);
        if (!Number.isSafeInteger(parsed) || parsed < 16 || parsed > 1024) {
          text.inputEl.addClass("oeb-input-invalid");
          chunkErrEl.removeClass("oeb-hidden");
          chunkErrEl.setText("Chunk size must be between 16 and 1024 KB.");
          return;
        }
        text.inputEl.removeClass("oeb-input-invalid");
        chunkErrEl.addClass("oeb-hidden");
        this.plugin.settings.chunkSizeKB = parsed;
        this.scheduleSave();
      });
      text.inputEl.addEventListener("blur", () => {
        text.setValue(String(this.plugin.settings.chunkSizeKB));
        text.inputEl.removeClass("oeb-input-invalid");
        chunkErrEl.addClass("oeb-hidden");
      });
    });

    // Vault Backup Name
    new Setting(containerEl)
      .setName("Remote vault folder name")
      .setDesc(`Optional folder name on the server. Leave blank to use "${this.app.vault.getName()}".`)
      .addText((text) =>
        text
          .setPlaceholder(this.app.vault.getName())
          .setValue(this.plugin.settings.vaultBackupName)
          .onChange((value) => {
            this.plugin.settings.vaultBackupName = value.trim();
            this.scheduleSave();
          })
      );

    // Include config directory
    new Setting(containerEl)
      .setName(`Include configuration folder (${configDir})`)
      .setDesc(
        "Back up themes, snippets, plugins, and workspace settings. This plugin's own data.json is always excluded."
      )
      .addToggle((toggle) =>
        toggle.setValue(this.plugin.settings.includeConfigDir).onChange((value) => {
          this.plugin.settings.includeConfigDir = value;
          void this.plugin.savePluginData();
        })
      );

    // Ignore patterns (uses Obsidian TextArea which listens to "input" + flushed on hide())
    new Setting(containerEl)
      .setName("Ignore patterns")
      .setDesc("One rule per line (# for comments, trailing / for directories, * and ** wildcards).")
      .addButton((btn) =>
        btn.setButtonText("Reset defaults").onClick(() => {
          this.pendingIgnoreDraft = null;
          this.plugin.settings.ignorePatterns = getDefaultIgnorePatterns(configDir);
          void this.plugin.savePluginData();
          this.display();
        })
      );

    new Setting(containerEl)
      .setClass("oeb-ignore-setting")
      .addTextArea((ta) => {
        ta.inputEl.addClass("oeb-ignore-textarea");
        ta.setValue(this.plugin.settings.ignorePatterns).onChange((value) => {
          this.pendingIgnoreDraft = value;
          this.plugin.settings.ignorePatterns = value;
          this.scheduleSave();
        });
      });

    // Allow self-signed TLS
    new Setting(containerEl)
      .setName("Skip TLS certificate verification")
      .setDesc(
        "Enable only if your self-hosted server uses a self-signed HTTPS certificate. Keep disabled for standard CA certificates."
      )
      .addToggle((toggle) =>
        toggle.setValue(this.plugin.settings.allowInsecureTLS).onChange((value) => {
          this.plugin.settings.allowInsecureTLS = value;
          void this.plugin.savePluginData();
        })
      );

    // Pending Resume State Section
    const resume = this.plugin.getResumeState();
    const running = this.plugin.isBackupRunning();
    if (resume) {
      new Setting(containerEl).setName("Pending resumable backup").setHeading();

      const box = containerEl.createDiv({ cls: "oeb-resume-box" });
      box.createDiv({
        text: `Session: ${resume.sessionId.slice(0, 12)}... | Created: ${new Date(resume.createdAt).toLocaleString()}`,
      });
      box.createDiv({
        text: `Archive size: ${formatBytes(resume.totalSize)} | Uploaded chunks: ${resume.uploadedChunks} / ${resume.totalChunks}`,
      });

      if (running) {
        new Setting(containerEl)
          .setName("Backup currently in progress")
          .setDesc("Wait for the active backup to finish or pause it before modifying checkpoints.")
          .addButton((btn) =>
            btn
              .setButtonText("View progress")
              .setCta()
              .onClick(() => {
                void this.plugin.triggerBackup();
              })
          );
      } else {
        new Setting(containerEl)
          .setName("Checkpoint actions")
          .addButton((btn) =>
            btn
              .setButtonText("Resume upload")
              .setCta()
              .onClick(() => {
                void this.plugin.triggerBackup();
              })
          )
          .addButton((btn) => {
            btn.buttonEl.addClass("mod-warning");
            return btn
              .setButtonText("Discard checkpoint")
              .onClick(() => {
                if (this.isDiscarding || this.plugin.isBackupRunning()) return;
                this.isDiscarding = true;
                btn.setDisabled(true);
                btn.setButtonText("Discarding...");
                void (async () => {
                  try {
                    await discardResumableBackup(this.plugin.settings, this.plugin);
                    new Notice("Discarded unfinished backup checkpoint.");
                  } finally {
                    this.isDiscarding = false;
                    if (this.isMounted) {
                      this.display();
                    }
                  }
                })();
              });
          });
      }
    }
  }
}
