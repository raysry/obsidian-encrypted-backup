import {
  App,
  FileSystemAdapter,
  Notice,
  PluginSettingTab,
  requireApiVersion,
  Setting,
  type SettingDefinitionItem,
} from "obsidian";
import {
  discardResumableBackup,
  getDefaultStagingDir,
  isValidResumeStateSchema,
  testServerConnection,
} from "./backupManager.ts";
import { isLoopbackUrl, normalizeServerBaseUrl } from "./client.ts";
import { formatBytes } from "./progressModal.ts";
import { getDefaultIgnorePatterns, type BackupSettings } from "./types.ts";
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

  private refreshDeclarative(): void {
    if (requireApiVersion("1.13.0")) {
      this.update();
    }
  }

  private getStagingDir(): string {
    const adapter = this.app.vault.adapter;
    const basePath =
      adapter instanceof FileSystemAdapter ? adapter.getBasePath() : this.app.vault.getName();
    return getDefaultStagingDir(basePath, this.plugin.manifest.id);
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

  // Declarative Settings API (Obsidian 1.13.0+) — integrates with Obsidian global settings search.
  getControlValue(key: string): unknown {
    return this.plugin.settings[key as keyof BackupSettings];
  }

  setControlValue(key: string, value: unknown): void | Promise<void> {
    switch (key) {
      case "serverUrl":
        if (typeof value === "string") {
          this.plugin.settings.serverUrl = value.trim();
        }
        break;
      case "vaultBackupName":
        if (typeof value === "string") {
          this.plugin.settings.vaultBackupName = value.trim();
        }
        break;
      case "rateLimitKBps":
        if (typeof value === "number" && Number.isFinite(value) && (value === 0 || value >= 1)) {
          this.plugin.settings.rateLimitKBps = value;
        }
        break;
      case "chunkSizeKB":
        if (
          typeof value === "number" &&
          Number.isSafeInteger(value) &&
          value >= 16 &&
          value <= 1024
        ) {
          this.plugin.settings.chunkSizeKB = value;
        }
        break;
      case "includeConfigDir":
        if (typeof value === "boolean") {
          this.plugin.settings.includeConfigDir = value;
        }
        break;
      case "ignorePatterns":
        if (typeof value === "string") {
          this.plugin.settings.ignorePatterns = value;
        }
        break;
      case "allowInsecureTLS":
        if (typeof value === "boolean") {
          this.plugin.settings.allowInsecureTLS = value;
        }
        break;
      default:
        return;
    }
    return this.plugin.savePluginData();
  }

  getSettingDefinitions(): SettingDefinitionItem[] {
    const configDir = this.app.vault.configDir;
    const pluginId = this.plugin.manifest.id;

    return [
      {
        type: "group",
        heading: "Server and encryption",
        items: [
          {
            name: "Server URL",
            desc: "HTTP or HTTPS address of your self-hosted Go backup server (reverse-proxy subpaths such as https://nas.local/backup are supported).",
            aliases: ["host", "endpoint", "address"],
            control: {
              type: "text",
              key: "serverUrl",
              defaultValue: "http://127.0.0.1:8765",
              placeholder: "http://192.168.1.100:8765",
              validate: (val: string) => {
                const trimmed = val.trim();
                if (!trimmed) return "Server URL is required.";
                try {
                  normalizeServerBaseUrl(trimmed);
                } catch (err) {
                  return err instanceof Error ? err.message : "Invalid server URL.";
                }
              },
            },
          },
          {
            name: "Encryption password",
            desc: `Shared password configured on your Go server (minimum 8 characters; 16+ recommended). This plugin's own ${configDir}/plugins/${pluginId}/data.json is always excluded from backups.`,
            aliases: ["secret", "key", "passphrase"],
            render: (setting) => {
              this.renderPasswordControl(setting);
            },
          },
          {
            name: "Connection and password test",
            desc: "Verify server reachability and mutual password authentication.",
            aliases: ["ping", "verify", "handshake"],
            render: (setting) => {
              return this.renderConnectionTestControl(setting);
            },
          },
          {
            name: "Skip TLS certificate verification",
            desc: "Enable only if your self-hosted server uses a self-signed HTTPS certificate. Keep disabled for standard CA certificates.",
            aliases: ["ssl", "https", "self-signed"],
            control: {
              type: "toggle",
              key: "allowInsecureTLS",
              defaultValue: false,
            },
          },
        ],
      },
      {
        type: "group",
        heading: "Transfer and backup scope",
        items: [
          {
            name: "Upload rate limit (KB/s)",
            desc: "Default 50 KB/s (kilobytes per second). Enter 0 for unlimited, or at least 1 KB/s.",
            aliases: ["bandwidth", "throttle", "speed"],
            control: {
              type: "number",
              key: "rateLimitKBps",
              defaultValue: 50,
              placeholder: "50",
              min: 0,
              step: "any",
              validate: (val: number) => {
                if (!Number.isFinite(val) || val < 0 || (val > 0 && val < 1)) {
                  return "Enter 0 (unlimited) or a number >= 1.";
                }
              },
            },
          },
          {
            name: "Chunk size (KB)",
            desc: "Size of each encrypted upload chunk (16 to 1024 KB, default 64 KB).",
            aliases: ["part size", "segment"],
            control: {
              type: "number",
              key: "chunkSizeKB",
              defaultValue: 64,
              placeholder: "64",
              min: 16,
              max: 1024,
              step: 1,
              validate: (val: number) => {
                if (!Number.isSafeInteger(val) || val < 16 || val > 1024) {
                  return "Chunk size must be an integer between 16 and 1024 KB.";
                }
              },
            },
          },
          {
            name: "Remote vault folder name",
            desc: `Optional folder name on the server. Leave blank to use "${this.app.vault.getName()}".`,
            aliases: ["vault name", "folder"],
            control: {
              type: "text",
              key: "vaultBackupName",
              defaultValue: "",
              placeholder: this.app.vault.getName(),
            },
          },
          {
            name: `Include configuration folder (${configDir})`,
            desc: "Back up themes, snippets, plugins, and workspace settings. This plugin's own data.json is always excluded.",
            aliases: ["config", "plugins", "themes"],
            control: {
              type: "toggle",
              key: "includeConfigDir",
              defaultValue: true,
            },
          },
          {
            name: "Ignore patterns",
            desc: "One rule per line (# for comments, trailing / for directories, * and ** wildcards).",
            aliases: ["exclude", "gitignore", "filter"],
            control: {
              type: "textarea",
              key: "ignorePatterns",
              defaultValue: getDefaultIgnorePatterns(configDir),
              rows: 7,
            },
          },
          {
            name: "Reset ignore patterns",
            desc: "Restore the default list of ignored temporary and workspace files.",
            render: (setting) => {
              setting.addButton((btn) =>
                btn.setButtonText("Reset defaults").onClick(() => {
                  this.plugin.settings.ignorePatterns = getDefaultIgnorePatterns(configDir);
                  void this.plugin.savePluginData().then(() => {
                    this.refreshDeclarative();
                  });
                })
              );
            },
          },
        ],
      },
      {
        type: "group",
        heading: "Pending resumable backup",
        visible: () => {
          const r = this.plugin.getResumeState();
          return Boolean(r && isValidResumeStateSchema(r));
        },
        items: [
          {
            name: "Checkpoint status",
            searchable: false,
            render: (setting) => {
              this.renderCheckpointRow(setting, () => {
                this.refreshDeclarative();
              });
            },
          },
        ],
      },
    ];
  }

  private renderPasswordControl(setting: Setting): void {
    let pwdInputEl: HTMLInputElement | null = null;
    const pwdWarnEl = setting.descEl.createDiv({ cls: "oeb-input-error oeb-hidden" });
    const updatePwdWarning = (pwd: string) => {
      const tooShort = pwd.length > 0 && pwd.length < 8;
      pwdWarnEl.toggleClass("oeb-hidden", !tooShort);
      if (tooShort) {
        pwdWarnEl.setText(
          "Password must be at least 8 characters long (16+ random characters recommended)."
        );
      }
    };
    updatePwdWarning(this.plugin.settings.password);

    setting
      .addText((text) => {
        pwdInputEl = text.inputEl;
        text.inputEl.type = "password";
        text.inputEl.autocomplete = "off";
        text
          .setPlaceholder("Enter shared encryption password")
          .setValue(this.plugin.settings.password)
          .onChange((value) => {
            this.plugin.settings.password = value;
            updatePwdWarning(value);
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
  }

  private renderConnectionTestControl(setting: Setting): () => void {
    let active = true;
    const testResultEl = setting.descEl.createDiv({ cls: "oeb-test-result" });

    setting.addButton((btn) => {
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
            if (!active) return;
            const retentionText =
              res.maxSnapshots > 0
                ? `retains up to ${res.maxSnapshots} snapshots`
                : "unlimited snapshots";
            const msg = `Connected and authenticated (server v${res.version}, ${res.latencyMs}ms, ${retentionText}).`;
            testResultEl.addClass("oeb-ok");
            testResultEl.setText(msg);
            new Notice(msg, 5000);
          } catch (err) {
            if (!active || ac.signal.aborted) return;
            const msg = err instanceof Error ? err.message : String(err);
            testResultEl.addClass("oeb-fail");
            testResultEl.setText(`Verification failed: ${msg}`);
            new Notice(`Connection test failed: ${msg}`, 6000);
          } finally {
            if (this.pingAbort === ac) {
              this.pingAbort = null;
            }
            if (active) {
              btn.setDisabled(false);
              btn.setButtonText("Test connection");
            }
          }
        })();
      });
    });

    return () => {
      active = false;
      this.pingAbort?.abort("row_unmounted");
      this.pingAbort = null;
    };
  }

  private renderCheckpointRow(setting: Setting, onRefresh: () => void): void {
    const resume = this.plugin.getResumeState();
    if (!resume || !isValidResumeStateSchema(resume)) return;

    const running = this.plugin.isBackupRunning();
    setting.setDesc(
      `Session ${resume.sessionId.slice(0, 12)}... · ${formatBytes(resume.totalSize)} · ${resume.uploadedChunks}/${resume.totalChunks} chunks uploaded (${new Date(resume.createdAt).toLocaleString()}).`
    );

    if (running) {
      setting.addButton((btn) =>
        btn
          .setButtonText("View progress")
          .setCta()
          .onClick(() => {
            void this.plugin.triggerBackup();
          })
      );
      return;
    }

    setting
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
        return btn.setButtonText("Discard checkpoint").onClick(() => {
          if (this.isDiscarding || this.plugin.isBackupRunning()) return;
          this.isDiscarding = true;
          btn.setDisabled(true);
          btn.setButtonText("Discarding...");
          void (async () => {
            try {
              await discardResumableBackup(
                this.plugin.settings,
                this.plugin,
                this.getStagingDir()
              );
              new Notice("Discarded unfinished backup checkpoint.");
            } finally {
              this.isDiscarding = false;
              onRefresh();
            }
          })();
        });
      });
  }

  // Imperative fallback invoked ONLY on Obsidian < 1.13.0 (ignored on >= 1.13.0 where getSettingDefinitions() is used).
  display(): void {
    this.renderLegacy();
  }

  private renderLegacy(): void {
    this.isMounted = true;
    const { containerEl } = this;
    containerEl.empty();

    const configDir = this.app.vault.configDir;
    const pluginId = this.plugin.manifest.id;

    const urlSetting = new Setting(containerEl)
      .setName("Server URL")
      .setDesc(
        "HTTP or HTTPS address of your self-hosted Go backup server (reverse-proxy subpaths such as https://nas.local/backup are supported)."
      );
    const httpWarnEl = urlSetting.descEl.createDiv({ cls: "oeb-input-error oeb-hidden" });
    const updateHttpWarning = (url: string) => {
      const trimmed = url.trim();
      const nonLoopbackHttp = trimmed.toLowerCase().startsWith("http://") && !isLoopbackUrl(trimmed);
      httpWarnEl.toggleClass("oeb-hidden", !nonLoopbackHttp);
      if (nonLoopbackHttp) {
        httpWarnEl.setText(
          "Plain HTTP over non-loopback networks relies on payload encryption; use HTTPS and a strong >= 16-character password for untrusted networks."
        );
      }
    };
    updateHttpWarning(this.plugin.settings.serverUrl);

    urlSetting.addText((text) =>
      text
        .setPlaceholder("http://192.168.1.100:8765")
        .setValue(this.plugin.settings.serverUrl)
        .onChange((value) => {
          this.plugin.settings.serverUrl = value.trim();
          updateHttpWarning(this.plugin.settings.serverUrl);
          this.scheduleSave();
        })
    );

    const pwdSetting = new Setting(containerEl)
      .setName("Encryption password")
      .setDesc(
        `Shared password configured on your Go server (minimum 8 characters; 16+ recommended). This plugin's own ${configDir}/plugins/${pluginId}/data.json is always excluded from backups.`
      );
    this.renderPasswordControl(pwdSetting);

    const testSetting = new Setting(containerEl)
      .setName("Connection and password test")
      .setDesc("Verify server reachability and mutual password authentication.");
    this.renderConnectionTestControl(testSetting);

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

    new Setting(containerEl)
      .setName("Ignore patterns")
      .setDesc("One rule per line (# for comments, trailing / for directories, * and ** wildcards).")
      .addButton((btn) =>
        btn.setButtonText("Reset defaults").onClick(() => {
          this.pendingIgnoreDraft = null;
          this.plugin.settings.ignorePatterns = getDefaultIgnorePatterns(configDir);
          void this.plugin.savePluginData();
          this.renderLegacy();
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

    const resume = this.plugin.getResumeState();
    if (resume && isValidResumeStateSchema(resume)) {
      new Setting(containerEl).setName("Pending resumable backup").setHeading();
      const row = new Setting(containerEl).setName("Checkpoint status");
      this.renderCheckpointRow(row, () => {
        if (this.isMounted) {
          this.renderLegacy();
        }
      });
    }
  }
}
