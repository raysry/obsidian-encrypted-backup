import assert from "node:assert/strict";
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  checkResumableBackup,
  runBackup,
  testServerConnection,
  type ResumeStateStore,
} from "../src/backupManager.ts";
import { AbortError } from "../src/ratelimiter.ts";
import {
  DEFAULT_PLUGIN_ID,
  createDefaultSettings,
  type BackupSettings,
  type ResumeState,
} from "../src/types.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const serverDir = path.join(repoRoot, "server");

function getFreePort(host = "127.0.0.1"): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, host, () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("failed to get port"));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

async function waitForHealthz(baseUrl: string, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/healthz`);
      if (res.ok) return;
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`Server at ${baseUrl} did not become healthy in time`);
}

async function stopProcess(proc: ChildProcess | null): Promise<void> {
  if (!proc || proc.exitCode !== null || proc.killed) return;
  await new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      proc.kill("SIGKILL");
      resolve();
    }, 5000);
    proc.once("exit", () => {
      clearTimeout(timer);
      resolve();
    });
    proc.kill("SIGTERM");
  });
}

class MemoryResumeStore implements ResumeStateStore {
  state: ResumeState | null = null;
  getResumeState(): ResumeState | null {
    return this.state ? { ...this.state } : null;
  }
  async saveResumeState(state: ResumeState | null): Promise<void> {
    this.state = state ? { ...state } : null;
  }
}

test("E2E Smoke: Plugin <-> Real Go Server (auth, pause + server restart + resume, corrupt resume guard, discard, rate limit, retention, IPv6)", async () => {
  const tmpRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), "oeb-e2e-"));
  const binaryPath = path.join(tmpRoot, "obsidian-backup-server");
  const serverBackupDir = path.join(tmpRoot, "server-backups");
  const vaultRoot = path.join(tmpRoot, "MyTestVault");
  const stagingRoot = path.join(tmpRoot, "client-staging");
  const outsideFile = path.join(tmpRoot, "outside-secret.txt");

  let serverProc: ChildProcess | null = null;
  let ipv6Proc: ChildProcess | null = null;

  try {
    // 1. Build real Go server binary
    execFileSync("go", ["build", "-o", binaryPath, "."], {
      cwd: serverDir,
      stdio: "pipe",
    });

    const port = await getFreePort("127.0.0.1");
    const serverUrl = `http://127.0.0.1:${port}`;
    const sharedPassword = "e2e-shared-password-中文!@#";

    const spawnServer = async (addr: string, maxSnaps = "2") => {
      const p = spawn(
        binaryPath,
        [
          "-addr",
          addr,
          "-password",
          sharedPassword,
          "-backup-dir",
          serverBackupDir,
          "-max-snapshots",
          maxSnaps,
        ],
        { stdio: ["ignore", "pipe", "pipe"] }
      );
      await waitForHealthz(`http://${addr}`);
      return p;
    };

    serverProc = await spawnServer(`127.0.0.1:${port}`, "2");

    // 2. Prepare realistic Obsidian Vault
    await fs.promises.writeFile(outsideFile, "DO NOT BACKUP SYMLINK TARGET", "utf8");

    const longChineseRel =
      "知识库/2026年度归档/深度学习与分布式系统笔记/这是一个超过一百字节的中文长路径目录/测试超长文件名是否通过PAX扩展头正确还原.md";
    const binaryAsset = crypto.randomBytes(140 * 1024); // ~140 KB incompressible

    const writeVaultFile = async (rel: string, content: string | Buffer) => {
      const full = path.join(vaultRoot, ...rel.split("/"));
      await fs.promises.mkdir(path.dirname(full), { recursive: true });
      await fs.promises.writeFile(full, content);
    };

    await writeVaultFile("首页.md", "# 欢迎使用加密备份\nHello Obsidian!");
    await writeVaultFile(longChineseRel, "PAX 扩展头长路径中文测试内容 ✅");
    await writeVaultFile("attachments/photo.bin", binaryAsset);
    await writeVaultFile(".obsidian/app.json", '{"showLineNumber":true}');
    await writeVaultFile(".obsidian/plugins/other-plugin/data.json", '{"theme":"nord"}');
    // Mandatory excluded files (both standard pluginId and custom manifest.dir):
    await writeVaultFile(
      `.obsidian/plugins/${DEFAULT_PLUGIN_ID}/data.json`,
      JSON.stringify({ settings: { password: sharedPassword } })
    );
    await writeVaultFile(
      ".obsidian/plugins/custom-install-folder/data.json",
      JSON.stringify({ settings: { password: sharedPassword } })
    );
    await writeVaultFile(".obsidian/workspace.json", '{"layout":{}}');
    await writeVaultFile(".trash/deleted.md", "deleted note");
    await writeVaultFile(".git/HEAD", "ref: refs/heads/main\n");
    await fs.promises.symlink(outsideFile, path.join(vaultRoot, "sneaky-link.txt"));

    const settings: BackupSettings = {
      ...createDefaultSettings(".obsidian"),
      serverUrl,
      password: sharedPassword,
      rateLimitKBps: 0,
      chunkSizeKB: 16,
      includeConfigDir: true,
    };

    // 3. Test connection & password verification
    const pingRes = await testServerConnection(settings);
    assert.equal(pingRes.ok, true);
    assert.equal(pingRes.maxSnapshots, 2);

    await assert.rejects(
      () => testServerConnection({ ...settings, password: "wrong-password" }),
      /Authentication|password/i
    );

    // 4. Pause mid-upload -> RESTART Go server -> verify resume across server restart!
    const store = new MemoryResumeStore();
    const acPause = new AbortController();
    let paused = false;

    await assert.rejects(
      () =>
        runBackup({
          vaultRoot,
          vaultName: "MyTestVault",
          configDir: ".obsidian",
          pluginId: DEFAULT_PLUGIN_ID,
          pluginDir: ".obsidian/plugins/custom-install-folder",
          settings,
          store,
          stagingRootDir: stagingRoot,
          mode: "fresh",
          signal: acPause.signal,
          onProgress: (p) => {
            if (!paused && p.phase === "uploading" && p.chunksCompleted >= 2) {
              paused = true;
              acPause.abort("paused");
            }
          },
        }),
      (err: unknown) => err instanceof AbortError && err.reason === "paused"
    );

    assert.ok(store.getResumeState() !== null, "ResumeState should be preserved after pause");

    // Restart the real Go server binary!
    await stopProcess(serverProc);
    serverProc = await spawnServer(`127.0.0.1:${port}`, "2");

    const resumable = await checkResumableBackup(settings, store, "MyTestVault");
    assert.ok(resumable !== null, "Restarted Go server should restore resumable session");
    assert.ok(resumable.receivedChunks.length >= 2);
    assert.ok(resumable.receivedChunks.length < resumable.totalChunks);

    const res1 = await runBackup({
      vaultRoot,
      vaultName: "MyTestVault",
      configDir: ".obsidian",
      pluginId: DEFAULT_PLUGIN_ID,
      pluginDir: ".obsidian/plugins/custom-install-folder",
      settings,
      store,
      stagingRootDir: stagingRoot,
      mode: "resume",
    });

    assert.equal(res1.resumed, true);
    assert.equal(res1.filesExtracted, 5);
    assert.equal(store.getResumeState(), null);

    // Verify plaintext snapshot files byte-for-byte
    const snap1Dir = path.join(serverBackupDir, res1.vaultDir, res1.snapshotName);
    assert.equal(
      await fs.promises.readFile(path.join(snap1Dir, "首页.md"), "utf8"),
      "# 欢迎使用加密备份\nHello Obsidian!"
    );
    assert.equal(
      await fs.promises.readFile(path.join(snap1Dir, ...longChineseRel.split("/")), "utf8"),
      "PAX 扩展头长路径中文测试内容 ✅"
    );
    assert.deepEqual(
      await fs.promises.readFile(path.join(snap1Dir, "attachments", "photo.bin")),
      binaryAsset
    );
    assert.equal(
      await fs.promises.readFile(path.join(snap1Dir, ".obsidian", "app.json"), "utf8"),
      '{"showLineNumber":true}'
    );
    assert.equal(
      await fs.promises.readFile(
        path.join(snap1Dir, ".obsidian", "plugins", "other-plugin", "data.json"),
        "utf8"
      ),
      '{"theme":"nord"}'
    );

    for (const forbidden of [
      `.obsidian/plugins/${DEFAULT_PLUGIN_ID}/data.json`,
      ".obsidian/plugins/custom-install-folder/data.json",
      ".obsidian/workspace.json",
      ".trash/deleted.md",
      ".git/HEAD",
      "sneaky-link.txt",
    ]) {
      await assert.rejects(
        () => fs.promises.stat(path.join(snap1Dir, ...forbidden.split("/"))),
        `Excluded file should not exist in snapshot: ${forbidden}`
      );
    }

    // 5. Discard mid-upload cleans both local staged archive and server session
    const acDiscard = new AbortController();
    let discarded = false;
    await assert.rejects(
      () =>
        runBackup({
          vaultRoot,
          vaultName: "MyTestVault",
          configDir: ".obsidian",
          pluginId: DEFAULT_PLUGIN_ID,
          settings,
          store,
          stagingRootDir: stagingRoot,
          mode: "fresh",
          signal: acDiscard.signal,
          onProgress: (p) => {
            if (!discarded && p.phase === "uploading" && p.chunksCompleted >= 1) {
              discarded = true;
              acDiscard.abort("discard");
            }
          },
        }),
      (err: unknown) => err instanceof AbortError && err.reason === "discard"
    );
    assert.equal(store.getResumeState(), null, "Discard must clear ResumeState");
    const stagingLeftovers = await fs.promises.readdir(stagingRoot);
    assert.equal(stagingLeftovers.length, 0, "Discard must unlink staged .tar.gz file");

    // 6. Corrupt local archive on resume fails cleanly & clears state instead of infinite 422 loop
    const acCorrupt = new AbortController();
    let pausedForCorrupt = false;
    await assert.rejects(
      () =>
        runBackup({
          vaultRoot,
          vaultName: "MyTestVault",
          configDir: ".obsidian",
          pluginId: DEFAULT_PLUGIN_ID,
          settings,
          store,
          stagingRootDir: stagingRoot,
          mode: "fresh",
          signal: acCorrupt.signal,
          onProgress: (p) => {
            if (!pausedForCorrupt && p.phase === "uploading" && p.chunksCompleted >= 1) {
              pausedForCorrupt = true;
              acCorrupt.abort("paused");
            }
          },
        }),
      (err: unknown) => err instanceof AbortError
    );
    const savedState = store.getResumeState();
    assert.ok(savedState);
    // Flip 1 byte in local staged archive while keeping identical file size
    const rawArchive = await fs.promises.readFile(savedState.archivePath);
    rawArchive[rawArchive.length - 1] ^= 0xff;
    await fs.promises.writeFile(savedState.archivePath, rawArchive);

    await assert.rejects(
      () =>
        runBackup({
          vaultRoot,
          vaultName: "MyTestVault",
          configDir: ".obsidian",
          pluginId: DEFAULT_PLUGIN_ID,
          settings,
          store,
          stagingRootDir: stagingRoot,
          mode: "resume",
        }),
      /corrupted/i
    );
    assert.equal(store.getResumeState(), null, "Corrupt local archive resume must auto-clear state");

    // 7. Rate-limited fresh backup (~140 KB at 140 KB/s should take >= 800ms)
    const rateSettings: BackupSettings = {
      ...settings,
      rateLimitKBps: 140,
      chunkSizeKB: 32,
    };
    const t0 = performance.now();
    const res2 = await runBackup({
      vaultRoot,
      vaultName: "MyTestVault",
      configDir: ".obsidian",
      pluginId: DEFAULT_PLUGIN_ID,
      settings: rateSettings,
      store,
      stagingRootDir: stagingRoot,
      mode: "fresh",
    });
    const elapsedMs = performance.now() - t0;
    assert.equal(res2.resumed, false);
    assert.ok(
      elapsedMs >= 750,
      `Expected rate-limited upload of ~140KB at 140KB/s to take >=750ms, got ${elapsedMs.toFixed(0)}ms`
    );

    // 8. Third backup triggers snapshot retention pruning (max-snapshots=2)
    const res3 = await runBackup({
      vaultRoot,
      vaultName: "MyTestVault",
      configDir: ".obsidian",
      pluginId: DEFAULT_PLUGIN_ID,
      settings,
      store,
      stagingRootDir: stagingRoot,
      mode: "fresh",
    });
    assert.equal(res3.prunedSnapshots.length, 1);
    assert.equal(res3.prunedSnapshots[0], res1.snapshotName);

    const vaultSnapshots = (
      await fs.promises.readdir(path.join(serverBackupDir, res3.vaultDir))
    ).sort();
    assert.deepEqual(vaultSnapshots, [res2.snapshotName, res3.snapshotName]);

    // 9. IPv6 literal URL smoke test ([::1])
    let ipv6Port: number | null = null;
    try {
      ipv6Port = await getFreePort("::1");
    } catch {
      ipv6Port = null;
    }
    if (ipv6Port !== null) {
      ipv6Proc = await spawnServer(`[::1]:${ipv6Port}`, "2");
      const ipv6Settings: BackupSettings = {
        ...settings,
        serverUrl: `http://[::1]:${ipv6Port}`,
      };
      const ipv6Ping = await testServerConnection(ipv6Settings);
      assert.equal(ipv6Ping.ok, true);
    }
  } finally {
    await stopProcess(serverProc);
    await stopProcess(ipv6Proc);
    await fs.promises.rm(tmpRoot, { recursive: true, force: true }).catch(() => {});
  }
});

test("Marketplace Release Artifact & Manifest Compliance Smoke Test", async () => {
  const manifestRaw = await fs.promises.readFile(path.join(repoRoot, "manifest.json"), "utf8");
  const manifest = JSON.parse(manifestRaw) as {
    id: string;
    name: string;
    version: string;
    minAppVersion: string;
    description: string;
    author: string;
    authorUrl?: string;
    isDesktopOnly: boolean;
  };

  assert.match(manifest.id, /^[a-z0-9-]+$/);
  assert.ok(!manifest.id.includes("obsidian"), "Plugin ID must not contain 'obsidian'");
  assert.ok(!manifest.id.endsWith("plugin"), "Plugin ID must not end with 'plugin'");
  assert.ok(!manifest.name.toLowerCase().includes("obsidian"), "Plugin name must not contain 'obsidian'");
  assert.match(manifest.version, /^\d+\.\d+\.\d+$/);
  assert.ok(manifest.description.length > 10 && manifest.description.length <= 250);
  assert.ok(manifest.description.endsWith("."), "Description must end with a period");
  assert.ok(!manifest.description.toLowerCase().includes("obsidian"), "Description should not contain 'Obsidian'");
  assert.equal(manifest.isDesktopOnly, true);

  // Verify LICENSE and versions.json exist at repo root
  await fs.promises.access(path.join(repoRoot, "LICENSE"));
  await fs.promises.access(path.join(repoRoot, "versions.json"));
  await fs.promises.access(path.join(repoRoot, "styles.css"));

  // Verify compiled main.js exists and has NO `node:` prefix specifiers
  const mainJs = await fs.promises.readFile(path.join(repoRoot, "main.js"), "utf8");
  assert.ok(mainJs.length > 1000, "main.js should be built and non-empty");
  assert.ok(
    !mainJs.includes('require("node:') && !mainJs.includes("require('node:"),
    "main.js must emit bare Node built-in specifiers (no node: prefix)"
  );
});
