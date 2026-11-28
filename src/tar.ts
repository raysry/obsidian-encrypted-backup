import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import * as zlib from "node:zlib";
import { IgnoreMatcher } from "./ignore.ts";
import { AbortError } from "./ratelimiter.ts";

const MAX_SCAN_DEPTH = 128;
// Files <= 4 MiB are read atomically into memory before emitting tar headers,
// guaranteeing consistency even if Obsidian auto-saves a note during packing.
const ATOMIC_BUFFER_THRESHOLD = 4 * 1024 * 1024;

export interface ScannedEntry {
  absPath: string;
  relPosixPath: string;
  isDir: boolean;
  size: number;
  mtimeMs: number;
}

export interface ScanResult {
  entries: ScannedEntry[];
  fileCount: number;
  totalPlainBytes: number;
  skippedSymlinks: number;
  skippedUnreadable: number;
}

export interface PackResult {
  archivePath: string;
  totalSize: number;
  sha256: string;
  fileCount: number;
  totalPlainBytes: number;
  skippedSymlinks: number;
  skippedFiles: number;
}

function checkAbort(signal?: AbortSignal): void {
  if (signal?.aborted) {
    throw new AbortError(String(signal.reason ?? "aborted"));
  }
}

/**
 * Recursively scans the vault directory using lstat, tracking (dev, ino) cycles and depth cap,
 * applying IgnoreMatcher and skipping symlinks/vanished entries safely.
 */
export async function scanVaultDirectory(
  vaultRoot: string,
  matcher: IgnoreMatcher,
  onProgress?: (filesFound: number) => void,
  signal?: AbortSignal
): Promise<ScanResult> {
  const entries: ScannedEntry[] = [];
  let fileCount = 0;
  let totalPlainBytes = 0;
  let skippedSymlinks = 0;
  let skippedUnreadable = 0;
  const visitedDirs = new Set<string>();

  const rootStat = await fs.promises.stat(vaultRoot);
  if (rootStat.ino !== 0) {
    visitedDirs.add(`${rootStat.dev}:${rootStat.ino}`);
  }

  async function walk(absDir: string, relPrefix: string, depth: number): Promise<void> {
    checkAbort(signal);
    if (depth > MAX_SCAN_DEPTH) {
      skippedUnreadable++;
      return;
    }

    let dirEntries: fs.Dirent[];
    try {
      dirEntries = await fs.promises.readdir(absDir, { withFileTypes: true });
    } catch (err) {
      // Propagate root errors; skip vanished/unreadable subdirectories gracefully.
      if (depth === 0) throw err;
      skippedUnreadable++;
      return;
    }

    dirEntries.sort((a, b) => a.name.localeCompare(b.name));

    for (const dirent of dirEntries) {
      checkAbort(signal);
      const absPath = path.join(absDir, dirent.name);
      const relPosixPath = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;

      let st: fs.Stats;
      try {
        st = await fs.promises.lstat(absPath);
      } catch {
        skippedUnreadable++;
        continue;
      }

      if (st.isSymbolicLink()) {
        skippedSymlinks++;
        continue;
      }

      const isDir = st.isDirectory();
      if (matcher.isIgnored(relPosixPath, isDir)) {
        continue;
      }

      if (isDir) {
        if (st.ino !== 0) {
          const dirKey = `${st.dev}:${st.ino}`;
          if (visitedDirs.has(dirKey)) {
            continue;
          }
          visitedDirs.add(dirKey);
        }
        entries.push({
          absPath,
          relPosixPath,
          isDir: true,
          size: 0,
          mtimeMs: st.mtimeMs,
        });
        await walk(absPath, relPosixPath, depth + 1);
      } else if (st.isFile()) {
        entries.push({
          absPath,
          relPosixPath,
          isDir: false,
          size: st.size,
          mtimeMs: st.mtimeMs,
        });
        fileCount++;
        totalPlainBytes += st.size;
        if (onProgress && fileCount % 50 === 0) {
          onProgress(fileCount);
        }
      }
    }
  }

  await walk(vaultRoot, "", 0);
  onProgress?.(fileCount);

  return { entries, fileCount, totalPlainBytes, skippedSymlinks, skippedUnreadable };
}

function formatPaxRecord(key: string, value: string): Buffer {
  const body = Buffer.from(` ${key}=${value}\n`, "utf8");
  let totalLen = body.length + 1;
  while (true) {
    const digits = String(totalLen).length;
    const candidate = digits + body.length;
    if (candidate === totalLen) {
      break;
    }
    totalLen = candidate;
  }
  return Buffer.concat([Buffer.from(String(totalLen), "ascii"), body]);
}

function writeOctal(buf: Buffer, offset: number, length: number, value: number): void {
  const maxVal = Math.pow(8, length - 1) - 1;
  const clamped = Math.max(0, Math.min(Math.floor(value), maxVal));
  const str = clamped.toString(8).padStart(length - 1, "0");
  buf.write(str, offset, length - 1, "ascii");
  buf[offset + length - 1] = 0;
}

function asciiFallbackName(relPosixPath: string): string {
  const replaced = relPosixPath.replace(/[^\x20-\x7e]/g, "_");
  if (replaced.length <= 99) {
    return replaced;
  }
  return replaced.slice(0, 99);
}

function buildUstarHeader(
  name: string,
  size: number,
  mtimeSeconds: number,
  mode: number,
  typeflag: string
): Buffer {
  const header = Buffer.alloc(512, 0);
  const nameBytes = Buffer.from(name, "ascii");
  nameBytes.copy(header, 0, 0, Math.min(nameBytes.length, 100));

  writeOctal(header, 100, 8, mode);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, size);
  writeOctal(header, 136, 12, mtimeSeconds);

  header.fill(0x20, 148, 156);
  header.write(typeflag, 156, 1, "ascii");

  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");
  writeOctal(header, 329, 8, 0);
  writeOctal(header, 337, 8, 0);

  let checksum = 0;
  for (let i = 0; i < 512; i++) {
    checksum += header[i];
  }
  const chkStr = checksum.toString(8).padStart(6, "0");
  header.write(chkStr, 148, 6, "ascii");
  header[154] = 0;
  header[155] = 0x20;

  return header;
}

function writeStreamBuffer(
  stream: NodeJS.WritableStream & { destroyed?: boolean },
  buf: Buffer,
  signal?: AbortSignal
): Promise<void> {
  checkAbort(signal);
  if (stream.destroyed) {
    return Promise.reject(new Error("Archive output stream was closed unexpectedly"));
  }
  return new Promise<void>((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      stream.removeListener("error", onError);
      stream.removeListener("close", onClose);
      stream.removeListener("drain", onDrain);
      signal?.removeEventListener("abort", onAbort);
      fn();
    };
    const onError = (err: Error) => finish(() => reject(err));
    const onClose = () =>
      finish(() => reject(new Error("Archive output stream closed prematurely")));
    const onAbort = () =>
      finish(() => reject(new AbortError(String(signal?.reason ?? "aborted"))));
    const onDrain = () => finish(() => resolve());

    stream.once("error", onError);
    stream.once("close", onClose);
    signal?.addEventListener("abort", onAbort, { once: true });

    try {
      const ok = stream.write(buf);
      if (ok) {
        finish(() => resolve());
      } else if (!settled) {
        stream.once("drain", onDrain);
      }
    } catch (err) {
      finish(() => reject(err instanceof Error ? err : new Error(String(err))));
    }
  });
}

function padTo512(size: number): Buffer | null {
  const rem = size % 512;
  if (rem === 0) return null;
  return Buffer.alloc(512 - rem, 0);
}

function waitForStreamClose(stream: fs.WriteStream): Promise<void> {
  if (stream.closed) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve) => {
    const done = () => {
      globalThis.clearTimeout(timer);
      resolve();
    };
    const timer = globalThis.setTimeout(done, 2000);
    stream.once("close", done);
  });
}

async function openRegularFileNoFollow(
  absPath: string
): Promise<{ fh: fs.promises.FileHandle; st: fs.Stats } | null> {
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fh: fs.promises.FileHandle;
  try {
    fh = await fs.promises.open(absPath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    // Skip files deleted, replaced with symlinks, or transiently locked during live Obsidian editing.
    if (
      code === "ENOENT" ||
      code === "ELOOP" ||
      code === "EACCES" ||
      code === "EPERM" ||
      code === "EBUSY" ||
      code === "EISDIR"
    ) {
      return null;
    }
    throw err;
  }

  try {
    const st = await fh.stat();
    if (!st.isFile()) {
      await fh.close();
      return null;
    }
    // On platforms without O_NOFOLLOW (e.g. Windows), re-verify with lstat.
    if (!fs.constants.O_NOFOLLOW) {
      const lst = await fs.promises.lstat(absPath);
      if (lst.isSymbolicLink() || !lst.isFile()) {
        await fh.close();
        return null;
      }
    }
    return { fh, st };
  } catch {
    await fh.close().catch(() => {});
    return null;
  }
}

async function emitEntryHeaders(
  gzip: zlib.Gzip,
  tarPath: string,
  actualSize: number,
  mtimeMs: number,
  isDir: boolean,
  signal?: AbortSignal
): Promise<void> {
  const rawMtimeSec = Math.floor(mtimeMs / 1000);
  const clampedMtime = Math.max(0, Math.min(rawMtimeSec, 0o77777777777));
  const utf8Bytes = Buffer.byteLength(tarPath, "utf8");
  const needsPax =
    utf8Bytes > 99 ||
    /[^\x20-\x7e]/.test(tarPath) ||
    actualSize > 0o77777777777 ||
    rawMtimeSec < 0 ||
    rawMtimeSec > 0o77777777777;

  if (needsPax) {
    const records: Buffer[] = [formatPaxRecord("path", tarPath)];
    if (actualSize > 0o77777777777) {
      records.push(formatPaxRecord("size", String(actualSize)));
    }
    if (rawMtimeSec < 0 || rawMtimeSec > 0o77777777777) {
      records.push(formatPaxRecord("mtime", String(rawMtimeSec)));
    }
    const paxPayload = Buffer.concat(records);
    const paxHeader = buildUstarHeader(
      "PaxHeaders.0/entry",
      paxPayload.length,
      clampedMtime,
      0o644,
      "x"
    );
    await writeStreamBuffer(gzip, paxHeader, signal);
    await writeStreamBuffer(gzip, paxPayload, signal);
    const paxPad = padTo512(paxPayload.length);
    if (paxPad) {
      await writeStreamBuffer(gzip, paxPad, signal);
    }
  }

  const fallbackName = asciiFallbackName(tarPath);
  const headerSize = actualSize > 0o77777777777 ? 0 : actualSize;
  const mainHeader = buildUstarHeader(
    fallbackName,
    headerSize,
    clampedMtime,
    isDir ? 0o755 : 0o644,
    isDir ? "5" : "0"
  );
  await writeStreamBuffer(gzip, mainHeader, signal);
}

/**
 * Packs scanned vault entries into a POSIX PAX .tar.gz file at outArchivePath,
 * computing the compressed archive's SHA-256 hash on the fly.
 */
export async function packVaultToTarGz(
  scan: ScanResult,
  outArchivePath: string,
  onProgress?: (filesPacked: number, totalFiles: number) => void,
  signal?: AbortSignal
): Promise<PackResult> {
  await fs.promises.mkdir(path.dirname(outArchivePath), { recursive: true });

  const gzip = zlib.createGzip({ level: 6 });
  const hash = crypto.createHash("sha256");
  const outFile = fs.createWriteStream(outArchivePath, { mode: 0o600 });

  let compressedBytes = 0;
  let streamError: Error | null = null;
  let outFinished = false;

  gzip.on("data", (chunk: Buffer) => {
    hash.update(chunk);
    compressedBytes += chunk.length;
  });

  const finished = new Promise<void>((resolve, reject) => {
    let settled = false;
    const done = (err?: Error) => {
      if (settled) return;
      settled = true;
      if (err) reject(err);
      else resolve();
    };
    outFile.once("finish", () => {
      outFinished = true;
    });
    outFile.once("close", () => {
      if (streamError) done(streamError);
      else if (outFinished) done();
      else done(new Error("Archive file stream closed before finishing"));
    });
    outFile.once("error", (err) => {
      streamError = err;
      // Propagate downstream write error (e.g. ENOSPC) upstream so gzip never deadlocks.
      gzip.destroy(err);
      done(err);
    });
    gzip.once("error", (err) => {
      streamError = err;
      outFile.destroy(err);
      done(err);
    });
  });
  // Prevent UnhandledPromiseRejection if an error occurs before `await finished`.
  finished.catch(() => {});

  gzip.pipe(outFile);

  let filesPacked = 0;
  let actualPlainBytes = 0;
  let skippedFiles = scan.skippedUnreadable;

  const checkStreamError = (): void => {
    if (streamError instanceof Error) {
      throw streamError;
    }
  };

  try {
    for (const entry of scan.entries) {
      checkAbort(signal);
      checkStreamError();

      const tarPath = entry.isDir ? `${entry.relPosixPath}/` : entry.relPosixPath;

      if (entry.isDir) {
        await emitEntryHeaders(gzip, tarPath, 0, entry.mtimeMs, true, signal);
        continue;
      }

      const opened = await openRegularFileNoFollow(entry.absPath);
      if (!opened) {
        skippedFiles++;
        continue;
      }

      const { fh, st } = opened;
      try {
        if (st.size <= ATOMIC_BUFFER_THRESHOLD) {
          // Atomic snapshot read for normal notes/assets: immune to concurrent Obsidian auto-saves.
          const content = await fh.readFile();
          const finalStat = await fh.stat().catch(() => st);
          await emitEntryHeaders(gzip, tarPath, content.length, finalStat.mtimeMs, false, signal);
          if (content.length > 0) {
            await writeStreamBuffer(gzip, content, signal);
            const pad = padTo512(content.length);
            if (pad) {
              await writeStreamBuffer(gzip, pad, signal);
            }
          }
          actualPlainBytes += content.length;
        } else {
          // Large file streaming with shrink/growth integrity verification.
          const expectedSize = st.size;
          await emitEntryHeaders(gzip, tarPath, expectedSize, st.mtimeMs, false, signal);

          let written = 0;
          const readBuf = Buffer.allocUnsafe(64 * 1024);
          while (written < expectedSize) {
            checkAbort(signal);
            checkStreamError();
            const toRead = Math.min(readBuf.length, expectedSize - written);
            const { bytesRead } = await fh.read(readBuf, 0, toRead, written);
            if (bytesRead === 0) {
              throw new Error(`File shrank during packing: ${entry.relPosixPath}`);
            }
            const slice = Buffer.from(readBuf.subarray(0, bytesRead));
            await writeStreamBuffer(gzip, slice, signal);
            written += bytesRead;
          }

          // Probe 1 extra byte to catch mid-pack file growth instead of silently truncating.
          const probe = Buffer.allocUnsafe(1);
          const extra = await fh.read(probe, 0, 1, expectedSize);
          if (extra.bytesRead > 0) {
            throw new Error(`File grew during packing: ${entry.relPosixPath}`);
          }

          const pad = padTo512(expectedSize);
          if (pad) {
            await writeStreamBuffer(gzip, pad, signal);
          }
          actualPlainBytes += expectedSize;
        }
      } finally {
        await fh.close();
      }

      filesPacked++;
      if (onProgress && (filesPacked % 20 === 0 || filesPacked === scan.fileCount)) {
        onProgress(filesPacked, scan.fileCount);
      }
    }

    // Standard two 512-byte EOF zero blocks
    await writeStreamBuffer(gzip, Buffer.alloc(1024, 0), signal);
    gzip.end();
    await finished;

    return {
      archivePath: outArchivePath,
      totalSize: compressedBytes,
      sha256: hash.digest("hex"),
      fileCount: filesPacked,
      totalPlainBytes: actualPlainBytes,
      skippedSymlinks: scan.skippedSymlinks,
      skippedFiles,
    };
  } catch (err) {
    gzip.destroy();
    outFile.destroy();
    // Wait for file handle close before unlinking so Windows never leaks temp files on EBUSY.
    await waitForStreamClose(outFile);
    await fs.promises.unlink(outArchivePath).catch(() => {});
    throw err;
  }
}
