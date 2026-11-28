import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { clearTimeout as nodeClearTimeout, setTimeout as nodeSetTimeout } from "node:timers";
import * as zlib from "node:zlib";
import { IgnoreMatcher } from "./ignore.ts";
import { AbortError } from "./ratelimiter.ts";

const MAX_SCAN_DEPTH = 128;
const ATOMIC_BUFFER_THRESHOLD = 4 * 1024 * 1024;
function hasUnsafeFilenameChars(name: string): boolean {
  for (let i = 0; i < name.length; i++) {
    const code = name.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0x5c) {
      return true;
    }
  }
  return false;
}

export interface ScannedEntry {
  absPath: string;
  relPosixPath: string;
  isDir: boolean;
  size: number;
  mtimeMs: number;
}

export interface ScanResult {
  vaultRealRoot: string;
  entries: ScannedEntry[];
  fileCount: number;
  totalPlainBytes: number;
  skippedSymlinks: number;
  skippedUnreadable: number;
  forbiddenFileIds: Set<string>;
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

export function fileIdentityKey(st: fs.Stats): string | null {
  if (st.ino === 0) return null;
  return `${st.dev}:${st.ino}`;
}

function isWithinRoot(realTarget: string, realRoot: string): boolean {
  if (realTarget === realRoot) return true;
  const prefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  return realTarget.startsWith(prefix);
}

/**
 * Verifies a staging directory is a real, non-symlink directory with private 0o700 permissions
 * owned by the current UID (on POSIX), preventing shared-tmp hijacking.
 */
export async function ensurePrivateDirectory(dirPath: string): Promise<string> {
  await fs.promises.mkdir(dirPath, { recursive: true, mode: 0o700 });
  const lst = await fs.promises.lstat(dirPath);
  if (lst.isSymbolicLink() || !lst.isDirectory()) {
    throw new Error(`Staging path must be a real directory (symlinks disallowed): ${dirPath}`);
  }
  if (typeof process.getuid === "function" && lst.uid !== process.getuid()) {
    throw new Error(`Staging directory is not owned by the current user: ${dirPath}`);
  }
  if (process.platform !== "win32" && (lst.mode & 0o077) !== 0) {
    await fs.promises.chmod(dirPath, 0o700);
  }
  return fs.promises.realpath(dirPath);
}

/**
 * Recursively scans the vault directory using lstat + realpath confinement + (dev, ino)
 * cycle/hardlink protection, applying IgnoreMatcher and skipping symlinks safely.
 */
export async function scanVaultDirectory(
  vaultRoot: string,
  matcher: IgnoreMatcher,
  onProgress?: (filesFound: number) => void,
  signal?: AbortSignal,
  forbiddenFileIds?: Set<string>
): Promise<ScanResult> {
  const entries: ScannedEntry[] = [];
  let fileCount = 0;
  let totalPlainBytes = 0;
  let skippedSymlinks = 0;
  let skippedUnreadable = 0;
  const visitedDirs = new Set<string>();
  const forbidden = forbiddenFileIds ?? new Set<string>();

  const vaultRealRoot = await fs.promises.realpath(vaultRoot);
  const rootStat = await fs.promises.stat(vaultRealRoot);
  const rootKey = fileIdentityKey(rootStat);
  if (rootKey) {
    visitedDirs.add(rootKey);
  }

  async function walk(absDir: string, relPrefix: string, depth: number): Promise<void> {
    checkAbort(signal);
    if (depth > MAX_SCAN_DEPTH) {
      skippedUnreadable++;
      return;
    }

    // Confirm subdirectory resolves strictly inside vaultRealRoot before listing.
    if (depth > 0) {
      try {
        const realDir = await fs.promises.realpath(absDir);
        if (!isWithinRoot(realDir, vaultRealRoot)) {
          skippedSymlinks++;
          return;
        }
      } catch {
        skippedUnreadable++;
        return;
      }
    }

    let dirEntries: fs.Dirent[];
    try {
      dirEntries = await fs.promises.readdir(absDir, { withFileTypes: true });
    } catch (err) {
      if (depth === 0) throw err;
      skippedUnreadable++;
      return;
    }

    dirEntries.sort((a, b) => a.name.localeCompare(b.name));

    for (const dirent of dirEntries) {
      checkAbort(signal);

      // Skip filenames containing backslashes or control characters (path-separator ambiguity).
      if (hasUnsafeFilenameChars(dirent.name)) {
        skippedUnreadable++;
        continue;
      }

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
        const dirKey = fileIdentityKey(st);
        if (dirKey) {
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
        const idKey = fileIdentityKey(st);
        if (idKey && forbidden.has(idKey)) {
          // Block hardlinks to protected plugin secret files (data.json / resume.json).
          continue;
        }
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

  await walk(vaultRealRoot, "", 0);
  onProgress?.(fileCount);

  return {
    vaultRealRoot,
    entries,
    fileCount,
    totalPlainBytes,
    skippedSymlinks,
    skippedUnreadable,
    forbiddenFileIds: forbidden,
  };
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
      nodeClearTimeout(timer);
      resolve();
    };
    const timer = nodeSetTimeout(done, 2000);
    stream.once("close", done);
  });
}

async function openRegularFileNoFollow(
  absPath: string,
  vaultRealRoot: string,
  forbiddenFileIds: Set<string>
): Promise<{ fh: fs.promises.FileHandle; st: fs.Stats } | null> {
  // Pre-open check: verify lstat + realpath stay strictly inside vaultRealRoot (blocks intermediate-dir symlinks & Windows junctions).
  try {
    const lst = await fs.promises.lstat(absPath);
    if (lst.isSymbolicLink() || !lst.isFile()) {
      return null;
    }
    const real = await fs.promises.realpath(absPath);
    if (!isWithinRoot(real, vaultRealRoot)) {
      return null;
    }
  } catch {
    return null;
  }

  // O_NONBLOCK prevents hanging forever if a file was swapped with a FIFO (named pipe) before open().
  const flags =
    fs.constants.O_RDONLY |
    (fs.constants.O_NOFOLLOW ?? 0) |
    (fs.constants.O_NONBLOCK ?? 0);

  let fh: fs.promises.FileHandle;
  try {
    fh = await fs.promises.open(absPath, flags);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (
      code === "ENOENT" ||
      code === "ELOOP" ||
      code === "EACCES" ||
      code === "EPERM" ||
      code === "EBUSY" ||
      code === "EISDIR" ||
      code === "ENXIO"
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
    const idKey = fileIdentityKey(st);
    if (idKey && forbiddenFileIds.has(idKey)) {
      await fh.close();
      return null;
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
 * Packs scanned vault entries into an exclusively created POSIX PAX .tar.gz file
 * inside a verified private directory, computing SHA-256 on the fly.
 */
export async function packVaultToTarGz(
  scan: ScanResult,
  outArchivePath: string,
  onProgress?: (filesPacked: number, totalFiles: number) => void,
  signal?: AbortSignal
): Promise<PackResult> {
  await ensurePrivateDirectory(path.dirname(outArchivePath));

  // Open archive exclusively with O_CREAT | O_EXCL | O_NOFOLLOW (mode 0o600) to prevent symlink clobbering.
  const openFlags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    (fs.constants.O_NOFOLLOW ?? 0);
  const outFh = await fs.promises.open(outArchivePath, openFlags, 0o600);
  const outFile = outFh.createWriteStream({ autoClose: true });

  const gzip = zlib.createGzip({ level: 6 });
  const hash = crypto.createHash("sha256");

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
      gzip.destroy(err);
      done(err);
    });
    gzip.once("error", (err) => {
      streamError = err;
      outFile.destroy(err);
      done(err);
    });
  });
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

      const opened = await openRegularFileNoFollow(
        entry.absPath,
        scan.vaultRealRoot,
        scan.forbiddenFileIds
      );
      if (!opened) {
        skippedFiles++;
        continue;
      }

      const { fh, st } = opened;
      try {
        if (st.size <= ATOMIC_BUFFER_THRESHOLD) {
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
    await waitForStreamClose(outFile);
    await fs.promises.unlink(outArchivePath).catch(() => {});
    throw err;
  }
}
