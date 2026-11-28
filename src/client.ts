import * as http from "node:http";
import * as https from "node:https";
import {
  CryptoEngine,
  HEADER_NONCE,
  HEADER_SIGNATURE,
  HEADER_TIMESTAMP,
  decryptAESGCM,
  encryptAESGCM,
  randomNonceHex,
} from "./crypto.ts";
import { AbortError, RateLimiter } from "./ratelimiter.ts";
import type {
  CompletePayload,
  PingResult,
  SessionStatusPayload,
} from "./types.ts";

const MAX_RESPONSE_BODY_BYTES = 4 * 1024 * 1024; // 4 MiB cap against misconfigured servers
const DEFAULT_IDLE_TIMEOUT_MS = 30_000;
const COMPLETE_TIMEOUT_MS = 15 * 60 * 1000; // 15 min for large NAS extraction
const ABORT_TIMEOUT_MS = 5_000; // 5s best-effort abort

export class BackupClientError extends Error {
  readonly code: string;
  readonly statusCode: number;
  readonly retryable: boolean;

  constructor(message: string, code: string, statusCode = 0, retryable = false) {
    super(message);
    this.name = "BackupClientError";
    this.code = code;
    this.statusCode = statusCode;
    this.retryable = retryable;
  }
}

export interface ClientConfig {
  serverUrl: string;
  crypto: CryptoEngine;
  allowInsecureTLS?: boolean;
}

export interface InitSessionRequest {
  vault_name: string;
  total_size: number;
  chunk_size: number;
  total_chunks: number;
  archive_sha256: string;
  file_count: number;
  created_at: string;
}

interface HttpResponse {
  statusCode: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
}

const PERMANENT_TLS_CODES = new Set([
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "ERR_TLS_CERT_ALTNAME_INVALID",
  "CERT_HAS_EXPIRED",
  "CERT_NOT_YET_VALID",
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
]);

function normalizeServerBaseUrl(rawUrl: string): URL {
  const trimmed = rawUrl.trim().replace(/\/+$/, "");
  if (!trimmed) {
    throw new BackupClientError("Server URL is required.", "invalid_url", 0, false);
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new BackupClientError(
      `Invalid server URL: ${rawUrl} (example: http://192.168.1.100:8765)`,
      "invalid_url",
      0,
      false
    );
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new BackupClientError(
      `Unsupported protocol ${parsed.protocol}; only http:// and https:// are supported.`,
      "invalid_url",
      0,
      false
    );
  }
  return parsed;
}

function mapNetworkError(err: NodeJS.ErrnoException): BackupClientError {
  if (err instanceof BackupClientError) {
    return err;
  }
  const code = err.code || "network_error";
  if (code === "ECONNREFUSED") {
    return new BackupClientError(
      "Connection refused. Verify that the backup server is running and the URL/port is correct.",
      code,
      0,
      true
    );
  }
  if (code === "ENOTFOUND") {
    return new BackupClientError(
      "Could not resolve server hostname. Check the server URL.",
      code,
      0,
      true
    );
  }
  if (code === "ETIMEDOUT" || code === "ESOCKETTIMEDOUT") {
    return new BackupClientError(
      "Connection timed out. Check network connectivity and firewall rules.",
      code,
      0,
      true
    );
  }
  if (PERMANENT_TLS_CODES.has(code)) {
    return new BackupClientError(
      `TLS certificate verification failed (${code}). For self-signed certificates, enable "Skip TLS certificate verification" in settings.`,
      code,
      0,
      false
    );
  }
  return new BackupClientError(`Network request failed: ${err.message}`, code, 0, true);
}

function extractErrorCodeAndMsg(resp: HttpResponse): { code: string; serverMsg: string } {
  let code = String(resp.headers["x-oeb-error"] || "server_error");
  let serverMsg = `HTTP ${resp.statusCode}`;
  try {
    const parsed = JSON.parse(resp.body.toString("utf8")) as {
      code?: string;
      error?: string;
    };
    if (typeof parsed.code === "string" && parsed.code) code = parsed.code;
    if (typeof parsed.error === "string" && parsed.error) serverMsg = parsed.error;
  } catch {
    const txt = resp.body.toString("utf8").trim();
    if (txt) serverMsg = txt.slice(0, 200);
  }
  return { code, serverMsg };
}

function parseServerError(resp: HttpResponse): BackupClientError {
  const { code, serverMsg } = extractErrorCodeAndMsg(resp);

  if (code === "clock_skew") {
    return new BackupClientError(
      "System clock skew exceeds 5 minutes between client and server. Synchronize system clocks and retry.",
      code,
      resp.statusCode,
      false
    );
  }
  if (
    resp.statusCode === 401 ||
    code === "invalid_signature" ||
    code === "decrypt_failed" ||
    code === "chunk_decrypt_failed"
  ) {
    return new BackupClientError(
      "Authentication or decryption failed. Verify that the encryption password matches the server.",
      code,
      resp.statusCode,
      false
    );
  }
  if (resp.statusCode === 404 && code === "session_not_found") {
    return new BackupClientError(
      "Upload session was not found on the server (it may have expired or been removed).",
      code,
      resp.statusCode,
      false
    );
  }

  const retryable =
    resp.statusCode >= 500 || resp.statusCode === 429 || code === "session_completing";
  return new BackupClientError(
    `Server error (${resp.statusCode} ${code}): ${serverMsg}`,
    code,
    resp.statusCode,
    retryable
  );
}

function parseEncryptedEnvelope<T>(
  resp: HttpResponse,
  key: Buffer,
  aad: Buffer
): T {
  let parsedEnv: unknown;
  try {
    parsedEnv = JSON.parse(resp.body.toString("utf8"));
  } catch {
    throw new BackupClientError(
      "Received non-JSON response from server (check reverse proxy or captive portal).",
      "invalid_response",
      resp.statusCode,
      false
    );
  }

  const ct =
    typeof parsedEnv === "object" &&
    parsedEnv !== null &&
    "ciphertext" in parsedEnv &&
    typeof parsedEnv.ciphertext === "string"
      ? parsedEnv.ciphertext
      : "";
  if (!ct) {
    throw new BackupClientError(
      "Server response is missing encrypted payload.",
      "invalid_response",
      resp.statusCode,
      false
    );
  }

  let plain: Buffer;
  try {
    plain = decryptAESGCM(key, Buffer.from(ct, "base64"), aad);
  } catch {
    throw new BackupClientError(
      "Failed to decrypt and verify server response (wrong password or tampered response).",
      "resp_decrypt_failed",
      resp.statusCode,
      false
    );
  }

  try {
    return JSON.parse(plain.toString("utf8")) as T;
  } catch {
    throw new BackupClientError(
      "Decrypted server response is not valid JSON.",
      "invalid_response",
      resp.statusCode,
      false
    );
  }
}

function writeBufferWithBackpressure(
  req: http.ClientRequest,
  buf: Buffer,
  signal?: AbortSignal
): Promise<void> {
  if (signal?.aborted) {
    return Promise.reject(new AbortError(String(signal.reason ?? "aborted")));
  }
  if (req.destroyed || req.writableEnded) {
    return Promise.reject(
      new BackupClientError("Connection closed before write completed.", "ERR_STREAM_PREMATURE_CLOSE", 0, true)
    );
  }

  return new Promise<void>((resolve, reject) => {
    let finished = false;
    const finish = (fn: () => void) => {
      if (finished) return;
      finished = true;
      req.removeListener("error", onError);
      req.removeListener("close", onClose);
      req.removeListener("drain", onDrain);
      signal?.removeEventListener("abort", onAbort);
      fn();
    };
    const onError = (err: Error) => finish(() => reject(err));
    const onClose = () => {
      if (signal?.aborted) {
        finish(() => reject(new AbortError(String(signal.reason ?? "aborted"))));
      } else {
        finish(() =>
          reject(
            new BackupClientError(
              "Connection closed prematurely during upload.",
              "ERR_STREAM_PREMATURE_CLOSE",
              0,
              true
            )
          )
        );
      }
    };
    const onAbort = () => {
      finish(() => reject(new AbortError(String(signal?.reason ?? "aborted"))));
      req.destroy();
    };
    const onDrain = () => finish(() => resolve());

    req.once("error", onError);
    req.once("close", onClose);
    signal?.addEventListener("abort", onAbort, { once: true });

    try {
      const ok = req.write(buf);
      if (ok) {
        finish(() => resolve());
      } else if (!finished) {
        req.once("drain", onDrain);
      }
    } catch (err) {
      finish(() => reject(err instanceof Error ? err : new Error(String(err))));
    }
  });
}

export class BackupClient {
  private readonly baseUrl: URL;
  private readonly crypto: CryptoEngine;
  private readonly allowInsecureTLS: boolean;
  private readonly isHttps: boolean;
  private readonly agent: http.Agent;

  constructor(config: ClientConfig) {
    this.baseUrl = normalizeServerBaseUrl(config.serverUrl);
    this.crypto = config.crypto;
    this.allowInsecureTLS = Boolean(config.allowInsecureTLS);
    this.isHttps = this.baseUrl.protocol === "https:";
    this.agent = this.isHttps
      ? new https.Agent({
          keepAlive: true,
          keepAliveMsecs: 15_000,
          maxSockets: 4,
          rejectUnauthorized: !this.allowInsecureTLS,
        })
      : new http.Agent({
          keepAlive: true,
          keepAliveMsecs: 15_000,
          maxSockets: 4,
        });
  }

  destroy(): void {
    this.agent.destroy();
  }

  private buildFullPath(apiPath: string): string {
    const basePath = this.baseUrl.pathname.replace(/\/+$/, "");
    return `${basePath}${apiPath}`;
  }

  private getCleanHostname(): string {
    // Strip brackets from WHATWG URL IPv6 literals (e.g. "[::1]" -> "::1").
    const h = this.baseUrl.hostname;
    if (h.startsWith("[") && h.endsWith("]")) {
      return h.slice(1, -1);
    }
    return h;
  }

  private async sendSignedRequest(options: {
    method: string;
    apiPath: string;
    body: Buffer;
    contentType?: string;
    rateLimiter?: RateLimiter;
    onWireBytes?: (delta: number) => void;
    signal?: AbortSignal;
    timestamp?: string;
    nonce?: string;
    overallTimeoutMs?: number;
  }): Promise<{ resp: HttpResponse; timestamp: string; nonce: string }> {
    const { method, apiPath, body, contentType, rateLimiter, onWireBytes, signal } = options;
    if (signal?.aborted) {
      throw new AbortError(String(signal.reason ?? "aborted"));
    }

    const timestamp = options.timestamp ?? String(Math.floor(Date.now() / 1000));
    const nonce = options.nonce ?? randomNonceHex();
    const signature = this.crypto.computeRequestSignature(
      method,
      apiPath,
      timestamp,
      nonce,
      body
    );

    const headers: Record<string, string | number> = {
      [HEADER_TIMESTAMP]: timestamp,
      [HEADER_NONCE]: nonce,
      [HEADER_SIGNATURE]: signature,
    };
    if (body.length > 0 || (method !== "GET" && method !== "DELETE")) {
      headers["Content-Length"] = body.length;
    }
    if (contentType) {
      headers["Content-Type"] = contentType;
    }

    // Separate socket idle timeout (fast dead-peer detection) from explicit overall deadline.
    const sliceIntervalMs = rateLimiter ? rateLimiter.getSliceIntervalMs() : 0;
    const idleTimeoutMs =
      options.overallTimeoutMs !== undefined
        ? Math.min(options.overallTimeoutMs, Math.max(DEFAULT_IDLE_TIMEOUT_MS, options.overallTimeoutMs))
        : Math.max(DEFAULT_IDLE_TIMEOUT_MS, sliceIntervalMs * 2 + 15_000);

    let overallTimeoutMs = options.overallTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    if (options.overallTimeoutMs === undefined && rateLimiter && rateLimiter.bytesPerSec > 0 && body.length > 0) {
      const expectedMs = (body.length / rateLimiter.bytesPerSec) * 1000;
      overallTimeoutMs = Math.max(DEFAULT_IDLE_TIMEOUT_MS, Math.ceil(expectedMs * 3) + 30_000);
    }

    const reqOptions: https.RequestOptions = {
      protocol: this.baseUrl.protocol,
      hostname: this.getCleanHostname(),
      port: this.baseUrl.port ? Number(this.baseUrl.port) : this.isHttps ? 443 : 80,
      path: this.buildFullPath(apiPath),
      method,
      headers,
      agent: this.agent,
      timeout: idleTimeoutMs,
      ...(this.isHttps ? { rejectUnauthorized: !this.allowInsecureTLS } : {}),
    };

    const resp = await new Promise<HttpResponse>((resolve, reject) => {
      let settled = false;
      const reqAbort = new AbortController();
      let overallTimer: ReturnType<typeof setTimeout> | null = null;
      let req: http.ClientRequest;

      const done = (fn: () => void) => {
        if (settled) return;
        settled = true;
        if (overallTimer) {
          globalThis.clearTimeout(overallTimer);
          overallTimer = null;
        }
        signal?.removeEventListener("abort", onOuterAbort);
        if (!reqAbort.signal.aborted) {
          reqAbort.abort("settled");
        }
        fn();
      };

      const onOuterAbort = () => {
        const reason = String(signal?.reason ?? "aborted");
        if (!reqAbort.signal.aborted) {
          reqAbort.abort(reason);
        }
        done(() => reject(new AbortError(reason)));
        req.destroy();
      };

      req = (this.isHttps ? https : http).request(reqOptions, (res) => {
        // Stop any still-running body writer on early response (e.g. 401/413/502).
        if (!req.writableEnded && !reqAbort.signal.aborted) {
          reqAbort.abort("early_response");
        }

        const chunks: Buffer[] = [];
        let receivedBytes = 0;

        res.on("data", (d: Buffer) => {
          receivedBytes += d.length;
          if (receivedBytes > MAX_RESPONSE_BODY_BYTES) {
            done(() =>
              reject(
                new BackupClientError(
                  "Server response body exceeded maximum allowed size.",
                  "response_too_large",
                  res.statusCode ?? 0,
                  false
                )
              )
            );
            req.destroy();
            return;
          }
          chunks.push(d);
        });

        res.on("end", () => {
          if (!res.complete) {
            done(() =>
              reject(
                new BackupClientError(
                  "Server connection closed with truncated response.",
                  "ECONNRESET",
                  res.statusCode ?? 0,
                  true
                )
              )
            );
            return;
          }
          done(() =>
            resolve({
              statusCode: res.statusCode ?? 0,
              headers: res.headers,
              body: Buffer.concat(chunks),
            })
          );
        });

        res.on("close", () => {
          if (!settled && !res.complete) {
            if (signal?.aborted) {
              done(() => reject(new AbortError(String(signal.reason ?? "aborted"))));
            } else {
              done(() =>
                reject(
                  new BackupClientError(
                    "Server disconnected before completing response.",
                    "ECONNRESET",
                    res.statusCode ?? 0,
                    true
                  )
                )
              );
            }
          }
        });

        res.on("error", (err) => {
          if (signal?.aborted) {
            done(() => reject(new AbortError(String(signal.reason ?? "aborted"))));
            return;
          }
          done(() => reject(mapNetworkError(err)));
        });
      });

      signal?.addEventListener("abort", onOuterAbort, { once: true });

      overallTimer = globalThis.setTimeout(() => {
        done(() =>
          reject(new BackupClientError("Request exceeded overall timeout.", "ETIMEDOUT", 0, true))
        );
        req.destroy();
      }, overallTimeoutMs);

      req.on("timeout", () => {
        done(() =>
          reject(new BackupClientError("Connection timed out due to inactivity.", "ETIMEDOUT", 0, true))
        );
        req.destroy();
      });

      req.on("error", (err) => {
        if (signal?.aborted) {
          done(() => reject(new AbortError(String(signal.reason ?? "aborted"))));
          return;
        }
        done(() => reject(mapNetworkError(err)));
      });

      // Stream body with per-request abort coupling so no zombie loop can outlive settlement.
      void (async () => {
        try {
          if (body.length > 0) {
            if (rateLimiter && rateLimiter.bytesPerSec > 0) {
              const sliceSize = rateLimiter.getRecommendedSliceSize();
              for (let offset = 0; offset < body.length; offset += sliceSize) {
                if (settled || reqAbort.signal.aborted) {
                  return;
                }
                const slice = body.subarray(offset, Math.min(offset + sliceSize, body.length));
                await rateLimiter.consume(slice.length, reqAbort.signal);
                if (settled || reqAbort.signal.aborted) {
                  return;
                }
                await writeBufferWithBackpressure(req, slice, reqAbort.signal);
                if (!settled) {
                  onWireBytes?.(slice.length);
                }
              }
            } else {
              await writeBufferWithBackpressure(req, body, reqAbort.signal);
              if (!settled) {
                onWireBytes?.(body.length);
              }
            }
          }
          if (!settled && !req.destroyed) {
            req.end();
          }
        } catch (err) {
          if (settled) {
            return;
          }
          req.destroy();
          if (signal?.aborted) {
            done(() => reject(new AbortError(String(signal.reason ?? "aborted"))));
          } else if (err instanceof AbortError) {
            done(() => reject(err));
          } else {
            done(() => reject(mapNetworkError(err as NodeJS.ErrnoException)));
          }
        }
      })();
    });

    return { resp, timestamp, nonce };
  }

  async ping(signal?: AbortSignal): Promise<PingResult> {
    const start = performance.now();
    const timestamp = String(Math.floor(Date.now() / 1000));
    const nonce = randomNonceHex();
    const echo = randomNonceHex();

    const plainReq = Buffer.from(JSON.stringify({ echo }), "utf8");
    const aadReq = Buffer.from(`ping:${timestamp}:${nonce}`, "utf8");
    const sealedReq = encryptAESGCM(this.crypto.pingEncKey, plainReq, aadReq);

    const { resp } = await this.sendSignedRequest({
      method: "POST",
      apiPath: "/api/v1/ping",
      body: sealedReq,
      contentType: "application/octet-stream",
      signal,
      timestamp,
      nonce,
    });

    if (resp.statusCode !== 200) {
      throw parseServerError(resp);
    }

    const aadResp = Buffer.from(`ping-resp:${timestamp}:${nonce}`, "utf8");
    let plainResp: Buffer;
    try {
      plainResp = decryptAESGCM(this.crypto.pingEncKey, resp.body, aadResp);
    } catch {
      throw new BackupClientError(
        "Failed to decrypt server handshake response. Check that passwords match.",
        "resp_decrypt_failed",
        resp.statusCode,
        false
      );
    }

    let parsed: {
      ok: boolean;
      echo: string;
      version: string;
      max_snapshots: number;
      server_time: string;
    };
    try {
      parsed = JSON.parse(plainResp.toString("utf8")) as typeof parsed;
    } catch {
      throw new BackupClientError("Invalid ping response JSON.", "invalid_response", resp.statusCode, false);
    }

    if (!parsed.ok || parsed.echo !== echo) {
      throw new BackupClientError(
        "Mutual server verification failed (echo mismatch).",
        "echo_mismatch",
        resp.statusCode,
        false
      );
    }

    return {
      ok: true,
      version: parsed.version,
      maxSnapshots: parsed.max_snapshots,
      serverTime: parsed.server_time,
      latencyMs: Math.round(performance.now() - start),
    };
  }

  async initSession(
    sessionId: string,
    salt: Buffer,
    payload: InitSessionRequest,
    signal?: AbortSignal
  ): Promise<{ status: SessionStatusPayload; sessionKey: Buffer }> {
    const sessionKey = this.crypto.deriveSessionKey(salt, sessionId);
    const plain = Buffer.from(JSON.stringify(payload), "utf8");
    const sealed = encryptAESGCM(sessionKey, plain, Buffer.from(`init:${sessionId}`, "utf8"));

    const envelope = Buffer.from(
      JSON.stringify({
        session_id: sessionId,
        salt: salt.toString("base64"),
        ciphertext: sealed.toString("base64"),
      }),
      "utf8"
    );

    const { resp, timestamp, nonce } = await this.sendSignedRequest({
      method: "POST",
      apiPath: "/api/v1/sessions",
      body: envelope,
      contentType: "application/json",
      signal,
    });

    if (resp.statusCode !== 200) {
      throw parseServerError(resp);
    }

    const status = parseEncryptedEnvelope<SessionStatusPayload>(
      resp,
      sessionKey,
      Buffer.from(`init-resp:${sessionId}:${timestamp}:${nonce}`, "utf8")
    );
    return { status, sessionKey };
  }

  async getSessionStatus(
    sessionId: string,
    sessionKey: Buffer,
    signal?: AbortSignal
  ): Promise<SessionStatusPayload | null> {
    const { resp, timestamp, nonce } = await this.sendSignedRequest({
      method: "GET",
      apiPath: `/api/v1/sessions/${sessionId}/status`,
      body: Buffer.alloc(0),
      signal,
    });

    if (resp.statusCode === 404) {
      const { code } = extractErrorCodeAndMsg(resp);
      if (code === "session_not_found") {
        return null;
      }
      throw parseServerError(resp);
    }
    if (resp.statusCode !== 200) {
      throw parseServerError(resp);
    }

    return parseEncryptedEnvelope<SessionStatusPayload>(
      resp,
      sessionKey,
      Buffer.from(`status:${sessionId}:${timestamp}:${nonce}`, "utf8")
    );
  }

  async uploadChunk(
    sessionId: string,
    sessionKey: Buffer,
    chunkIndex: number,
    plaintextChunk: Buffer,
    rateLimiter: RateLimiter,
    onWireBytes?: (delta: number) => void,
    signal?: AbortSignal
  ): Promise<void> {
    const aad = Buffer.from(`chunk:${sessionId}:${chunkIndex}`, "utf8");
    const sealed = encryptAESGCM(sessionKey, plaintextChunk, aad);

    const { resp, timestamp, nonce } = await this.sendSignedRequest({
      method: "PUT",
      apiPath: `/api/v1/sessions/${sessionId}/chunks/${chunkIndex}`,
      body: sealed,
      contentType: "application/octet-stream",
      rateLimiter,
      onWireBytes,
      signal,
    });

    if (resp.statusCode !== 200) {
      throw parseServerError(resp);
    }

    const ack = parseEncryptedEnvelope<{ ok: boolean; chunk_index: number }>(
      resp,
      sessionKey,
      Buffer.from(`chunk-resp:${sessionId}:${chunkIndex}:${timestamp}:${nonce}`, "utf8")
    );
    if (!ack.ok || ack.chunk_index !== chunkIndex) {
      throw new BackupClientError(
        `Unexpected chunk acknowledgement for chunk ${chunkIndex}.`,
        "invalid_response",
        resp.statusCode,
        false
      );
    }
  }

  async completeSession(
    sessionId: string,
    sessionKey: Buffer,
    signal?: AbortSignal
  ): Promise<CompletePayload> {
    const { resp, timestamp, nonce } = await this.sendSignedRequest({
      method: "POST",
      apiPath: `/api/v1/sessions/${sessionId}/complete`,
      body: Buffer.alloc(0),
      signal,
      overallTimeoutMs: COMPLETE_TIMEOUT_MS,
    });

    if (resp.statusCode !== 200) {
      throw parseServerError(resp);
    }

    return parseEncryptedEnvelope<CompletePayload>(
      resp,
      sessionKey,
      Buffer.from(`complete:${sessionId}:${timestamp}:${nonce}`, "utf8")
    );
  }

  async abortSession(sessionId: string, signal?: AbortSignal): Promise<void> {
    const { resp, timestamp, nonce } = await this.sendSignedRequest({
      method: "DELETE",
      apiPath: `/api/v1/sessions/${sessionId}`,
      body: Buffer.alloc(0),
      signal,
      overallTimeoutMs: ABORT_TIMEOUT_MS,
    });
    if (resp.statusCode === 404) {
      return;
    }
    if (resp.statusCode !== 200) {
      throw parseServerError(resp);
    }
    parseEncryptedEnvelope<{ ok: boolean }>(
      resp,
      this.crypto.pingEncKey,
      Buffer.from(`abort-resp:${sessionId}:${timestamp}:${nonce}`, "utf8")
    );
  }
}
