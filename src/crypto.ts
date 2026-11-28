import * as crypto from "node:crypto";

export const KDF_SALT = "obsidian-encrypted-backup:kdf:v1";
export const KDF_ITERATIONS = 600000;
export const KEY_LENGTH = 32;

export const AUTH_INFO = "obsidian-encrypted-backup:auth:v1";
export const PING_ENC_INFO = "obsidian-encrypted-backup:ping:v1";
export const SESSION_ENC_PREF = "obsidian-encrypted-backup:session-enc:v1:";

export const GCM_NONCE_SIZE = 12;
export const GCM_TAG_SIZE = 16;

export const HEADER_TIMESTAMP = "X-OEB-Timestamp";
export const HEADER_NONCE = "X-OEB-Nonce";
export const HEADER_CONTENT_SHA256 = "X-OEB-Content-SHA256";
export const HEADER_SIGNATURE = "X-OEB-Signature";
export const HEADER_RESP_SIGNATURE = "X-OEB-Resp-Signature";

function hkdfSha256(ikm: Buffer, salt: Buffer, info: string, length: number): Buffer {
  const derived = crypto.hkdfSync("sha256", ikm, salt, Buffer.from(info, "utf8"), length);
  return Buffer.from(derived);
}

export class CryptoEngine {
  private readonly _masterKey: Buffer;
  private readonly _authKey: Buffer;
  private readonly _pingEncKey: Buffer;
  private _zeroized = false;

  private constructor(masterKey: Buffer, authKey: Buffer, pingEncKey: Buffer) {
    this._masterKey = masterKey;
    this._authKey = authKey;
    this._pingEncKey = pingEncKey;
  }

  private assertActive(): void {
    if (this._zeroized) {
      throw new Error("CryptoEngine instance has been zeroized and cannot be used");
    }
  }

  get masterKey(): Buffer {
    this.assertActive();
    return this._masterKey;
  }

  get authKey(): Buffer {
    this.assertActive();
    return this._authKey;
  }

  get pingEncKey(): Buffer {
    this.assertActive();
    return this._pingEncKey;
  }

  get isZeroized(): boolean {
    return this._zeroized;
  }

  static createSync(password: string): CryptoEngine {
    if (!password) {
      throw new Error("Encryption password must not be empty");
    }
    const pwdBuf = Buffer.from(password, "utf8");
    try {
      const masterKey = crypto.pbkdf2Sync(
        pwdBuf,
        Buffer.from(KDF_SALT, "utf8"),
        KDF_ITERATIONS,
        KEY_LENGTH,
        "sha256"
      );
      const authKey = hkdfSha256(masterKey, Buffer.alloc(0), AUTH_INFO, KEY_LENGTH);
      const pingEncKey = hkdfSha256(masterKey, Buffer.alloc(0), PING_ENC_INFO, KEY_LENGTH);
      return new CryptoEngine(masterKey, authKey, pingEncKey);
    } finally {
      pwdBuf.fill(0);
    }
  }

  static async create(password: string): Promise<CryptoEngine> {
    if (!password) {
      throw new Error("Encryption password must not be empty");
    }
    const pwdBuf = Buffer.from(password, "utf8");
    try {
      const masterKey = await new Promise<Buffer>((resolve, reject) => {
        crypto.pbkdf2(
          pwdBuf,
          Buffer.from(KDF_SALT, "utf8"),
          KDF_ITERATIONS,
          KEY_LENGTH,
          "sha256",
          (err, key) => {
            if (err) reject(err);
            else resolve(key);
          }
        );
      });
      const authKey = hkdfSha256(masterKey, Buffer.alloc(0), AUTH_INFO, KEY_LENGTH);
      const pingEncKey = hkdfSha256(masterKey, Buffer.alloc(0), PING_ENC_INFO, KEY_LENGTH);
      return new CryptoEngine(masterKey, authKey, pingEncKey);
    } finally {
      pwdBuf.fill(0);
    }
  }

  /**
   * Returns an independent copy of this CryptoEngine so callers can own and zeroize
   * their key material without affecting cached or concurrent instances.
   */
  clone(): CryptoEngine {
    this.assertActive();
    return new CryptoEngine(
      Buffer.from(this._masterKey),
      Buffer.from(this._authKey),
      Buffer.from(this._pingEncKey)
    );
  }

  deriveSessionKey(sessionSalt: Buffer, sessionId: string): Buffer {
    this.assertActive();
    if (sessionSalt.length !== 32) {
      throw new Error(`Session salt must be 32 bytes, got ${sessionSalt.length}`);
    }
    if (!sessionId) {
      throw new Error("Session ID must not be empty");
    }
    return hkdfSha256(this._masterKey, sessionSalt, SESSION_ENC_PREF + sessionId, KEY_LENGTH);
  }

  computeHeaderSignature(
    method: string,
    apiPath: string,
    timestamp: string,
    nonce: string,
    contentLength: number,
    bodySha256Hex: string
  ): string {
    this.assertActive();
    const canonical = `${method}\n${apiPath}\n${timestamp}\n${nonce}\n${contentLength}\n${bodySha256Hex}`;
    return crypto.createHmac("sha256", this._authKey).update(canonical, "utf8").digest("hex");
  }

  verifyResponseSignature(
    statusCode: number,
    reqTimestamp: string,
    reqNonce: string,
    respBody: Buffer,
    providedHex: string
  ): boolean {
    this.assertActive();
    if (!/^[0-9a-f]{64}$/i.test(providedHex)) {
      return false;
    }
    const bodyHash = crypto.createHash("sha256").update(respBody).digest("hex");
    const canonical = `resp\n${statusCode}\n${reqTimestamp}\n${reqNonce}\n${bodyHash}`;
    const expected = crypto.createHmac("sha256", this._authKey).update(canonical, "utf8").digest();
    const provided = Buffer.from(providedHex, "hex");
    if (provided.length !== expected.length) {
      return false;
    }
    return crypto.timingSafeEqual(provided, expected);
  }

  zeroize(): void {
    if (this._zeroized) return;
    this._zeroized = true;
    this._masterKey.fill(0);
    this._authKey.fill(0);
    this._pingEncKey.fill(0);
  }
}

export function sha256Hex(buf: Buffer): string {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function encryptAESGCM(
  key: Buffer,
  plaintext: Buffer,
  aad: Buffer,
  fixedNonce?: Buffer
): Buffer {
  if (key.length !== KEY_LENGTH) {
    throw new Error(`AES-256 key must be ${KEY_LENGTH} bytes`);
  }
  const nonce = fixedNonce ?? crypto.randomBytes(GCM_NONCE_SIZE);
  if (nonce.length !== GCM_NONCE_SIZE) {
    throw new Error(`GCM nonce must be ${GCM_NONCE_SIZE} bytes`);
  }
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce, {
    authTagLength: GCM_TAG_SIZE,
  });
  if (aad.length > 0) {
    cipher.setAAD(aad);
  }
  const encrypted = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([nonce, encrypted, tag]);
}

export function decryptAESGCM(key: Buffer, sealed: Buffer, aad: Buffer): Buffer {
  if (key.length !== KEY_LENGTH) {
    throw new Error(`AES-256 key must be ${KEY_LENGTH} bytes`);
  }
  if (sealed.length < GCM_NONCE_SIZE + GCM_TAG_SIZE) {
    throw new Error("Ciphertext too short");
  }
  const nonce = sealed.subarray(0, GCM_NONCE_SIZE);
  const tag = sealed.subarray(sealed.length - GCM_TAG_SIZE);
  const ciphertext = sealed.subarray(GCM_NONCE_SIZE, sealed.length - GCM_TAG_SIZE);

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce, {
    authTagLength: GCM_TAG_SIZE,
  });
  if (aad.length > 0) {
    decipher.setAAD(aad);
  }
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

export function randomNonceHex(): string {
  return crypto.randomBytes(16).toString("hex");
}

export function randomSessionId(): string {
  return crypto.randomBytes(16).toString("hex");
}

export function randomSalt(): Buffer {
  return crypto.randomBytes(32);
}

// Race-free password cache keyed by an ephemeral per-process HMAC digest.
// Always returns a CLONE to callers so cache eviction/clear NEVER zeroizes an in-use engine!
const cacheHmacKey = crypto.randomBytes(32);
let cachedKeyDigest: string | null = null;
let cachedEngine: CryptoEngine | null = null;
let inFlightDigest: string | null = null;
let inFlightPromise: Promise<CryptoEngine> | null = null;
let cacheGeneration = 0;

function digestPassword(password: string): string {
  return crypto.createHmac("sha256", cacheHmacKey).update(password, "utf8").digest("hex");
}

export async function getCachedCryptoEngine(password: string): Promise<CryptoEngine> {
  if (!password) {
    throw new Error("Encryption password must not be empty");
  }
  const digest = digestPassword(password);
  if (cachedEngine && !cachedEngine.isZeroized && cachedKeyDigest === digest) {
    return cachedEngine.clone();
  }
  if (inFlightPromise && inFlightDigest === digest) {
    const base = await inFlightPromise;
    return base.clone();
  }

  const gen = ++cacheGeneration;
  const promise = CryptoEngine.create(password).then(
    (engine) => {
      if (inFlightPromise === promise) {
        inFlightPromise = null;
        inFlightDigest = null;
      }
      if (gen === cacheGeneration) {
        cachedEngine?.zeroize();
        cachedKeyDigest = digest;
        cachedEngine = engine;
        return engine;
      }
      // Cache was cleared or superseded while PBKDF2 ran: return engine to immediate caller only.
      return engine;
    },
    (err) => {
      if (inFlightPromise === promise) {
        inFlightPromise = null;
        inFlightDigest = null;
      }
      throw err;
    }
  );

  inFlightDigest = digest;
  inFlightPromise = promise;
  const result = await promise;
  const cloned = result.clone();
  // If result was not installed into cache (superseded during flight), zeroize it now.
  if (result !== cachedEngine) {
    result.zeroize();
  }
  return cloned;
}

export function clearCachedCryptoEngine(): void {
  cacheGeneration++;
  cachedEngine?.zeroize();
  cachedEngine = null;
  cachedKeyDigest = null;
  inFlightDigest = null;
  inFlightPromise = null;
}
