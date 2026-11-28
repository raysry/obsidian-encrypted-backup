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
export const HEADER_SIGNATURE = "X-OEB-Signature";

function hkdfSha256(ikm: Buffer, salt: Buffer, info: string, length: number): Buffer {
  const derived = crypto.hkdfSync("sha256", ikm, salt, Buffer.from(info, "utf8"), length);
  return Buffer.from(derived);
}

export class CryptoEngine {
  readonly masterKey: Buffer;
  readonly authKey: Buffer;
  readonly pingEncKey: Buffer;

  private constructor(masterKey: Buffer, authKey: Buffer, pingEncKey: Buffer) {
    this.masterKey = masterKey;
    this.authKey = authKey;
    this.pingEncKey = pingEncKey;
  }

  static createSync(password: string): CryptoEngine {
    if (!password) {
      throw new Error("Encryption password must not be empty");
    }
    const masterKey = crypto.pbkdf2Sync(
      Buffer.from(password, "utf8"),
      Buffer.from(KDF_SALT, "utf8"),
      KDF_ITERATIONS,
      KEY_LENGTH,
      "sha256"
    );
    const authKey = hkdfSha256(masterKey, Buffer.alloc(0), AUTH_INFO, KEY_LENGTH);
    const pingEncKey = hkdfSha256(masterKey, Buffer.alloc(0), PING_ENC_INFO, KEY_LENGTH);
    return new CryptoEngine(masterKey, authKey, pingEncKey);
  }

  static async create(password: string): Promise<CryptoEngine> {
    if (!password) {
      throw new Error("Encryption password must not be empty");
    }
    const masterKey = await new Promise<Buffer>((resolve, reject) => {
      crypto.pbkdf2(
        Buffer.from(password, "utf8"),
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
  }

  deriveSessionKey(sessionSalt: Buffer, sessionId: string): Buffer {
    if (sessionSalt.length !== 32) {
      throw new Error(`Session salt must be 32 bytes, got ${sessionSalt.length}`);
    }
    if (!sessionId) {
      throw new Error("Session ID must not be empty");
    }
    return hkdfSha256(this.masterKey, sessionSalt, SESSION_ENC_PREF + sessionId, KEY_LENGTH);
  }

  computeRequestSignature(
    method: string,
    apiPath: string,
    timestamp: string,
    nonce: string,
    body: Buffer
  ): string {
    const bodyHash = crypto.createHash("sha256").update(body).digest("hex");
    const canonical = `${method}\n${apiPath}\n${timestamp}\n${nonce}\n${bodyHash}`;
    return crypto.createHmac("sha256", this.authKey).update(canonical, "utf8").digest("hex");
  }

  zeroize(): void {
    this.masterKey.fill(0);
    this.authKey.fill(0);
    this.pingEncKey.fill(0);
  }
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

// Race-free password cache keyed by an ephemeral per-process HMAC digest (never stores raw password).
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
  if (cachedEngine && cachedKeyDigest === digest) {
    return cachedEngine;
  }
  if (inFlightPromise && inFlightDigest === digest) {
    return inFlightPromise;
  }

  const gen = ++cacheGeneration;
  const promise = CryptoEngine.create(password).then((engine) => {
    if (gen === cacheGeneration) {
      cachedEngine?.zeroize();
      cachedKeyDigest = digest;
      cachedEngine = engine;
    }
    if (inFlightPromise === promise) {
      inFlightPromise = null;
      inFlightDigest = null;
    }
    return engine;
  }, (err) => {
    if (inFlightPromise === promise) {
      inFlightPromise = null;
      inFlightDigest = null;
    }
    throw err;
  });

  inFlightDigest = digest;
  inFlightPromise = promise;
  return promise;
}

export function clearCachedCryptoEngine(): void {
  cacheGeneration++;
  cachedEngine?.zeroize();
  cachedEngine = null;
  cachedKeyDigest = null;
  inFlightDigest = null;
  inFlightPromise = null;
}
