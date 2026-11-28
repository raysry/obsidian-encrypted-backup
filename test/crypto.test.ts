import assert from "node:assert/strict";
import test from "node:test";
import {
  CryptoEngine,
  GCM_NONCE_SIZE,
  clearCachedCryptoEngine,
  decryptAESGCM,
  encryptAESGCM,
  getCachedCryptoEngine,
} from "../src/crypto.ts";

test("CryptoEngine async/sync parity, clone isolation against zeroization, and zeroize guard", async () => {
  const syncEngine = CryptoEngine.createSync("test-secret-password-2026");
  const asyncEngine = await CryptoEngine.create("test-secret-password-2026");

  assert.deepEqual(syncEngine.masterKey, asyncEngine.masterKey);
  assert.deepEqual(syncEngine.authKey, asyncEngine.authKey);
  assert.deepEqual(syncEngine.pingEncKey, asyncEngine.pingEncKey);

  const salt = Buffer.alloc(32, 0x42);
  const sessionId = "session_vector_01";
  const key = syncEngine.deriveSessionKey(salt, sessionId);

  const nonce = Buffer.alloc(GCM_NONCE_SIZE, 0x11);
  const plaintext = Buffer.from("你好 Obsidian 加密备份 Hello World!", "utf8");
  const aad = Buffer.from("chunk:session_vector_01:0", "utf8");

  const sealed = encryptAESGCM(key, plaintext, aad, nonce);
  const decrypted = decryptAESGCM(key, sealed, aad);
  assert.deepEqual(decrypted, plaintext);

  assert.throws(() => {
    decryptAESGCM(key, sealed, Buffer.from("chunk:session_vector_01:1", "utf8"));
  });

  const tampered = Buffer.from(sealed);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(() => {
    decryptAESGCM(key, tampered, aad);
  });

  // Security regression (H-1 / HIGH-4): clearing cache or switching passwords MUST NOT zeroize an in-use caller engine!
  clearCachedCryptoEngine();
  const activeEngine = await getCachedCryptoEngine("active-backup-password");
  const snapshotMasterKey = Buffer.from(activeEngine.masterKey);

  // Switch password / clear cache while activeEngine is still in use
  const otherEngine = await getCachedCryptoEngine("different-test-password");
  clearCachedCryptoEngine();

  assert.equal(activeEngine.isZeroized, false);
  assert.deepEqual(activeEngine.masterKey, snapshotMasterKey);

  // Explicit zeroize marks instance unusable and throws on subsequent use
  activeEngine.zeroize();
  otherEngine.zeroize();
  assert.equal(activeEngine.isZeroized, true);
  assert.throws(() => activeEngine.deriveSessionKey(salt, sessionId), /zeroized/i);
  assert.throws(() => activeEngine.masterKey, /zeroized/i);

  syncEngine.zeroize();
  asyncEngine.zeroize();
});
