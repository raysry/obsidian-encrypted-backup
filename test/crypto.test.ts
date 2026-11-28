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

test("CryptoEngine async/sync parity, AES-256-GCM round-trip, and cache zeroization", async () => {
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

  // Wrong AAD must throw
  assert.throws(() => {
    decryptAESGCM(key, sealed, Buffer.from("chunk:session_vector_01:1", "utf8"));
  });

  // Tampered tag must throw
  const tampered = Buffer.from(sealed);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(() => {
    decryptAESGCM(key, tampered, aad);
  });

  // Concurrent cache deduplication & zeroization on clear
  clearCachedCryptoEngine();
  const [c1, c2] = await Promise.all([
    getCachedCryptoEngine("cache-pass-1"),
    getCachedCryptoEngine("cache-pass-1"),
  ]);
  assert.equal(c1, c2);
  clearCachedCryptoEngine();
  assert.equal(c1.masterKey.every((b) => b === 0), true);
});
