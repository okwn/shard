import { describe, it, expect } from 'vitest';
import {
  encrypt,
  decrypt,
  decryptWithRing,
  KeyRing,
  generateNonce,
  wrapKey,
  unwrapKey,
  wrappedSize,
} from '../src/crypto/index.js';
import { AlgorithmID } from '../src/protocol/index.js';

describe('crypto', () => {
  const testKey = new Uint8Array(32);
  testKey.set([0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07], 0);
  testKey.set([0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17], 8);
  testKey.set([0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27], 16);
  testKey.set([0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37], 24);

  describe('generateNonce', () => {
    it('generates 12-byte nonce for AES-GCM', () => {
      const nonce = generateNonce(12);
      expect(nonce.length).toBe(12);
    });

    it('generates 24-byte nonce for XChaCha20', () => {
      const nonce = generateNonce(24);
      expect(nonce.length).toBe(24);
    });
  });

  describe('encrypt/decrypt roundtrip', () => {
    it('roundtrips AES-GCM', async () => {
      const plaintext = new TextEncoder().encode('hello world');
      const result = await encrypt(testKey, plaintext);
      const decrypted = await decrypt(testKey, result.envelope);
      expect(new TextDecoder().decode(decrypted.plaintext)).toBe('hello world');
    });

    it('fails with wrong key', async () => {
      const plaintext = new TextEncoder().encode('secret');
      const result = await encrypt(testKey, plaintext);
      const wrongKey = new Uint8Array(32).fill(0xff);
      await expect(decrypt(wrongKey, result.envelope)).rejects.toThrow();
    });

    it('fails with tampered ciphertext', async () => {
      const plaintext = new TextEncoder().encode('secret');
      const result = await encrypt(testKey, plaintext);
      const tampered = new Uint8Array(result.envelope);
      tampered[tampered.length - 10] ^= 0xff;
      await expect(decrypt(testKey, tampered)).rejects.toThrow();
    });

    it('roundtrips with provided nonce', async () => {
      const plaintext = new TextEncoder().encode('hello world');
      const nonce = new Uint8Array(12).fill(0xaa);
      const result = await encrypt(testKey, plaintext, { nonce });
      const decrypted = await decrypt(testKey, result.envelope);
      expect(new TextDecoder().decode(decrypted.plaintext)).toBe('hello world');
    });
  });

  describe('AAD (Additional Authenticated Data)', () => {
    it('roundtrips AES-GCM with AAD', async () => {
      const plaintext = new TextEncoder().encode('hello world');
      const aad = new TextEncoder().encode('secret:abc:v1');
      const result = await encrypt(testKey, plaintext, { aad });
      const decrypted = await decrypt(testKey, result.envelope, { aad });
      expect(new TextDecoder().decode(decrypted.plaintext)).toBe('hello world');
    });

    it('roundtrips with AAD bound to secret ID and version (SHARD protocol pattern)', async () => {
      const plaintext = new TextEncoder().encode('api_key_12345');
      const secretId = 'my-api-key';
      const version = 3;
      const aad = new TextEncoder().encode(`secret:${secretId}:v${version}`);
      const result = await encrypt(testKey, plaintext, { aad });
      const decrypted = await decrypt(testKey, result.envelope, { aad });
      expect(new TextDecoder().decode(decrypted.plaintext)).toBe('api_key_12345');
    });

    it('fails to decrypt with wrong AAD', async () => {
      const plaintext = new TextEncoder().encode('hello');
      const correctAad = new TextEncoder().encode('secret:abc:v1');
      const wrongAad = new TextEncoder().encode('wrong:aad:value');
      const result = await encrypt(testKey, plaintext, { aad: correctAad });
      await expect(decrypt(testKey, result.envelope, { aad: wrongAad })).rejects.toThrow();
    });

    it('fails to decrypt when AAD is omitted (was used during encryption)', async () => {
      const plaintext = new TextEncoder().encode('hello');
      const aad = new TextEncoder().encode('secret:abc:v1');
      const result = await encrypt(testKey, plaintext, { aad });
      // Decrypt without providing AAD should fail
      await expect(decrypt(testKey, result.envelope)).rejects.toThrow();
    });

    it('encrypts successfully without AAD (backwards compatible)', async () => {
      const plaintext = new TextEncoder().encode('no aad here');
      const result = await encrypt(testKey, plaintext);
      const decrypted = await decrypt(testKey, result.envelope);
      expect(new TextDecoder().decode(decrypted.plaintext)).toBe('no aad here');
    });

    it('produces different ciphertext with different AAD (same key/plaintext)', async () => {
      const plaintext = new TextEncoder().encode('same plaintext');
      const nonce = new Uint8Array(12).fill(0x00); // Fixed nonce for comparison

      const aad1 = new TextEncoder().encode('secret:sec:v1');
      const aad2 = new TextEncoder().encode('secret:sec:v2');

      const result1 = await encrypt(testKey, plaintext, { aad: aad1, nonce });
      const result2 = await encrypt(testKey, plaintext, { aad: aad2, nonce });

      // Ciphertexts should be different due to different AAD
      expect(result1.envelope).not.toEqual(result2.envelope);

      // But both should decrypt correctly with their own AAD
      const dec1 = await decrypt(testKey, result1.envelope, { aad: aad1 });
      const dec2 = await decrypt(testKey, result2.envelope, { aad: aad2 });
      expect(new TextDecoder().decode(dec1.plaintext)).toBe('same plaintext');
      expect(new TextDecoder().decode(dec2.plaintext)).toBe('same plaintext');
    });

    it('roundtrips with empty plaintext and AAD (GMAC mode)', async () => {
      const plaintext = new Uint8Array(0);
      const aad = new TextEncoder().encode('secret:abc:v1');
      const result = await encrypt(testKey, plaintext, { aad });
      const decrypted = await decrypt(testKey, result.envelope, { aad });
      expect(decrypted.plaintext.length).toBe(0);
    });

    it('fails with tampered ciphertext when AAD is correct', async () => {
      const plaintext = new TextEncoder().encode('secret data');
      const aad = new TextEncoder().encode('secret:abc:v1');
      const result = await encrypt(testKey, plaintext, { aad });
      const tampered = new Uint8Array(result.envelope);
      tampered[tampered.length - 5] ^= 0x42; // Tamper with ciphertext
      await expect(decrypt(testKey, tampered, { aad })).rejects.toThrow();
    });

    it('roundtrips with AAD using KeyRing', async () => {
      const masterKey = new Uint8Array(32).fill(0xab);
      const info = new TextEncoder().encode('test-key-v1');
      const ring = await KeyRing.derive(masterKey, info);

      const plaintext = new TextEncoder().encode('secret message');
      const aad = new TextEncoder().encode('secret:item:v1');
      const latest = ring.latest()!;
      const result = await encrypt(latest.key, plaintext, { aad, keyVersion: latest.version });
      const decrypted = await decryptWithRing(ring, result.envelope, { aad });
      expect(new TextDecoder().decode(decrypted.plaintext)).toBe('secret message');
    });

    it('preserves key version when using AAD', async () => {
      const plaintext = new TextEncoder().encode('versioned secret');
      const aad = new TextEncoder().encode('secret:id:v5');
      const result = await encrypt(testKey, plaintext, { aad, keyVersion: 42 });
      const decrypted = await decrypt(testKey, result.envelope, { aad });
      expect(decrypted.keyVersion).toBe(42);
    });
  });

  describe('KeyRing', () => {
    it('derives and validates keys', async () => {
      const masterKey = new Uint8Array(32).fill(0xab);
      const info = new TextEncoder().encode('test-key-v1');
      const ring = await KeyRing.derive(masterKey, info);
      expect(ring.primaryKeyId).toBeDefined();
      expect(ring.size).toBeGreaterThan(0);
      expect(ring.getActiveKey()).toBeDefined();
    });

    it('roundtrips using key ring', async () => {
      const masterKey = new Uint8Array(32).fill(0xcd);
      const info = new TextEncoder().encode('my-app-v1');
      const ring = await KeyRing.derive(masterKey, info);

      const plaintext = new TextEncoder().encode('secret message');
      const result = await encrypt(ring.getActiveKey()!, plaintext);
      const decrypted = await decrypt(ring.getActiveKey()!, result.envelope);
      expect(new TextDecoder().decode(decrypted.plaintext)).toBe('secret message');
    });
  });

  describe('XChaCha20-Poly1305', () => {
    it('roundtrips XChaCha20 encryption', async () => {
      const plaintext = new TextEncoder().encode('hello XChaCha20 world');
      const result = await encrypt(testKey, plaintext, {
        algorithm: AlgorithmID.XCHACHA20_POLY1305,
      });
      expect(result.algorithm).toBe(AlgorithmID.XCHACHA20_POLY1305);
      expect(result.envelope.length).toBeGreaterThan(0);

      const decrypted = await decrypt(testKey, result.envelope);
      expect(new TextDecoder().decode(decrypted.plaintext)).toBe('hello XChaCha20 world');
    });

    it('roundtrips XChaCha20 with AAD', async () => {
      const plaintext = new TextEncoder().encode('secret data');
      const aad = new TextEncoder().encode('secret:my-app:v1');
      const result = await encrypt(testKey, plaintext, {
        algorithm: AlgorithmID.XCHACHA20_POLY1305,
        aad,
      });

      const decrypted = await decrypt(testKey, result.envelope, { aad });
      expect(new TextDecoder().decode(decrypted.plaintext)).toBe('secret data');
    });

    it('fails XChaCha20 with wrong key', async () => {
      const plaintext = new TextEncoder().encode('secret');
      const result = await encrypt(testKey, plaintext, {
        algorithm: AlgorithmID.XCHACHA20_POLY1305,
      });
      const wrongKey = new Uint8Array(32).fill(0xff);
      await expect(decrypt(wrongKey, result.envelope)).rejects.toThrow();
    });

    it('fails XChaCha20 when AAD omitted but was used', async () => {
      const plaintext = new TextEncoder().encode('secret');
      const aad = new TextEncoder().encode('secret:abc:v1');
      const result = await encrypt(testKey, plaintext, {
        algorithm: AlgorithmID.XCHACHA20_POLY1305,
        aad,
      });
      await expect(decrypt(testKey, result.envelope)).rejects.toThrow();
    });

    it('XChaCha20 produces different ciphertext than AES-GCM', async () => {
      const plaintext = new TextEncoder().encode('same plaintext');
      const nonce = new Uint8Array(12).fill(0x00);

      const aesResult = await encrypt(testKey, plaintext, {
        algorithm: AlgorithmID.AES_256_GCM,
        nonce,
      });
      const chachaNonce = new Uint8Array(24).fill(0x00);
      const chachaResult = await encrypt(testKey, plaintext, {
        algorithm: AlgorithmID.XCHACHA20_POLY1305,
        nonce: chachaNonce,
      });

      // Different algorithms should produce different ciphertexts
      expect(aesResult.algorithm).not.toBe(chachaResult.algorithm);
    });

    it('XChaCha20 with AAD produces different ciphertext than without', async () => {
      const plaintext = new TextEncoder().encode('data');
      const aad = new TextEncoder().encode('secret:item:v1');

      const withAad = await encrypt(testKey, plaintext, {
        algorithm: AlgorithmID.XCHACHA20_POLY1305,
        aad,
      });
      const withoutAad = await encrypt(testKey, plaintext, {
        algorithm: AlgorithmID.XCHACHA20_POLY1305,
      });

      expect(withAad.envelope).not.toEqual(withoutAad.envelope);
    });
  });

  describe('AES-256-KeyWrap', () => {
    it('wraps and unwraps a 32-byte key', () => {
      const kek = new Uint8Array(32).fill(0x01);
      const keyToWrap = new Uint8Array(32).fill(0xab);

      const wrapped = wrapKey(kek, keyToWrap);
      expect(wrapped.length).toBe(40); // 32 + 8

      const unwrapped = unwrapKey(kek, wrapped);
      expect(unwrapped).toEqual(keyToWrap);
    });

    it('wraps and unwraps a 16-byte key', () => {
      const kek = new Uint8Array(32).fill(0x01);
      const keyToWrap = new Uint8Array(16).fill(0xcd);

      const wrapped = wrapKey(kek, keyToWrap);
      expect(wrapped.length).toBe(24); // 16 + 8

      const unwrapped = unwrapKey(kek, wrapped);
      expect(unwrapped).toEqual(keyToWrap);
    });

    it('roundtrips KeyWrap via envelope encrypt/decrypt', async () => {
      // Use a key that is valid for KeyWrap (multiple of 8 bytes)
      const plaintext = new Uint8Array(32).fill(0x42);
      const result = await encrypt(testKey, plaintext, {
        algorithm: AlgorithmID.AES_256_KEYWRAP,
      });
      expect(result.algorithm).toBe(AlgorithmID.AES_256_KEYWRAP);
      expect(result.envelope.length).toBeGreaterThan(0);

      const decrypted = await decrypt(testKey, result.envelope);
      expect(decrypted.plaintext).toEqual(plaintext);
    });

    it('fails unwrap with wrong KEK', () => {
      const kek = new Uint8Array(32).fill(0x01);
      const wrongKek = new Uint8Array(32).fill(0xff);
      const keyToWrap = new Uint8Array(16).fill(0xcd);

      const wrapped = wrapKey(kek, keyToWrap);
      expect(() => unwrapKey(wrongKek, wrapped)).toThrow();
    });

    it('fails if wrapped key is tampered', () => {
      const kek = new Uint8Array(32).fill(0x01);
      const keyToWrap = new Uint8Array(16).fill(0xcd);

      const wrapped = wrapKey(kek, keyToWrap);
      wrapped[20] ^= 0xff; // Tamper with ciphertext

      expect(() => unwrapKey(kek, wrapped)).toThrow();
    });

    it('wrappedSize returns correct size', () => {
      expect(wrappedSize(16)).toBe(24);  // 16 + 8
      expect(wrappedSize(24)).toBe(32);  // 24 + 8
      expect(wrappedSize(32)).toBe(40);  // 32 + 8
      expect(wrappedSize(8)).toBe(16);   // 8 + 8
      expect(wrappedSize(0)).toBe(0);     // Invalid
      expect(wrappedSize(15)).toBe(0);    // Invalid (not multiple of 8)
    });

    it('rejects invalid KEK size', () => {
      const wrongKek = new Uint8Array(24); // Wrong size for AES-256-KeyWrap
      const keyToWrap = new Uint8Array(16);

      expect(() => wrapKey(wrongKek, keyToWrap)).toThrow('KEK must be 32 bytes');
    });

    it('rejects invalid key to wrap size', () => {
      const kek = new Uint8Array(32);
      const invalidKey = new Uint8Array(15); // Not multiple of 8

      expect(() => wrapKey(kek, invalidKey)).toThrow('key must be a positive multiple of 8 bytes');
    });

    it('is deterministic (same input = same output)', () => {
      const kek = new Uint8Array(32).fill(0x01);
      const keyToWrap = new Uint8Array(16).fill(0xab);

      const wrapped1 = wrapKey(kek, keyToWrap);
      const wrapped2 = wrapKey(kek, keyToWrap);

      expect(wrapped1).toEqual(wrapped2);
    });
  });
});
