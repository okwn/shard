/**
 * AES-256-KeyWrap implementation for SHARD protocol.
 *
 * Implements NIST SP 800-38F AES Key Wrap algorithm.
 * This is a deterministic key wrapping algorithm - no nonce/IV needed.
 *
 * IMPORTANT: This is marked as EXPERIMENTAL in the JS SDK because:
 * - Web Crypto API does not natively support AES-KW
 * - Pure JS implementation is slower than native implementations
 * - Go SDK is the authoritative implementation for production use
 *
 * @module
 */

import { ecb } from '@noble/ciphers/aes';
import { ProtocolError, ProtocolErrorCode } from '../protocol/types.js';

/**
 * The AES KeyWrap IV as specified in NIST SP 800-38F.
 * This is NOT secret - it's a fixed constant used for integrity checking.
 */
const KW_IV = new Uint8Array([
  0xa6, 0xa6, 0xa6, 0xa6,
  0xa6, 0xa6, 0xa6, 0xa6,
]);

/**
 * AES-256-KeyWrap constants.
 */
const KEY_SIZE = 32; // 256 bits
const BLOCK_SIZE = 8; // 64 bits (one AES block half)
const AES_BLOCK_SIZE = 16; // 128 bits (full AES block)

/**
 * Validates that a key is appropriate for KeyWrap.
 * For AES-256-KeyWrap, the KEK must be 32 bytes.
 */
function validateKEK(kek: Uint8Array): void {
  if (kek.length !== KEY_SIZE) {
    throw new Error(`keywrap: KEK must be ${KEY_SIZE} bytes, got ${kek.length}`);
  }
}

/**
 * Validates that the key to be wrapped is a valid length.
 * Must be a positive multiple of 8 bytes.
 */
function validateKeyToWrap(key: Uint8Array): void {
  if (key.length === 0 || key.length % BLOCK_SIZE !== 0) {
    throw new Error(`keywrap: key must be a positive multiple of ${BLOCK_SIZE} bytes, got ${key.length}`);
  }
}

/**
 * Wraps (encrypts) a key using AES-256-KeyWrap.
 *
 * @param kek - 32-byte Key Encryption Key
 * @param keyToWrap - The key to wrap (must be multiple of 8 bytes, e.g., 16, 24, or 32 for AES)
 * @returns The wrapped key (input length + 8 bytes)
 * @throws {Error} If inputs are invalid
 */
export function wrapKey(kek: Uint8Array, keyToWrap: Uint8Array): Uint8Array {
  validateKEK(kek);
  validateKeyToWrap(keyToWrap);

  const n = keyToWrap.length / BLOCK_SIZE;

  // Create ECB cipher for AES-256 (disable padding since KeyWrap operates on raw blocks)
  const cipher = ecb(kek, { disablePadding: true });

  // Initialize variables
  const a = new Uint8Array(KW_IV); // 8-byte A
  const r: Uint8Array[] = [];

  // Split input into n 8-byte blocks
  for (let i = 0; i < n; i++) {
    r.push(keyToWrap.slice(i * BLOCK_SIZE, (i + 1) * BLOCK_SIZE));
  }

  // Key Wrap Algorithm (4.1 from NIST SP 800-38F)
  let t = 1n;
  for (let j = 0; j < 6; j++) {
    for (let i = 0; i < n; i++) {
      // Calculate: B = A || R[i] (16 bytes total)
      const input = new Uint8Array(AES_BLOCK_SIZE);
      input.set(a);
      input.set(r[i], 8);

      // Encrypt: B = AES(K, B)
      const encrypted = cipher.encrypt(input);

      // Update A: A = MSB(64, B) ^ t
      const aBytes = encrypted.slice(0, 8);
      const tBytes = bigEndianBytes(t, 8);
      for (let k = 0; k < 8; k++) {
        a[k] = aBytes[k] ^ tBytes[k];
      }

      // Update R[i]: R[i] = LSB(64, B)
      r[i] = encrypted.slice(8, 16);

      // Increment t
      t++;
    }
  }

  // Output: C = A || R[0] || R[1] || ... || R[n]
  const output = new Uint8Array((n + 1) * BLOCK_SIZE);
  output.set(a);
  for (let i = 0; i < n; i++) {
    output.set(r[i], (i + 1) * BLOCK_SIZE);
  }

  return output;
}

/**
 * Unwraps (decrypts) a key using AES-256-KeyWrap.
 *
 * @param kek - 32-byte Key Encryption Key
 * @param wrappedKey - The wrapped key (must be multiple of 8 bytes, >= 16)
 * @returns The unwrapped key
 * @throws {ProtocolError} If integrity check fails
 * @throws {Error} If inputs are invalid
 */
export function unwrapKey(kek: Uint8Array, wrappedKey: Uint8Array): Uint8Array {
  validateKEK(kek);

  if (wrappedKey.length === 0 || wrappedKey.length % BLOCK_SIZE !== 0) {
    throw new Error(`keywrap: wrapped key must be a multiple of ${BLOCK_SIZE} bytes, got ${wrappedKey.length}`);
  }

  if (wrappedKey.length < 16) {
    throw new Error(`keywrap: wrapped key too short, need at least 16 bytes, got ${wrappedKey.length}`);
  }

  const n = (wrappedKey.length / BLOCK_SIZE) - 1;

  // Create ECB cipher for AES-256 (disable padding since KeyWrap operates on raw blocks)
  const decipher = ecb(kek, { disablePadding: true });

  // Initialize variables
  const a = wrappedKey.slice(0, 8); // A
  const r: Uint8Array[] = [];

  // Split input into R[0] through R[n]
  for (let i = 0; i < n; i++) {
    r.push(wrappedKey.slice((i + 1) * BLOCK_SIZE, (i + 2) * BLOCK_SIZE));
  }

  // Key Unwrap Algorithm (4.2 from NIST SP 800-38F)
  let t = BigInt(n * 6);
  for (let j = 5; j >= 0; j--) {
    for (let i = n - 1; i >= 0; i--) {
      // Calculate: B = AES⁻¹(K, (A ^ t) || R[i])
      const tBytes = bigEndianBytes(t, 8);
      const aXorT = new Uint8Array(8);
      for (let k = 0; k < 8; k++) {
        aXorT[k] = a[k] ^ tBytes[k];
      }

      const input = new Uint8Array(AES_BLOCK_SIZE);
      input.set(aXorT);
      input.set(r[i], 8);

      // Decrypt: B = AES⁻¹(K, B)
      const decrypted = decipher.decrypt(input);

      // Update A: A = MSB(64, B)
      a.set(decrypted.slice(0, 8));

      // Update R[i]: R[i] = LSB(64, B)
      r[i] = decrypted.slice(8, 16);

      // Decrement t
      t--;
    }
  }

  // Verify integrity: A must equal the expected IV
  for (let i = 0; i < 8; i++) {
    if (a[i] !== KW_IV[i]) {
      throw new ProtocolError(
        ProtocolErrorCode.DECRYPTION_FAILED,
        `AES-KeyWrap integrity check failed: ${a[i] !== KW_IV[i] ? 'IV mismatch' : 'unknown'}`,
        undefined,
      );
    }
  }

  // Output: R[0] || R[1] || ... || R[n]
  const output = new Uint8Array(n * BLOCK_SIZE);
  for (let i = 0; i < n; i++) {
    output.set(r[i], i * BLOCK_SIZE);
  }

  return output;
}

/**
 * Converts a BigInt to a big-endian byte array.
 */
function bigEndianBytes(value: bigint, bytes: number): Uint8Array {
  const result = new Uint8Array(bytes);
  for (let i = bytes - 1; i >= 0; i--) {
    result[i] = Number(value & 0xffn);
    value >>= 8n;
  }
  return result;
}

/**
 * Calculates the size of a wrapped key given the original key size.
 * Returns 0 if the key size is invalid.
 */
export function wrappedSize(keyLength: number): number {
  if (keyLength === 0 || keyLength % BLOCK_SIZE !== 0) {
    return 0;
  }
  return keyLength + BLOCK_SIZE;
}