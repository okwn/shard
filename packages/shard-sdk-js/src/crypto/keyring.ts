/**
 * Key derivation utilities for SHARD.
 *
 * Provides HKDF-SHA256 based key derivation for generating
 * per-org or per-version keys from a master key.
 *
 * @module
 */

import { sha256 } from '@noble/hashes/sha256';
import { hmac } from '@noble/hashes/hmac';

/**
 * Derives a deterministic 32-byte key from a master key and context.
 *
 * Uses HKDF-SHA256 (RFC 5869) with the context as the info parameter.
 * The same inputs always produce the same output.
 *
 * This is a utility for deriving per-org keys from a master key without
 * a full KMS. In production, prefer using AWS KMS, Vault, or a proper HSM.
 *
 * @param masterKey - The master key bytes (any length)
 * @param context - A unique context string (e.g., organization ID)
 * @param version - The key version number
 * @returns A 32-byte derived key
 *
 * @example
 * ```ts
 * const orgKey = deriveKey(masterKey, 'org-uuid-123', 1);
 * // orgKey is a 32-byte key specific to this org and version
 * ```
 */
export function deriveKey(masterKey: Uint8Array, context: string, version: number): Uint8Array {
  const salt = new TextEncoder().encode(context);
  const info = new TextEncoder().encode(`shard-key-derivation:v${version}`);

  // HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
  const prk = hmac(sha256, salt, masterKey);

  // HKDF-Expand: OKM = HMAC-SHA256(PRK, info || 0x01)
  const infoWithCounter = new Uint8Array(info.length + 1);
  infoWithCounter.set(info, 0);
  infoWithCounter[info.length] = 0x01;

  const okm = hmac(sha256, prk, infoWithCounter);
  return new Uint8Array(okm);
}

/**
 * Validates that a key is exactly 32 bytes.
 *
 * @throws {Error} If the key is not 32 bytes
 */
export function validateKey(key: Uint8Array): void {
  if (key.length !== 32) {
    throw new Error(`crypto: invalid key size ${key.length} bytes, want 32 bytes`);
  }
}

/**
 * Converts a hex string to a Uint8Array.
 */
export function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

/**
 * Converts a Uint8Array to a hex string.
 */
export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}
