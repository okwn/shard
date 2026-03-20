/**
 * Nonce generation utilities for SHARD cryptographic methods.
 *
 * Uses `crypto.getRandomValues` (available in all modern environments)
 * for nonce generation. This is safe because nonces are not secret.
 *
 * @module
 */

import { MIN_NONCE_LEN, MAX_NONCE_LEN } from '../protocol/constants.js';

/**
 * Generates a random nonce of the specified length.
 *
 * Uses `crypto.getRandomValues` which is available in:
 * - All modern browsers
 * - Node.js 18+
 * - Deno
 *
 * @param length - The nonce length in bytes
 * @returns A random nonce of the specified length
 * @throws {Error} If length is outside [12, 32] or random source unavailable
 */
export function generateNonce(length: number): Uint8Array {
  if (length < MIN_NONCE_LEN || length > MAX_NONCE_LEN) {
    throw new Error(
      `crypto: nonce length must be between ${MIN_NONCE_LEN} and ${MAX_NONCE_LEN}, got ${length}`,
    );
  }

  if (
    typeof globalThis.crypto === 'undefined' ||
    typeof globalThis.crypto.getRandomValues !== 'function'
  ) {
    throw new Error('crypto: crypto.getRandomValues is not available in this environment');
  }

  const nonce = new Uint8Array(length);
  globalThis.crypto.getRandomValues(nonce);
  return nonce;
}

/**
 * Generates a nonce for AES-256-GCM (12 bytes).
 */
export function generateAESGCMNonce(): Uint8Array {
  return generateNonce(12);
}

/**
 * Generates a nonce for XChaCha20-Poly1305 (24 bytes).
 */
export function generateXChaCha20Nonce(): Uint8Array {
  return generateNonce(24);
}

/**
 * Checks whether secure random is available.
 */
export function hasSecureRandom(): boolean {
  return (
    typeof globalThis.crypto !== 'undefined' &&
    typeof globalThis.crypto.getRandomValues === 'function'
  );
}
