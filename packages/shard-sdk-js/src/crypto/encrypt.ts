/**
 * Encryption helpers for SHARD envelopes.
 *
 * Provides high-level encrypt() and decrypt() functions that handle
 * nonce generation, envelope construction, and algorithm dispatch.
 *
 * Requires a Web Crypto API compatible environment (all modern browsers, Node.js 18+).
 *
 * @module
 */

import {
  AlgorithmID,
  parse,
  serialize,
  EncryptOptions as ProtocolEncryptOptions,
} from '../protocol/index.js';
import { generateNonce } from './nonce.js';
import { wrapKey, unwrapKey } from './keywrap.js';
import { KeyRing, type EncryptResult, type CryptoCapabilities } from './types.js';
import { ProtocolError, ProtocolErrorCode } from '../protocol/types.js';
import { gcm } from '@noble/ciphers/aes';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';

/**
 * Encrypts plaintext using the SHARD envelope format.
 *
 * @param key - The 32-byte encryption key
 * @param plaintext - The data to encrypt
 * @param options - Encryption options (key version, AAD, algorithm)
 * @returns The serialized SHARD envelope
 *
 * @example
 * ```ts
 * const envelope = await encrypt(key, plaintext, {
 *   keyVersion: 1,
 *   aad: new TextEncoder().encode('secret:my-app:api-key'),
 * });
 * ```
 *
 * @throws {ProtocolError} On encryption failure
 * @throws {Error} If key is not 32 bytes or algorithm unavailable
 */
export async function encrypt(
  key: Uint8Array,
  plaintext: Uint8Array,
  options: ProtocolEncryptOptions = {},
): Promise<EncryptResult> {
  validateKey(key);

  const { keyVersion = 0, aad, algorithm = AlgorithmID.AES_256_GCM, nonce: providedNonce } = options;

  const nonceSize = getNonceSize(algorithm);
  const nonce = providedNonce
    ?? (nonceSize > 0 ? generateNonce(nonceSize) : new Uint8Array(0));

  // Encrypt based on algorithm
  let ciphertext: Uint8Array;
  switch (algorithm) {
    case AlgorithmID.AES_256_GCM: {
      ciphertext = await encryptAESGCM(key, nonce, plaintext, aad);
      break;
    }
    case AlgorithmID.XCHACHA20_POLY1305: {
      ciphertext = await encryptXChaCha20(key, nonce, plaintext, aad);
      break;
    }
    case AlgorithmID.AES_256_KEYWRAP: {
      // KeyWrap does not use AAD - it is deterministic
      ciphertext = wrapKey(key, plaintext);
      break;
    }
    default:
      throw new Error(`crypto: algorithm 0x${algorithm.toString(16)} is not yet implemented in JS SDK`);
  }

  // Build envelope
  const envelope = serialize({
    version: 1,
    algorithm,
    keyVersion,
    nonceLength: nonce.length,
    nonce,
    ciphertext,
  });

  return { envelope, nonce, algorithm, keyVersion };
}

/**
 * Decrypts a SHARD envelope.
 *
 * @param key - The 32-byte encryption key
 * @param envelope - The serialized SHARD envelope
 * @param options - Decryption options (AAD)
 * @returns The decrypted plaintext and key version
 *
 * @throws {ProtocolError} On decryption failure (auth error, wrong key, etc.)
 */
export async function decrypt(
  key: Uint8Array,
  envelope: Uint8Array,
  options: { aad?: Uint8Array } = {},
): Promise<{ plaintext: Uint8Array; keyVersion: number }> {
  validateKey(key);

  const parsed = parse(envelope);
  const { algorithm, keyVersion, nonce, ciphertext } = parsed;

  let plaintext: Uint8Array;
  switch (algorithm) {
    case AlgorithmID.AES_256_GCM: {
      plaintext = await decryptAESGCM(key, nonce, ciphertext, options.aad);
      break;
    }
    case AlgorithmID.XCHACHA20_POLY1305: {
      plaintext = await decryptXChaCha20(key, nonce, ciphertext, options.aad);
      break;
    }
    case AlgorithmID.AES_256_KEYWRAP: {
      // KeyWrap does not use AAD - deterministic unwrap
      plaintext = unwrapKey(key, ciphertext);
      break;
    }
    default:
      throw new Error(`crypto: algorithm 0x${algorithm.toString(16)} is not yet implemented in JS SDK`);
  }

  return { plaintext, keyVersion };
}

/**
 * Decrypts using a KeyRing to automatically select the correct key version.
 *
 * @param ring - The key ring containing versioned keys
 * @param envelope - The serialized SHARD envelope
 * @param options - Decryption options
 * @throws {Error} If the key version is not in the ring
 */
export async function decryptWithRing(
  ring: KeyRing,
  envelope: Uint8Array,
  options: { aad?: Uint8Array } = {},
): Promise<{ plaintext: Uint8Array; keyVersion: number }> {
  const { keyVersion } = parse(envelope);
  const key = ring.get(keyVersion);
  if (!key) {
    throw new Error(`crypto: unknown key version ${keyVersion} — not found in key ring`);
  }
  return decrypt(key, envelope, options);
}

// ---------------------------------------------------------------------------
// Internal AES-GCM helpers (@noble/ciphers)
// ---------------------------------------------------------------------------

async function encryptAESGCM(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  // AAD is passed to the gcm() constructor, not to encrypt()
  // Both encrypt() and decrypt() use the AAD bound to the cipher instance
  const cipher = gcm(key, nonce, aad);
  return cipher.encrypt(plaintext);
}

async function decryptAESGCM(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  // AAD must match what was used during encryption for decryption to succeed
  const cipher = gcm(key, nonce, aad);
  try {
    return cipher.decrypt(ciphertext);
  } catch (err) {
    throw new ProtocolError(
      ProtocolErrorCode.DECRYPTION_FAILED,
      `AES-GCM decryption failed: ${err instanceof Error ? err.message : String(err)}`,
      err instanceof Error ? err : undefined,
    );
  }
}

// ---------------------------------------------------------------------------
// Internal XChaCha20-Poly1305 helpers (@noble/ciphers)
// ---------------------------------------------------------------------------

/**
 * Encrypts using XChaCha20-Poly1305.
 *
 * @param key - 32-byte key
 * @param nonce - 24-byte nonce
 * @param plaintext - Data to encrypt
 * @param aad - Optional additional authenticated data
 * @returns Ciphertext (encrypted || tag)
 */
async function encryptXChaCha20(
  key: Uint8Array,
  nonce: Uint8Array,
  plaintext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const cipher = xchacha20poly1305(key, nonce, aad);
  return cipher.encrypt(plaintext);
}

/**
 * Decrypts using XChaCha20-Poly1305.
 *
 * @param key - 32-byte key
 * @param nonce - 24-byte nonce
 * @param ciphertext - Encrypted data (encrypted || tag)
 * @param aad - Optional additional authenticated data (must match encryption)
 * @returns Decrypted plaintext
 */
async function decryptXChaCha20(
  key: Uint8Array,
  nonce: Uint8Array,
  ciphertext: Uint8Array,
  aad?: Uint8Array,
): Promise<Uint8Array> {
  const cipher = xchacha20poly1305(key, nonce, aad);
  try {
    return cipher.decrypt(ciphertext);
  } catch (err) {
    throw new ProtocolError(
      ProtocolErrorCode.DECRYPTION_FAILED,
      `XChaCha20-Poly1305 decryption failed: ${err instanceof Error ? err.message : String(err)}`,
      err instanceof Error ? err : undefined,
    );
  }
}

function getNonceSize(algorithm: AlgorithmID): number {
  switch (algorithm) {
    case AlgorithmID.AES_256_GCM:
      return 12;
    case AlgorithmID.XCHACHA20_POLY1305:
      return 24;
    case AlgorithmID.AES_256_KEYWRAP:
      return 0;
    default: {
      const alg = algorithm as number;
      throw new Error(`crypto: unknown algorithm 0x${alg.toString(16)}`);
    }
  }
}

function validateKey(key: Uint8Array): void {
  if (key.length !== 32) {
    throw new Error(`crypto: key must be 32 bytes, got ${key.length}`);
  }
}
