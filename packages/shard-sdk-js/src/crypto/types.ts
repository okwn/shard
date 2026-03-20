/**
 * Cryptographic types for the SHARD SDK.
 * @module
 */

import type { AlgorithmID, EncryptOptions } from '../protocol/index.js';

/**
 * A key stored in a key ring, indexed by version.
 */
export interface KeyEntry {
  /** The 32-byte encryption key. */
  key: Uint8Array;
  /** The key version. */
  version: number;
  /** Human-readable label (optional). */
  label?: string;
}

/**
 * A key ring maps key versions to key bytes.
 * Use this to manage multiple key versions for key rotation.
 *
 * @example
 * ```ts
 * const ring = new KeyRing();
 * ring.add(1, masterKeyV1);
 * ring.add(2, masterKeyV2);
 *
 * const key = ring.get(keyVersion);
 * if (!key) throw new Error('unknown key version');
 * ```
 */
export class KeyRing {
  private readonly _keys = new Map<number, KeyEntry>();
  private _primaryKeyId: number = 0;

  constructor() {}

  /**
   * Derives a new key ring with a single derived key using HKDF-SHA256.
   *
   * @param masterKey - The master key bytes
   * @param context - A unique context string (e.g., organization ID)
   * @param version - The key version number (default: 1)
   */
  static async derive(
    masterKey: Uint8Array,
    context: string,
    version = 1,
  ): Promise<KeyRing> {
    const { hmac } = await import('@noble/hashes/hmac');
    const { sha256 } = await import('@noble/hashes/sha256');

    const salt = new TextEncoder().encode(context);
    const info = new TextEncoder().encode(`shard-key-derivation:v${version}`);

    // HKDF-Extract: PRK = HMAC-SHA256(salt, IKM)
    const prk = hmac(sha256, salt, masterKey);

    // HKDF-Expand: OKM = HMAC-SHA256(PRK, info || 0x01)
    const infoWithCounter = new Uint8Array(info.length + 1);
    infoWithCounter.set(info, 0);
    infoWithCounter[info.length] = 0x01;

    const key = hmac(sha256, prk, infoWithCounter);

    const ring = new KeyRing();
    ring.add(version, new Uint8Array(key));
    ring._primaryKeyId = version;
    return ring;
  }

  /**
   * Adds a key to the ring.
   * @param version - The key version number
   * @param key - The 32-byte key bytes
   * @param label - Optional human-readable label
   */
  add(version: number, key: Uint8Array, label?: string): void {
    if (key.length !== 32) {
      throw new Error(`crypto: key must be 32 bytes, got ${key.length}`);
    }
    this._keys.set(version, { version, key, label });
    if (version > this._primaryKeyId) {
      this._primaryKeyId = version;
    }
  }

  /**
   * Returns the key at the given version, or undefined if not found.
   */
  get(version: number): Uint8Array | undefined {
    return this._keys.get(version)?.key;
  }

  /**
   * Returns the key entry (including metadata) at the given version.
   */
  getEntry(version: number): KeyEntry | undefined {
    return this._keys.get(version);
  }

  /**
   * Returns all key versions in the ring.
   */
  versions(): number[] {
    return Array.from(this._keys.keys()).sort((a, b) => a - b);
  }

  /**
   * Returns the highest-numbered key version.
   * Returns undefined if the ring is empty.
   */
  latest(): { version: number; key: Uint8Array } | undefined {
    let latest: { version: number; key: Uint8Array } | undefined;
    for (const [v, entry] of this._keys) {
      if (!latest || v > latest.version) {
        latest = { version: v, key: entry.key };
      }
    }
    return latest;
  }

  /**
   * Returns the primary (latest) key version.
   */
  get primaryKeyId(): number {
    return this._primaryKeyId;
  }

  /**
   * Returns the primary (latest) key bytes.
   */
  getActiveKey(): Uint8Array | undefined {
    return this.latest()?.key;
  }

  /**
   * Returns the number of keys in the ring.
   */
  get size(): number {
    return this._keys.size;
  }

  /**
   * Returns all key entries in the ring.
   */
  get entries(): KeyEntry[] {
    return Array.from(this._keys.values());
  }
}

/**
 * Result of encrypting data with a SHARD envelope.
 */
export interface EncryptResult {
  /** The serialized SHARD envelope bytes. */
  envelope: Uint8Array;
  /** The nonce that was generated and used. */
  nonce: Uint8Array;
  /** The algorithm ID used. */
  algorithm: AlgorithmID;
  /** The key version stored in the envelope. */
  keyVersion: number;
}

/**
 * Runtime capability detection for cryptographic operations.
 */
export interface CryptoCapabilities {
  /** Whether Web Crypto API (AES-GCM, AES-KW) is available. */
  hasWebCrypto: boolean;
  /** Whether the noble/ciphers library (XChaCha20) is available. */
  hasXChaCha20: boolean;
  /** Whether crypto.getRandomValues is available for nonce generation. */
  hasSecureRandom: boolean;
}

/**
 * Detects cryptographic capabilities at runtime.
 */
export function detectCapabilities(): CryptoCapabilities {
  return {
    hasWebCrypto: typeof globalThis.crypto !== 'undefined' && 'subtle' in globalThis.crypto,
    hasXChaCha20: false, // Would require noble/ciphers
    hasSecureRandom:
      typeof globalThis.crypto !== 'undefined' && 'getRandomValues' in globalThis.crypto,
  };
}
