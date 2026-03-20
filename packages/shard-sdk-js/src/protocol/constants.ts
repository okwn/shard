/**
 * Protocol constants for the SHARD envelope format.
 * @module
 */

/**
 * The 8-byte magic header for SHARD envelopes: "SHARDENV"
 * Wire format: 0x53 0x48 0x41 0x52 0x44 0x45 0x4E 0x56
 *
 * IMPORTANT: The version byte (value 1) is at offset 8, NOT part of the magic.
 * The magic identifies the format; the version identifies the format version.
 */
export const SHARD_MAGIC = new Uint8Array([0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56]);

/**
 * The protocol format version byte.
 */
export const FORMAT_VERSION = 1;

/**
 * The fixed header prefix size in bytes.
 * 8 (magic) + 1 (version) + 2 (algorithm ID) + 4 (key version) + 2 (nonce length) = 17
 */
export const HEADER_PREFIX_SIZE = 17;

/**
 * Minimum acceptable nonce length in bytes.
 * Note: AEAD methods (AES-GCM, XChaCha20) require >=12, but KeyWrap has 0.
 */
export const MIN_NONCE_LEN = 0;

/**
 * Maximum acceptable nonce length in bytes.
 */
export const MAX_NONCE_LEN = 32;

/**
 * SHARD protocol algorithm IDs.
 */
export enum AlgorithmID {
  /** AES-256-GCM — 12-byte nonce, 16-byte authentication tag */
  AES_256_GCM = 0x0001,
  /** XChaCha20-Poly1305 — 24-byte nonce, 16-byte authentication tag */
  XCHACHA20_POLY1305 = 0x0002,
  /** AES-256-KeyWrap — deterministic, no nonce, 8-byte integrity tag */
  AES_256_KEYWRAP = 0x0003,
}

/**
 * Algorithm metadata for runtime capability detection.
 */
export interface AlgorithmSpec {
  id: AlgorithmID;
  name: string;
  /** Nonce size in bytes. 0 for KeyWrap (no nonce). */
  nonceSize: number;
  /** Authentication tag size in bytes. */
  tagSize: number;
  /** Whether this algorithm requires an AEAD interface (vs. deterministic). */
  isAEAD: boolean;
  /** Whether this algorithm is available in the current runtime. */
  isAvailable: boolean;
}

/**
 * Registry of all known SHARD algorithms.
 * Availability is runtime-dependent (Node.js vs browser).
 */
export const ALGORITHMS: Record<AlgorithmID, AlgorithmSpec> = {
  [AlgorithmID.AES_256_GCM]: {
    id: AlgorithmID.AES_256_GCM,
    name: 'AES-256-GCM',
    nonceSize: 12,
    tagSize: 16,
    isAEAD: true,
    isAvailable: true, // Web Crypto API is universally available
  },
  [AlgorithmID.XCHACHA20_POLY1305]: {
    id: AlgorithmID.XCHACHA20_POLY1305,
    name: 'XChaCha20-Poly1305',
    nonceSize: 24,
    tagSize: 16,
    isAEAD: true,
    isAvailable: true, // Implemented via @noble/ciphers/chacha
  },
  [AlgorithmID.AES_256_KEYWRAP]: {
    id: AlgorithmID.AES_256_KEYWRAP,
    name: 'AES-256-KeyWrap',
    nonceSize: 0,
    tagSize: 8,
    isAEAD: false,
    isAvailable: true, // Available via AES-KW or manual implementation
  },
};

/**
 * Returns the algorithm spec for a given ID.
 * @throws {Error} if the algorithm ID is not recognized
 */
export function getAlgorithmSpec(id: AlgorithmID): AlgorithmSpec {
  const spec = ALGORITHMS[id];
  if (!spec) {
    throw new Error(`protocol: unknown algorithm ID: 0x${id.toString(16).padStart(4, '0')}`);
  }
  return spec;
}

/**
 * Returns all registered algorithm specs.
 */
export function registeredAlgorithms(): AlgorithmSpec[] {
  return Object.values(ALGORITHMS);
}

/**
 * Checks whether a given algorithm is available in the current runtime.
 * Most algorithms are available via Web Crypto API or noble libraries.
 */
export function isAlgorithmAvailable(id: AlgorithmID): boolean {
  return getAlgorithmSpec(id).isAvailable;
}
