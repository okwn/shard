/**
 * Core protocol types for the SHARD envelope format.
 * @module
 */

import type { AlgorithmID } from './constants.js';

/**
 * A parsed SHARD envelope header — does not include ciphertext.
 * Use this to inspect envelope metadata before decryption.
 */
export interface EnvelopeHeader {
  /** Protocol format version. Currently always 1. */
  version: number;
  /** Cryptographic algorithm used. */
  algorithm: AlgorithmID;
  /** Caller-supplied key version identifier. Opaque to the protocol. */
  keyVersion: number;
  /** Length of the nonce in bytes. */
  nonceLength: number;
}

/**
 * A parsed SHARD envelope with ciphertext.
 * The ciphertext field contains the encrypted data (including the auth tag for AEAD methods).
 */
export interface Envelope extends EnvelopeHeader {
  /** The per-encryption nonce. */
  nonce: Uint8Array;
  /** The ciphertext (encrypted data + auth tag for AEAD methods). */
  ciphertext: Uint8Array;
}

/**
 * Options for encrypting a new envelope.
 */
export interface EncryptOptions {
  /**
   * The key version identifier. Stored verbatim in the envelope header.
   * Use this to track which key was used for key rotation support.
   * @default 0
   */
  keyVersion?: number;

  /**
   * Additional authenticated data (AAD). This data is authenticated
   * but NOT encrypted. Binding ciphertext to a resource context
   * (e.g., secret ID) is the primary use case.
   * @default undefined (no AAD)
   */
  aad?: Uint8Array;

  /**
   * The cryptographic algorithm to use.
   * @default AlgorithmID.AES_256_GCM
   */
  algorithm?: AlgorithmID;

  /**
   * Optional nonce to use. If not provided, a secure random nonce
   * will be generated. For testing, pass a known nonce.
   * @default undefined (auto-generated)
   */
  nonce?: Uint8Array;
}

/**
 * Options for decrypting an envelope.
 */
export interface DecryptOptions {
  /**
   * Additional authenticated data. Must match the AAD used during encryption
   * or authentication will fail.
   * @default undefined (no AAD)
   */
  aad?: Uint8Array;
}

/**
 * The result of successful envelope decryption.
 */
export interface DecryptResult {
  /** The decrypted plaintext. */
  plaintext: Uint8Array;
  /** The key version from the envelope header. */
  keyVersion: number;
}

/**
 * Result of parsing an envelope header without decrypting.
 */
export interface ParseHeaderResult {
  /** The parsed header fields. */
  header: EnvelopeHeader;
  /**
   * The byte offset where the nonce starts (HEADER_PREFIX_SIZE).
   * Provided for convenience; the nonce always starts at byte 17.
   */
  nonceOffset: number;
  /**
   * The byte offset where the ciphertext starts.
   * Computed as nonceOffset + nonceLength.
   */
  ciphertextOffset: number;
}

/**
 * Serialization format for an envelope suitable for JSON transmission.
 * The nonce and ciphertext are base64-encoded.
 */
export interface EnvelopeJSON {
  version: number;
  algorithm: AlgorithmID;
  keyVersion: number;
  nonce: string; // base64
  ciphertext: string; // base64
}

/**
 * Error codes from protocol operations.
 */
export enum ProtocolErrorCode {
  MALFORMED_ENVELOPE = 'MALFORMED_ENVELOPE',
  WRONG_MAGIC = 'WRONG_MAGIC',
  UNSUPPORTED_VERSION = 'UNSUPPORTED_VERSION',
  UNKNOWN_ALGORITHM = 'UNKNOWN_ALGORITHM',
  INVALID_NONCE_LENGTH = 'INVALID_NONCE_LENGTH',
  TRUNCATED_DATA = 'TRUNCATED_DATA',
  DECRYPTION_FAILED = 'DECRYPTION_FAILED',
  ENCRYPTION_FAILED = 'ENCRYPTION_FAILED',
  CIPHERTEXT_TOO_SHORT = 'CIPHERTEXT_TOO_SHORT',
}

/**
 * A protocol-level error with a code and message.
 */
export class ProtocolError extends Error {
  readonly code: ProtocolErrorCode;
  readonly cause?: Error;

  constructor(code: ProtocolErrorCode, message: string, cause?: Error) {
    super(message);
    this.name = 'ProtocolError';
    this.code = code;
    this.cause = cause;
  }

  toJSON(): { code: string; message: string; cause?: string } {
    return {
      code: this.code,
      message: this.message,
      cause: this.cause?.message,
    };
  }
}
