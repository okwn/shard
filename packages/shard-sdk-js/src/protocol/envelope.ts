/**
 * SHARD envelope parsing and serialization.
 *
 * The SHARD envelope format is a self-describing binary format that encodes
 * algorithm ID, key version, nonce, and ciphertext in a single blob.
 *
 * Format (V1):
 * ```
 * Offset  Size  Field          Type      Description
 * -----  ----  -----          ----      -----------
 *   0      8   Magic         [8]byte   "SHARDENV" (0x5348415244454E56)
 *   8      1   Version        uint8     Always 1
 *   9      2   Algorithm ID  uint16     0x0001=AES-GCM, 0x0002=XChaCha20, 0x0003=KeyWrap
 *  11      4   Key Version   uint32     Caller-supplied; opaque to protocol
 *  15      2   Nonce Length  uint16     Nonce size in bytes (method-dependent)
 *  17      N   Nonce         [N]byte    Method-specific nonce
 * 17+N     M   Ciphertext    [M]byte    AEAD output: encrypted data || auth tag
 * ```
 *
 * Note: The magic is 8 bytes "SHARDENV". The version byte (1) is at offset 8, NOT part of the magic.
 *
 * @module
 */

import {
  SHARD_MAGIC,
  FORMAT_VERSION,
  HEADER_PREFIX_SIZE,
  MIN_NONCE_LEN,
  MAX_NONCE_LEN,
  getAlgorithmSpec,
} from './constants.js';
import type {
  Envelope,
  EnvelopeHeader,
  EnvelopeJSON,
  EncryptOptions,
  DecryptResult,
  ParseHeaderResult,
} from './types.js';
import { ProtocolError, ProtocolErrorCode } from './types.js';

/**
 * Parses the header of a SHARD envelope without decrypting.
 * Useful for inspecting key version and algorithm before decryption.
 *
 * @param data - Raw envelope bytes
 * @returns Header fields and byte offsets
 * @throws {ProtocolError} If the envelope is malformed
 */
export function parseHeader(data: Uint8Array): ParseHeaderResult {
  if (data.length < HEADER_PREFIX_SIZE) {
    throw new ProtocolError(
      ProtocolErrorCode.MALFORMED_ENVELOPE,
      `envelope too short: need at least ${HEADER_PREFIX_SIZE} bytes, got ${data.length}`,
    );
  }

  // Verify magic
  for (let i = 0; i < 8; i++) {
    if (data[i] !== SHARD_MAGIC[i]) {
      throw new ProtocolError(
        ProtocolErrorCode.WRONG_MAGIC,
        `wrong magic bytes: got ${hexEncode(data.slice(0, 8))}`,
      );
    }
  }

  const version = data[8];
  if (version !== FORMAT_VERSION) {
    throw new ProtocolError(
      ProtocolErrorCode.UNSUPPORTED_VERSION,
      `unsupported protocol version: ${version}`,
    );
  }

  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const algorithm = view.getUint16(9, false) as import('./constants.js').AlgorithmID;
  const keyVersion = view.getUint32(11, false);
  const nonceLength = view.getUint16(15, false);

  // Validate algorithm
  const spec = (() => {
    try {
      return getAlgorithmSpec(algorithm);
    } catch {
      throw new ProtocolError(
        ProtocolErrorCode.UNKNOWN_ALGORITHM,
        `unknown algorithm ID: 0x${algorithm.toString(16).padStart(4, '0')}`,
      );
    }
  })();

  // Validate nonce length
  if (nonceLength < MIN_NONCE_LEN || nonceLength > MAX_NONCE_LEN) {
    throw new ProtocolError(
      ProtocolErrorCode.INVALID_NONCE_LENGTH,
      `invalid nonce length ${nonceLength}, valid range is [${MIN_NONCE_LEN}, ${MAX_NONCE_LEN}]`,
    );
  }

  // Validate data completeness
  const nonceOffset = HEADER_PREFIX_SIZE;
  const ciphertextOffset = nonceOffset + nonceLength;

  if (data.length < nonceOffset + nonceLength) {
    throw new ProtocolError(
      ProtocolErrorCode.TRUNCATED_DATA,
      `truncated data: need ${nonceOffset + nonceLength} bytes for header+nonce, have ${data.length}`,
    );
  }

  // For AEAD methods, ciphertext must be at least nonce + tag
  // Tag size varies by method but minimum is 16 for AEAD
  if (spec.isAEAD && data.length < ciphertextOffset + 16) {
    throw new ProtocolError(
      ProtocolErrorCode.CIPHERTEXT_TOO_SHORT,
      `ciphertext too short: need at least ${ciphertextOffset + 16} bytes, have ${data.length}`,
    );
  }

  return {
    header: {
      version,
      algorithm,
      keyVersion,
      nonceLength,
    },
    nonceOffset,
    ciphertextOffset,
  };
}

/**
 * Parses a full SHARD envelope from bytes.
 *
 * @param data - Raw envelope bytes
 * @returns The parsed envelope (nonce and ciphertext are slices of input)
 * @throws {ProtocolError} If the envelope is malformed
 */
export function parse(data: Uint8Array): Envelope {
  const { header, nonceOffset, ciphertextOffset } = parseHeader(data);

  const nonce = data.slice(nonceOffset, nonceOffset + header.nonceLength);
  const ciphertext = data.slice(ciphertextOffset);

  return {
    ...header,
    nonce,
    ciphertext,
  };
}

/**
 * Serializes a SHARD envelope to bytes.
 *
 * @param envelope - The envelope to serialize
 * @returns The serialized envelope bytes
 * @throws {ProtocolError} If the envelope fields are invalid
 */
export function serialize(envelope: Envelope): Uint8Array {
  const { version, algorithm, keyVersion, nonce, ciphertext } = envelope;

  if (nonce.length < MIN_NONCE_LEN || nonce.length > MAX_NONCE_LEN) {
    throw new ProtocolError(
      ProtocolErrorCode.INVALID_NONCE_LENGTH,
      `invalid nonce length ${nonce.length}, valid range is [${MIN_NONCE_LEN}, ${MAX_NONCE_LEN}]`,
    );
  }

  // Verify nonce length matches algorithm spec
  const spec = getAlgorithmSpec(algorithm);
  if (spec.nonceSize > 0 && nonce.length !== spec.nonceSize) {
    throw new ProtocolError(
      ProtocolErrorCode.INVALID_NONCE_LENGTH,
      `nonce length mismatch for ${spec.name}: got ${nonce.length}, want ${spec.nonceSize}`,
    );
  }

  const totalSize = HEADER_PREFIX_SIZE + nonce.length + ciphertext.length;
  const buf = new Uint8Array(totalSize);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let offset = 0;

  // Magic (8 bytes)
  buf.set(SHARD_MAGIC, offset);
  offset += 8;

  // Version (1 byte)
  buf[offset] = version;
  offset += 1;

  // Algorithm ID (2 bytes, big-endian)
  view.setUint16(offset, algorithm, false);
  offset += 2;

  // Key Version (4 bytes, big-endian)
  view.setUint32(offset, keyVersion, false);
  offset += 4;

  // Nonce Length (2 bytes, big-endian)
  view.setUint16(offset, nonce.length, false);
  offset += 2;

  // Nonce
  buf.set(nonce, offset);
  offset += nonce.length;

  // Ciphertext
  buf.set(ciphertext, offset);

  return buf;
}

/**
 * Converts an envelope to JSON-serializable format.
 * Nonce and ciphertext are base64-encoded.
 */
export function toJSON(envelope: Envelope): EnvelopeJSON {
  return {
    version: envelope.version,
    algorithm: envelope.algorithm,
    keyVersion: envelope.keyVersion,
    nonce: base64Encode(envelope.nonce),
    ciphertext: base64Encode(envelope.ciphertext),
  };
}

/**
 * Parses an envelope from JSON-serializable format.
 */
export function fromJSON(json: EnvelopeJSON): Envelope {
  return {
    version: json.version,
    algorithm: json.algorithm,
    keyVersion: json.keyVersion,
    nonceLength: base64Decode(json.nonce).length,
    nonce: base64Decode(json.nonce),
    ciphertext: base64Decode(json.ciphertext),
  };
}

/**
 * Converts envelope bytes to a hex string for debugging/logging.
 * Never log ciphertext or nonce in production.
 */
export function toHex(envelope: Envelope | Uint8Array): string {
  const bytes = envelope instanceof Uint8Array ? envelope : serialize(envelope);
  return hexEncode(bytes);
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function hexEncode(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function base64Encode(bytes: Uint8Array): string {
  const binString = Array.from(bytes, (b) => String.fromCodePoint(b)).join('');
  return btoa(binString);
}

function base64Decode(base64: string): Uint8Array {
  const binString = atob(base64);
  return new Uint8Array(Array.from(binString, (c) => c.codePointAt(0)!));
}
