/**
 * Protocol package — SHARD envelope format and algorithm constants.
 *
 * @example
 * ```ts
 * import { parse, serialize, AlgorithmID } from '@shardhq/sdk-js/protocol';
 *
 * // Parse an envelope header
 * const { header } = parseHeader(envelopeBytes);
 * console.log(`Algorithm: ${header.algorithm}, KeyVersion: ${header.keyVersion}`);
 *
 * // Parse full envelope
 * const env = parse(envelopeBytes);
 * ```
 *
 * @module
 */

export {
  SHARD_MAGIC,
  FORMAT_VERSION,
  HEADER_PREFIX_SIZE,
  MIN_NONCE_LEN,
  MAX_NONCE_LEN,
  AlgorithmID,
  type AlgorithmSpec,
  getAlgorithmSpec,
  registeredAlgorithms,
  isAlgorithmAvailable,
} from './constants.js';

export {
  type EnvelopeHeader,
  type Envelope,
  type EncryptOptions,
  type DecryptResult,
  type DecryptOptions,
  type ParseHeaderResult,
  type EnvelopeJSON,
  ProtocolErrorCode,
  ProtocolError,
} from './types.js';

export {
  parseHeader,
  parse,
  serialize,
  toJSON,
  fromJSON,
  toHex,
} from './envelope.js';
