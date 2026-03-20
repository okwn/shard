import { describe, it, expect } from 'vitest';
import {
  parseHeader,
  parse,
  serialize,
  toJSON,
  fromJSON,
  toHex,
  SHARD_MAGIC,
  FORMAT_VERSION,
} from '../src/protocol/index.js';
import { AlgorithmID } from '../src/protocol/constants.js';

describe('protocol/envelope', () => {
  describe('parseHeader', () => {
    it('parses valid AES-GCM header', () => {
      // 8 (magic) + 1 (version) + 2 (algoID) + 4 (keyVersion) + 2 (nonceLen) + 12 (nonce) + 16 (ct)
      const header = new Uint8Array(45);
      header.set([0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56], 0); // SHARDENV
      header[8] = 0x01; // version
      header[9] = 0x00; header[10] = 0x01; // algoID = AES-256-GCM
      header[11] = 0x00; header[12] = 0x00; header[13] = 0x00; header[14] = 0x01; // keyVersion = 1
      header[15] = 0x00; header[16] = 0x0c; // nonceLen = 12
      // bytes 17-28 are nonce (12 bytes of 0xaa)
      header.fill(0xaa, 17, 29);
      // bytes 29-44 are ciphertext placeholder
      header.fill(0xbb, 29, 45);

      const result = parseHeader(header);
      expect(result.header.version).toBe(FORMAT_VERSION);
      expect(result.header.algorithm).toBe(AlgorithmID.AES_256_GCM);
      expect(result.header.nonceLength).toBe(12);
    });

    it('parses valid XChaCha20 header', () => {
      // 8 + 1 + 2 + 4 + 2 + 24 (nonce) + 16 (ct) = 57
      const header = new Uint8Array(57);
      header.set([0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56], 0);
      header[8] = 0x01;
      header[9] = 0x00; header[10] = 0x02; // algoID = XChaCha20-Poly1305
      header[11] = 0x00; header[12] = 0x00; header[13] = 0x00; header[14] = 0x01;
      header[15] = 0x00; header[16] = 0x18; // nonceLen = 24
      header.fill(0xaa, 17, 41);

      const result = parseHeader(header);
      expect(result.header.algorithm).toBe(AlgorithmID.XCHACHA20_POLY1305);
      expect(result.header.nonceLength).toBe(24);
    });

    it('parses valid KeyWrap header', () => {
      // 8 + 1 + 2 + 4 + 2 + 0 (nonce) + 16 (ct) = 33
      const header = new Uint8Array(33);
      header.set([0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56], 0);
      header[8] = 0x01;
      header[9] = 0x00; header[10] = 0x03; // algoID = AES-256-KeyWrap
      header[11] = 0x00; header[12] = 0x00; header[13] = 0x00; header[14] = 0x01;
      header[15] = 0x00; header[16] = 0x00; // nonceLen = 0
      header.fill(0xbb, 17, 33);

      const result = parseHeader(header);
      expect(result.header.algorithm).toBe(AlgorithmID.AES_256_KEYWRAP);
      expect(result.header.nonceLength).toBe(0);
    });

    it('rejects wrong magic', () => {
      const header = new Uint8Array(17);
      header.set([0xde, 0xad, 0xbe, 0xef, 0xde, 0xad, 0xbe, 0xef], 0);
      expect(() => parseHeader(header)).toThrow('wrong magic');
    });

    it('rejects truncated header', () => {
      const header = new Uint8Array(10);
      header.set([0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56, 0x01, 0x00]);
      expect(() => parseHeader(header)).toThrow('envelope too short');
    });
  });

  describe('serialize/parse roundtrip', () => {
    it('roundtrips AES-GCM envelope', () => {
      const envelope = {
        version: FORMAT_VERSION,
        algorithm: AlgorithmID.AES_256_GCM,
        keyVersion: 1,
        nonceLength: 12,
        nonce: new Uint8Array(12).fill(0xaa),
        ciphertext: new Uint8Array(32).fill(0xbb),
      };
      const serialized = serialize(envelope);
      const parsed = parse(serialized);
      expect(parsed.algorithm).toBe(envelope.algorithm);
      expect(parsed.nonceLength).toBe(envelope.nonceLength);
      expect(parsed.keyVersion).toBe(envelope.keyVersion);
    });
  });

  describe('toHex/fromJSON', () => {
    it('converts envelope bytes to hex', () => {
      const bytes = new Uint8Array([0x53, 0x48, 0x41, 0x52, 0x44, 0x45, 0x4e, 0x56]);
      const hex = toHex(bytes);
      expect(hex).toBe('5348415244454e56');
    });
  });
});
