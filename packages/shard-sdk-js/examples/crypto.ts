import { encrypt, decrypt, KeyRing } from '../src/index.js';

async function main() {
  const masterKey = new Uint8Array(32);
  crypto.getRandomValues(masterKey);

  const keyInfo = new TextEncoder().encode('my-app-secrets-v1');
  const ring = await KeyRing.derive(masterKey, keyInfo);

  const secret = new TextEncoder().encode('super-secret-password');
  const nonce = crypto.getRandomValues(new Uint8Array(12));

  const encrypted = await encrypt(secret, ring.keys[0].key, nonce);
  console.log('Encrypted ciphertext:', Buffer.from(encrypted.ciphertext).toString('hex'));

  const decrypted = await decrypt(encrypted.ciphertext, ring.keys[0].key, encrypted.nonce);
  console.log('Decrypted:', new TextDecoder().decode(decrypted));
}

main().catch(console.error);
