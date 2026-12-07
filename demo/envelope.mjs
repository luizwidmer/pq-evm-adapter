import {
  createCipheriv, createDecipheriv, createHash, createPublicKey, decapsulate, encapsulate, hkdfSync, randomBytes
} from 'node:crypto';
import { AbiCoder, ZeroHash, getBytes, keccak256, toUtf8Bytes } from 'ethers';

export const KEM_SUITE = keccak256(toUtf8Bytes('ML-KEM-1024/FIPS203/raw/v1'));
const DOMAIN = keccak256(toUtf8Bytes('pq-evm-adapter.demo.envelope.v1'));
const KEM_BYTES = 1568, IV_BYTES = 12, TAG_BYTES = 16, MAX_BODY = 64 * 1024;
const PREFIX_BYTES = KEM_BYTES + IV_BYTES + TAG_BYTES;

function transcript(context, kemCiphertext, iv) {
  const { chainId, directory, version, suite, commitment, expiry } = context;
  if (chainId !== 31337n || version <= 0n || expiry <= 0n ||
      suite !== KEM_SUITE || commitment === ZeroHash) {
    throw new Error('No active supported directory key');
  }
  return Buffer.concat([
    getBytes(AbiCoder.defaultAbiCoder().encode(
      ['bytes32', 'uint256', 'address', 'uint256', 'bytes32', 'bytes32', 'uint64'],
      [DOMAIN, chainId, directory, version, suite, commitment, expiry]
    )),
    kemCiphertext, iv
  ]);
}

function deriveKey(sharedKey, aad) {
  // A protocol-specific label separates this one-shot key from other uses of the KEM output.
  return Buffer.from(hkdfSync('sha384', sharedKey, getBytes(DOMAIN), createHash('sha384').update(aad).digest(), 32));
}

export function seal(context, downloadedKey, plaintext) {
  if (downloadedKey.length !== KEM_BYTES ||
      keccak256(downloadedKey) !== context.commitment) {
    throw new Error('Public key does not match directory commitment');
  }
  if (plaintext.length > MAX_BODY) throw new Error('Message too large');
  const publicKey = createPublicKey({
    key: Buffer.from(downloadedKey), format: 'raw-public', asymmetricKeyType: 'ml-kem-1024'
  });
  const { ciphertext, sharedKey } = encapsulate(publicKey);
  let key;
  try {
    const iv = randomBytes(IV_BYTES);
    const aad = transcript(context, ciphertext, iv);
    key = deriveKey(sharedKey, aad);
    const cipher = createCipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(aad);
    const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return Buffer.concat([ciphertext, iv, cipher.getAuthTag(), body]);
  } finally {
    key?.fill(0);
    sharedKey.fill(0);
  }
}

export function open(context, privateKey, wire) {
  if (!Buffer.isBuffer(wire) || wire.length < PREFIX_BYTES ||
      wire.length > PREFIX_BYTES + MAX_BODY) {
    throw new Error('Invalid envelope size');
  }
  const ciphertext = wire.subarray(0, KEM_BYTES);
  const iv = wire.subarray(KEM_BYTES, KEM_BYTES + IV_BYTES);
  const tag = wire.subarray(KEM_BYTES + IV_BYTES, PREFIX_BYTES);
  const aad = transcript(context, ciphertext, iv);
  let secret, key, unverified;
  try {
    secret = decapsulate(privateKey, ciphertext);
    key = deriveKey(secret, aad);
    const cipher = createDecipheriv('aes-256-gcm', key, iv, { authTagLength: TAG_BYTES });
    cipher.setAAD(aad);
    cipher.setAuthTag(tag);
    unverified = cipher.update(wire.subarray(PREFIX_BYTES));
    return Buffer.concat([unverified, cipher.final()]);
  } catch {
    throw new Error('Envelope authentication failed');
  } finally {
    unverified?.fill(0);
    key?.fill(0);
    secret?.fill(0);
  }
}
