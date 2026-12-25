// Post-quantum outer encryption wrapper (VLTQ) layered on top of VLT2.
// Suite 0x01 = ml_kem768_x25519 (X-Wing hybrid: ML-KEM-768 FIPS 203 + X25519 RFC 7748).
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import {
  type Bytes,
  type SubtleCryptoKey,
  decryptVlt2,
  encryptVlt2,
  fromBase64,
  isVlt2,
  sha256Hex,
  timingSafeEqualBytes,
  toBase64,
  toBytes,
  zeroize,
} from "./crypto.js";

const encoder = new TextEncoder();
const MAGIC_VLTQ = encoder.encode("VLTQ");
const HKDF_INFO = encoder.encode("VLTQ-v1-MLKEM768-X25519-AES256GCM");

export const VLTQ_VERSION = 1;
export const VLTQ_SUITE_ID = 1;
export const VLTQ_SUITE_NAME = "ml_kem768_x25519";
export const XWING_PUBLIC_KEY_LEN = 1216;
export const XWING_SECRET_KEY_LEN = 32;
export const XWING_CIPHERTEXT_LEN = 1120;

const PUB_FORMAT = "VLTQ-PUB";
const KEY_FORMAT = "VLTQ-KEY";
const PREFIX_LEN = 4 + 1 + 1 + 2;
const IV_LEN = 12;
const TAG_LEN = 16;
const MIN_VLT2_LEN = 4 + 12 + 16;
const HEADER_LEN = PREFIX_LEN + XWING_CIPHERTEXT_LEN + IV_LEN;
export const MIN_VLTQ_LEN = HEADER_LEN + MIN_VLT2_LEN + TAG_LEN;

export interface PqcKeyPair {
  publicKey: Bytes;
  secretKey: Bytes;
}

export function generatePqcKeyPair(): PqcKeyPair {
  const kp = ml_kem768_x25519.keygen();
  return {
    publicKey: toBytes(kp.publicKey),
    secretKey: toBytes(kp.secretKey),
  };
}

export async function computeKeyFingerprint(publicKey: Uint8Array): Promise<string> {
  if (publicKey.length !== XWING_PUBLIC_KEY_LEN) {
    throw new Error(`Invalid PQC public key length (expected ${XWING_PUBLIC_KEY_LEN} bytes).`);
  }
  return sha256Hex(publicKey);
}

export function verifyKeyPairMatch(publicKey: Uint8Array, secretKey: Uint8Array): boolean {
  if (publicKey.length !== XWING_PUBLIC_KEY_LEN || secretKey.length !== XWING_SECRET_KEY_LEN) {
    return false;
  }
  let encSs: Uint8Array | null = null;
  let decSs: Uint8Array | null = null;
  try {
    const enc = ml_kem768_x25519.encapsulate(publicKey);
    encSs = enc.sharedSecret;
    decSs = ml_kem768_x25519.decapsulate(enc.cipherText, secretKey);
    return timingSafeEqualBytes(encSs, decSs);
  } catch {
    return false;
  } finally {
    zeroize(encSs);
    zeroize(decSs);
  }
}

export function serializePublicKey(publicKey: Bytes): string {
  if (publicKey.length !== XWING_PUBLIC_KEY_LEN) {
    throw new Error(`Invalid PQC public key length (expected ${XWING_PUBLIC_KEY_LEN} bytes).`);
  }
  return JSON.stringify(
    {
      format: PUB_FORMAT,
      version: VLTQ_VERSION,
      suite: VLTQ_SUITE_NAME,
      publicKey: toBase64(publicKey),
    },
    null,
    2
  );
}

export function serializeSecretKey(secretKey: Bytes): string {
  if (secretKey.length !== XWING_SECRET_KEY_LEN) {
    throw new Error(`Invalid PQC private key length (expected ${XWING_SECRET_KEY_LEN} bytes).`);
  }
  return JSON.stringify(
    {
      format: KEY_FORMAT,
      version: VLTQ_VERSION,
      suite: VLTQ_SUITE_NAME,
      secretKey: toBase64(secretKey),
    },
    null,
    2
  );
}

export function parsePublicKeyJson(text: string): Bytes {
  if (typeof text !== "string" || text.length > 32_768) {
    throw new Error("PQC public key payload is missing or exceeds maximum size.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("PQC public key JSON is invalid.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid PQC public key format.");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.format === KEY_FORMAT) {
    throw new Error("That is a PQC private key. Supply the public key (.pub.json) here.");
  }
  if (obj.format !== PUB_FORMAT || obj.version !== VLTQ_VERSION || obj.suite !== VLTQ_SUITE_NAME) {
    throw new Error("Unsupported or invalid PQC public key.");
  }
  if (typeof obj.publicKey !== "string") {
    throw new Error("PQC public key is missing key data.");
  }
  const bytes = fromBase64(obj.publicKey);
  if (bytes.length !== XWING_PUBLIC_KEY_LEN) {
    zeroize(bytes);
    throw new Error(`Invalid PQC public key length (expected ${XWING_PUBLIC_KEY_LEN} bytes).`);
  }
  return bytes;
}

export function parseSecretKeyJson(text: string): Bytes {
  if (typeof text !== "string" || text.length > 32_768) {
    throw new Error("PQC private key payload is missing or exceeds maximum size.");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("PQC private key JSON is invalid.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid PQC private key format.");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.format === PUB_FORMAT) {
    throw new Error("That is a PQC public key. Supply the private key (.key.json) here.");
  }
  if (obj.format !== KEY_FORMAT || obj.version !== VLTQ_VERSION || obj.suite !== VLTQ_SUITE_NAME) {
    throw new Error("Unsupported or invalid PQC private key.");
  }
  if (typeof obj.secretKey !== "string") {
    throw new Error("PQC private key is missing key data.");
  }
  const bytes = fromBase64(obj.secretKey);
  if (bytes.length !== XWING_SECRET_KEY_LEN) {
    zeroize(bytes);
    throw new Error(`Invalid PQC private key length (expected ${XWING_SECRET_KEY_LEN} bytes).`);
  }
  return bytes;
}

export function isVltQ(payload: Uint8Array): boolean {
  return payload.length >= MIN_VLTQ_LEN && MAGIC_VLTQ.every((b, i) => payload[i] === b);
}

export function validateVltQHeader(payload: Uint8Array): void {
  if (payload.length < 4) {
    throw new Error("Encrypted payload is truncated.");
  }
  const magic = String.fromCharCode(payload[0], payload[1], payload[2], payload[3]);
  if (magic === "VLT1") {
    throw new Error("Legacy VLT1 payloads are disabled. Only VLTQ is accepted.");
  }
  if (magic === "VLT2") {
    throw new Error("Standalone VLT2 payloads are disabled. Only VLTQ is accepted.");
  }
  if (magic === "VLT3") {
    throw new Error("Legacy VLT3 payloads are disabled. Only VLTQ is accepted.");
  }
  if (magic !== "VLTQ") {
    throw new Error("Only VLTQ (post-quantum layered) encrypted payloads are accepted.");
  }
  if (payload.length < MIN_VLTQ_LEN) {
    throw new Error("Truncated VLTQ post-quantum encrypted payload.");
  }
  const version = payload[4];
  const suite = payload[5];
  const kemCtLen = (payload[6] << 8) | payload[7];
  if (version !== VLTQ_VERSION || suite !== VLTQ_SUITE_ID || kemCtLen !== XWING_CIPHERTEXT_LEN) {
    throw new Error("Unsupported VLTQ version or cipher suite.");
  }
}

async function deriveOuterKey(sharedSecret: Uint8Array, iv: Bytes): Promise<SubtleCryptoKey> {
  const ssBytes = toBytes(sharedSecret);
  try {
    const ikm = await crypto.subtle.importKey("raw", ssBytes, "HKDF", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: iv, info: HKDF_INFO },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    zeroize(ssBytes);
  }
}

export async function wrapWithPqc(innerVlt2: Bytes, publicKey: Bytes): Promise<Bytes> {
  if (!isVlt2(innerVlt2)) {
    throw new Error("Outer PQC layer only wraps a valid VLT2 encrypted payload.");
  }
  if (publicKey.length !== XWING_PUBLIC_KEY_LEN) {
    throw new Error(`Invalid PQC public key length (expected ${XWING_PUBLIC_KEY_LEN} bytes).`);
  }

  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey);
  try {
    if (cipherText.length !== XWING_CIPHERTEXT_LEN) {
      throw new Error("Unexpected hybrid KEM ciphertext length.");
    }

    const header = new Uint8Array(new ArrayBuffer(HEADER_LEN));
    header.set(MAGIC_VLTQ, 0);
    header[4] = VLTQ_VERSION;
    header[5] = VLTQ_SUITE_ID;
    header[6] = (cipherText.length >> 8) & 0xff;
    header[7] = cipherText.length & 0xff;
    header.set(cipherText, PREFIX_LEN);
    const iv = new Uint8Array(new ArrayBuffer(IV_LEN));
    crypto.getRandomValues(iv);
    header.set(iv, PREFIX_LEN + XWING_CIPHERTEXT_LEN);

    const outerKey = await deriveOuterKey(sharedSecret, iv);
    const body = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: header },
        outerKey,
        innerVlt2
      )
    );

    const out = new Uint8Array(new ArrayBuffer(header.length + body.length));
    out.set(header, 0);
    out.set(body, header.length);
    return out;
  } finally {
    zeroize(sharedSecret);
  }
}

export async function unwrapWithPqc(payload: Bytes, secretKey: Bytes): Promise<Bytes> {
  validateVltQHeader(payload);
  if (secretKey.length !== XWING_SECRET_KEY_LEN) {
    throw new Error(`Invalid PQC private key length (expected ${XWING_SECRET_KEY_LEN} bytes).`);
  }

  const header = payload.slice(0, HEADER_LEN);
  const kemCt = header.slice(PREFIX_LEN, PREFIX_LEN + XWING_CIPHERTEXT_LEN);
  const iv = header.slice(PREFIX_LEN + XWING_CIPHERTEXT_LEN, HEADER_LEN);

  let sharedSecret: Uint8Array | null = null;
  let inner: Bytes;
  try {
    sharedSecret = ml_kem768_x25519.decapsulate(kemCt, secretKey);
    const outerKey = await deriveOuterKey(sharedSecret, iv);
    inner = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: header },
        outerKey,
        payload.slice(HEADER_LEN)
      )
    );
  } catch {
    throw new Error("Wrong PQC private key, or the outer VLTQ data was altered.");
  } finally {
    zeroize(sharedSecret);
  }

  if (!isVlt2(inner)) {
    zeroize(inner);
    throw new Error("Unwrapped PQC payload did not contain a valid inner VLT2 ciphertext.");
  }
  return inner;
}

export async function encryptVltQ(
  data: Bytes,
  password: string,
  salt: string,
  publicKey: Bytes
): Promise<Bytes> {
  const innerVlt2 = await encryptVlt2(data, password, salt);
  try {
    return await wrapWithPqc(innerVlt2, publicKey);
  } finally {
    zeroize(innerVlt2);
  }
}

export async function decryptVltQ(
  payload: Bytes,
  password: string,
  salt: string,
  secretKey: Bytes
): Promise<Bytes> {
  validateVltQHeader(payload);
  const innerVlt2 = await unwrapWithPqc(payload, secretKey);
  try {
    return await decryptVlt2(innerVlt2, password, salt);
  } finally {
    zeroize(innerVlt2);
  }
}
