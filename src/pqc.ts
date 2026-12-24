// Post-quantum outer encryption wrapper (VLTQ) layered on top of VLT2.
// Inner layer (unchanged): VLT2 = "VLT2"(4) | iv(12) | AES-256-GCM(PBKDF2-SHA256(pw, salt), plaintext)
// Outer layer (new):       VLTQ = header | AES-256-GCM(HKDF-SHA256(XWing_ss, iv), VLT2_bytes, aad=header)
//   header = "VLTQ"(4) | version(1)=0x01 | suite(1)=0x01 | kemCtLen(2, BE)=1120 | kemCt(1120) | iv(12)
// Suite 0x01 = ml_kem768_x25519 (X-Wing hybrid: ML-KEM-768 FIPS 203 + X25519 RFC 7748).
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { type Bytes, decrypt, encrypt, fromBase64, isVlt2, toBase64 } from "./crypto.js";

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
const PREFIX_LEN = 4 + 1 + 1 + 2; // magic(4) + version(1) + suite(1) + kemCtLen(2)
const IV_LEN = 12;
const TAG_LEN = 16;
const MIN_VLT2_LEN = 4 + 12 + 16;
const HEADER_LEN = PREFIX_LEN + XWING_CIPHERTEXT_LEN + IV_LEN;
const MIN_VLTQ_LEN = HEADER_LEN + MIN_VLT2_LEN + TAG_LEN;

export interface PqcKeyPair {
  publicKey: Bytes;
  secretKey: Bytes;
}

function toBytes(input: Uint8Array): Bytes {
  const out = new Uint8Array(new ArrayBuffer(input.byteLength));
  out.set(input);
  return out;
}

export function generatePqcKeyPair(): PqcKeyPair {
  const kp = ml_kem768_x25519.keygen();
  return {
    publicKey: toBytes(kp.publicKey),
    secretKey: toBytes(kp.secretKey),
  };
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
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("PQC public key file is not valid JSON.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid PQC public key file format.");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.format === KEY_FORMAT) {
    throw new Error("That is a PQC private key file. Load the public key file (.pub.json) here.");
  }
  if (obj.format !== PUB_FORMAT || obj.version !== VLTQ_VERSION || obj.suite !== VLTQ_SUITE_NAME) {
    throw new Error("Unsupported or invalid PQC public key file.");
  }
  if (typeof obj.publicKey !== "string") {
    throw new Error("PQC public key file is missing key data.");
  }
  const bytes = fromBase64(obj.publicKey);
  if (bytes.length !== XWING_PUBLIC_KEY_LEN) {
    throw new Error(`Invalid PQC public key length (expected ${XWING_PUBLIC_KEY_LEN} bytes).`);
  }
  return bytes;
}

export function parseSecretKeyJson(text: string): Bytes {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("PQC private key file is not valid JSON.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid PQC private key file format.");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.format === PUB_FORMAT) {
    throw new Error("That is a PQC public key file. Load the private key file (.key.json) here.");
  }
  if (obj.format !== KEY_FORMAT || obj.version !== VLTQ_VERSION || obj.suite !== VLTQ_SUITE_NAME) {
    throw new Error("Unsupported or invalid PQC private key file.");
  }
  if (typeof obj.secretKey !== "string") {
    throw new Error("PQC private key file is missing key data.");
  }
  const bytes = fromBase64(obj.secretKey);
  if (bytes.length !== XWING_SECRET_KEY_LEN) {
    throw new Error(`Invalid PQC private key length (expected ${XWING_SECRET_KEY_LEN} bytes).`);
  }
  return bytes;
}

export function isVltQ(payload: Uint8Array): boolean {
  return payload.length >= MIN_VLTQ_LEN && MAGIC_VLTQ.every((b, i) => payload[i] === b);
}

async function deriveOuterKey(sharedSecret: Uint8Array, iv: Bytes): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey(
    "raw",
    toBytes(sharedSecret),
    "HKDF",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: iv, info: HKDF_INFO },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function wrapWithPqc(innerVlt2: Bytes, publicKey: Bytes): Promise<Bytes> {
  if (!isVlt2(innerVlt2)) {
    throw new Error("Outer PQC layer only wraps a valid VLT2 encrypted payload.");
  }
  if (publicKey.length !== XWING_PUBLIC_KEY_LEN) {
    throw new Error(`Invalid PQC public key length (expected ${XWING_PUBLIC_KEY_LEN} bytes).`);
  }

  const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(publicKey);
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
}

export async function unwrapWithPqc(payload: Bytes, secretKey: Bytes): Promise<Bytes> {
  if (!isVltQ(payload)) {
    throw new Error("This is not a VLTQ post-quantum wrapped payload.");
  }
  if (secretKey.length !== XWING_SECRET_KEY_LEN) {
    throw new Error(`Invalid PQC private key length (expected ${XWING_SECRET_KEY_LEN} bytes).`);
  }
  const version = payload[4];
  const suite = payload[5];
  const kemCtLen = (payload[6] << 8) | payload[7];
  if (version !== VLTQ_VERSION || suite !== VLTQ_SUITE_ID || kemCtLen !== XWING_CIPHERTEXT_LEN) {
    throw new Error("Unsupported VLTQ version or cipher suite.");
  }

  const header = payload.slice(0, HEADER_LEN);
  const kemCt = header.slice(PREFIX_LEN, PREFIX_LEN + XWING_CIPHERTEXT_LEN);
  const iv = header.slice(PREFIX_LEN + XWING_CIPHERTEXT_LEN, HEADER_LEN);

  let inner: Bytes;
  try {
    const sharedSecret = ml_kem768_x25519.decapsulate(kemCt, secretKey);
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
  }

  if (!isVlt2(inner)) {
    throw new Error("Unwrapped PQC payload did not contain a valid inner VLT2 ciphertext.");
  }
  return inner;
}

// Mandatory end-to-end layered flow: plaintext -> VLT2 -> VLTQ (and reverse only).
export async function encryptVltQ(
  data: Bytes,
  password: string,
  salt: string,
  publicKey: Bytes
): Promise<Bytes> {
  const innerVlt2 = await encrypt(data, password, salt);
  return wrapWithPqc(innerVlt2, publicKey);
}

export async function decryptVltQ(
  payload: Bytes,
  password: string,
  salt: string,
  secretKey: Bytes
): Promise<Bytes> {
  if (!isVltQ(payload)) {
    throw new Error("Only VLTQ (post-quantum layered) encrypted data is accepted. Old formats are disabled.");
  }
  const innerVlt2 = await unwrapWithPqc(payload, secretKey);
  return decrypt(innerVlt2, password, salt);
}
