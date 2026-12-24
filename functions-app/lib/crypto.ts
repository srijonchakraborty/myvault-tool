// Inner AES-256-GCM layer with PBKDF2-SHA256 (used exclusively inside VLTQ).
// VLT2 layout (salt never stored): magic(4) | iv(12) | ciphertext+tag
export type Bytes = Uint8Array<ArrayBuffer>;
export type SubtleCryptoKey = Awaited<ReturnType<typeof crypto.subtle.importKey>>;

const encoder = new TextEncoder();
const MAGIC_V2 = encoder.encode("VLT2");
export const PBKDF2_ITERATIONS = 600_000;
export const SALT_LENGTH = 12;
const IV_LEN = 12;
const TAG_LEN = 16;
const HEADER_V2_LEN = MAGIC_V2.length + IV_LEN;
const PLAIN_TEXT_SALT_RE = /^[\x20-\x7E]{12}$/;
const SALT_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

export function toBytes(input: Uint8Array): Bytes {
  const out = new Uint8Array(new ArrayBuffer(input.byteLength));
  out.set(input);
  return out;
}

export function zeroize(bytes: Uint8Array | null | undefined): void {
  if (bytes) bytes.fill(0);
}

export function timingSafeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function validateSalt(salt: string): Bytes {
  if (typeof salt !== "string" || !salt) {
    throw new Error(`Enter the ${SALT_LENGTH}-character salt.`);
  }
  if (!PLAIN_TEXT_SALT_RE.test(salt)) {
    throw new Error(`Salt must be exactly ${SALT_LENGTH} plain-text characters (printable ASCII).`);
  }
  return toBytes(encoder.encode(salt));
}

export function generateSalt(): string {
  const limit = 256 - (256 % SALT_ALPHABET.length); // 248, avoids modulo bias
  const buf = new Uint8Array(SALT_LENGTH * 2);
  let out = "";
  while (out.length < SALT_LENGTH) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < SALT_LENGTH; i++) {
      if (buf[i] < limit) out += SALT_ALPHABET[buf[i] % SALT_ALPHABET.length];
    }
  }
  zeroize(buf);
  return out;
}

export function isVlt2(payload: Uint8Array): boolean {
  return payload.length >= HEADER_V2_LEN + TAG_LEN && MAGIC_V2.every((b, i) => payload[i] === b);
}

async function deriveKey(password: string, salt: Bytes): Promise<SubtleCryptoKey> {
  const raw = toBytes(encoder.encode(password.normalize("NFC")));
  try {
    const material = await crypto.subtle.importKey("raw", raw, "PBKDF2", false, ["deriveKey"]);
    return await crypto.subtle.deriveKey(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: PBKDF2_ITERATIONS },
      material,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    zeroize(raw);
  }
}

export async function encryptVlt2(data: Bytes, password: string, salt: string): Promise<Bytes> {
  if (!password || password.length < 12) {
    throw new Error("Use an encryption password of at least 12 characters.");
  }
  const saltBytes = validateSalt(salt);
  const header = new Uint8Array(new ArrayBuffer(HEADER_V2_LEN));
  header.set(MAGIC_V2);
  crypto.getRandomValues(header.subarray(MAGIC_V2.length));
  const iv = header.slice(MAGIC_V2.length);
  const key = await deriveKey(password, saltBytes);
  try {
    const body = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: header }, key, data)
    );
    const out = new Uint8Array(new ArrayBuffer(HEADER_V2_LEN + body.length));
    out.set(header);
    out.set(body, HEADER_V2_LEN);
    return out;
  } finally {
    zeroize(saltBytes);
  }
}

export async function decryptVlt2(payload: Bytes, password: string, salt: string): Promise<Bytes> {
  if (!isVlt2(payload)) {
    throw new Error("Only VLT2 payloads inside VLTQ are accepted.");
  }
  const saltBytes = validateSalt(salt);
  const header = payload.slice(0, HEADER_V2_LEN);
  const iv = header.slice(MAGIC_V2.length);
  const key = await deriveKey(password, saltBytes);
  try {
    const plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: header },
      key,
      payload.slice(HEADER_V2_LEN)
    );
    return new Uint8Array(plain);
  } catch {
    throw new Error("Wrong password, wrong salt, or the data was altered.");
  } finally {
    zeroize(saltBytes);
  }
}

export function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(s);
}

export function fromBase64(text: string): Bytes {
  if (typeof text !== "string") {
    throw new Error("Base64 value must be a string.");
  }
  const compact = text.replace(/\s+/g, "");
  if (!compact || compact.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(compact)) {
    throw new Error("The encrypted text is not valid Base64.");
  }
  try {
    const bin = atob(compact);
    const out = new Uint8Array(new ArrayBuffer(bin.length));
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    throw new Error("The encrypted text is not valid Base64.");
  }
}

export function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function fromBase64Url(text: string): Bytes {
  const normalized = text.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (normalized.length % 4)) % 4;
  return fromBase64(normalized + "=".repeat(padLen));
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", toBytes(bytes)));
  let hex = "";
  for (let i = 0; i < digest.length; i++) {
    hex += digest[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export function randomIdHex(byteCount = 16): string {
  const buf = new Uint8Array(byteCount);
  crypto.getRandomValues(buf);
  let hex = "";
  for (let i = 0; i < buf.length; i++) {
    hex += buf[i].toString(16).padStart(2, "0");
  }
  return hex;
}
