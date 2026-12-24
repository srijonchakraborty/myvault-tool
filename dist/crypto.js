const encoder = new TextEncoder();
const MAGIC_V2 = encoder.encode("VLT2");
const MAGIC_V1 = encoder.encode("VLT1");
const ITERATIONS = 6e5;
const SALT_LENGTH = 12;
const V1_SALT = 16, IV = 12, TAG = 16;
const HEADER_V2 = MAGIC_V2.length + IV;
const HEADER_V1 = MAGIC_V1.length + V1_SALT + IV;
const PLAIN_TEXT_SALT_RE = /^[\x20-\x7E]{12}$/;
const SALT_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
function validateSalt(salt) {
  if (!salt)
    throw new Error(`Enter the ${SALT_LENGTH}-character salt.`);
  if (!PLAIN_TEXT_SALT_RE.test(salt))
    throw new Error(`Salt must be exactly ${SALT_LENGTH} plain-text characters (printable ASCII).`);
  return encoder.encode(salt);
}
function generateSalt() {
  const limit = 256 - 256 % SALT_ALPHABET.length;
  const buf = new Uint8Array(SALT_LENGTH * 2);
  let out = "";
  while (out.length < SALT_LENGTH) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < SALT_LENGTH; i++) {
      if (buf[i] < limit) out += SALT_ALPHABET[buf[i] % SALT_ALPHABET.length];
    }
  }
  return out;
}
function isVlt2(payload) {
  return payload.length >= HEADER_V2 + TAG && MAGIC_V2.every((b, i) => payload[i] === b);
}
function isVlt1(payload) {
  return payload.length >= HEADER_V1 + TAG && MAGIC_V1.every((b, i) => payload[i] === b);
}
async function deriveKey(password, salt) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password.normalize("NFC")),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations: ITERATIONS },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}
async function encrypt(data, password, salt) {
  const saltBytes = validateSalt(salt);
  const header = new Uint8Array(HEADER_V2);
  header.set(MAGIC_V2);
  crypto.getRandomValues(header.subarray(MAGIC_V2.length));
  const iv = header.slice(MAGIC_V2.length);
  const key = await deriveKey(password, saltBytes);
  const body = new Uint8Array(await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: header },
    key,
    data
  ));
  const out = new Uint8Array(HEADER_V2 + body.length);
  out.set(header);
  out.set(body, HEADER_V2);
  return out;
}
async function decrypt(payload, password, salt = "") {
  if (isVlt2(payload)) {
    const saltBytes = validateSalt(salt);
    const header = payload.slice(0, HEADER_V2);
    const iv = header.slice(MAGIC_V2.length);
    const key = await deriveKey(password, saltBytes);
    try {
      return new Uint8Array(await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: header },
        key,
        payload.slice(HEADER_V2)
      ));
    } catch {
      throw new Error("Wrong password, wrong salt, or the data was altered.");
    }
  }
  if (isVlt1(payload)) {
    const header = payload.slice(0, HEADER_V1);
    const saltBytes = header.slice(MAGIC_V1.length, MAGIC_V1.length + V1_SALT);
    const iv = header.slice(MAGIC_V1.length + V1_SALT);
    const key = await deriveKey(password, saltBytes);
    try {
      return new Uint8Array(await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: header },
        key,
        payload.slice(HEADER_V1)
      ));
    } catch {
      throw new Error("Wrong password, or the data was altered.");
    }
  }
  throw new Error("This is not data encrypted by this app.");
}
function toBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 32768)
    s += String.fromCharCode(...bytes.subarray(i, i + 32768));
  return btoa(s);
}
function fromBase64(text) {
  try {
    return Uint8Array.from(atob(text.replace(/\s/g, "")), (c) => c.charCodeAt(0));
  } catch {
    throw new Error("The encrypted text is not valid Base64.");
  }
}
export {
  SALT_LENGTH,
  decrypt,
  encrypt,
  fromBase64,
  generateSalt,
  isVlt1,
  isVlt2,
  toBase64,
  validateSalt
};
