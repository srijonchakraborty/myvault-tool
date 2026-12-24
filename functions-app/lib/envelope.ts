// Envelope encryption for storing PQC private keys securely in the backend Vault DB.
// - Per-keypair random 32-byte DEK encrypts the private key bytes (AES-256-GCM + AAD).
// - Optional user key-protection passphrase wraps the private key first (PBKDF2-SHA256 600k + AES-256-GCM).
// - DEK is wrapped using HKDF-SHA256(masterKek, salt=envelopeRef, info="MRVAULT-KEYSTORE-KEK-v1:" + ownerUserId).
// - masterKek lives ONLY in Blocks Secrets (VAULT_KEY_ENCRYPTION_MASTER_KEY).
import {
  type Bytes,
  type SubtleCryptoKey,
  PBKDF2_ITERATIONS,
  fromBase64,
  toBase64,
  toBytes,
  zeroize,
} from "./crypto.js";
import { XWING_SECRET_KEY_LEN } from "./pqc.js";

const encoder = new TextEncoder();
export const CURRENT_KEK_ID = "v1";
const MIN_PASSPHRASE_LENGTH = 12;
const IV_LEN = 12;
const DEK_LEN = 32;
const PASS_SALT_LEN = 16;

export interface PrivateKeyEnvelope {
  envelopeRef: string;
  keyPairId: string;
  ownerUserId: string;
  keyFingerprint: string;
  kekId: string;
  encryptedSecretKey: string;
  dataIv: string;
  wrappedDek: string;
  dekIv: string;
  hasPassphraseLayer: boolean;
  passphraseSalt: string;
  passphraseIv: string;
}

export interface EnvelopeMetadata {
  envelopeRef: string;
  keyPairId: string;
  ownerUserId: string;
  keyFingerprint: string;
  masterKekBase64: string;
  passphrase?: string;
  kekId?: string;
}

function parseMasterKek(masterKekBase64: string): Bytes {
  if (!masterKekBase64 || typeof masterKekBase64 !== "string") {
    throw new Error("Master key-encryption key is missing.");
  }
  const keyBytes = fromBase64(masterKekBase64.trim());
  if (keyBytes.length !== 32) {
    zeroize(keyBytes);
    throw new Error("VAULT_KEY_ENCRYPTION_MASTER_KEY must decode to exactly 32 bytes.");
  }
  return keyBytes;
}

async function deriveRecordKek(
  masterKek: Bytes,
  envelopeRef: string,
  ownerUserId: string,
  kekId: string
): Promise<SubtleCryptoKey> {
  const salt = toBytes(encoder.encode(envelopeRef));
  const info = toBytes(encoder.encode(`MRVAULT-KEYSTORE-KEK-${kekId}:${ownerUserId}`));
  const ikm = await crypto.subtle.importKey("raw", masterKek, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function derivePassphraseKey(passphrase: string, salt: Bytes): Promise<SubtleCryptoKey> {
  const raw = toBytes(encoder.encode(passphrase.normalize("NFC")));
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

function buildDataAad(meta: {
  keyPairId: string;
  ownerUserId: string;
  keyFingerprint: string;
  envelopeRef: string;
  kekId: string;
  hasPassphraseLayer: boolean;
}): Bytes {
  return toBytes(
    encoder.encode(
      `MRVAULT-SK|${meta.kekId}|${meta.envelopeRef}|${meta.keyPairId}|${meta.ownerUserId}|${meta.keyFingerprint}|${meta.hasPassphraseLayer ? "pp1" : "pp0"}`
    )
  );
}

function buildDekAad(meta: {
  keyPairId: string;
  ownerUserId: string;
  envelopeRef: string;
  kekId: string;
}): Bytes {
  return toBytes(
    encoder.encode(
      `MRVAULT-DEK|${meta.kekId}|${meta.envelopeRef}|${meta.keyPairId}|${meta.ownerUserId}`
    )
  );
}

export async function sealPrivateKey(
  secretKey: Bytes,
  meta: EnvelopeMetadata
): Promise<PrivateKeyEnvelope> {
  if (secretKey.length !== XWING_SECRET_KEY_LEN) {
    throw new Error(`Invalid PQC private key length (expected ${XWING_SECRET_KEY_LEN} bytes).`);
  }
  const kekId = meta.kekId || CURRENT_KEK_ID;
  const hasPassphraseLayer = Boolean(meta.passphrase && meta.passphrase.length > 0);
  if (hasPassphraseLayer && meta.passphrase!.length < MIN_PASSPHRASE_LENGTH) {
    throw new Error(`Key-protection passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters.`);
  }

  const masterKek = parseMasterKek(meta.masterKekBase64);
  const dekRaw = new Uint8Array(new ArrayBuffer(DEK_LEN));
  crypto.getRandomValues(dekRaw);
  let innerPayload = toBytes(secretKey);

  try {
    let passphraseSalt = "";
    let passphraseIv = "";
    if (hasPassphraseLayer) {
      const pSalt = new Uint8Array(new ArrayBuffer(PASS_SALT_LEN));
      const pIv = new Uint8Array(new ArrayBuffer(IV_LEN));
      crypto.getRandomValues(pSalt);
      crypto.getRandomValues(pIv);
      const pKey = await derivePassphraseKey(meta.passphrase!, pSalt);
      const pAad = buildDataAad({
        keyPairId: meta.keyPairId,
        ownerUserId: meta.ownerUserId,
        keyFingerprint: meta.keyFingerprint,
        envelopeRef: meta.envelopeRef,
        kekId,
        hasPassphraseLayer: true,
      });
      const wrappedByPass = new Uint8Array(
        await crypto.subtle.encrypt({ name: "AES-GCM", iv: pIv, additionalData: pAad }, pKey, innerPayload)
      );
      zeroize(innerPayload);
      innerPayload = wrappedByPass;
      passphraseSalt = toBase64(pSalt);
      passphraseIv = toBase64(pIv);
    }

    const dataIv = new Uint8Array(new ArrayBuffer(IV_LEN));
    crypto.getRandomValues(dataIv);
    const dekKey = await crypto.subtle.importKey("raw", dekRaw, "AES-GCM", false, ["encrypt"]);
    const dataAad = buildDataAad({
      keyPairId: meta.keyPairId,
      ownerUserId: meta.ownerUserId,
      keyFingerprint: meta.keyFingerprint,
      envelopeRef: meta.envelopeRef,
      kekId,
      hasPassphraseLayer,
    });
    const encryptedSecretKey = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv: dataIv, additionalData: dataAad }, dekKey, innerPayload)
    );

    const dekIv = new Uint8Array(new ArrayBuffer(IV_LEN));
    crypto.getRandomValues(dekIv);
    const recordKek = await deriveRecordKek(masterKek, meta.envelopeRef, meta.ownerUserId, kekId);
    const dekAad = buildDekAad({
      keyPairId: meta.keyPairId,
      ownerUserId: meta.ownerUserId,
      envelopeRef: meta.envelopeRef,
      kekId,
    });
    const wrappedDek = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv: dekIv, additionalData: dekAad }, recordKek, dekRaw)
    );

    return {
      envelopeRef: meta.envelopeRef,
      keyPairId: meta.keyPairId,
      ownerUserId: meta.ownerUserId,
      keyFingerprint: meta.keyFingerprint,
      kekId,
      encryptedSecretKey: toBase64(encryptedSecretKey),
      dataIv: toBase64(dataIv),
      wrappedDek: toBase64(wrappedDek),
      dekIv: toBase64(dekIv),
      hasPassphraseLayer,
      passphraseSalt,
      passphraseIv,
    };
  } finally {
    zeroize(masterKek);
    zeroize(dekRaw);
    zeroize(innerPayload);
  }
}

export async function openPrivateKey(
  envelope: PrivateKeyEnvelope,
  masterKekBase64: string,
  expectedOwnerUserId: string,
  passphrase?: string
): Promise<Bytes> {
  if (envelope.ownerUserId !== expectedOwnerUserId) {
    throw new Error("Private key envelope does not belong to the authenticated user.");
  }
  if (envelope.hasPassphraseLayer && (!passphrase || passphrase.length === 0)) {
    throw new Error("This keypair is protected with a passphrase. Enter the key-protection passphrase.");
  }

  const masterKek = parseMasterKek(masterKekBase64);
  let dekRaw: Bytes | null = null;
  let innerPayload: Bytes | null = null;

  try {
    const recordKek = await deriveRecordKek(
      masterKek,
      envelope.envelopeRef,
      envelope.ownerUserId,
      envelope.kekId
    );
    const dekAad = buildDekAad({
      keyPairId: envelope.keyPairId,
      ownerUserId: envelope.ownerUserId,
      envelopeRef: envelope.envelopeRef,
      kekId: envelope.kekId,
    });
    try {
      dekRaw = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: fromBase64(envelope.dekIv), additionalData: dekAad },
          recordKek,
          fromBase64(envelope.wrappedDek)
        )
      );
    } catch {
      throw new Error("Failed to unwrap keystore DEK. Verify KEK configuration and envelope integrity.");
    }

    const dekKey = await crypto.subtle.importKey("raw", dekRaw, "AES-GCM", false, ["decrypt"]);
    const dataAad = buildDataAad({
      keyPairId: envelope.keyPairId,
      ownerUserId: envelope.ownerUserId,
      keyFingerprint: envelope.keyFingerprint,
      envelopeRef: envelope.envelopeRef,
      kekId: envelope.kekId,
      hasPassphraseLayer: envelope.hasPassphraseLayer,
    });
    try {
      innerPayload = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: fromBase64(envelope.dataIv), additionalData: dataAad },
          dekKey,
          fromBase64(envelope.encryptedSecretKey)
        )
      );
    } catch {
      throw new Error("Stored private key envelope failed integrity verification.");
    }

    if (envelope.hasPassphraseLayer) {
      const pSalt = fromBase64(envelope.passphraseSalt);
      const pIv = fromBase64(envelope.passphraseIv);
      const pKey = await derivePassphraseKey(passphrase!, pSalt);
      let unwrapped: Bytes;
      try {
        unwrapped = new Uint8Array(
          await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: pIv, additionalData: dataAad },
            pKey,
            innerPayload
          )
        );
      } catch {
        throw new Error("Wrong key-protection passphrase.");
      }
      zeroize(innerPayload);
      innerPayload = unwrapped;
    }

    if (innerPayload.length !== XWING_SECRET_KEY_LEN) {
      throw new Error("Unwrapped private key length is invalid.");
    }
    const result = toBytes(innerPayload);
    return result;
  } finally {
    zeroize(masterKek);
    zeroize(dekRaw);
    zeroize(innerPayload);
  }
}
