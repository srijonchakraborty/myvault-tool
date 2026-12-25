// Magic-link email sharing: domain-separated HMAC tokens + chunked server-sealed VLTQ storage.
// - Magic tokens are HMAC-SHA256 signed using HKDF-SHA256(VAULT_MFA_GRANT_SECRET, "MRVAULT-MAGIC-SHARE-v1").
// - Only SHA-256(magicToken) is stored in mr_vault_share_links; raw tokens are returned/emailed once.
// - Shared VLTQ payloads are split into 384 KiB chunks (< 900 KB ctx.db limit) and sealed with a per-share
//   32-byte DEK wrapped via HKDF-SHA256(VAULT_KEY_ENCRYPTION_MASTER_KEY).
import {
  type Bytes,
  type SubtleCryptoKey,
  fromBase64,
  fromBase64Url,
  sha256Hex,
  timingSafeEqualBytes,
  toBase64,
  toBase64Url,
  toBytes,
  zeroize,
} from "./crypto.js";
import { validateVltQHeader } from "./pqc.js";
import { DEFAULT_APP_ORIGIN } from "./validation.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const SHARE_LINKS_COLLECTION = "mr_vault_share_links";
export const SHARE_CHUNKS_COLLECTION = "mr_vault_share_chunks";
export const SHARE_CHUNK_BYTES = 384 * 1024; // 384 KiB raw (~512 KiB Base64), safely under 900 KB ctx.db cap
export const MAX_MAGIC_TOKEN_LENGTH = 4096;
export const SHARE_MIN_TTL_HOURS = 1;
export const SHARE_MAX_TTL_HOURS = 168; // 7 days
export const SHARE_DEFAULT_TTL_HOURS = 24;
export const SHARE_MIN_USES = 1;
export const SHARE_MAX_USES = 10;
export const SHARE_CREATE_RATE_LIMIT = 20; // per 5 min per user
export const SHARE_KEK_ID = "v1";
export const SHARE_TEMPLATE_CUSTOM = "VaultCustomLinkShare";
export const SHARE_TEMPLATE_CLASSIC = "VaultMagicShareLink";
export const KEYPAIR_SHARE_TEMPLATE = "VaultKeyPairEmailShare";

const IV_LEN = 12;
const DEK_LEN = 32;
const EMAIL_RE = /^[^\s@<>()[\]\\,;:"']+@[^\s@<>()[\]\\,;:"']+\.[^\s@<>()[\]\\,;:"']{2,}$/;

export interface MagicShareTokenPayload {
  v: 1;
  sid: string;
  jti: string;
  uid: string;
  rem: string;
  iat: number;
  exp: number;
}

export interface SealedShareChunk {
  chunkIndex: number;
  iv: string;
  ciphertext: string;
}

export interface SealedShareResult {
  wrappedDek: string;
  dekIv: string;
  kekId: string;
  chunkCount: number;
  payloadByteLength: number;
  payloadSha256: string;
  chunks: SealedShareChunk[];
}

export function sanitizeShareTemplatePurpose(raw: unknown): string {
  if (raw === undefined || raw === null || raw === "") {
    return SHARE_TEMPLATE_CUSTOM;
  }
  if (raw === SHARE_TEMPLATE_CUSTOM || raw === SHARE_TEMPLATE_CLASSIC) {
    return raw;
  }
  throw new Error("Unsupported link share email template.");
}

export function validateRecipientEmail(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new Error("Enter a valid recipient email address.");
  }
  const normalized = raw.trim().toLowerCase();
  if (!normalized || normalized.length > 254 || /[\r\n\0]/.test(normalized) || !EMAIL_RE.test(normalized)) {
    throw new Error("Enter a valid recipient email address.");
  }
  return normalized;
}

export function validateShareTtlHours(raw: unknown): number {
  if (raw === undefined || raw === null || raw === "") {
    return SHARE_DEFAULT_TTL_HOURS;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < SHARE_MIN_TTL_HOURS || n > SHARE_MAX_TTL_HOURS) {
    throw new Error(`Expiration must be an integer between ${SHARE_MIN_TTL_HOURS} and ${SHARE_MAX_TTL_HOURS} hours.`);
  }
  return n;
}

export function validateShareMaxUses(raw: unknown): number {
  if (raw === undefined || raw === null || raw === "") {
    return 1;
  }
  const n = Number(raw);
  if (!Number.isInteger(n) || n < SHARE_MIN_USES || n > SHARE_MAX_USES) {
    throw new Error(`Max claims must be an integer between ${SHARE_MIN_USES} and ${SHARE_MAX_USES}.`);
  }
  return n;
}

export function buildMagicShareUrl(appOrigin: string, magicToken: string): string {
  const origin = (appOrigin || DEFAULT_APP_ORIGIN).replace(/\/+$/, "");
  return `${origin}/share#${magicToken}`;
}

export function extractMagicTokenInput(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new Error("Provide a magic share link or token.");
  }
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > MAX_MAGIC_TOKEN_LENGTH) {
    throw new Error("Provide a valid magic share link or token.");
  }
  if (/^https?:\/\//i.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error("Magic share link URL is malformed.");
    }
    const fromHash = parsed.hash.replace(/^#(?:share=)?/i, "").trim();
    const fromQuery = (parsed.searchParams.get("share") || "").trim();
    const candidate = fromHash || fromQuery;
    if (!candidate || candidate.length > MAX_MAGIC_TOKEN_LENGTH) {
      throw new Error("Magic share link does not contain a valid token.");
    }
    return candidate;
  }
  return trimmed;
}

async function deriveMagicHmacKey(grantSecretBytes: Uint8Array): Promise<SubtleCryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", toBytes(grantSecretBytes), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toBytes(encoder.encode("MRVAULT-MAGIC-SHARE-v1")),
      info: toBytes(encoder.encode("magic-link-hmac")),
    },
    ikm,
    { name: "HMAC", hash: "SHA-256", length: 256 },
    false,
    ["sign", "verify"]
  );
}

export async function signMagicShareToken(
  payload: MagicShareTokenPayload,
  grantSecretBytes: Uint8Array
): Promise<string> {
  const payloadPart = toBase64Url(toBytes(encoder.encode(JSON.stringify(payload))));
  const hmacKey = await deriveMagicHmacKey(grantSecretBytes);
  const sig = new Uint8Array(
    await crypto.subtle.sign("HMAC", hmacKey, toBytes(encoder.encode(payloadPart)))
  );
  return `${payloadPart}.${toBase64Url(sig)}`;
}

function parseValidMagicPayload(raw: unknown, now: number): MagicShareTokenPayload | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const p = raw as Record<string, unknown>;
  const validStrings =
    typeof p.sid === "string" &&
    p.sid.length >= 16 &&
    typeof p.jti === "string" &&
    p.jti.length >= 16 &&
    typeof p.uid === "string" &&
    Boolean(p.uid) &&
    typeof p.rem === "string" &&
    p.rem.includes("@");
  const validTimes =
    p.v === 1 &&
    typeof p.iat === "number" &&
    typeof p.exp === "number" &&
    p.exp > now &&
    p.iat <= now + 30_000;
  if (!validStrings || !validTimes) return null;

  return {
    v: 1,
    sid: p.sid as string,
    jti: p.jti as string,
    uid: p.uid as string,
    rem: (p.rem as string).toLowerCase(),
    iat: p.iat as number,
    exp: p.exp as number,
  };
}

export async function verifyMagicShareToken(
  token: string,
  grantSecretBytes: Uint8Array,
  now = Date.now()
): Promise<MagicShareTokenPayload | null> {
  if (typeof token !== "string" || token.length > MAX_MAGIC_TOKEN_LENGTH) return null;
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) return null;

  let sigBytes: Uint8Array;
  try {
    sigBytes = fromBase64Url(parts[1]);
  } catch {
    return null;
  }

  const hmacKey = await deriveMagicHmacKey(grantSecretBytes);
  const expectedSig = new Uint8Array(
    await crypto.subtle.sign("HMAC", hmacKey, toBytes(encoder.encode(parts[0])))
  );
  if (!timingSafeEqualBytes(sigBytes, expectedSig)) return null;

  try {
    const parsed = JSON.parse(decoder.decode(fromBase64Url(parts[0])));
    return parseValidMagicPayload(parsed, now);
  } catch {
    return null;
  }
}

function parseMasterKekBytes(masterKekBase64: string): Bytes {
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

type ShareSealDomain = "SHARE" | "KEYSHARE";

function isZipArchiveBytes(bytes: Uint8Array): boolean {
  return bytes.length >= 30 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
}

async function deriveShareKek(
  masterKek: Bytes,
  shareId: string,
  ownerUserId: string,
  kekId: string,
  domain: ShareSealDomain = "SHARE"
): Promise<SubtleCryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", masterKek, "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: toBytes(encoder.encode(shareId)),
      info: toBytes(encoder.encode(`MRVAULT-${domain}-KEK-${kekId}:${ownerUserId}`)),
    },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

function buildShareDekAad(
  shareId: string,
  ownerUserId: string,
  recipientEmail: string,
  kekId: string,
  domain: ShareSealDomain = "SHARE"
): Bytes {
  return toBytes(encoder.encode(`MRVAULT-${domain}-DEK|${kekId}|${shareId}|${ownerUserId}|${recipientEmail}`));
}

function buildShareChunkAad(
  shareId: string,
  chunkIndex: number,
  recipientEmail: string,
  domain: ShareSealDomain = "SHARE"
): Bytes {
  return toBytes(encoder.encode(`MRVAULT-${domain}-CHUNK|${shareId}|${chunkIndex}|${recipientEmail}`));
}

async function sealChunkedBytes(
  payloadBytes: Uint8Array,
  meta: {
    shareId: string;
    ownerUserId: string;
    recipientEmail: string;
    masterKekBase64: string;
    kekId?: string;
  },
  domain: ShareSealDomain
): Promise<SealedShareResult> {
  if (domain === "KEYSHARE") {
    if (!isZipArchiveBytes(payloadBytes)) {
      throw new Error("Keypair delivery payload must be a valid ZIP archive.");
    }
  } else {
    validateVltQHeader(payloadBytes);
  }
  const kekId = meta.kekId || SHARE_KEK_ID;
  const masterKek = parseMasterKekBytes(meta.masterKekBase64);
  const dekRaw = new Uint8Array(new ArrayBuffer(DEK_LEN));
  crypto.getRandomValues(dekRaw);
  const dekIv = new Uint8Array(new ArrayBuffer(IV_LEN));
  crypto.getRandomValues(dekIv);

  try {
    const shareKek = await deriveShareKek(masterKek, meta.shareId, meta.ownerUserId, kekId, domain);
    const wrappedDekBuf = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: dekIv,
          additionalData: buildShareDekAad(meta.shareId, meta.ownerUserId, meta.recipientEmail, kekId, domain),
        },
        shareKek,
        dekRaw
      )
    );
    const dekKey = await crypto.subtle.importKey("raw", dekRaw, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const payloadSha256 = await sha256Hex(payloadBytes);
    const chunks: SealedShareChunk[] = [];
    for (let offset = 0, chunkIndex = 0; offset < payloadBytes.byteLength; offset += SHARE_CHUNK_BYTES, chunkIndex++) {
      const slice = toBytes(payloadBytes.subarray(offset, Math.min(offset + SHARE_CHUNK_BYTES, payloadBytes.byteLength)));
      const chunkIv = new Uint8Array(new ArrayBuffer(IV_LEN));
      crypto.getRandomValues(chunkIv);
      const sealedChunk = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv: chunkIv,
            additionalData: buildShareChunkAad(meta.shareId, chunkIndex, meta.recipientEmail, domain),
          },
          dekKey,
          slice
        )
      );
      zeroize(slice);
      chunks.push({
        chunkIndex,
        iv: toBase64(chunkIv),
        ciphertext: toBase64(sealedChunk),
      });
    }

    return {
      wrappedDek: toBase64(wrappedDekBuf),
      dekIv: toBase64(dekIv),
      kekId,
      chunkCount: chunks.length,
      payloadByteLength: payloadBytes.byteLength,
      payloadSha256,
      chunks,
    };
  } finally {
    zeroize(masterKek);
    zeroize(dekRaw);
  }
}

async function openChunkedBytes(
  meta: {
    shareId: string;
    ownerUserId: string;
    recipientEmail: string;
    wrappedDek: string;
    dekIv: string;
    kekId: string;
    payloadSha256: string;
    chunkCount: number;
    masterKekBase64: string;
  },
  chunks: SealedShareChunk[],
  domain: ShareSealDomain
): Promise<Bytes> {
  if (chunks.length !== meta.chunkCount || chunks.length === 0) {
    throw new Error("Shared payload chunks are incomplete or missing.");
  }
  const ordered = [...chunks].sort((a, b) => a.chunkIndex - b.chunkIndex);
  for (let i = 0; i < ordered.length; i++) {
    if (ordered[i].chunkIndex !== i) {
      throw new Error("Shared payload chunk sequence is invalid.");
    }
  }

  const masterKek = parseMasterKekBytes(meta.masterKekBase64);
  let dekRaw: Uint8Array | null = null;
  try {
    const shareKek = await deriveShareKek(masterKek, meta.shareId, meta.ownerUserId, meta.kekId || SHARE_KEK_ID, domain);
    const dekBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromBase64(meta.dekIv),
        additionalData: buildShareDekAad(meta.shareId, meta.ownerUserId, meta.recipientEmail, meta.kekId || SHARE_KEK_ID, domain),
      },
      shareKek,
      fromBase64(meta.wrappedDek)
    );
    dekRaw = new Uint8Array(dekBuf);
    const dekKey = await crypto.subtle.importKey("raw", toBytes(dekRaw), { name: "AES-GCM", length: 256 }, false, ["decrypt"]);

    const plainChunks: Uint8Array[] = [];
    let totalLen = 0;
    for (const chunk of ordered) {
      const part = new Uint8Array(
        await crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: fromBase64(chunk.iv),
            additionalData: buildShareChunkAad(meta.shareId, chunk.chunkIndex, meta.recipientEmail, domain),
          },
          dekKey,
          fromBase64(chunk.ciphertext)
        )
      );
      totalLen += part.byteLength;
      plainChunks.push(part);
    }

    const combined = new Uint8Array(new ArrayBuffer(totalLen));
    let offset = 0;
    for (const part of plainChunks) {
      combined.set(part, offset);
      offset += part.byteLength;
      zeroize(part);
    }

    const actualSha = await sha256Hex(combined);
    if (actualSha !== meta.payloadSha256) {
      zeroize(combined);
      throw new Error("Shared payload failed SHA-256 integrity verification.");
    }
    if (domain === "KEYSHARE") {
      if (!isZipArchiveBytes(combined)) {
        zeroize(combined);
        throw new Error("Shared keypair archive is invalid.");
      }
    } else {
      validateVltQHeader(combined);
    }
    return combined;
  } finally {
    zeroize(masterKek);
    zeroize(dekRaw);
  }
}

export async function sealSharePayload(
  payloadBytes: Uint8Array,
  meta: {
    shareId: string;
    ownerUserId: string;
    recipientEmail: string;
    masterKekBase64: string;
    kekId?: string;
  }
): Promise<SealedShareResult> {
  return sealChunkedBytes(payloadBytes, meta, "SHARE");
}

export async function openShareChunks(
  meta: {
    shareId: string;
    ownerUserId: string;
    recipientEmail: string;
    wrappedDek: string;
    dekIv: string;
    kekId: string;
    payloadSha256: string;
    chunkCount: number;
    masterKekBase64: string;
  },
  chunks: SealedShareChunk[]
): Promise<Bytes> {
  return openChunkedBytes(meta, chunks, "SHARE");
}

export async function sealKeypairZipPayload(
  zipBytes: Uint8Array,
  meta: {
    shareId: string;
    ownerUserId: string;
    recipientEmail: string;
    masterKekBase64: string;
    kekId?: string;
  }
): Promise<SealedShareResult> {
  return sealChunkedBytes(zipBytes, meta, "KEYSHARE");
}

export async function openKeypairShareChunks(
  meta: {
    shareId: string;
    ownerUserId: string;
    recipientEmail: string;
    wrappedDek: string;
    dekIv: string;
    kekId: string;
    payloadSha256: string;
    chunkCount: number;
    masterKekBase64: string;
  },
  chunks: SealedShareChunk[]
): Promise<Bytes> {
  return openChunkedBytes(meta, chunks, "KEYSHARE");
}

export function computeShareStatus(rec: {
  revokedAt?: number | null;
  expiresAt: number;
  usesCount: number;
  maxUses: number;
}, now = Date.now()): "active" | "revoked" | "expired" | "exhausted" {
  if (rec.revokedAt) return "revoked";
  if (Number(rec.expiresAt) <= now) return "expired";
  if (Number(rec.usesCount || 0) >= Number(rec.maxUses || 1)) return "exhausted";
  return "active";
}
