// Input validation and sanitization helpers for Mr. Vault backend functions.
import { fromBase64 } from "./crypto.js";
import { validateVltQHeader } from "./pqc.js";

export const MAX_LABEL_LENGTH = 200;
export const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MiB raw (fits inside 10 MiB free-plan body limit after Base64)
export const MAX_TEXT_BYTES = 256 * 1024; // 256 KiB plaintext
export const STORAGE_CONFIG_NAME = "Default";
export const DEFAULT_APP_ORIGIN = "https://dxtabn-exboa.slsblx.com";

export function resolveSafeAppOrigin(originHeader?: string): string {
  if (typeof originHeader !== "string" || !originHeader.trim()) {
    return DEFAULT_APP_ORIGIN;
  }
  try {
    const parsed = new URL(originHeader.trim());
    const host = parsed.hostname.toLowerCase();
    if (
      parsed.protocol === "https:" &&
      (host === "dxtabn-exboa.slsblx.com" || host.endsWith(".slsblx.com") || host === "localhost")
    ) {
      return parsed.origin;
    }
  } catch {
    // Fall back to canonical platform origin.
  }
  return DEFAULT_APP_ORIGIN;
}

const SAFE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

function hasControlChars(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) return true;
  }
  return false;
}

function stripUnsafeFileChars(text: string): string {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const ch = text[i];
    if (code <= 0x1f || code === 0x7f || '<>:"/\\|?*'.includes(ch)) {
      out += "_";
    } else {
      out += ch;
    }
  }
  return out;
}

export function validateLabel(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new Error("Label must be a string.");
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("Enter a label.");
  }
  if (trimmed.length > MAX_LABEL_LENGTH) {
    throw new Error(`Label must be at most ${MAX_LABEL_LENGTH} characters.`);
  }
  if (hasControlChars(trimmed)) {
    throw new Error("Label must not contain control characters.");
  }
  return trimmed;
}

export function validateResourceId(raw: unknown, label = "resource ID"): string {
  if (typeof raw !== "string" || !SAFE_ID_RE.test(raw.trim())) {
    throw new Error(`Invalid ${label}.`);
  }
  return raw.trim();
}

export function validateEncryptionPassword(raw: unknown, requireMinLength: boolean): string {
  if (typeof raw !== "string" || !raw) {
    throw new Error("Enter an encryption password.");
  }
  if (requireMinLength && !raw.trim()) {
    throw new Error("Encryption password cannot consist only of whitespace.");
  }
  if (requireMinLength && raw.length < 12) {
    throw new Error("Use an encryption password of at least 12 characters.");
  }
  if (requireMinLength && new Set(raw).size < 4) {
    throw new Error("Use a stronger encryption password with at least 4 distinct characters.");
  }
  if (raw.length > 512) {
    throw new Error("Encryption password is too long.");
  }
  return raw;
}

export function validateBase64InputSize(raw: unknown, maxDecodedBytes: number, label = "payload"): string {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new Error(`Encrypted ${label} must be a non-empty Base64 string.`);
  }
  const maxEncodedChars = Math.ceil(maxDecodedBytes / 3) * 4 + 64;
  if (raw.length > maxEncodedChars) {
    throw new Error(`Input ${label} exceeds maximum allowed size.`);
  }
  return raw;
}

export function validateOptionalNote(raw: unknown, maxLen = 300): string {
  if (typeof raw !== "string") return "";
  const trimmed = raw.trim();
  if (!trimmed) return "";
  if (hasControlChars(trimmed.replace(/[\r\n\t]/g, " "))) {
    throw new Error("Custom note must not contain control characters.");
  }
  return trimmed.slice(0, maxLen);
}

export function validateVaultBase64Payload(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new Error("Encrypted payload must be a Base64 string.");
  }
  const compact = raw.replace(/\s+/g, "");
  const bytes = fromBase64(compact);
  validateVltQHeader(bytes);
  return compact;
}

export function sanitizeFileName(raw: unknown): string {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new Error("Provide a valid file name.");
  }
  const base = raw
    .replace(/\\/g, "/")
    .split("/")
    .pop() || "";
  const cleaned = stripUnsafeFileChars(base).replace(/\.{2,}/g, ".").trim();
  if (!cleaned || cleaned === "." || cleaned === "..") {
    throw new Error("File name is invalid.");
  }
  return cleaned.slice(0, 180);
}

export function toStoredVaultFileName(originalName: string, uniqueToken: string): string {
  const safeBase = originalName.replace(/\.vault$/i, "").replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80) || "file";
  const shortId = uniqueToken.replace(/[^A-Za-z0-9]/g, "").slice(0, 12);
  return `${safeBase}-${shortId}.vault`;
}

export function sanitizeMimeType(raw: unknown): string {
  if (typeof raw !== "string" || !raw.trim()) {
    return "application/octet-stream";
  }
  const trimmed = raw.trim().toLowerCase();
  return /^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(trimmed) ? trimmed : "application/octet-stream";
}
