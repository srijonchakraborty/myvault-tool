// src/crypto.ts
var encoder = new TextEncoder();
var MAGIC_V2 = encoder.encode("VLT2");
var ITERATIONS = 6e5;
var SALT_LENGTH = 12;
var IV = 12;
var TAG = 16;
var HEADER_V2 = MAGIC_V2.length + IV;
var PLAIN_TEXT_SALT_RE = /^[\x20-\x7E]{12}$/;
var SALT_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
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
async function deriveKey(password2, salt) {
  const material = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password2.normalize("NFC")),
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
async function encrypt(data, password2, salt) {
  const saltBytes = validateSalt(salt);
  const header = new Uint8Array(HEADER_V2);
  header.set(MAGIC_V2);
  crypto.getRandomValues(header.subarray(MAGIC_V2.length));
  const iv = header.slice(MAGIC_V2.length);
  const key = await deriveKey(password2, saltBytes);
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
async function decrypt(payload, password2, salt = "") {
  if (isVlt2(payload)) {
    const saltBytes = validateSalt(salt);
    const header = payload.slice(0, HEADER_V2);
    const iv = header.slice(MAGIC_V2.length);
    const key = await deriveKey(password2, saltBytes);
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
  throw new Error("Only VLT2 payloads inside VLTQ are accepted.");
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

// node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function _checkOutputLength(length, title = "outputLen") {
  anumber(length, title);
  if (length >= 2 ** 29)
    throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
  return length;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
var aobject = (value, label) => {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
};
var aopts = (value, label) => {
  aobject(value, label);
  if (ArrayBuffer.isView(value))
    throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
  if (hasOwn(value, "__proto__"))
    throw new TypeError(`"${label}.__proto__" is not allowed`);
};
function aexists(instance, checkFinished = true) {
  if (checkFinished !== true && checkFinished !== false)
    throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function _i32(arr) {
  return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
var swap32IfBE = isLE ? (u) => u : byteSwap32;
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  const batch = [];
  let hex = "";
  for (const byte of bytes) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
}
function asciiToBase16(ch) {
  return ch >= 48 && ch <= 57 ? ch - 48 : ch >= 65 && ch <= 70 ? ch - (65 - 10) : ch >= 97 && ch <= 102 ? ch - (97 - 10) : void 0;
}
function hexToBytes(hex) {
  if (typeof hex !== "string")
    throw new TypeError("hex string expected, got " + typeof hex);
  if (hasHexBuiltin) {
    try {
      return Uint8Array.fromHex(hex);
    } catch (error) {
      if (error instanceof SyntaxError)
        throw new RangeError(error.message);
      throw error;
    }
  }
  const hl = hex.length;
  const al = hl / 2;
  if (hl % 2)
    throw new RangeError("hex string expected, got unpadded hex of length " + hl);
  const array = new Uint8Array(al);
  for (let ai = 0, hi = 0; ai < al; ai++, hi += 2) {
    const n1 = asciiToBase16(hex.charCodeAt(hi));
    const n2 = asciiToBase16(hex.charCodeAt(hi + 1));
    if (n1 === void 0 || n2 === void 0) {
      const char = hex[hi] + hex[hi + 1];
      throw new RangeError('hex string expected, got non-hex character "' + char + '" at index ' + hi);
    }
    array[ai] = n1 * 16 + n2;
  }
  return array;
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
function checkOpts(defaults, opts, title = "opts", keys = []) {
  aopts(defaults, "defaults");
  if (opts !== void 0)
    aopts(opts, title);
  const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
  if (opts === void 0)
    return merged;
  const proto = Object.getPrototypeOf(opts);
  if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
    return merged;
  for (const k of keys.concat(Object.keys(defaults))) {
    if (hasOwn(opts, k)) {
      if (!Object.prototype.propertyIsEnumerable.call(opts, k))
        merged[k] = opts[k];
    } else if (k in opts) {
      for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
        if (!hasOwn(p, k))
          continue;
        if (p === Object.prototype)
          break;
        throw new TypeError(`"${k}" option must be an own property`);
      }
    }
  }
  return merged;
}
function _hashOnce(hash, message) {
  try {
    _checkOutputLength(hash.outputLen);
    return hash.update(message).digest();
  } catch (error) {
    hash.destroy();
    throw error;
  }
}
function _digestOutput(hash) {
  let out;
  try {
    out = new Uint8Array(_checkOutputLength(hash.outputLen));
    hash.digestInto(out);
    return out;
  } catch (error) {
    if (out)
      clean(out);
    hash.destroy();
    throw error;
  }
}
function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
  const U8_PROTOTYPE = Uint8Array.prototype;
  const GET_PROTOTYPE = Object.getPrototypeOf;
  const IS_VIEW = ArrayBuffer.isView;
  const HAS_OWN = Object.prototype.hasOwnProperty;
  const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
  const oneShot = (msg, opts) => (
    // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
    // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
    // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
    onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
  );
  return Object.freeze(Object.assign(oneShot, stateful));
}
function _initHasher(hashC, hashCons, info) {
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  if (info)
    Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function _createHasher(hashCons, info) {
  const hashC = (msg, opts) => {
    const h = hashCons(opts);
    try {
      return h.update(msg).digest();
    } catch (error) {
      h.destroy();
      throw error;
    }
  };
  return _initHasher(hashC, hashCons, info);
}
function _createXOFHasher(hashCons, info) {
  const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
  return _initHasher(hashC, hashCons, info);
}
function randomBytes(bytesLength = 32) {
  anumber(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// node_modules/@noble/curves/utils.js
function aarray(item, title, inner = () => {
}) {
  if (!Array.isArray(item))
    throw new TypeError(`"${title}" expected array, got type=${typeof item}`);
  for (let i = 0; i < item.length; i++)
    inner(item[i], `${title}[${i}]`);
  return item;
}
var abytes2 = (value, length, title) => abytes(value, length, title);
var anumber2 = anumber;
function aobject2(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value) || ArrayBuffer.isView(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function _getOwnOption(options, key) {
  const o = options;
  if (hasOwn2(o, key))
    return options[key];
  if (!(key in o))
    return void 0;
  for (let p = Object.getPrototypeOf(o); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn2(p, key))
      continue;
    if (p === Object.prototype)
      return void 0;
    throw new TypeError(`param "${String(key)}" is invalid: expected own property`);
  }
  return void 0;
}
function afunction(value, title) {
  if (typeof value !== "function")
    throw new TypeError(`"${title}" is invalid: expected function, got ${typeof value}`);
  return value;
}
var bytesToHex2 = bytesToHex;
var concatBytes2 = (...arrays) => concatBytes(...arrays);
var hexToBytes2 = (hex) => hexToBytes(hex);
var isBytes2 = isBytes;
var randomBytes2 = (bytesLength) => randomBytes(bytesLength);
var _0n = /* @__PURE__ */ BigInt(0);
var _1n = /* @__PURE__ */ BigInt(1);
var atitle2 = (title) => title ? `"${title}" ` : "";
function abool2(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle2(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abignumber(n) {
  if (typeof n === "bigint") {
    if (!isPosBig(n))
      throw new RangeError("positive bigint expected, got " + n);
  } else
    anumber2(n);
  return n;
}
function asafenumber(value, title = "") {
  if (typeof value !== "number") {
    const prefix = title && `"${title}" `;
    throw new TypeError(prefix + "expected number, got type=" + typeof value);
  }
  if (!Number.isSafeInteger(value)) {
    const prefix = title && `"${title}" `;
    throw new RangeError(prefix + "expected safe integer, got " + value);
  }
}
function hexToNumber(hex) {
  if (typeof hex !== "string")
    throw new TypeError("hex string expected, got " + typeof hex);
  return hex === "" ? _0n : BigInt("0x" + hex);
}
function bytesToNumberBE(bytes) {
  return hexToNumber(bytesToHex(bytes));
}
function bytesToNumberLE(bytes) {
  return hexToNumber(bytesToHex(copyBytes(abytes(bytes)).reverse()));
}
function numberToBytesBE(n, len) {
  anumber(len);
  if (len === 0)
    throw new Error("zero output length is invalid");
  n = abignumber(n);
  const expectedLen = len * 2;
  const hex = n.toString(16);
  if (hex.length > expectedLen)
    throw new RangeError("number is too large");
  return hexToBytes(hex.padStart(expectedLen, "0"));
}
function numberToBytesLE(n, len) {
  return numberToBytesBE(n, len).reverse();
}
function copyBytes(bytes) {
  return Uint8Array.from(abytes2(bytes));
}
function asciiToBytes(ascii) {
  if (typeof ascii !== "string")
    throw new TypeError("ascii string expected, got " + typeof ascii);
  return Uint8Array.from(ascii, (c, i) => {
    const charCode = c.charCodeAt(0);
    if (c.length !== 1 || charCode > 127) {
      throw new RangeError(`string contains non-ASCII character "${ascii[i]}" with code ${charCode} at position ${i}`);
    }
    return charCode;
  });
}
function isPosBig(n) {
  return typeof n === "bigint" && _0n <= n;
}
function inRange(n, min, max) {
  return isPosBig(n) && isPosBig(min) && isPosBig(max) && min <= n && n < max;
}
function aInRange(title, n, min, max) {
  if (!inRange(n, min, max))
    throw new RangeError("expected valid " + title + ": " + min + " <= n < " + max + ", got " + n);
}
function bitLen(n) {
  if (n < _0n)
    throw new Error("expected non-negative bigint, got " + n);
  return n === _0n ? 0 : n.toString(2).length;
}
var bitMask = (n) => {
  anumber2(n, "n");
  return (_1n << BigInt(n)) - _1n;
};
function validateObject(object, fields = {}, optFields = {}, title = "object") {
  aobject2(object, title);
  aobject2(fields, "fields");
  aobject2(optFields, "optFields");
  function checkField(fieldName, expectedType, isOpt) {
    const label = title === "object" ? `param "${String(fieldName)}"` : `"${title}.${String(fieldName)}"`;
    let val;
    if (!isOpt && expectedType === "function") {
      val = object[fieldName];
    } else {
      try {
        val = _getOwnOption(object, fieldName);
      } catch {
        throw new TypeError(`${label} is invalid: expected own property`);
      }
    }
    if (isOpt && val === void 0)
      return;
    const current = typeof val;
    if (current !== expectedType || val === null)
      throw new TypeError(`${label} is invalid: expected ${expectedType}, got ${current}`);
  }
  const iter = (f, isOpt) => Object.entries(f).forEach(([k, v]) => checkField(k, v, isOpt));
  iter(fields, false);
  iter(optFields, true);
}

// node_modules/@noble/curves/abstract/modular.js
var _0n2 = /* @__PURE__ */ BigInt(0);
var _1n2 = /* @__PURE__ */ BigInt(1);
var _2n = /* @__PURE__ */ BigInt(2);
var _3n = /* @__PURE__ */ BigInt(3);
var _4n = /* @__PURE__ */ BigInt(4);
var _5n = /* @__PURE__ */ BigInt(5);
var _7n = /* @__PURE__ */ BigInt(7);
var _8n = /* @__PURE__ */ BigInt(8);
var _9n = /* @__PURE__ */ BigInt(9);
var _15n = /* @__PURE__ */ BigInt(15);
var _16n = /* @__PURE__ */ BigInt(16);
var POW_WINDOWED_MIN = /* @__PURE__ */ BigInt("0x10000000000000000");
function mod(a, b) {
  if (b <= _0n2)
    throw new Error("mod: expected positive modulus, got " + b);
  const result = a % b;
  return result >= _0n2 ? result : b + result;
}
function pow(num, power, modulo) {
  if (modulo <= _1n2)
    throw new Error("pow: expected modulus > 1, got " + modulo);
  if (typeof power !== "bigint")
    throw new TypeError("invalid exponent: expected bigint, got " + typeof power);
  if (power < _0n2)
    throw new Error("invalid exponent, negatives unsupported");
  if (power === _0n2)
    return _1n2;
  if (power === _1n2)
    return num;
  let d = num % modulo;
  if (d < _0n2)
    d += modulo;
  if (power < POW_WINDOWED_MIN) {
    let p2 = _1n2;
    while (power > _0n2) {
      if (power & _1n2)
        p2 = p2 * d % modulo;
      d = d * d % modulo;
      power >>= _1n2;
    }
    return p2;
  }
  const digits = [];
  while (power > _0n2) {
    digits.push(Number(power & _15n));
    power >>= _4n;
  }
  const table = new Array(16);
  table[0] = _1n2;
  table[1] = d;
  for (let i = 2; i < 16; i++)
    table[i] = table[i - 1] * d % modulo;
  let p = table[digits[digits.length - 1]];
  for (let w = digits.length - 2; w >= 0; w--) {
    p = p * p % modulo;
    p = p * p % modulo;
    p = p * p % modulo;
    p = p * p % modulo;
    const digit = digits[w];
    if (digit !== 0)
      p = p * table[digit] % modulo;
  }
  return p;
}
function pow2(x, power, modulo) {
  if (modulo <= _1n2)
    throw new Error("pow2: expected modulus > 1, got " + modulo);
  if (power < _0n2)
    throw new Error("pow2: expected non-negative exponent, got " + power);
  let res = x;
  while (power-- > _0n2) {
    res *= res;
    res %= modulo;
  }
  return res;
}
function invert(number, modulo) {
  if (number === _0n2)
    throw new Error("invert: expected non-zero number");
  if (modulo <= _1n2)
    throw new Error("invert: expected modulus > 1, got " + modulo);
  let a = mod(number, modulo);
  let b = modulo;
  let x = _0n2, u = _1n2;
  while (a !== _0n2) {
    const q = b / a;
    const r = b - a * q;
    const m = x - u * q;
    b = a, a = r, x = u, u = m;
  }
  const gcd = b;
  if (gcd !== _1n2)
    throw new Error("invert: does not exist");
  return mod(x, modulo);
}
function assertIsSquare(Fp, root, n) {
  const F2 = Fp;
  if (!F2.eql(F2.sqr(root), n))
    throw new Error("Cannot find square root");
}
function aoddModulus(order, fnName) {
  if ((order & _1n2) === _0n2)
    throw new Error(fnName + ": expected odd modulus, got " + order);
}
function sqrt3mod4(Fp, n) {
  const F2 = Fp;
  const p1div4 = (F2.ORDER + _1n2) / _4n;
  const root = F2.pow(n, p1div4);
  assertIsSquare(F2, root, n);
  return root;
}
function sqrt5mod8(Fp, n) {
  const F2 = Fp;
  const p5div8 = (F2.ORDER - _5n) / _8n;
  const n2 = F2.mul(n, _2n);
  const v = F2.pow(n2, p5div8);
  const nv = F2.mul(n, v);
  const i = F2.mul(F2.mul(nv, _2n), v);
  const root = F2.mul(nv, F2.sub(i, F2.ONE));
  assertIsSquare(F2, root, n);
  return root;
}
function sqrt9mod16(P) {
  const Fp_ = Field(P);
  const tn = tonelliShanks(P);
  const c1 = tn(Fp_, Fp_.neg(Fp_.ONE));
  const c2 = tn(Fp_, c1);
  const c3 = tn(Fp_, Fp_.neg(c1));
  const c4 = (P + _7n) / _16n;
  return ((Fp, n) => {
    const F2 = Fp;
    let tv1 = F2.pow(n, c4);
    let tv2 = F2.mul(tv1, c1);
    const tv3 = F2.mul(tv1, c2);
    const tv4 = F2.mul(tv1, c3);
    const e1 = F2.eql(F2.sqr(tv2), n);
    const e2 = F2.eql(F2.sqr(tv3), n);
    tv1 = F2.cmov(tv1, tv2, e1);
    tv2 = F2.cmov(tv4, tv3, e2);
    const e3 = F2.eql(F2.sqr(tv2), n);
    const root = F2.cmov(tv1, tv2, e3);
    assertIsSquare(F2, root, n);
    return root;
  });
}
function tonelliShanks(P) {
  if (P < _3n)
    throw new Error("sqrt is not defined for small field");
  aoddModulus(P, "tonelliShanks");
  let Q2 = P - _1n2;
  let S = 0;
  while (Q2 % _2n === _0n2) {
    Q2 /= _2n;
    S++;
  }
  let Z = _2n;
  const _Fp = Field(P);
  while (FpLegendre(_Fp, Z) === 1) {
    if (Z++ > 1e3)
      throw new Error("Cannot find square root: probably non-prime P");
  }
  if (S === 1)
    return sqrt3mod4;
  let cc = _Fp.pow(Z, Q2);
  const Q1div2 = (Q2 + _1n2) / _2n;
  return function tonelliSlow(Fp, n) {
    const F2 = Fp;
    if (F2.is0(n))
      return n;
    if (FpLegendre(F2, n) !== 1)
      throw new Error("Cannot find square root");
    let M = S;
    let c = F2.mul(F2.ONE, cc);
    let t = F2.pow(n, Q2);
    let R = F2.pow(n, Q1div2);
    while (!F2.eql(t, F2.ONE)) {
      if (F2.is0(t))
        throw new Error("Cannot find square root: probably non-prime P");
      let i = 1;
      let t_tmp = F2.sqr(t);
      while (!F2.eql(t_tmp, F2.ONE)) {
        i++;
        t_tmp = F2.sqr(t_tmp);
        if (i === M)
          throw new Error("Cannot find square root");
      }
      const exponent = _1n2 << BigInt(M - i - 1);
      const b = F2.pow(c, exponent);
      M = i;
      c = F2.sqr(b);
      t = F2.mul(t, c);
      R = F2.mul(R, b);
    }
    return R;
  };
}
function FpSqrt(P) {
  aoddModulus(P, "Fp.sqrt");
  if (P % _4n === _3n)
    return sqrt3mod4;
  if (P % _8n === _5n)
    return sqrt5mod8;
  if (P % _16n === _9n)
    return sqrt9mod16(P);
  return tonelliShanks(P);
}
var isNegativeLE = (num, modulo) => (mod(num, modulo) & _1n2) === _1n2;
var FIELD_FIELDS = [
  "create",
  "isValid",
  "is0",
  "neg",
  "inv",
  "sqrt",
  "sqr",
  "eql",
  "add",
  "sub",
  "mul",
  "pow",
  "div",
  "addN",
  "subN",
  "mulN",
  "sqrN"
];
function validateField(field) {
  aobject2(field, "field");
  if (typeof field.ORDER !== "bigint")
    throw new TypeError('param "ORDER" is invalid: expected bigint, got ' + typeof field.ORDER);
  asafenumber(field.BYTES, "BYTES");
  asafenumber(field.BITS, "BITS");
  for (const name of FIELD_FIELDS)
    afunction(field[name], "field." + name);
  if (field.BYTES < 1 || field.BITS < 1)
    throw new Error("invalid field: expected BYTES/BITS > 0");
  if (field.ORDER <= _1n2)
    throw new Error("invalid field: expected ORDER > 1, got " + field.ORDER);
  return field;
}
function FpInvertBatch(Fp, nums, passZero = false) {
  validateField(Fp);
  aarray(nums, "nums");
  abool2(passZero, "passZero");
  const F2 = Fp;
  const inverted = new Array(nums.length).fill(passZero ? F2.ZERO : void 0);
  const multipliedAcc = nums.reduce((acc, num, i) => {
    if (F2.is0(num))
      return acc;
    inverted[i] = acc;
    return F2.mul(acc, num);
  }, F2.ONE);
  const invertedAcc = F2.inv(multipliedAcc);
  nums.reduceRight((acc, num, i) => {
    if (F2.is0(num))
      return acc;
    inverted[i] = F2.mul(acc, inverted[i]);
    return F2.mul(acc, num);
  }, invertedAcc);
  return inverted;
}
function FpLegendre(Fp, n) {
  validateField(Fp);
  const F2 = Fp;
  aoddModulus(F2.ORDER, "FpLegendre");
  const p1mod2 = (F2.ORDER - _1n2) / _2n;
  const powered = F2.pow(n, p1mod2);
  const yes = F2.eql(powered, F2.ONE);
  const zero = F2.eql(powered, F2.ZERO);
  const no = F2.eql(powered, F2.neg(F2.ONE));
  if (!yes && !zero && !no)
    throw new Error("invalid Legendre symbol result");
  return yes ? 1 : zero ? 0 : -1;
}
function nLength(n, nBitLength) {
  if (nBitLength !== void 0)
    anumber2(nBitLength);
  if (n <= _0n2)
    throw new Error("invalid n length: expected positive n, got " + n);
  if (nBitLength !== void 0 && nBitLength < 1)
    throw new Error("invalid n length: expected positive bit length, got " + nBitLength);
  const bits = bitLen(n);
  if (nBitLength !== void 0 && nBitLength < bits)
    throw new Error(`invalid n length: expected nBitLength (${nBitLength}) >= bitLen(n) (${bits})`);
  const _nBitLength = nBitLength !== void 0 ? nBitLength : bits;
  const nByteLength = Math.ceil(_nBitLength / 8);
  return { nBitLength: _nBitLength, nByteLength };
}
var FIELD_SQRT = /* @__PURE__ */ new WeakMap();
var _Field = class {
  ORDER;
  BITS;
  BYTES;
  isLE;
  ZERO = _0n2;
  ONE = _1n2;
  _lengths;
  _mod;
  constructor(ORDER, opts = {}) {
    if (ORDER <= _1n2)
      throw new Error("invalid field: expected ORDER > 1, got " + ORDER);
    let _nbitLength = void 0;
    this.isLE = false;
    validateObject(opts, {}, {
      BITS: "number",
      sqrt: "function",
      isLE: "boolean",
      allowedLengths: "object",
      modFromBytes: "boolean"
    });
    const BITS = _getOwnOption(opts, "BITS");
    const sqrt = _getOwnOption(opts, "sqrt");
    const isLE2 = _getOwnOption(opts, "isLE");
    const allowedLengths = _getOwnOption(opts, "allowedLengths");
    const modFromBytes = _getOwnOption(opts, "modFromBytes");
    if (typeof BITS === "number")
      _nbitLength = BITS;
    if (typeof sqrt === "function")
      Object.defineProperty(this, "sqrt", { value: sqrt, enumerable: true });
    if (typeof isLE2 === "boolean")
      this.isLE = isLE2;
    if (allowedLengths)
      this._lengths = Object.freeze(allowedLengths.slice());
    if (typeof modFromBytes === "boolean")
      this._mod = modFromBytes;
    const { nBitLength, nByteLength } = nLength(ORDER, _nbitLength);
    if (nByteLength > 2048)
      throw new Error("invalid field: expected ORDER of <= 2048 bytes");
    this.ORDER = ORDER;
    this.BITS = nBitLength;
    this.BYTES = nByteLength;
    Object.freeze(this);
  }
  create(num) {
    return mod(num, this.ORDER);
  }
  isValid(num) {
    if (typeof num !== "bigint")
      throw new TypeError("invalid field element: expected bigint, got " + typeof num);
    return _0n2 <= num && num < this.ORDER;
  }
  is0(num) {
    return num === _0n2;
  }
  // is valid and invertible
  isValidNot0(num) {
    return !this.is0(num) && this.isValid(num);
  }
  isOdd(num) {
    return (num & _1n2) === _1n2;
  }
  neg(num) {
    return mod(-num, this.ORDER);
  }
  eql(lhs, rhs) {
    return lhs === rhs;
  }
  sqr(num) {
    return mod(num * num, this.ORDER);
  }
  add(lhs, rhs) {
    return mod(lhs + rhs, this.ORDER);
  }
  sub(lhs, rhs) {
    return mod(lhs - rhs, this.ORDER);
  }
  mul(lhs, rhs) {
    return mod(lhs * rhs, this.ORDER);
  }
  pow(num, power) {
    return pow(num, power, this.ORDER);
  }
  div(lhs, rhs) {
    return mod(lhs * invert(rhs, this.ORDER), this.ORDER);
  }
  // Same as above, but doesn't normalize
  sqrN(num) {
    return num * num;
  }
  addN(lhs, rhs) {
    return lhs + rhs;
  }
  subN(lhs, rhs) {
    return lhs - rhs;
  }
  mulN(lhs, rhs) {
    return lhs * rhs;
  }
  inv(num) {
    return invert(num, this.ORDER);
  }
  sqrt(num) {
    let sqrt = FIELD_SQRT.get(this);
    if (!sqrt)
      FIELD_SQRT.set(this, sqrt = FpSqrt(this.ORDER));
    return sqrt(this, num);
  }
  toBytes(num) {
    return this.isLE ? numberToBytesLE(num, this.BYTES) : numberToBytesBE(num, this.BYTES);
  }
  fromBytes(bytes, skipValidation = false) {
    abytes2(bytes);
    abool2(skipValidation, "skipValidation");
    const { _lengths: allowedLengths, BYTES, isLE: isLE2, ORDER, _mod: modFromBytes } = this;
    if (allowedLengths) {
      if (bytes.length < 1 || !allowedLengths.includes(bytes.length) || bytes.length > BYTES) {
        throw new Error("Field.fromBytes: expected " + allowedLengths + " bytes, got " + bytes.length);
      }
      const padded = new Uint8Array(BYTES);
      padded.set(bytes, isLE2 ? 0 : padded.length - bytes.length);
      bytes = padded;
    }
    if (bytes.length !== BYTES)
      throw new Error("Field.fromBytes: expected " + BYTES + " bytes, got " + bytes.length);
    let scalar = isLE2 ? bytesToNumberLE(bytes) : bytesToNumberBE(bytes);
    if (modFromBytes)
      scalar = mod(scalar, ORDER);
    if (!skipValidation) {
      if (!this.isValid(scalar))
        throw new Error("invalid field element: outside of range 0..ORDER");
    }
    return scalar;
  }
  // TODO: we don't need it here, move out to separate fn
  invertBatch(lst) {
    return FpInvertBatch(this, lst, true);
  }
  // We can't move this out because Fp6, Fp12 implement it
  // and it's unclear what to return in there.
  cmov(a, b, condition) {
    abool2(condition, "condition");
    return condition ? b : a;
  }
};
function Field(ORDER, opts = {}) {
  Object.freeze(_Field.prototype);
  return new _Field(ORDER, opts);
}

// node_modules/@noble/curves/abstract/curve.js
var _0n3 = /* @__PURE__ */ BigInt(0);
var _1n3 = /* @__PURE__ */ BigInt(1);
var _4n2 = /* @__PURE__ */ BigInt(4);
var BLIND_BYTES = 16;
var BLIND_BITS = 128;
var FW_WINDOW = 5;
var TABLE_BYTES_MAX = /* @__PURE__ */ (() => 2 ** 31)();
function validatePointCons(Point) {
  const pc = Point;
  if (typeof pc !== "function")
    throw new TypeError('"Point" expected constructor, got type=' + typeof Point);
  afunction(pc.fromAffine, "Point.fromAffine");
  afunction(pc.fromBytes, "Point.fromBytes");
  afunction(pc.fromHex, "Point.fromHex");
  aobject2(pc.BASE, "Point.BASE");
  aobject2(pc.ZERO, "Point.ZERO");
  validateField(pc.Fp);
  validateField(pc.Fn);
}
function normalizeZ(c, points) {
  validatePointCons(c);
  validateMSMPoints(points, c);
  const invertedZs = FpInvertBatch(c.Fp, points.map((p) => p.Z));
  return points.map((p, i) => c.fromAffine(p.toAffine(invertedZs[i])));
}
function validateW(W, bits, min = 1) {
  anumber2(W, "windowSize");
  if (W < min || W > bits)
    throw new RangeError("invalid window size, expected [" + min + ".." + bits + "], got W=" + W);
}
function validateTableBytes(numPoints, fpBytes) {
  const bytes = numPoints * (4 * fpBytes + 128);
  if (bytes > TABLE_BYTES_MAX)
    throw new RangeError("invalid window size: table would need ~" + Math.ceil(bytes / 2 ** 20) + " MiB, max " + TABLE_BYTES_MAX / 2 ** 20 + " MiB");
}
function probeRandomBytes(randomBytes4, length) {
  if (randomBytes4 === void 0)
    return void 0;
  afunction(randomBytes4, "randomBytes");
  try {
    const probe = randomBytes4(length);
    if (!isBytes2(probe) || probe.length !== length)
      return void 0;
  } catch {
    return void 0;
  }
  return randomBytes4;
}
function validateMSMPoints(points, c) {
  aarray(points, "points");
  points.forEach((p, i) => {
    if (!(p instanceof c))
      throw new Error("invalid point at index " + i);
  });
}
function validateMSMScalars(scalars, field, maxScalar) {
  if (!Array.isArray(scalars))
    throw new Error("array of scalars expected");
  scalars.forEach((s, i) => {
    const ok = maxScalar === void 0 ? field.isValid(s) : isPosBig(s) && s < maxScalar;
    if (!ok)
      throw new Error("invalid scalar at index " + i);
  });
}
var pointWindowSizes = /* @__PURE__ */ new WeakMap();
function getWindowSize(P) {
  return pointWindowSizes.get(P) || 1;
}
function oddMultiples(p, size) {
  const dbl = p.double();
  const t = [p];
  for (let j = 1; j < size; j++)
    t.push(t[j - 1].add(dbl));
  return t;
}
function wnafDigits(n, W) {
  const size = 2 ** W;
  const half = size / 2;
  const mask = BigInt(size - 1);
  const d = [];
  while (n > _0n3) {
    let w = 0;
    if (n & _1n3) {
      w = Number(n & mask);
      if (w >= half)
        w -= size;
      n -= BigInt(w);
    }
    d.push(w);
    n >>= _1n3;
  }
  return d;
}
function signedWindowDigits(n, W, windows) {
  const size = 2 ** W;
  const half = size / 2;
  const mask = BigInt(size - 1);
  const shiftBy = BigInt(W);
  const d = [];
  for (let w = 0; w < windows; w++) {
    let v = Number(n & mask);
    n >>= shiftBy;
    if (v > half) {
      v -= size;
      n += _1n3;
    }
    d.push(v);
  }
  if (n !== _0n3)
    throw new Error("invalid wnaf");
  return d;
}
function wnafWalk(zero, tables, digits) {
  let max = 0;
  for (const d of digits)
    max = Math.max(max, d.length);
  let acc = zero;
  for (let bit = max - 1; bit >= 0; bit--) {
    if (bit !== max - 1)
      acc = acc.double();
    for (let i = 0; i < digits.length; i++) {
      const w = digits[i][bit];
      if (w) {
        const item = tables[i][Math.abs(w) - 1 >> 1];
        acc = acc.add(w < 0 ? item.negate() : item);
      }
    }
  }
  return acc;
}
var ScalarMultiplier = class {
  Point;
  BASE;
  ZERO;
  randomBytes;
  wnafPrecomputes = /* @__PURE__ */ new WeakMap();
  baseCanBeBlinded;
  bits;
  // Parametrized with a given Point class (not individual point)
  constructor(Point, randomBytes4) {
    validatePointCons(Point);
    this.randomBytes = probeRandomBytes(randomBytes4, BLIND_BYTES);
    this.Point = Point;
    this.BASE = Point.BASE;
    this.ZERO = Point.ZERO;
    this.bits = Point.Fn.BITS;
  }
  /**
   * Creates a signed fixed-window wNAF precomputation table: for every window w, the
   * multiples `[1..2^(W−1)]⋅2^(w⋅W)⋅P`, flattened. All doublings are baked into the table,
   * so cached multiplication is additions-only. `windows = ceil(bits/W) + 1`: the extra
   * window absorbs the final carry of signed-digit recoding.
   * For a 256-bit curve and W=6, the table is 44⋅32 = 1408 points.
   * @param point - Point instance
   * @param W - window size
   * @param bits - scalar bitlength the table must cover
   */
  buildWnafTable(point, W, bits) {
    const windows = Math.ceil(bits / W) + 1;
    const half = 2 ** (W - 1);
    const comp = [];
    let base = point;
    for (let w = 0; w < windows; w++) {
      let acc = base;
      for (let i = 0; i < half; i++) {
        comp.push(acc);
        acc = acc.add(base);
      }
      base = comp[comp.length - 1].double();
    }
    return { W, bits, windows, comp };
  }
  /**
   * Implements ec multiplication using precomputed signed fixed-window wNAF tables.
   * Constant-time: fixed window count with one table addition per window — zero digits feed
   * the fake accumulator — and no doublings; the lookup scans the whole window slice.
   * Scalar bounds are validated by the public entry points ({@link ScalarMultiplier.mulCT},
   * {@link ScalarMultiplier.mulCTBlinded}, {@link ScalarMultiplier.mulUnsafe});
   * signedWindowDigits throws if `n` exceeds the table.
   * @returns real and fake (for const-time) points
   */
  wnafCachedCT(precomputes, n) {
    const { W, windows, comp } = precomputes;
    const half = 2 ** (W - 1);
    const digits = signedWindowDigits(n, W, windows);
    let p = this.ZERO;
    let f = this.BASE;
    for (let w = 0; w < windows; w++) {
      const digit = digits[w];
      const start = w * half;
      const idx = Math.abs(digit) - 1;
      let sel = comp[start];
      for (let i = 1; i < half; i++)
        sel = i === idx ? comp[start + i] : sel;
      const neg = sel.negate();
      if (digit === 0)
        f = f.add(comp[start]);
      else
        p = p.add(digit < 0 ? neg : sel);
    }
    return { p, f };
  }
  // Cache key is point identity plus (W, bits); at most two entries exist per point (public-width
  // `Fn.BITS` and blinded `Fn.BITS + BLIND_BITS`). Callers must not reuse the same point with
  // incompatible `transform(...)` layouts and expect a separate cache entry.
  getWnafPrecomputes(W, point, bits, transform) {
    let entries = this.wnafPrecomputes.get(point);
    let comp = entries?.find((entry) => entry.W === W && entry.bits === bits);
    if (!comp) {
      comp = this.buildWnafTable(point, W, bits);
      if (typeof transform === "function")
        comp = { ...comp, comp: transform(comp.comp) };
      if (!entries) {
        entries = [];
        this.wnafPrecomputes.set(point, entries);
      }
      entries.push(comp);
    }
    return comp;
  }
  assertPoint(point) {
    if (!(point instanceof this.Point))
      throw new TypeError('"point" expected Point instance, got type=' + typeof point);
  }
  // Shared prologue of the constant-time entry points. Rejects scalar 0: in key/signature-style
  // callers a zero scalar means broken upstream plumbing, and concrete Points already reject it.
  // Uses inRange instead of Fn.isValidNot0: validateField() only certifies the arithmetic subset.
  validateMulInput(point, scalar) {
    this.assertPoint(point);
    if (!inRange(scalar, _1n3, this.Point.Fn.ORDER))
      throw new Error("invalid scalar");
  }
  // Constant-time dispatch shared by mulCT / mulCTBlinded. Un-precomputed points (W===1, e.g.
  // ECDH peer keys) skip building a throwaway cached table in favor of a small fixed-window
  // multiply. `n` must be < 2^bits.
  runCT(point, n, bits, transform) {
    const W = getWindowSize(point);
    if (W === 1)
      return this.fixedWindowCT(point, n, bits);
    return this.wnafCachedCT(this.getWnafPrecomputes(W, point, bits, transform), n);
  }
  mulCT(point, scalar, transform) {
    this.validateMulInput(point, scalar);
    return this.runCT(point, scalar, this.bits, transform);
  }
  mulCTBlinded(point, scalar, transform) {
    this.validateMulInput(point, scalar);
    if (this.randomBytes === void 0)
      throw new Error("randomBytes is required for scalar blinding");
    const bits = this.Point.Fn.BITS + BLIND_BITS;
    const blind = this.randomBytes(BLIND_BYTES);
    if (!isBytes2(blind) || blind.length !== BLIND_BYTES)
      throw new Error("randomBytes returned invalid byte array");
    blind[0] = blind[0] & 63 | 128;
    const n = scalar + bytesToNumberBE(blind) * this.Point.Fn.ORDER;
    return this.runCT(point, n, bits, transform);
  }
  /**
   * Constant-time multiplication `n*point` for an un-precomputed point, via a small fixed window.
   * A cached wNAF table only pays off when reused; a flat 2^FW_WINDOW table (`size-1` adds) is
   * far cheaper to build for a single use. The point-operation sequence is independent of `n`:
   * build the table, then per window exactly FW_WINDOW doublings, a data-oblivious scan over
   * every table entry, and one addition (adds the identity when the window digit is 0 — never
   * skipped).
   *
   * `n` must be `< 2^bits`. Assumes complete addition (adding the identity costs the same as any
   * add), which holds for the Weierstrass/Edwards point types used here. The table is left in
   * projective form (no normalizeZ): normalizing this small a table costs more than the
   * mixed-add savings it would buy for a single multiply.
   * @returns real point `p`; `f` duplicates it only to match {@link wnafCachedCT}'s return shape
   * (this path needs no fake accumulator — its op-count is already scalar-independent).
   */
  fixedWindowCT(point, n, bits) {
    const W = FW_WINDOW;
    const size = 1 << W;
    const mask = bitMask(W);
    const table = new Array(size);
    table[0] = this.ZERO;
    for (let i = 1; i < size; i++)
      table[i] = table[i - 1].add(point);
    const windows = Math.ceil(bits / W);
    let acc = this.ZERO;
    for (let window2 = windows - 1; window2 >= 0; window2--) {
      if (window2 !== windows - 1)
        for (let d = 0; d < W; d++)
          acc = acc.double();
      const digit = Number(n >> BigInt(window2 * W) & mask);
      let sel = table[0];
      for (let i = 1; i < size; i++)
        sel = i === digit ? table[i] : sel;
      acc = acc.add(sel);
    }
    return { p: acc, f: acc };
  }
  shouldBlind(point, cofactor) {
    if (this.randomBytes === void 0)
      return false;
    if (cofactor === _1n3)
      return true;
    if (point !== this.BASE)
      return false;
    if (this.baseCanBeBlinded === void 0)
      this.baseCanBeBlinded = this.mulUnsafe(this.BASE, this.Point.Fn.ORDER).is0();
    return this.baseCanBeBlinded;
  }
  mulSecret(point, scalar, cofactor, transform) {
    return this.shouldBlind(point, cofactor) ? this.mulCTBlinded(point, scalar, transform) : this.mulCT(point, scalar, transform);
  }
  mulUnsafe(point, scalar, transform) {
    this.assertPoint(point);
    if (!isPosBig(scalar))
      throw new Error("invalid scalar");
    const W = getWindowSize(point);
    if (W === 1 || scalar >= this.Point.Fn.ORDER)
      return mulAddUnsafe(this.Point, [point], [scalar], true);
    const precomputes = this.getWnafPrecomputes(W, point, this.bits, transform);
    return this.wnafCachedCT(precomputes, scalar).p;
  }
  // Remembers the window size used for precomputed wNAF multiplication of the given point
  // and drops any previously built tables. Usually only the base point is precomputed.
  // W=1 resets the point to the un-precomputed (table-less) paths.
  // W is additionally capped so tables stay under ~2 GiB ({@link TABLE_BYTES_MAX}).
  setWindowSize(point, W) {
    this.assertPoint(point);
    validateW(W, this.bits);
    const windows = Math.ceil((this.bits + BLIND_BITS) / W) + 1;
    validateTableBytes(windows * 2 ** (W - 1), this.Point.Fp.BYTES);
    pointWindowSizes.set(point, W);
    this.wnafPrecomputes.delete(point);
  }
  // True when a window size is set: tables themselves are built lazily on first multiply.
  hasWindowSize(point) {
    return getWindowSize(point) !== 1;
  }
};
function mulAddUnsafe(c, points, scalars, allowOversized = false) {
  validatePointCons(c);
  validateMSMPoints(points, c);
  abool2(allowOversized, "allowOversized");
  validateMSMScalars(scalars, c.Fn, allowOversized ? c.Fn.ORDER ** _4n2 : void 0);
  if (points.length !== scalars.length)
    throw new Error("arrays of points and scalars must have equal length");
  const tables = points.map((p) => oddMultiples(p, 4));
  const digits = scalars.map((n) => wnafDigits(n, 4));
  return wnafWalk(c.ZERO, tables, digits);
}
function createField(order, field, isLE2) {
  if (field) {
    if (field.ORDER !== order)
      throw new Error("Field.ORDER must match order: Fp == p, Fn == n");
    validateField(field);
    return field;
  } else {
    return Field(order, { isLE: isLE2 });
  }
}
function createCurveFields(type, CURVE, curveOpts = {}, FpFnLE) {
  if (type !== "weierstrass" && type !== "edwards")
    throw new Error('expected curve type "weierstrass" or "edwards"');
  if (FpFnLE === void 0)
    FpFnLE = type === "edwards";
  if (!CURVE || typeof CURVE !== "object")
    throw new Error(`expected valid ${type} CURVE object`);
  validateObject(curveOpts);
  const _b = type === "weierstrass" ? "b" : "d";
  const own = {};
  for (const p of ["p", "n", "h", "Gx", "Gy", "a", _b]) {
    const val = _getOwnOption(CURVE, p);
    if (val !== void 0)
      own[p] = val;
  }
  for (const p of ["p", "n", "h"]) {
    const val = own[p];
    if (!(isPosBig(val) && val !== _0n3))
      throw new Error(`CURVE.${p} must be positive bigint`);
  }
  const Fp = createField(own.p, _getOwnOption(curveOpts, "Fp"), FpFnLE);
  const Fn = createField(own.n, _getOwnOption(curveOpts, "Fn"), FpFnLE);
  for (const p of ["Gx", "Gy", "a", _b]) {
    if (!Fp.isValid(own[p]))
      throw new Error(`CURVE.${p} must be valid field element of CURVE.Fp`);
  }
  CURVE = Object.freeze({ ...CURVE, ...own });
  return { CURVE, Fp, Fn };
}
function createKeygen(randomSecretKey, getPublicKey) {
  return function keygen(seed) {
    const secretKey = randomSecretKey(seed);
    return { secretKey, publicKey: getPublicKey(secretKey) };
  };
}

// node_modules/@noble/curves/abstract/edwards.js
var _0n4 = /* @__PURE__ */ BigInt(0);
var _1n4 = /* @__PURE__ */ BigInt(1);
var _2n2 = /* @__PURE__ */ BigInt(2);
var _4n3 = /* @__PURE__ */ BigInt(4);
var _8n2 = /* @__PURE__ */ BigInt(8);
function isEdValidXY(Fp, CURVE, x, y) {
  const x2 = Fp.sqr(x);
  const y2 = Fp.sqr(y);
  const left = Fp.add(Fp.mul(CURVE.a, x2), y2);
  const right = Fp.add(Fp.ONE, Fp.mul(CURVE.d, Fp.mul(x2, y2)));
  return Fp.eql(left, right);
}
function edwards(params, extraOpts = {}) {
  validateObject(extraOpts, {}, { FpFnLE: "boolean" }, "extraOpts");
  const opts = extraOpts;
  const validated = createCurveFields("edwards", params, opts, _getOwnOption(opts, "FpFnLE"));
  const { Fp, Fn } = validated;
  let CURVE = validated.CURVE;
  const { h: cofactor } = CURVE;
  if (FpLegendre(Fp, CURVE.a) !== 1)
    throw new Error("edwards: CURVE.a must be a square in Fp for complete addition formulas");
  if (FpLegendre(Fp, CURVE.d) !== -1)
    throw new Error("edwards: CURVE.d must be a non-square in Fp for complete addition formulas");
  validateObject(opts, {}, { uvRatio: "function", randomBytes: "function" });
  const randomBytes4 = _getOwnOption(opts, "randomBytes") ?? randomBytes2;
  const uvRatioOpt = _getOwnOption(opts, "uvRatio");
  const MASK = _2n2 << BigInt(Fp.BYTES * 8) - _1n4;
  if (!Fp.isLE)
    throw new RangeError("edwards: Fp must be little-endian");
  if (Fp.ORDER >= MASK >> _1n4)
    throw new RangeError("edwards: Fp needs a spare top bit for the sign of x, use wider Fp");
  function isOdd(n) {
    if (!Fp.isOdd)
      throw new Error("Field does not have .isOdd()");
    return Fp.isOdd(n);
  }
  const uvRatio2 = uvRatioOpt === void 0 ? (u, v) => {
    try {
      return { isValid: true, value: Fp.sqrt(Fp.div(u, v)) };
    } catch (e) {
      return { isValid: false, value: _0n4 };
    }
  } : uvRatioOpt;
  if (!isEdValidXY(Fp, CURVE, CURVE.Gx, CURVE.Gy))
    throw new Error("bad curve params: generator point");
  const mulA = Fp.eql(CURVE.a, Fp.neg(Fp.ONE)) ? (x) => Fp.neg(x) : Fp.eql(CURVE.a, Fp.ONE) ? (x) => x : (x) => Fp.mul(CURVE.a, x);
  function acoord(title, n, banZero = false) {
    const min = banZero ? _1n4 : _0n4;
    aInRange("coordinate " + title, n, min, Fp.ORDER);
    return n;
  }
  function aedpoint(other) {
    if (!(other instanceof Point))
      throw new Error("EdwardsPoint expected");
  }
  class Point {
    static BASE = new Point(CURVE.Gx, CURVE.Gy, Fp.ONE, Fp.mul(CURVE.Gx, CURVE.Gy));
    static ZERO = new Point(Fp.ZERO, Fp.ONE, Fp.ONE, Fp.ZERO);
    static Fp = Fp;
    static Fn = Fn;
    X;
    Y;
    Z;
    T;
    constructor(X, Y, Z, T) {
      this.X = acoord("x", X);
      this.Y = acoord("y", Y);
      this.Z = acoord("z", Z, true);
      this.T = acoord("t", T);
      Object.freeze(this);
    }
    static CURVE() {
      return CURVE;
    }
    /**
     * Create one extended Edwards point from affine coordinates.
     * Does NOT validate that the point is on-curve or torsion-free.
     * Use `.assertValidity()` on adversarial inputs.
     */
    static fromAffine(p) {
      if (p instanceof Point)
        throw new Error("extended point not allowed");
      const { x, y } = p || {};
      acoord("x", x);
      acoord("y", y);
      return new Point(x, y, Fp.ONE, Fp.mul(x, y));
    }
    // Uses algo from RFC8032 5.1.3.
    static fromBytes(bytes, zip215 = false) {
      const len = Fp.BYTES;
      const { a, d } = CURVE;
      bytes = copyBytes(abytes2(bytes, len, "point"));
      abool2(zip215, "zip215");
      const normed = copyBytes(bytes);
      const lastByte = bytes[len - 1];
      normed[len - 1] = lastByte & ~128;
      const y = bytesToNumberLE(normed);
      const max = zip215 ? MASK : Fp.ORDER;
      aInRange("point.y", y, _0n4, max);
      const y2 = Fp.sqr(y);
      const u = Fp.sub(y2, Fp.ONE);
      const v = Fp.sub(Fp.mulN(d, y2), a);
      let { isValid, value: x } = uvRatio2(u, v);
      if (!isValid)
        throw new RangeError("bad point: invalid y coordinate");
      const isXOdd = isOdd(x);
      const isLastByteOdd = (lastByte & 128) !== 0;
      if (!zip215 && Fp.is0(x) && isLastByteOdd)
        throw new RangeError("bad point: x=0 and x_0=1");
      if (isLastByteOdd !== isXOdd)
        x = Fp.neg(x);
      return Point.fromAffine({ x, y: zip215 ? Fp.create(y) : y });
    }
    static fromHex(hex, zip215 = false) {
      return Point.fromBytes(hexToBytes2(hex), zip215);
    }
    get x() {
      return this.toAffine().x;
    }
    get y() {
      return this.toAffine().y;
    }
    precompute(windowSize = 6, isLazy = true) {
      abool2(isLazy, "isLazy");
      wnaf.setWindowSize(this, windowSize);
      if (!isLazy)
        this.multiply(_2n2);
      return this;
    }
    // Useful in fromAffine() - not for fromBytes(), which always created valid points.
    assertValidity() {
      const p = this;
      const { a, d } = CURVE;
      if (p.is0())
        throw new RangeError("bad point: ZERO");
      const { X, Y, Z, T } = p;
      const X2 = Fp.sqr(X);
      const Y2 = Fp.sqr(Y);
      const Z2 = Fp.sqr(Z);
      const Z4 = Fp.sqr(Z2);
      const aX2 = Fp.mul(X2, a);
      const left = Fp.mul(Fp.add(aX2, Y2), Z2);
      const right = Fp.add(Z4, Fp.mul(d, Fp.mul(X2, Y2)));
      if (!Fp.eql(left, right))
        throw new RangeError("bad point: equation left != right (1)");
      const XY = Fp.mul(X, Y);
      const ZT = Fp.mul(Z, T);
      if (!Fp.eql(XY, ZT))
        throw new RangeError("bad point: equation left != right (2)");
    }
    // Compare one point to another.
    equals(other) {
      aedpoint(other);
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const { X: X2, Y: Y2, Z: Z2 } = other;
      const X1Z2 = Fp.mul(X1, Z2);
      const X2Z1 = Fp.mul(X2, Z1);
      const Y1Z2 = Fp.mul(Y1, Z2);
      const Y2Z1 = Fp.mul(Y2, Z1);
      return Fp.eql(X1Z2, X2Z1) && Fp.eql(Y1Z2, Y2Z1);
    }
    is0() {
      return this.equals(Point.ZERO);
    }
    negate() {
      return new Point(Fp.neg(this.X), this.Y, this.Z, Fp.neg(this.T));
    }
    // Fast algo for doubling Extended Point.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#doubling-dbl-2008-hwcd
    // Cost: 4M + 4S + 1*a + 6add + 1*2.
    double() {
      const { X: X1, Y: Y1, Z: Z1 } = this;
      const A = Fp.sqr(X1);
      const B = Fp.sqr(Y1);
      const C = Fp.mul(Fp.sqr(Z1), _2n2);
      const D = mulA(A);
      const x1y1 = Fp.addN(X1, Y1);
      const E = Fp.sub(Fp.subN(Fp.sqr(x1y1), A), B);
      const G = Fp.addN(D, B);
      const F2 = Fp.subN(G, C);
      const H = Fp.subN(D, B);
      const X3 = Fp.mul(E, F2);
      const Y3 = Fp.mul(G, H);
      const T3 = Fp.mul(E, H);
      const Z3 = Fp.mul(F2, G);
      return new Point(X3, Y3, Z3, T3);
    }
    // Fast algo for adding 2 Extended Points.
    // https://hyperelliptic.org/EFD/g1p/auto-twisted-extended.html#addition-add-2008-hwcd
    // Cost: 9M + 1*a + 1*d + 7add.
    add(other) {
      aedpoint(other);
      const { d } = CURVE;
      const { X: X1, Y: Y1, Z: Z1, T: T1 } = this;
      const { X: X2, Y: Y2, Z: Z2, T: T2 } = other;
      const A = Fp.mul(X1, X2);
      const B = Fp.mul(Y1, Y2);
      const C = Fp.mul(Fp.mulN(T1, d), T2);
      const D = Fp.mul(Z1, Z2);
      const E = Fp.sub(Fp.subN(Fp.mulN(Fp.addN(X1, Y1), Fp.addN(X2, Y2)), A), B);
      const F2 = Fp.subN(D, C);
      const G = Fp.addN(D, C);
      const H = Fp.sub(B, mulA(A));
      const X3 = Fp.mul(E, F2);
      const Y3 = Fp.mul(G, H);
      const T3 = Fp.mul(E, H);
      const Z3 = Fp.mul(F2, G);
      return new Point(X3, Y3, Z3, T3);
    }
    subtract(other) {
      aedpoint(other);
      return this.add(other.negate());
    }
    // Constant-time multiplication.
    multiply(scalar) {
      if (!Fn.isValidNot0(scalar))
        throw new RangeError("invalid scalar: expected 1 <= sc < curve.n");
      const { p, f } = wnaf.mulSecret(this, scalar, cofactor, normalize);
      return normalize([p, f])[0];
    }
    // Non-constant-time multiplication. Uses double-and-add algorithm.
    // It's faster, but should only be used when you don't care about
    // an exposed private key e.g. sig verification.
    // Keeps the same subgroup-scalar contract: 0 is allowed for public-scalar callers, but
    // n and larger values are rejected instead of being reduced mod n to the identity point.
    multiplyUnsafe(scalar) {
      if (!Fn.isValid(scalar))
        throw new RangeError("invalid scalar: expected 0 <= sc < curve.n");
      if (scalar === _0n4)
        return Point.ZERO;
      if (this.is0() || scalar === _1n4)
        return this;
      return wnaf.mulUnsafe(this, scalar, normalize);
    }
    // Checks if point is of small order.
    // If you add something to small order point, you will have "dirty"
    // point with torsion component.
    // Clears cofactor and checks if the result is 0.
    isSmallOrder() {
      return this.clearCofactor().is0();
    }
    // Multiplies point by curve order and checks if the result is 0.
    // Returns `false` is the point is dirty.
    isTorsionFree() {
      return wnaf.mulUnsafe(this, CURVE.n).is0();
    }
    // Converts Extended point to default (x, y) coordinates.
    // Can accept precomputed Z^-1 - for example, from invertBatch.
    toAffine(invertedZ) {
      const p = this;
      let iz = invertedZ;
      if (iz != null && typeof iz !== "bigint")
        throw new TypeError('"invertedZ" expected bigint, got type=' + typeof iz);
      const { X, Y, Z } = p;
      const is0 = p.is0();
      if (iz == null)
        iz = is0 ? Fp.create(_8n2) : Fp.inv(Z);
      const x = Fp.mul(X, iz);
      const y = Fp.mul(Y, iz);
      const zz = Fp.mul(Z, iz);
      if (is0)
        return { x: Fp.ZERO, y: Fp.ONE };
      if (!Fp.eql(zz, Fp.ONE))
        throw new Error("invZ was invalid");
      return { x, y };
    }
    clearCofactor() {
      if (cofactor === _1n4)
        return this;
      if (cofactor === _2n2)
        return this.double();
      if (cofactor === _4n3)
        return this.double().double();
      if (cofactor === _8n2)
        return this.double().double().double();
      return this.multiplyUnsafe(cofactor);
    }
    toBytes() {
      const { x, y } = this.toAffine();
      const bytes = Fp.toBytes(y);
      bytes[bytes.length - 1] |= isOdd(x) ? 128 : 0;
      return bytes;
    }
    toHex() {
      return bytesToHex2(this.toBytes());
    }
    toString() {
      return `<Point ${this.is0() ? "ZERO" : this.toHex()}>`;
    }
  }
  const normalize = (points) => normalizeZ(Point, points);
  const wnaf = new ScalarMultiplier(Point, randomBytes4);
  if (wnaf.bits >= 6)
    Point.BASE.precompute(6);
  Object.freeze(Point.prototype);
  Object.freeze(Point);
  return Point;
}

// node_modules/@noble/curves/abstract/montgomery.js
var _0n5 = /* @__PURE__ */ BigInt(0);
var _1n5 = /* @__PURE__ */ BigInt(1);
var _2n3 = /* @__PURE__ */ BigInt(2);
function cmask(P, swap) {
  return P + swap - (swap >> _1n5 << _1n5);
}
function cswap(P) {
  const offset = BigInt(6) * P;
  return (mask, x_2, x_3) => {
    const sum = x_2 + x_3;
    const d = offset + x_3 - x_2;
    const a = (d * mask + x_2) % P;
    return { x_2: a, x_3: sum - a };
  };
}
function validateOpts(curve) {
  validateObject(curve, {
    P: "bigint",
    type: "string",
    adjustScalarBytes: "function",
    powPminus2: "function"
  }, {
    randomBytes: "function",
    scalarMultBase: "function"
  });
  const c = curve;
  return Object.freeze({
    ...c,
    P: c.P,
    type: c.type,
    adjustScalarBytes: c.adjustScalarBytes,
    powPminus2: c.powPminus2,
    randomBytes: _getOwnOption(c, "randomBytes"),
    scalarMultBase: _getOwnOption(c, "scalarMultBase")
  });
}
function montgomery(curveDef) {
  const CURVE = validateOpts(curveDef);
  const { P, type, adjustScalarBytes: adjustScalarBytes2, powPminus2, randomBytes: rand } = CURVE;
  const mulBaseHook = CURVE.scalarMultBase;
  const is25519 = type === "x25519";
  if (!is25519 && type !== "x448")
    throw new Error("invalid type");
  const randomBytes_ = rand === void 0 ? randomBytes2 : rand;
  const montgomeryBits = is25519 ? 255 : 448;
  const swap = cswap(P);
  const fieldLen = is25519 ? 32 : 56;
  const Gu = is25519 ? BigInt(9) : BigInt(5);
  const a24 = is25519 ? BigInt(121665) : BigInt(39081);
  const minScalar = is25519 ? _2n3 ** BigInt(254) : _2n3 ** BigInt(447);
  const maxAdded = is25519 ? BigInt(8) * (_2n3 ** BigInt(251) - _1n5) : BigInt(4) * (_2n3 ** BigInt(445) - _1n5);
  const maxScalar = minScalar + maxAdded + _1n5;
  const modP = (n) => mod(n, P);
  const GuBytes = encodeU(Gu);
  function encodeU(u) {
    return numberToBytesLE(modP(u), fieldLen);
  }
  function decodeU(u) {
    const _u = copyBytes(abytes2(u, fieldLen, "uCoordinate"));
    if (is25519)
      _u[31] &= 127;
    return modP(bytesToNumberLE(_u));
  }
  function decodeScalar(scalar) {
    return bytesToNumberLE(adjustScalarBytes2(copyBytes(abytes2(scalar, fieldLen, "scalar"))));
  }
  const lowOrderU = new Set(is25519 ? [
    _0n5,
    _1n5,
    P - _1n5,
    BigInt("325606250916557431795983626356110631294008115727848805560023387167927233504"),
    BigInt("39382357235489614581723060781553021112529911719440698176882885853963445705823")
  ] : [_0n5, _1n5, P - _1n5]);
  function scalarMult(scalar, u) {
    const pointU = decodeU(u);
    if (lowOrderU.has(pointU))
      throw new Error("invalid private or public key received");
    const pu = montgomeryLadder(pointU, decodeScalar(scalar));
    if (pu === _0n5)
      throw new Error("invalid private or public key received");
    return encodeU(pu);
  }
  function scalarMultBase(scalar) {
    if (mulBaseHook === void 0)
      return scalarMult(scalar, GuBytes);
    const k = decodeScalar(scalar);
    aInRange("scalar", k, minScalar, maxScalar);
    const pu = modP(mulBaseHook(k));
    if (pu === _0n5)
      throw new Error("invalid private or public key received");
    return encodeU(pu);
  }
  const getPublicKey = scalarMultBase;
  const getSharedSecret = scalarMult;
  function montgomeryLadder(u, scalar) {
    aInRange("u", u, _0n5, P);
    aInRange("scalar", scalar, minScalar, maxScalar);
    const k = scalar;
    const x_1 = P + u;
    let x_2 = _1n5;
    let z_2 = _0n5;
    let x_3 = u;
    let z_3 = _1n5;
    const kx = k ^ k >> _1n5;
    for (let t = BigInt(montgomeryBits - 1); t >= _0n5; t--) {
      const mask2 = cmask(P, kx >> t);
      ({ x_2, x_3 } = swap(mask2, x_2, x_3));
      ({ x_2: z_2, x_3: z_3 } = swap(mask2, z_2, z_3));
      const A = x_2 + z_2;
      const AA = modP(A * A);
      const B = x_2 - z_2;
      const BB = modP(B * B);
      const E = AA - BB;
      const C = x_3 + z_3;
      const D = x_3 - z_3;
      const DA = modP(D * A);
      const CB = modP(C * B);
      const dacb = DA + CB;
      const da_cb = DA - CB;
      x_3 = modP(dacb * dacb);
      z_3 = modP(x_1 * modP(da_cb * da_cb));
      x_2 = modP(AA * BB);
      z_2 = modP(E * (AA + modP(a24 * E)));
    }
    const mask = cmask(P, k);
    ({ x_2, x_3 } = swap(mask, x_2, x_3));
    ({ x_2: z_2, x_3: z_3 } = swap(mask, z_2, z_3));
    const z2 = powPminus2(z_2);
    return modP(x_2 * z2);
  }
  const lengths = {
    secretKey: fieldLen,
    publicKey: fieldLen,
    seed: fieldLen
  };
  const randomSecretKey = (seed) => {
    seed = seed === void 0 ? randomBytes_(fieldLen) : seed;
    abytes2(seed, lengths.seed, "seed");
    return seed;
  };
  const utils = { randomSecretKey };
  Object.freeze(lengths);
  Object.freeze(utils);
  return Object.freeze({
    keygen: createKeygen(randomSecretKey, getPublicKey),
    getSharedSecret,
    getPublicKey,
    scalarMult,
    scalarMultBase,
    utils,
    GuBytes: GuBytes.slice(),
    lengths
  });
}

// node_modules/@noble/curves/ed25519.js
var _0n6 = /* @__PURE__ */ BigInt(0);
var _1n6 = /* @__PURE__ */ BigInt(1);
var _2n4 = /* @__PURE__ */ BigInt(2);
var _3n2 = /* @__PURE__ */ BigInt(3);
var _5n2 = /* @__PURE__ */ BigInt(5);
var _8n3 = /* @__PURE__ */ BigInt(8);
var ed25519_CURVE_p = /* @__PURE__ */ BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed");
var ed25519_CURVE = /* @__PURE__ */ (() => ({
  p: ed25519_CURVE_p,
  n: BigInt("0x1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed"),
  h: _8n3,
  a: BigInt("0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffec"),
  d: BigInt("0x52036cee2b6ffe738cc740797779e89800700a4d4141d8ab75eb4dca135978a3"),
  Gx: BigInt("0x216936d3cd6e53fec0a4e231fdd6dc5c692cc7609525a7b2c9562d608f25d51a"),
  Gy: BigInt("0x6666666666666666666666666666666666666666666666666666666666666658")
}))();
function ed25519_pow_2_252_3(x) {
  const _10n = BigInt(10), _20n = BigInt(20), _40n = BigInt(40), _80n = BigInt(80);
  const P = ed25519_CURVE_p;
  const x2 = x * x % P;
  const b2 = x2 * x % P;
  const b4 = pow2(b2, _2n4, P) * b2 % P;
  const b5 = pow2(b4, _1n6, P) * x % P;
  const b10 = pow2(b5, _5n2, P) * b5 % P;
  const b20 = pow2(b10, _10n, P) * b10 % P;
  const b40 = pow2(b20, _20n, P) * b20 % P;
  const b80 = pow2(b40, _40n, P) * b40 % P;
  const b160 = pow2(b80, _80n, P) * b80 % P;
  const b240 = pow2(b160, _80n, P) * b80 % P;
  const b250 = pow2(b240, _10n, P) * b10 % P;
  const pow_p_5_8 = pow2(b250, _2n4, P) * x % P;
  return { pow_p_5_8, b2 };
}
function adjustScalarBytes(bytes) {
  bytes[0] &= 248;
  bytes[31] &= 127;
  bytes[31] |= 64;
  return bytes;
}
var ED25519_SQRT_M1 = /* @__PURE__ */ BigInt("19681161376707505956807079304988542015446066515923890162744021073123829784752");
function uvRatio(u, v) {
  const P = ed25519_CURVE_p;
  const v3 = mod(v * v * v, P);
  const v7 = mod(v3 * v3 * v, P);
  const pow3 = ed25519_pow_2_252_3(u * v7).pow_p_5_8;
  let x = mod(u * v3 * pow3, P);
  const vx2 = mod(v * x * x, P);
  const root1 = x;
  const root2 = mod(x * ED25519_SQRT_M1, P);
  const useRoot1 = vx2 === u;
  const useRoot2 = vx2 === mod(-u, P);
  const noRoot = vx2 === mod(-u * ED25519_SQRT_M1, P);
  if (useRoot1)
    x = root1;
  if (useRoot2 || noRoot)
    x = root2;
  if (isNegativeLE(x, P))
    x = mod(-x, P);
  return { isValid: useRoot1 || useRoot2, value: x };
}
var ed25519_Point = /* @__PURE__ */ edwards(ed25519_CURVE, { uvRatio });
var x25519 = /* @__PURE__ */ (() => {
  const P = ed25519_CURVE_p;
  const powPminus2 = (x) => {
    const { pow_p_5_8, b2 } = ed25519_pow_2_252_3(x);
    return mod(pow2(pow_p_5_8, _3n2, P) * b2, P);
  };
  return montgomery({
    P,
    type: "x25519",
    powPminus2,
    adjustScalarBytes,
    // ~3x faster fixed-base: [k]B on the birationally-equivalent Edwards curve using cached
    // base tables, mapped back via u = (1+y)/(1-y) = (Z+Y)/(Z-Y) with one Fermat inversion.
    // Same construction as libsodium's crypto_scalarmult_curve25519_base.
    scalarMultBase: (k) => {
      const kn = mod(k, ed25519_Point.Fn.ORDER);
      if (kn === _0n6)
        return _0n6;
      const p = ed25519_Point.BASE.multiply(kn);
      return mod((p.Z + p.Y) * powPminus2(mod(p.Z - p.Y, P)), P);
    }
  });
})();

// node_modules/@noble/hashes/sha3.js
var SHA3_IOTA = /* @__PURE__ */ (() => {
  const t = new Int32Array(48);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = (R << 1 ^ (R >> 7) * 113) & 255;
      if (R & 2) {
        if (j === 0)
          t[round] ^= 1;
        else
          t[round + 24] ^= 1 << (1 << j - 1) - 1;
      }
    }
  }
  return t;
})();
var rotl = (x, s) => x << s | x >>> 32 - s;
function _keccakP1600BI(s, t, rounds = 24) {
  let v;
  let c0, c1, c2, c3, c4;
  let c5, c6, c7, c8, c9;
  let d0, d1, d2, d3, d4;
  let d5, d6, d7, d8, d9;
  let e0, e1, e2, e3, e4;
  c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
  c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
  c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
  c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
  c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
  c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
  c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
  c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
  c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
  c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
  const start = 24 - rounds;
  for (let round = start & ~1; round < 24; round++) {
    if (round < start)
      t.set(s);
    else {
      const a = s, b = t;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
    round++;
    {
      const a = t, b = s;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
  }
}
function unshuffle32(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle32(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function toBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const lo = unshuffle32(s[i]);
    const hi = unshuffle32(s[i + 1]);
    s[i] = lo & 65535 | hi << 16;
    s[i + 1] = lo >>> 16 | hi & 4294901760;
  }
}
function fromBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const ev = s[i];
    const od = s[i + 1];
    s[i] = shuffle32(ev & 65535 | od << 16);
    s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
  }
}
function flipLC(s) {
  s[2] = ~s[2];
  s[3] = ~s[3];
  s[14] = ~s[14];
  s[15] = ~s[15];
  s[16] = ~s[16];
  s[17] = ~s[17];
  s[28] = ~s[28];
  s[29] = ~s[29];
  s[34] = ~s[34];
  s[35] = ~s[35];
  s[44] = ~s[44];
  s[45] = ~s[45];
}
var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
function wipeScratch() {
  for (let i = 0; i < 50; i++)
    SHA3_SCRATCH[i] = 0;
}
function keccakP1600(s, rounds) {
  toBI(s, 50);
  flipLC(s);
  _keccakP1600BI(s, SHA3_SCRATCH, rounds);
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
  toBI(s, 50);
  flipLC(s);
  for (let b = 0; b < blocks; b++, offset += rateWords) {
    for (let i = 0; i < rateWords; i += 2) {
      const lo = unshuffle32(data[offset + i]);
      const hi = unshuffle32(data[offset + i + 1]);
      s[i] ^= lo & 65535 | hi << 16;
      s[i + 1] ^= lo >>> 16 | hi & 4294901760;
    }
    _keccakP1600BI(s, SHA3_SCRATCH, rounds);
  }
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
var setBytes = Uint8Array.prototype.set;
var checkRounds = (rounds) => {
  anumber(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
};
var Keccak = class _Keccak {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
  stateI32;
  stateI32Src;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = false;
  rounds;
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    anumber(blockLen, "blockLen");
    anumber(suffix, "suffix");
    anumber(rounds, "rounds");
    abool(enableXOF, "enableXOF");
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.canXOF = enableXOF;
    this.rounds = rounds;
    anumber(outputLen, "outputLen");
    if (!(0 < blockLen && blockLen < 200))
      throw new Error('"blockLen" must be 1..199');
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = this.stateI32Src = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32, rounds } = this;
    if (this.stateI32Src !== state32) {
      this.stateI32 = _i32(state32);
      this.stateI32Src = state32;
    }
    checkRounds(rounds);
    swap32IfBE(state32);
    keccakP1600(this.stateI32, rounds);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, state32 } = this;
    const len = data.length;
    const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
    const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        if (this.stateI32Src !== state32) {
          this.stateI32 = _i32(state32);
          this.stateI32Src = state32;
        }
        const stateI32 = this.stateI32;
        const blocks = Math.floor((len - pos) / blockLen);
        if (canBatchBI && blocks >= 2) {
          checkRounds(this.rounds);
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.pos = blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  writeInto(out, length) {
    aexists(this, false);
    abytes(out);
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = length ?? out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
  xofInto(out) {
    if (!this.enableXOF)
      throw new Error("XOF is not enabled");
    return this.writeInto(out);
  }
  xof(bytes) {
    return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
  }
  digestInto(out) {
    aoutput(out, this);
    if (this.finished)
      throw new Error("digest() was already called");
    this.writeInto(out, this.outputLen);
    this.destroy();
  }
  digest() {
    aexists(this);
    return _digestOutput(this);
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
    to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.rounds = rounds;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.enableXOF = enableXOF;
    to.canXOF = this.canXOF;
    to.destroyed = this.destroyed;
    return to;
  }
};
function keccakOneShotCore(input2, len, suffix, blockLen, outputLen, state, state32, stateI32) {
  for (let i = 0; i < len; i++)
    state[i] = input2[i];
  state[len] ^= suffix;
  const inWords = (len >>> 3) + 1 << 1;
  const lastInTail = len >= blockLen - 8;
  if (lastInTail)
    state[blockLen - 1] ^= 128;
  swap32IfBE(state32);
  toBI(stateI32, inWords);
  if (!lastInTail)
    stateI32[(blockLen >>> 2) - 1] = -2147483648;
  flipLC(stateI32);
  _keccakP1600BI(stateI32, SHA3_SCRATCH, 24);
  flipLC(stateI32);
  fromBI(stateI32, outputLen + 7 >>> 3 << 1);
  swap32IfBE(state32);
  wipeScratch();
  const out = new Uint8Array(outputLen);
  for (let i = 0; i < outputLen; i++)
    out[i] = state[i];
  return out;
}
var KeccakFixed = class _KeccakFixed {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  stateI32;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF = false;
  constructor(blockLen, suffix, outputLen) {
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32 } = this;
    swap32IfBE(state32);
    keccakP1600(this.stateI32, 24);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, stateI32 } = this;
    const len = data.length;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = data.byteOffset % 4 === 0 && len >= blockLen ? _i32(data) : void 0;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        const blocks = Math.floor((len - pos) / blockLen);
        if (isLE && blocks >= 2) {
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, 24);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { state, suffix, pos, blockLen, outputLen } = this;
    state[pos] ^= suffix;
    state[blockLen - 1] ^= 128;
    this.keccak();
    for (let i = 0; i < outputLen; i++)
      out[i] = state[i];
    this.destroy();
  }
  digest() {
    aexists(this);
    const out = new Uint8Array(this.outputLen);
    this.digestInto(out);
    return out;
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen } = this;
    to ||= new _KeccakFixed(blockLen, suffix, outputLen);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.destroyed = this.destroyed;
    return to;
  }
};
var genKeccak = (suffix, blockLen, outputLen, info) => {
  const stateful = _createHasher(() => new KeccakFixed(blockLen, suffix, outputLen), info);
  const buf = new ArrayBuffer(200);
  const sharedState = new Uint8Array(buf);
  const sharedState32 = new Uint32Array(buf);
  const sharedStateI32 = new Int32Array(buf);
  let busy = false;
  const hashOneShot = (input2, len) => {
    const shared = !busy;
    const b = shared ? buf : new ArrayBuffer(200);
    const state = shared ? sharedState : new Uint8Array(b);
    const state32 = shared ? sharedState32 : new Uint32Array(b);
    const stateI32 = shared ? sharedStateI32 : new Int32Array(b);
    if (shared)
      busy = true;
    try {
      return keccakOneShotCore(input2, len, suffix, blockLen, outputLen, state, state32, stateI32);
    } finally {
      for (let i = 0; i < 50; i++)
        stateI32[i] = 0;
      if (shared)
        busy = false;
    }
  };
  return _wrapShortHash(stateful, blockLen - 1, hashOneShot);
};
var sha3_256 = /* @__PURE__ */ genKeccak(
  6,
  136,
  32,
  /* @__PURE__ */ oidNist(8)
);
var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
  opts = checkOpts({}, opts, "opts", ["dkLen"]);
  return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
}, info);
var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

// node_modules/@noble/post-quantum/_hashes.js
var KECCAK_LC_MASK = 4342146;
function unshuffle322(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle322(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function initLCState(s) {
  s.fill(0);
  s[2] = -1;
  s[3] = -1;
  s[14] = -1;
  s[15] = -1;
  s[16] = -1;
  s[17] = -1;
  s[28] = -1;
  s[29] = -1;
  s[34] = -1;
  s[35] = -1;
  s[44] = -1;
  s[45] = -1;
}
function xorBytesBI(s, dstWord, src, srcOff, lanes) {
  for (let i = 0; i < lanes; i++, dstWord += 2, srcOff += 8) {
    const lo = unshuffle322(src[srcOff] | src[srcOff + 1] << 8 | src[srcOff + 2] << 16 | src[srcOff + 3] << 24);
    const hi = unshuffle322(src[srcOff + 4] | src[srcOff + 5] << 8 | src[srcOff + 6] << 16 | src[srcOff + 7] << 24);
    s[dstWord] ^= lo & 65535 | hi << 16;
    s[dstWord + 1] ^= lo >>> 16 | hi & 4294901760;
  }
}
function writeBILane(dst, dstOff, ev, od) {
  const lo = shuffle322(ev & 65535 | od << 16);
  const hi = shuffle322(ev >>> 16 | od & 4294901760);
  dst[dstOff] = lo;
  dst[dstOff + 1] = lo >>> 8;
  dst[dstOff + 2] = lo >>> 16;
  dst[dstOff + 3] = lo >>> 24;
  dst[dstOff + 4] = hi;
  dst[dstOff + 5] = hi >>> 8;
  dst[dstOff + 6] = hi >>> 16;
  dst[dstOff + 7] = hi >>> 24;
}
function writeBIState(dst, dstOff, s, nLanes) {
  writeBILane(dst, dstOff, s[0], s[1]);
  writeBILane(dst, dstOff + 8, ~s[2], ~s[3]);
  if (nLanes >= 3)
    writeBILane(dst, dstOff + 16, s[4], s[5]);
  if (nLanes === 4)
    writeBILane(dst, dstOff + 24, s[6], s[7]);
}
function unpackBILanes(dst, dstOff, s, lanes) {
  for (let lane = 0; lane < lanes; lane++) {
    const m = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
    writeBILane(dst, dstOff + (lane << 3), s[lane << 1] ^ m, s[(lane << 1) + 1] ^ m);
  }
}
function keccakAbsorbBI(s, t, buf, rate, ds, in1, in2 = null, in3 = null) {
  const rateLanes = rate >>> 3;
  initLCState(s);
  let pos = 0;
  const absorb = (src) => {
    let off = 0;
    const len = src.length;
    if (pos > 0) {
      const need = rate - pos;
      if (len < need) {
        buf.set(src, pos);
        pos += len;
        return;
      }
      buf.set(src.subarray(0, need), pos);
      xorBytesBI(s, 0, buf, 0, rateLanes);
      _keccakP1600BI(s, t);
      off = need;
      pos = 0;
    }
    while (off + rate <= len) {
      xorBytesBI(s, 0, src, off, rateLanes);
      _keccakP1600BI(s, t);
      off += rate;
    }
    if (off < len) {
      buf.set(src.subarray(off), 0);
      pos = len - off;
    }
  };
  absorb(in1);
  if (in2 !== null)
    absorb(in2);
  if (in3 !== null)
    absorb(in3);
  const tailLanes = pos + 8 >>> 3;
  buf.fill(0, pos, tailLanes << 3);
  buf[pos] = pos === rate - 1 ? ds | 128 : ds;
  xorBytesBI(s, 0, buf, 0, tailLanes);
  if (pos < rate - 1)
    s[(rateLanes << 1) - 1] ^= 2147483648 | 0;
  _keccakP1600BI(s, t);
}

// node_modules/@noble/post-quantum/utils.js
var abytesDoc = abytes;
var randomBytes3 = randomBytes;
function aobject3(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
function equalBytes(a, b) {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes2(bytes) {
  return new Uint8Array(abytes(bytes));
}
function splitCoder(label, ...lengths) {
  const getLength = (c) => typeof c === "number" ? c : c.bytesLen;
  for (let i = 0; i < lengths.length; i++)
    anumber(getLength(lengths[i]), `lengths[${i}]`);
  const bytesLen = lengths.reduce((sum, a) => sum + getLength(a), 0);
  return {
    bytesLen,
    encode: (bufs) => {
      const res = new Uint8Array(bytesLen);
      for (let i = 0, pos = 0; i < lengths.length; i++) {
        const c = lengths[i];
        const l = getLength(c);
        const b = typeof c === "number" ? bufs[i] : c.encode(bufs[i]);
        abytes(b, l, label);
        res.set(b, pos);
        if (typeof c !== "number")
          b.fill(0);
        pos += l;
      }
      return res;
    },
    decode: (buf) => {
      abytes(buf, bytesLen, label);
      const res = [];
      for (const c of lengths) {
        const l = getLength(c);
        const b = buf.subarray(0, l);
        res.push(typeof c === "number" ? b : c.decode(b));
        buf = buf.subarray(l);
      }
      return res;
    }
  };
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else if (t)
      t.fill(0);
  }
}

// node_modules/@noble/post-quantum/ml-kem.js
var N = 256;
var Q = 3329;
var Q_HALF = 1664;
var F = 3303;
var ROOT_OF_UNITY = 17;
var QINV = -3327;
var F_MONT = 512;
var PARAMS = /* @__PURE__ */ (() => Object.freeze({
  512: Object.freeze({ N, Q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
  768: Object.freeze({ N, Q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
  1024: Object.freeze({ N, Q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 })
}))();
var NTT_TABLES = /* @__PURE__ */ (() => {
  const cmodQ = (x) => {
    const r = (x % Q + Q) % Q;
    return r > Q_HALF ? r - Q : r;
  };
  const pows = new Uint16Array(128);
  let p = 1;
  for (let i = 0; i < 128; i++) {
    pows[i] = p;
    p = p * ROOT_OF_UNITY % Q;
  }
  const zetasMont = new Int16Array(128);
  let z1 = 0;
  for (let i = 0; i < 128; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 7; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    if (i === 1)
      z1 = z;
    zetasMont[i] = cmodQ(z * 65536);
  }
  const gammasMont = new Int16Array(128);
  for (let i = 0; i < 128; i++) {
    const zm = zetasMont[64 + (i >> 1)];
    gammasMont[i] = i & 1 ? -zm : zm;
  }
  const z1fMont = cmodQ(z1 * F * 65536);
  return { zetasMont, gammasMont, z1fMont };
})();
function nttForward(a, off) {
  const { zetasMont } = NTT_TABLES;
  let k = 0;
  for (let len = 128; len >= 8; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N; start += step) {
      const z0 = zetasMont[++k], k1 = k << 1;
      const z1 = zetasMont[k1], z2 = zetasMont[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const p2 = Math.imul(x2, z0);
        const t2 = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
        const p3 = Math.imul(x3, z0);
        const t3 = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const q1 = Math.imul(y1, z1);
        const u1 = q1 - Math.imul(Math.imul(q1, QINV) << 16 >> 16, Q) >> 16;
        const q3 = Math.imul(y3, z2);
        const u3 = q3 - Math.imul(Math.imul(q3, QINV) << 16 >> 16, Q) >> 16;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N / len;
  }
  for (let start = 0; start < N; start += 4) {
    const z = zetasMont[++k], j = off + start;
    const x0 = a[j], x2 = a[j + 2], p0 = Math.imul(x2, z);
    const t0 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    a[j] = x0 + t0 | 0;
    a[j + 2] = x0 - t0 | 0;
    const x1 = a[j + 1], x3 = a[j + 3], p1 = Math.imul(x3, z);
    const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    a[j + 1] = x1 + t1 | 0;
    a[j + 3] = x1 - t1 | 0;
  }
}
function nttInverse(a, off) {
  const { zetasMont, z1fMont } = NTT_TABLES;
  let k = 127;
  for (let start = 0; start < N; start += 4) {
    const z = zetasMont[k--], j = off + start;
    const x0 = a[j], x2 = a[j + 2], d0 = x2 - x0 | 0, p0 = Math.imul(d0, z);
    a[j] = x0 + x2 | 0;
    a[j + 2] = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    const x1 = a[j + 1], x3 = a[j + 3], d1 = x3 - x1 | 0, p1 = Math.imul(d1, z);
    a[j + 1] = x1 + x3 | 0;
    a[j + 3] = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
  }
  for (let len = 4; len <= 16; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasMont[kL], zR2 = zetasMont[kR], zP = zetasMont[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL2);
        const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR2);
        const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0, p2 = Math.imul(d2, zP);
        a[j2] = p2 - Math.imul(Math.imul(p2, QINV) << 16 >> 16, Q) >> 16;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0, p3 = Math.imul(d3, zP);
        a[j3] = p3 - Math.imul(Math.imul(p3, QINV) << 16 >> 16, Q) >> 16;
      }
    }
  }
  const zL = zetasMont[3], zR = zetasMont[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0, p0 = Math.imul(d0, zL);
    const y1 = p0 - Math.imul(Math.imul(p0, QINV) << 16 >> 16, Q) >> 16;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0, p1 = Math.imul(d1, zR);
    const y3 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    const s0 = y0 + y2 | 0, pS0 = Math.imul(s0, F_MONT);
    a[j] = pS0 - Math.imul(Math.imul(pS0, QINV) << 16 >> 16, Q) >> 16;
    const d2 = y2 - y0 | 0, pD2 = Math.imul(d2, z1fMont);
    a[j2] = pD2 - Math.imul(Math.imul(pD2, QINV) << 16 >> 16, Q) >> 16;
    const s1 = y1 + y3 | 0, pS1 = Math.imul(s1, F_MONT);
    a[j1] = pS1 - Math.imul(Math.imul(pS1, QINV) << 16 >> 16, Q) >> 16;
    const d3 = y3 - y1 | 0, pD3 = Math.imul(d3, z1fMont);
    a[j3] = pD3 - Math.imul(Math.imul(pD3, QINV) << 16 >> 16, Q) >> 16;
  }
}
function pack12(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 3;
    const t0 = p[j], t1 = p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 4;
    out[o + 2] = t1 >> 4;
  }
}
function unpack12(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const d0 = (b0 | (b1 & 15) << 8) - Q, d1 = (b1 >> 4 | b2 << 4) - Q;
    out[j] = d0 + (d0 >> 31 & Q);
    out[j + 1] = d1 + (d1 >> 31 & Q);
  }
}
function unpack12Checked(out, outOff, src, srcOff, fn) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 | (b1 & 15) << 8, t1 = b1 >> 4 | b2 << 4;
    if (t0 >= Q || t1 >= Q)
      throw new Error(`ML-KEM.${fn}: wrong publicKey modulus`);
    out[j] = t0;
    out[j + 1] = t1;
  }
}
function compressPack1(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i;
    const t0 = (p[j] - 833 ^ p[j] - 2497) >>> 31, t1 = (p[j + 1] - 833 ^ p[j + 1] - 2497) >>> 31, t2 = (p[j + 2] - 833 ^ p[j + 2] - 2497) >>> 31, t3 = (p[j + 3] - 833 ^ p[j + 3] - 2497) >>> 31, t4 = (p[j + 4] - 833 ^ p[j + 4] - 2497) >>> 31, t5 = (p[j + 5] - 833 ^ p[j + 5] - 2497) >>> 31, t6 = (p[j + 6] - 833 ^ p[j + 6] - 2497) >>> 31, t7 = (p[j + 7] - 833 ^ p[j + 7] - 2497) >>> 31;
    out[o] = t0 | t1 << 1 | t2 << 2 | t3 << 3 | t4 << 4 | t5 << 5 | t6 << 6 | t7 << 7;
  }
}
function unpackDecompress1(out, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = srcOff + i;
    const b0 = src[o];
    out[j] = -(b0 & 1) & 1665;
    out[j + 1] = -(b0 >> 1 & 1) & 1665;
    out[j + 2] = -(b0 >> 2 & 1) & 1665;
    out[j + 3] = -(b0 >> 3 & 1) & 1665;
    out[j + 4] = -(b0 >> 4 & 1) & 1665;
    out[j + 5] = -(b0 >> 5 & 1) & 1665;
    out[j + 6] = -(b0 >> 6 & 1) & 1665;
    out[j + 7] = -(b0 >> 7) & 1665;
  }
}
function compressPack4(out, outOff, p) {
  for (let i = 0; i < 128; i++) {
    const j = i << 1, o = outOff + i;
    const t0 = Math.imul(p[j], 1260) + 131068 >>> 18 & 15, t1 = Math.imul(p[j + 1], 1260) + 131068 >>> 18 & 15;
    out[o] = t0 | t1 << 4;
  }
}
function unpackDecompress4(out, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = i << 1, o = srcOff + i;
    const b0 = src[o];
    out[j] = Math.imul(b0 & 15, Q) + 8 >>> 4;
    out[j + 1] = Math.imul(b0 >> 4, Q) + 8 >>> 4;
  }
}
function compress10(x) {
  const u = (x << 10) + 1664, q = Math.imul(u >> 7, 20158) >> 19;
  return q + (3328 - (u - Math.imul(q, Q)) >>> 31) & 1023;
}
function compressPack10(out, outOff, p) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = compress10(p[j]), t1 = compress10(p[j + 1]), t2 = compress10(p[j + 2]), t3 = compress10(p[j + 3]);
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 2;
    out[o + 2] = t1 >> 6 | t2 << 4;
    out[o + 3] = t2 >> 4 | t3 << 6;
    out[o + 4] = t3 >> 2;
  }
}
function unpackDecompress10(out, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = Math.imul(b0 | (b1 & 3) << 8, Q) + 512 >>> 10;
    out[j + 1] = Math.imul(b1 >> 2 | (b2 & 15) << 6, Q) + 512 >>> 10;
    out[j + 2] = Math.imul(b2 >> 4 | (b3 & 63) << 4, Q) + 512 >>> 10;
    out[j + 3] = Math.imul(b3 >> 6 | b4 << 2, Q) + 512 >>> 10;
  }
}
function barrettCanon(v) {
  const q = Math.imul(v, 20159) + 33554432 >> 26;
  const r = v - Math.imul(q, Q) | 0;
  return r + (r >> 31 & Q) | 0;
}
function barrettLarge(v) {
  const q1 = Math.imul(v >> 14, 20159) + 2048 >> 12;
  const r1 = v - Math.imul(q1, Q) | 0;
  const q2 = Math.imul(r1, 20159) + 33554432 >> 26;
  return r1 - Math.imul(q2, Q) | 0;
}
function canonModQ(v) {
  const r = barrettLarge(v);
  return r + (r >> 31 & Q) | 0;
}
function baseMulAccum(acc, a, aOff, b, bOff) {
  const { gammasMont } = NTT_TABLES;
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    const a0 = a[aOff + i2];
    const a1 = a[aOff + i2 + 1];
    const b0 = b[bOff + i2];
    const b1 = b[bOff + i2 + 1];
    const p1 = Math.imul(a1, b1);
    const t1 = p1 - Math.imul(Math.imul(p1, QINV) << 16 >> 16, Q) >> 16;
    acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(t1, gammasMont[i]) | 0;
    acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
  }
}
function precomputeBaseMulG(vec, outG, K) {
  const { gammasMont } = NTT_TABLES;
  for (let j = 0; j < K; j++) {
    const vOff = j * N;
    const gOff = j * 128;
    for (let i = 0; i < 128; i++) {
      const p = Math.imul(vec[vOff + (i << 1) + 1], gammasMont[i]);
      outG[gOff + i] = p - Math.imul(Math.imul(p, QINV) << 16 >> 16, Q) >> 16;
    }
  }
}
function baseMulAccumG(acc, a, b, bOff, bG, bGOff) {
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    const a0 = a[i2];
    const a1 = a[i2 + 1];
    const b0 = b[bOff + i2];
    const b1 = b[bOff + i2 + 1];
    acc[i2] = acc[i2] + Math.imul(a0, b0) + Math.imul(a1, bG[bGOff + i]) | 0;
    acc[i2 + 1] = acc[i2 + 1] + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
  }
}
function baseMulDotG(out, a, aBase, b, bG, K) {
  for (let i = 0; i < 128; i++) {
    const i2 = i << 1;
    let c0 = 0;
    let c1 = 0;
    for (let j = 0; j < K; j++) {
      const aj = aBase + j * N + i2;
      const bj = j * N + i2;
      const a0 = a[aj];
      const a1 = a[aj + 1];
      const b0 = b[bj];
      const b1 = b[bj + 1];
      c0 = c0 + Math.imul(a0, b0) + Math.imul(a1, bG[j * 128 + i]) | 0;
      c1 = c1 + Math.imul(a0, b1) + Math.imul(a1, b0) | 0;
    }
    out[i2] = barrettLarge(c0);
    out[i2 + 1] = barrettLarge(c1);
  }
}
function reducePolyForINTT(acc) {
  for (let i = 0; i < N; i++)
    acc[i] = barrettLarge(acc[i]);
}
function newSponge() {
  return {
    s: new Int32Array(50),
    t: new Int32Array(50),
    tpl: new Int32Array(50),
    b: new Uint8Array(192)
  };
}
function cleanSponge(sp) {
  cleanBytes(sp.s, sp.t, sp.tpl, sp.b);
}
function writeBIState64(dst, s) {
  writeBILane(dst, 0, s[0], s[1]);
  writeBILane(dst, 8, ~s[2], ~s[3]);
  writeBILane(dst, 16, s[4], s[5]);
  writeBILane(dst, 24, s[6], s[7]);
  writeBILane(dst, 32, s[8], s[9]);
  writeBILane(dst, 40, s[10], s[11]);
  writeBILane(dst, 48, s[12], s[13]);
  writeBILane(dst, 56, ~s[14], ~s[15]);
}
function hashG33(sp, seed, k, out) {
  const { s, t } = sp;
  initLCState(s);
  xorBytesBI(s, 0, seed, 0, 4);
  const lo4 = unshuffle322(k | 1536);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  s[17] ^= 2147483648 | 0;
  _keccakP1600BI(s, t);
  writeBIState64(out, s);
}
function hashG64(sp, m, h, out) {
  const { s, t } = sp;
  initLCState(s);
  xorBytesBI(s, 0, m, 0, 4);
  xorBytesBI(s, 8, h, 0, 4);
  s[16] ^= 2;
  s[17] ^= 2147483649 | 0;
  _keccakP1600BI(s, t);
  writeBIState64(out, s);
}
function hashH(sp, ek, out) {
  keccakAbsorbBI(sp.s, sp.t, sp.b, 136, 6, ek);
  writeBIState(out, 0, sp.s, 4);
}
function hashJ(sp, z, ct, out) {
  keccakAbsorbBI(sp.s, sp.t, sp.b, 136, 31, z, ct);
  writeBIState(out, 0, sp.s, 4);
}
function initTpl32(tpl, seed, endWord) {
  initLCState(tpl);
  xorBytesBI(tpl, 0, seed, 0, 4);
  tpl[endWord] ^= 2147483648 | 0;
}
function sampleNTTFromTpl(sp, tpl, out, off, x, y) {
  const { s, t } = sp;
  s.set(tpl);
  const lo4 = unshuffle322(x | y << 8 | 2031616);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  let j = 0;
  while (j < N) {
    _keccakP1600BI(s, t);
    for (let lane = 0; lane < 21 && j < N; lane += 3) {
      const i0 = lane << 1;
      const m0 = KECCAK_LC_MASK >>> lane & 1 ? -1 : 0;
      const e0 = s[i0] ^ m0, o0 = s[i0 + 1] ^ m0;
      const m1 = KECCAK_LC_MASK >>> lane + 1 & 1 ? -1 : 0;
      const e1 = s[i0 + 2] ^ m1, o1 = s[i0 + 3] ^ m1;
      const m2 = KECCAK_LC_MASK >>> lane + 2 & 1 ? -1 : 0;
      const e2 = s[i0 + 4] ^ m2, o2 = s[i0 + 5] ^ m2;
      if (j <= 240) {
        const w0 = shuffle322(e0 & 65535 | o0 << 16);
        const w1 = shuffle322(e0 >>> 16 | o0 & 4294901760);
        const w2 = shuffle322(e1 & 65535 | o1 << 16);
        const w3 = shuffle322(e1 >>> 16 | o1 & 4294901760);
        const w4 = shuffle322(e2 & 65535 | o2 << 16);
        const w5 = shuffle322(e2 >>> 16 | o2 & 4294901760);
        let d;
        d = w0 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w0 >>> 12 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = (w0 >>> 24 | w1 << 8) & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w1 >>> 4 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w1 >>> 16 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = (w1 >>> 28 | w2 << 4) & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w2 >>> 8 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w2 >>> 20;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w3 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w3 >>> 12 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = (w3 >>> 24 | w4 << 8) & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w4 >>> 4 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w4 >>> 16 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = (w4 >>> 28 | w5 << 4) & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w5 >>> 8 & 4095;
        out[off + j] = d;
        j += d - Q >>> 31;
        d = w5 >>> 20;
        out[off + j] = d;
        j += d - Q >>> 31;
      } else {
        const b = sp.b;
        writeBILane(b, 0, e0, o0);
        writeBILane(b, 8, e1, o1);
        writeBILane(b, 16, e2, o2);
        for (let p = 0; p < 24 && j < N; p += 3) {
          const d1 = b[p] | (b[p + 1] & 15) << 8;
          if (d1 < Q)
            out[off + j++] = d1;
          const d2 = b[p + 1] >> 4 | b[p + 2] << 4;
          if (d2 < Q && j < N)
            out[off + j++] = d2;
        }
      }
    }
  }
}
function cbd2(out, off, buf) {
  for (let i = 0; i < 32; i++) {
    const o = i << 2, j = off + (i << 3);
    const t = buf[o] | buf[o + 1] << 8 | buf[o + 2] << 16 | buf[o + 3] << 24;
    const d = (t & 1431655765) + (t >>> 1 & 1431655765);
    out[j] = (d & 3) - (d >>> 2 & 3);
    out[j + 1] = (d >>> 4 & 3) - (d >>> 6 & 3);
    out[j + 2] = (d >>> 8 & 3) - (d >>> 10 & 3);
    out[j + 3] = (d >>> 12 & 3) - (d >>> 14 & 3);
    out[j + 4] = (d >>> 16 & 3) - (d >>> 18 & 3);
    out[j + 5] = (d >>> 20 & 3) - (d >>> 22 & 3);
    out[j + 6] = (d >>> 24 & 3) - (d >>> 26 & 3);
    out[j + 7] = (d >>> 28 & 3) - (d >>> 30 & 3);
  }
}
function sampleCBD2(sp, tpl, out, off, nonce) {
  const { s, t, b } = sp;
  s.set(tpl);
  const lo4 = unshuffle322(nonce | 7936);
  s[8] ^= lo4 & 65535;
  s[9] ^= lo4 >>> 16;
  _keccakP1600BI(s, t);
  unpackBILanes(b, 0, s, 16);
  cbd2(out, off, b);
}
function selectKey(cipherText, cipherText2, Khat, Kbar) {
  let diff = 0;
  for (let i = 0; i < cipherText.length; i++)
    diff |= cipherText[i] ^ cipherText2[i];
  const mask = diff - 1 >> 31 & 255;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++)
    out[i] = Kbar[i] ^ mask & (Khat[i] ^ Kbar[i]);
  return out;
}
function createKyber(params, coders) {
  const { K, du, dv } = params;
  const { cPackU, uDecompU, cPackV, uDecompV, cbd1 } = coders;
  const dkPkeLen = 384 * K;
  const pkLen = dkPkeLen + 32;
  const skLen = 2 * dkPkeLen + 96;
  const duBytes = 32 * du;
  const dvBytes = 32 * dv;
  const ctLen = K * duBytes + dvBytes;
  const msgLen = 32;
  const seedLen = 64;
  const encryptCore = (tHat, A, rho, msg, seed, sponge) => {
    const rHatLen = K * N;
    const rHatGLen = K * 128;
    const baseTmp = rHatLen + rHatGLen;
    const basePolyE = baseTmp + N;
    const baseTplSeed = basePolyE + N;
    const slabLen = A === null ? baseTplSeed + 50 + N + 50 : baseTplSeed + 50;
    const slab = new Int32Array(slabLen);
    const rHat = slab.subarray(0, rHatLen);
    const rHatG = slab.subarray(rHatLen, baseTmp);
    const tmp = slab.subarray(baseTmp, basePolyE);
    const polyE = slab.subarray(basePolyE, baseTplSeed);
    const tplSeed = slab.subarray(baseTplSeed, baseTplSeed + 50);
    const polyA = A === null ? slab.subarray(baseTplSeed + 50, baseTplSeed + 50 + N) : null;
    const tplA = A === null ? slab.subarray(baseTplSeed + 50 + N, slabLen) : null;
    try {
      initTpl32(tplSeed, seed, 33);
      if (tplA !== null)
        initTpl32(tplA, rho, 41);
      for (let i = 0; i < K; i++) {
        cbd1(sponge, tplSeed, rHat, i * N, i);
        nttForward(rHat, i * N);
      }
      precomputeBaseMulG(rHat, rHatG, K);
      const cipherText = new Uint8Array(ctLen);
      for (let i = 0; i < K; i++) {
        if (A !== null) {
          baseMulDotG(tmp, A, i * K * N, rHat, rHatG, K);
        } else {
          tmp.fill(0);
          for (let j = 0; j < K; j++) {
            sampleNTTFromTpl(sponge, tplA, polyA, 0, i, j);
            baseMulAccumG(tmp, polyA, rHat, j * N, rHatG, j * 128);
          }
          reducePolyForINTT(tmp);
        }
        nttInverse(tmp, 0);
        sampleCBD2(sponge, tplSeed, polyE, 0, K + i);
        for (let m = 0; m < N; m++)
          tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
        cPackU(cipherText, i * duBytes, tmp);
      }
      baseMulDotG(tmp, tHat, 0, rHat, rHatG, K);
      nttInverse(tmp, 0);
      sampleCBD2(sponge, tplSeed, polyE, 0, 2 * K);
      for (let m = 0; m < N; m++)
        tmp[m] = tmp[m] + polyE[m] | 0;
      unpackDecompress1(polyE, msg, 0);
      for (let m = 0; m < N; m++)
        tmp[m] = barrettCanon(tmp[m] + polyE[m] | 0);
      cPackV(cipherText, K * duBytes, tmp);
      return cipherText;
    } finally {
      slab.fill(0);
    }
  };
  const decryptCore = (cipherText, privateKey) => {
    const slab = new Int32Array(3 * N);
    const tmp = slab.subarray(0, N);
    const polyU = slab.subarray(N, 2 * N);
    const polyS = slab.subarray(2 * N, 3 * N);
    try {
      for (let i = 0; i < K; i++) {
        uDecompU(polyU, cipherText, i * duBytes);
        nttForward(polyU, 0);
        unpack12(polyS, 0, privateKey, i * 384);
        baseMulAccum(tmp, polyS, 0, polyU, 0);
      }
      reducePolyForINTT(tmp);
      nttInverse(tmp, 0);
      uDecompV(polyU, cipherText, K * duBytes);
      for (let m = 0; m < N; m++)
        polyU[m] = barrettCanon(polyU[m] - tmp[m] | 0);
      const msg = new Uint8Array(msgLen);
      compressPack1(msg, 0, polyU);
      return msg;
    } finally {
      slab.fill(0);
    }
  };
  const decapsCore = (cipherText, secretKey, tHat, A, rho, pkHash, sponge) => {
    const z = secretKey.subarray(skLen - 32, skLen);
    const kr = new Uint8Array(64);
    const Kbar = new Uint8Array(32);
    let msg;
    let cipherText2;
    try {
      msg = decryptCore(cipherText, secretKey);
      hashG64(sponge, msg, pkHash, kr);
      cipherText2 = encryptCore(tHat, A, rho, msg, kr.subarray(32, 64), sponge);
      hashJ(sponge, z, cipherText, Kbar);
      return selectKey(cipherText, cipherText2, kr.subarray(0, 32), Kbar);
    } finally {
      cleanBytes(kr, Kbar, msg, cipherText2);
    }
  };
  const kemLengths = Object.freeze({
    secretKey: skLen,
    publicKey: pkLen,
    cipherText: ctLen,
    seed: seedLen,
    msg: msgLen,
    msgRand: msgLen
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-kem" }),
    lengths: kemLengths,
    keygen: (seed) => {
      const ownSeed = seed === void 0;
      const s = ownSeed ? randomBytes3(seedLen) : seed;
      const sponge = newSponge();
      const seedHash = new Uint8Array(64);
      const sHatLen = K * N;
      const sHatGLen = K * 128;
      const slab = new Int32Array(sHatLen + sHatGLen + 3 * N + 100);
      const sHat = slab.subarray(0, sHatLen);
      const sHatG = slab.subarray(sHatLen, sHatLen + sHatGLen);
      const polyE = slab.subarray(sHatLen + sHatGLen, sHatLen + sHatGLen + N);
      const polyA = slab.subarray(sHatLen + sHatGLen + N, sHatLen + sHatGLen + 2 * N);
      const acc = slab.subarray(sHatLen + sHatGLen + 2 * N, sHatLen + sHatGLen + 3 * N);
      const tplSigma = slab.subarray(sHatLen + sHatGLen + 3 * N, sHatLen + sHatGLen + 3 * N + 50);
      const tplRho = slab.subarray(sHatLen + sHatGLen + 3 * N + 50);
      const publicKeyHash = new Uint8Array(32);
      try {
        abytesDoc(s, seedLen, "seed");
        hashG33(sponge, s.subarray(0, 32), K, seedHash);
        const rho = seedHash.subarray(0, 32);
        const sigma = seedHash.subarray(32, 64);
        initTpl32(tplSigma, sigma, 33);
        initTpl32(tplRho, rho, 41);
        const publicKey = new Uint8Array(pkLen);
        const secretKey = new Uint8Array(skLen);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, tplSigma, sHat, i * N, i);
          nttForward(sHat, i * N);
          const base = i * N;
          for (let m = 0; m < N; m++)
            sHat[base + m] = barrettCanon(sHat[base + m]);
          pack12(secretKey, i * 384, sHat, base);
        }
        precomputeBaseMulG(sHat, sHatG, K);
        for (let i = 0; i < K; i++) {
          cbd1(sponge, tplSigma, polyE, 0, K + i);
          nttForward(polyE, 0);
          acc.fill(0);
          for (let j = 0; j < K; j++) {
            sampleNTTFromTpl(sponge, tplRho, polyA, 0, j, i);
            baseMulAccumG(acc, polyA, sHat, j * N, sHatG, j * 128);
          }
          for (let m = 0; m < N; m++)
            acc[m] = canonModQ(acc[m] + polyE[m] | 0);
          pack12(publicKey, i * 384, acc, 0);
        }
        publicKey.set(rho, dkPkeLen);
        hashH(sponge, publicKey, publicKeyHash);
        secretKey.set(publicKey, dkPkeLen);
        secretKey.set(publicKeyHash, dkPkeLen + pkLen);
        secretKey.set(s.subarray(32, 64), skLen - 32);
        return { publicKey, secretKey };
      } finally {
        cleanSponge(sponge);
        cleanBytes(seedHash, slab, publicKeyHash);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, skLen, "secretKey");
      return Uint8Array.from(secretKey.subarray(dkPkeLen, dkPkeLen + pkLen));
    },
    encapsulate: (publicKey, msg) => {
      const ownMsg = msg === void 0;
      const m = ownMsg ? randomBytes3(msgLen) : msg;
      const sponge = newSponge();
      const kr = new Uint8Array(64);
      const pkHash = new Uint8Array(32);
      const tHat = new Int32Array(K * N);
      try {
        publicKey = copyBytes2(abytesDoc(publicKey, pkLen, "publicKey"));
        abytesDoc(m, msgLen, "message");
        for (let i = 0; i < K; i++)
          unpack12Checked(tHat, i * N, publicKey, i * 384, "encapsulate");
        hashH(sponge, publicKey, pkHash);
        hashG64(sponge, m, pkHash, kr);
        const cipherText = encryptCore(tHat, null, publicKey.subarray(dkPkeLen), m, kr.subarray(32, 64), sponge);
        return {
          cipherText,
          sharedSecret: copyBytes2(kr.subarray(0, 32))
        };
      } finally {
        cleanSponge(sponge);
        cleanBytes(kr, pkHash, tHat);
        if (ownMsg)
          m.fill(0);
      }
    },
    decapsulate: (cipherText, secretKey) => {
      abytesDoc(secretKey, skLen, "secretKey");
      cipherText = copyBytes2(abytesDoc(cipherText, ctLen, "cipherText"));
      const ek = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
      const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
      const sponge = newSponge();
      const ekHash = new Uint8Array(32);
      const tHat = new Int32Array(K * N);
      try {
        hashH(sponge, ek, ekHash);
        if (!equalBytes(ekHash, storedHash))
          throw new Error("invalid secretKey: hash check failed");
        for (let i = 0; i < K; i++)
          unpack12(tHat, i * N, ek, i * 384);
        return decapsCore(cipherText, secretKey, tHat, null, ek.subarray(dkPkeLen), storedHash, sponge);
      } finally {
        cleanSponge(sponge);
        cleanBytes(ekHash, tHat);
      }
    },
    /**
     * Experimental prototype: pre-expand a public key so repeated encapsulate/decapsulate
     * against the same key skip re-validation, H(ek), t̂ decoding and the K² SampleNTT
     * XOF expansions of Â. Only public data is cached; see {@link KEMPrepared}.
     */
    prepare: (publicKey) => {
      abytesDoc(publicKey, pkLen, "publicKey");
      const ek = copyBytes2(publicKey);
      const tHat = new Int32Array(K * N);
      for (let i = 0; i < K; i++)
        unpack12Checked(tHat, i * N, ek, i * 384, "prepare");
      const publicKeyHash = new Uint8Array(32);
      const A = new Int32Array(K * K * N);
      const rho = ek.subarray(dkPkeLen);
      const prepSponge = newSponge();
      try {
        hashH(prepSponge, ek, publicKeyHash);
        initTpl32(prepSponge.tpl, rho, 41);
        for (let i = 0; i < K; i++)
          for (let j = 0; j < K; j++)
            sampleNTTFromTpl(prepSponge, prepSponge.tpl, A, (i * K + j) * N, i, j);
      } finally {
        cleanSponge(prepSponge);
      }
      let cleaned = false;
      return Object.freeze({
        publicKey: ek,
        encapsulate: (msg) => {
          if (cleaned)
            throw new Error("ML-KEM.encapsulate: prepared key used after clean()");
          const ownMsg = msg === void 0;
          const m = ownMsg ? randomBytes3(msgLen) : msg;
          const sponge = newSponge();
          const kr = new Uint8Array(64);
          try {
            abytesDoc(m, msgLen, "message");
            hashG64(sponge, m, publicKeyHash, kr);
            const cipherText = encryptCore(tHat, A, null, m, kr.subarray(32, 64), sponge);
            return {
              cipherText,
              sharedSecret: copyBytes2(kr.subarray(0, 32))
            };
          } finally {
            cleanSponge(sponge);
            kr.fill(0);
            if (ownMsg)
              m.fill(0);
          }
        },
        decapsulate: (cipherText, secretKey) => {
          if (cleaned)
            throw new Error("ML-KEM.decapsulate: prepared key used after clean()");
          abytesDoc(secretKey, skLen, "secretKey");
          cipherText = copyBytes2(abytesDoc(cipherText, ctLen, "cipherText"));
          const ekEmbedded = secretKey.subarray(dkPkeLen, dkPkeLen + pkLen);
          const storedHash = secretKey.subarray(dkPkeLen + pkLen, skLen - 32);
          if (!equalBytes(ekEmbedded, ek) || !equalBytes(storedHash, publicKeyHash))
            throw new Error("ML-KEM.decapsulate: secretKey does not match prepared publicKey");
          const sponge = newSponge();
          try {
            return decapsCore(cipherText, secretKey, tHat, A, null, publicKeyHash, sponge);
          } finally {
            cleanSponge(sponge);
          }
        },
        clean: () => {
          if (!cleaned) {
            cleanBytes(tHat, A);
            cleaned = true;
          }
        }
      });
    }
  });
}
var ml_kem768 = /* @__PURE__ */ (() => createKyber(PARAMS[768], {
  cPackU: compressPack10,
  uDecompU: unpackDecompress10,
  cPackV: compressPack4,
  uDecompV: unpackDecompress4,
  cbd1: sampleCBD2
}))();

// node_modules/@noble/post-quantum/hybrid.js
var validateKEM = (kem, title) => {
  const k = aobject3(kem, title);
  aobject3(k.lengths, `${title}.lengths`);
  afunction(k.keygen, `${title}.keygen`);
  afunction(k.getPublicKey, `${title}.getPublicKey`);
  afunction(k.encapsulate, `${title}.encapsulate`);
  afunction(k.decapsulate, `${title}.decapsulate`);
  return k;
};
function ecKeygen(curve, allowZeroKey = false) {
  const c = aobject3(curve, "curve");
  aobject3(c.lengths, "curve.lengths");
  afunction(c.keygen, "curve.keygen");
  afunction(c.getPublicKey, "curve.getPublicKey");
  abool2(allowZeroKey, "allowZeroKey");
  const lengths = curve.lengths;
  let keygen = curve.keygen;
  if (allowZeroKey) {
    if (!("getSharedSecret" in curve && "sign" in curve && "verify" in curve))
      throw new Error("allowZeroKey requires a Weierstrass curve");
    const wCurve = curve;
    const Fn = wCurve.Point.Fn;
    keygen = (seed = randomBytes3(lengths.seed)) => {
      abytes(seed, lengths.seed, "seed");
      const seedScalar = Fn.isLE ? bytesToNumberLE(seed) : bytesToNumberBE(seed);
      const secretKey = Fn.toBytes(Fn.create(seedScalar));
      return {
        secretKey,
        publicKey: curve.getPublicKey(secretKey)
      };
    };
  }
  return {
    lengths: { secretKey: lengths.secretKey, publicKey: lengths.publicKey, seed: lengths.seed },
    keygen: (seed) => {
      const keys = keygen(seed);
      const aliasesSeed = seed !== void 0 && keys.secretKey.buffer === seed.buffer;
      return {
        secretKey: aliasesSeed ? copyBytes2(keys.secretKey) : keys.secretKey,
        publicKey: keys.publicKey
      };
    },
    getPublicKey: (secretKey) => curve.getPublicKey(secretKey)
  };
}
function _ecdhKem(curve, allowZeroKey = false) {
  const kg = ecKeygen(curve, allowZeroKey);
  if (!curve.getSharedSecret)
    throw new Error("wrong curve");
  const hasPrefix = Object.prototype.hasOwnProperty.call(curve.lengths, "publicKeyHasPrefix") && curve.lengths.publicKeyHasPrefix === true;
  const decapsulate = (cipherText, secretKey) => {
    const res = curve.getSharedSecret(secretKey, cipherText);
    return hasPrefix ? res.subarray(1) : res;
  };
  return {
    lengths: { ...kg.lengths, msg: kg.lengths.seed, cipherText: kg.lengths.publicKey },
    keygen: kg.keygen,
    getPublicKey: kg.getPublicKey,
    encapsulate(publicKey, rand = randomBytes3(curve.lengths.seed)) {
      const seed = copyBytes2(rand);
      let ek = void 0;
      try {
        ek = kg.keygen(seed).secretKey;
        const sharedSecret = decapsulate(publicKey, ek);
        const cipherText = curve.getPublicKey(ek);
        return { sharedSecret, cipherText };
      } finally {
        cleanBytes(seed);
        if (ek)
          cleanBytes(ek);
      }
    },
    decapsulate
  };
}
function positiveLength(value, title) {
  const length = anumber(value, title);
  if (length === 0)
    throw new RangeError(`"${title}" expected integer greater than 0, got 0`);
  return length;
}
function splitLengths(lst, name) {
  const coder = splitCoder(name, ...lst.map((i) => {
    if (typeof i.lengths[name] !== "number")
      throw new Error("wrong length: " + name);
    return positiveLength(i.lengths[name], name);
  }));
  positiveLength(coder.bytesLen, name);
  return coder;
}
function expandSeedXof(xof) {
  return (seed, seedLen) => xof(seed, {
    dkLen: anumber(seedLen, "seedLen")
  });
}
function combineKeys(realSeedLen, expandSeed_, ...ck_) {
  const expandSeed = expandSeed_;
  const ck = ck_;
  const seedCoder = splitLengths(ck, "seed");
  const pkCoder = splitLengths(ck, "publicKey");
  const rootSeedLen = positiveLength(realSeedLen === void 0 ? seedCoder.bytesLen : realSeedLen, "realSeedLen");
  function expandDecapsulationKey(seed) {
    abytes(seed, rootSeedLen);
    const expandedRaw = expandSeed(seed, seedCoder.bytesLen);
    const expandedSeed = expandedRaw.buffer === seed.buffer ? copyBytes2(expandedRaw) : expandedRaw;
    const expanded = [];
    const keySecret = [];
    const secretKey = [];
    const publicKey = [];
    let ok = false;
    try {
      for (const part of seedCoder.decode(expandedSeed))
        expanded.push(copyBytes2(part));
      for (let i = 0; i < ck.length; i++) {
        const keys = ck[i].keygen(expanded[i]);
        keySecret.push(keys.secretKey);
        secretKey.push(copyBytes2(keys.secretKey));
        publicKey.push(keys.publicKey);
      }
      ok = true;
      return { secretKey, publicKey };
    } finally {
      cleanBytes(expandedSeed, expanded, keySecret);
      if (!ok)
        cleanBytes(secretKey);
    }
  }
  const keygen = (seed) => {
    const root = seed === void 0 ? randomBytes3(rootSeedLen) : copyBytes2(seed);
    let res;
    try {
      const { publicKey: pk, secretKey } = expandDecapsulationKey(root);
      try {
        res = {
          secretKey: root,
          publicKey: pkCoder.encode(pk)
        };
      } finally {
        cleanBytes(pk, secretKey);
      }
      return res;
    } finally {
      if (!res)
        cleanBytes(root);
    }
  };
  return {
    info: { lengths: { seed: rootSeedLen, publicKey: pkCoder.bytesLen, secretKey: rootSeedLen } },
    // Composite secret keys are root seeds, so public-key derivation reruns key expansion from
    // that seed instead of decoding a packed child-secret-key structure.
    getPublicKey: (secretKey) => {
      abytes(secretKey, rootSeedLen, "secretKey");
      const keys = keygen(secretKey);
      cleanBytes(keys.secretKey);
      return keys.publicKey;
    },
    keygen,
    expandDecapsulationKey,
    realSeedLen: rootSeedLen
  };
}
function combineKEMS(realSeedLen, realMsgLen, expandSeed, combiner, ...kems) {
  if (realSeedLen !== void 0)
    positiveLength(realSeedLen, "realSeedLen");
  if (realMsgLen !== void 0)
    positiveLength(realMsgLen, "realMsgLen");
  if (typeof expandSeed !== "function")
    throw new TypeError('"expandSeed" expected function, got type=' + typeof expandSeed);
  if (typeof combiner !== "function")
    throw new TypeError('"combiner" expected function, got type=' + typeof combiner);
  const rawCombiner = combiner;
  const rawKems = kems;
  if (rawKems.length === 0)
    throw new RangeError("combineKEMS requires at least one KEM");
  for (let i = 0; i < rawKems.length; i++)
    validateKEM(rawKems[i], `kems[${i}]`);
  const keys = combineKeys(realSeedLen, expandSeed, ...rawKems);
  const ctCoder = splitLengths(rawKems, "cipherText");
  const pkCoder = splitLengths(rawKems, "publicKey");
  const msgCoder = splitLengths(rawKems, "msg");
  const sharedSecretLen = positiveLength(realMsgLen === void 0 ? msgCoder.bytesLen : realMsgLen, "realMsgLen");
  const lengths = Object.freeze({
    ...keys.info.lengths,
    msg: sharedSecretLen,
    msgRand: msgCoder.bytesLen,
    cipherText: ctCoder.bytesLen
  });
  const combine = (publicKeys, cipherTexts, sharedSecrets) => {
    const combined = rawCombiner(publicKeys, cipherTexts, sharedSecrets);
    try {
      return copyBytes2(abytes(combined, sharedSecretLen, "sharedSecret"));
    } catch (error) {
      if (isBytes(combined)) {
        const overlaps = (value) => combined.buffer === value.buffer && combined.byteOffset < value.byteOffset + value.byteLength && value.byteOffset < combined.byteOffset + combined.byteLength;
        const aliasesPublicInput = publicKeys.some(overlaps) || cipherTexts.some(overlaps);
        if (!aliasesPublicInput)
          cleanBytes(combined);
      }
      throw error;
    }
  };
  return Object.freeze({
    lengths,
    getPublicKey: keys.getPublicKey,
    keygen: keys.keygen,
    encapsulate(pk, randomness = randomBytes3(msgCoder.bytesLen)) {
      const pks = pkCoder.decode(pk);
      const rand = msgCoder.decode(randomness);
      const sharedSecret = [];
      const cipherText = [];
      try {
        for (let i = 0; i < rawKems.length; i++) {
          const enc = rawKems[i].encapsulate(pks[i], rand[i]);
          sharedSecret.push(enc.sharedSecret);
          cipherText.push(enc.cipherText);
        }
        const encodedCipherText = ctCoder.encode(cipherText);
        return {
          // Detach the combiner result before cleanup: a caller-provided combiner may alias one of
          // the child sharedSecret buffers, and those child buffers are zeroized immediately below.
          sharedSecret: combine(pks, cipherText, sharedSecret),
          cipherText: encodedCipherText
        };
      } finally {
        cleanBytes(sharedSecret, cipherText);
      }
    },
    decapsulate(ct, seed) {
      const cts = ctCoder.decode(ct);
      const { publicKey, secretKey } = keys.expandDecapsulationKey(seed);
      const sharedSecret = [];
      try {
        for (let i = 0; i < rawKems.length; i++)
          sharedSecret.push(rawKems[i].decapsulate(cts[i], secretKey[i]));
        return combine(publicKey, cts, sharedSecret);
      } finally {
        cleanBytes(secretKey, sharedSecret);
      }
    }
  });
}
var x25519kem = /* @__PURE__ */ _ecdhKem(x25519);
var ml_kem768_x25519 = /* @__PURE__ */ (() => combineKEMS(
  32,
  32,
  expandSeedXof(shake256),
  // Awesome label, so much escaping hell in a single line.
  (pk, ct, ss) => sha3_256(concatBytes2(ss[0], ss[1], ct[1], pk[1], asciiToBytes("\\.//^\\"))),
  ml_kem768,
  x25519kem
))();

// src/pqc.ts
var encoder2 = new TextEncoder();
var MAGIC_VLTQ = encoder2.encode("VLTQ");
var HKDF_INFO = encoder2.encode("VLTQ-v1-MLKEM768-X25519-AES256GCM");
var VLTQ_VERSION = 1;
var VLTQ_SUITE_ID = 1;
var VLTQ_SUITE_NAME = "ml_kem768_x25519";
var XWING_PUBLIC_KEY_LEN = 1216;
var XWING_SECRET_KEY_LEN = 32;
var XWING_CIPHERTEXT_LEN = 1120;
var PUB_FORMAT = "VLTQ-PUB";
var KEY_FORMAT = "VLTQ-KEY";
var PREFIX_LEN = 4 + 1 + 1 + 2;
var IV_LEN = 12;
var TAG_LEN = 16;
var MIN_VLT2_LEN = 4 + 12 + 16;
var HEADER_LEN = PREFIX_LEN + XWING_CIPHERTEXT_LEN + IV_LEN;
var MIN_VLTQ_LEN = HEADER_LEN + MIN_VLT2_LEN + TAG_LEN;
function toBytes(input2) {
  const out = new Uint8Array(new ArrayBuffer(input2.byteLength));
  out.set(input2);
  return out;
}
function generatePqcKeyPair() {
  const kp = ml_kem768_x25519.keygen();
  return {
    publicKey: toBytes(kp.publicKey),
    secretKey: toBytes(kp.secretKey)
  };
}
function serializePublicKey(publicKey) {
  if (publicKey.length !== XWING_PUBLIC_KEY_LEN) {
    throw new Error(`Invalid PQC public key length (expected ${XWING_PUBLIC_KEY_LEN} bytes).`);
  }
  return JSON.stringify(
    {
      format: PUB_FORMAT,
      version: VLTQ_VERSION,
      suite: VLTQ_SUITE_NAME,
      publicKey: toBase64(publicKey)
    },
    null,
    2
  );
}
function serializeSecretKey(secretKey) {
  if (secretKey.length !== XWING_SECRET_KEY_LEN) {
    throw new Error(`Invalid PQC private key length (expected ${XWING_SECRET_KEY_LEN} bytes).`);
  }
  return JSON.stringify(
    {
      format: KEY_FORMAT,
      version: VLTQ_VERSION,
      suite: VLTQ_SUITE_NAME,
      secretKey: toBase64(secretKey)
    },
    null,
    2
  );
}
function parsePublicKeyJson(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("PQC public key file is not valid JSON.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid PQC public key file format.");
  }
  const obj = parsed;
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
function parseSecretKeyJson(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("PQC private key file is not valid JSON.");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Invalid PQC private key file format.");
  }
  const obj = parsed;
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
function isVltQ(payload) {
  return payload.length >= MIN_VLTQ_LEN && MAGIC_VLTQ.every((b, i) => payload[i] === b);
}
async function deriveOuterKey(sharedSecret, iv) {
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
async function wrapWithPqc(innerVlt2, publicKey) {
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
  header[6] = cipherText.length >> 8 & 255;
  header[7] = cipherText.length & 255;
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
async function unwrapWithPqc(payload, secretKey) {
  if (!isVltQ(payload)) {
    throw new Error("This is not a VLTQ post-quantum wrapped payload.");
  }
  if (secretKey.length !== XWING_SECRET_KEY_LEN) {
    throw new Error(`Invalid PQC private key length (expected ${XWING_SECRET_KEY_LEN} bytes).`);
  }
  const version = payload[4];
  const suite = payload[5];
  const kemCtLen = payload[6] << 8 | payload[7];
  if (version !== VLTQ_VERSION || suite !== VLTQ_SUITE_ID || kemCtLen !== XWING_CIPHERTEXT_LEN) {
    throw new Error("Unsupported VLTQ version or cipher suite.");
  }
  const header = payload.slice(0, HEADER_LEN);
  const kemCt = header.slice(PREFIX_LEN, PREFIX_LEN + XWING_CIPHERTEXT_LEN);
  const iv = header.slice(PREFIX_LEN + XWING_CIPHERTEXT_LEN, HEADER_LEN);
  let inner;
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
async function encryptVltQ(data, password2, salt, publicKey) {
  const innerVlt2 = await encrypt(data, password2, salt);
  return wrapWithPqc(innerVlt2, publicKey);
}
async function decryptVltQ(payload, password2, salt, secretKey) {
  if (!isVltQ(payload)) {
    throw new Error("Only VLTQ (post-quantum layered) encrypted data is accepted. Old formats are disabled.");
  }
  const innerVlt2 = await unwrapWithPqc(payload, secretKey);
  return decrypt(innerVlt2, password2, salt);
}

// src/db.ts
var MAX_LABEL_LENGTH = 200;
var MIN_VLT2_BYTES = 4 + 12 + 16;
var VLTQ_VERSION2 = 1;
var VLTQ_SUITE_XWING = 1;
var XWING_CT_LEN = 1120;
var VLTQ_HEADER_LEN = 4 + 1 + 1 + 2 + XWING_CT_LEN + 12;
var MIN_VLTQ_BYTES = VLTQ_HEADER_LEN + MIN_VLT2_BYTES + 16;
var BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
var CONTROL_CHARS_RE = /[\x00-\x1F\x7F]/;
var SQLITE_MAGIC = new TextEncoder().encode("SQLite format 3\0");
var EXPECTED_COLUMNS = ["id", "label", "encryption", "encrypted_at"];
function validateLabel(label) {
  if (typeof label !== "string")
    throw new Error("Label must be a string.");
  const trimmed = label.trim();
  if (!trimmed)
    throw new Error("Enter a label.");
  if (trimmed.length > MAX_LABEL_LENGTH)
    throw new Error(`Label must be at most ${MAX_LABEL_LENGTH} characters.`);
  if (CONTROL_CHARS_RE.test(trimmed))
    throw new Error("Label must not contain control characters.");
  return trimmed;
}
function bytesToBase64(bytes) {
  let s = "";
  for (let i = 0; i < bytes.length; i += 32768)
    s += String.fromCharCode(...bytes.subarray(i, i + 32768));
  return btoa(s);
}
function validateVaultPayload(encryption) {
  if (typeof encryption !== "string")
    throw new Error("Encrypted payload must be a Base64 string.");
  const compact = encryption.replace(/\s+/g, "");
  if (!compact || compact.length % 4 !== 0 || !BASE64_RE.test(compact))
    throw new Error("Encrypted payload is not valid Base64.");
  let bytes;
  try {
    bytes = Uint8Array.from(atob(compact), (c) => c.charCodeAt(0));
  } catch {
    throw new Error("Encrypted payload is not valid Base64.");
  }
  if (bytesToBase64(bytes) !== compact)
    throw new Error("Encrypted payload is not valid canonical Base64.");
  const magic = String.fromCharCode(bytes[0], bytes[1], bytes[2], bytes[3]);
  if (magic === "VLT1")
    throw new Error("Legacy VLT1 payloads are disabled. Only VLTQ (post-quantum layered) payloads are allowed.");
  if (magic === "VLT2")
    throw new Error("Standalone VLT2 payloads are disabled. Only VLTQ (post-quantum layered) payloads are allowed.");
  if (magic === "VLT3")
    throw new Error("Legacy VLT3 payloads are disabled. Only VLTQ (post-quantum layered) payloads are allowed.");
  if (magic === "VLTQ") {
    if (bytes.length < MIN_VLTQ_BYTES)
      throw new Error("Truncated VLTQ post-quantum encrypted payload.");
    const version = bytes[4];
    const suite = bytes[5];
    const kemCtLen = bytes[6] << 8 | bytes[7];
    if (version !== VLTQ_VERSION2 || suite !== VLTQ_SUITE_XWING || kemCtLen !== XWING_CT_LEN)
      throw new Error("Unsupported VLTQ version or cipher suite.");
    return compact;
  }
  throw new Error("Only VLTQ (post-quantum layered) salt-free encrypted payloads can be stored.");
}
function verifySqliteBytes(bytes) {
  if (bytes.length === 0) return;
  if (bytes.length < SQLITE_MAGIC.length || SQLITE_MAGIC.some((b, i) => bytes[i] !== b)) {
    throw new Error("The selected file is not a valid SQLite 3 database.");
  }
}
function escapeLike(value) {
  return value.replace(/[\\%_]/g, "\\$&");
}
var VaultDb = class {
  db;
  constructor(SQL, initialBytes) {
    if (initialBytes && initialBytes.length > 0) {
      verifySqliteBytes(initialBytes);
    }
    try {
      this.db = new SQL.Database(initialBytes && initialBytes.length > 0 ? initialBytes : void 0);
    } catch {
      throw new Error("Could not open the selected SQLite database.");
    }
    try {
      this.db.run(`
        CREATE TABLE IF NOT EXISTS encryptions (
          id           INTEGER PRIMARY KEY AUTOINCREMENT,
          label        TEXT    NOT NULL CHECK (length(trim(label)) > 0 AND length(label) <= ${MAX_LABEL_LENGTH}),
          encryption   TEXT    NOT NULL CHECK (length(encryption) >= 44),
          encrypted_at TEXT    NOT NULL
        );
      `);
      this.verifySchema();
    } catch (e) {
      this.db.close();
      throw e;
    }
  }
  verifySchema() {
    const stmt = this.db.prepare("PRAGMA table_info(encryptions)");
    const cols = [];
    try {
      while (stmt.step()) {
        const row = stmt.getAsObject();
        cols.push(String(row.name));
      }
    } finally {
      stmt.free();
    }
    if (cols.length !== EXPECTED_COLUMNS.length || EXPECTED_COLUMNS.some((col, i) => cols[i] !== col)) {
      throw new Error("Existing 'encryptions' table does not match Vault's salt-free schema.");
    }
  }
  list(query = "") {
    const trimmed = query.trim();
    const sql = trimmed ? "SELECT id, label, encrypted_at FROM encryptions WHERE label LIKE ? ESCAPE '\\' ORDER BY id DESC" : "SELECT id, label, encrypted_at FROM encryptions ORDER BY id DESC";
    const stmt = this.db.prepare(sql);
    const out = [];
    try {
      if (trimmed) stmt.bind([`%${escapeLike(trimmed)}%`]);
      while (stmt.step()) {
        const row = stmt.getAsObject();
        out.push({
          id: Number(row.id),
          label: String(row.label),
          encrypted_at: String(row.encrypted_at)
        });
      }
    } finally {
      stmt.free();
    }
    return out;
  }
  get(id) {
    const stmt = this.db.prepare(
      "SELECT id, label, encryption, encrypted_at FROM encryptions WHERE id = ?"
    );
    try {
      stmt.bind([id]);
      if (!stmt.step()) return void 0;
      const row = stmt.getAsObject();
      return {
        id: Number(row.id),
        label: String(row.label),
        encryption: String(row.encryption),
        encrypted_at: String(row.encrypted_at)
      };
    } finally {
      stmt.free();
    }
  }
  create(label, encryption) {
    const validLabel = validateLabel(label);
    const validEncryption = validateVaultPayload(encryption);
    const encryptedAt = (/* @__PURE__ */ new Date()).toISOString();
    this.db.run(
      "INSERT INTO encryptions (label, encryption, encrypted_at) VALUES (?, ?, ?)",
      [validLabel, validEncryption, encryptedAt]
    );
    const stmt = this.db.prepare("SELECT last_insert_rowid() AS id");
    let id = 0;
    try {
      if (stmt.step()) id = Number(stmt.getAsObject().id);
    } finally {
      stmt.free();
    }
    return {
      id,
      label: validLabel,
      encryption: validEncryption,
      encrypted_at: encryptedAt
    };
  }
  remove(id) {
    this.db.run("DELETE FROM encryptions WHERE id = ?", [id]);
    return this.db.getRowsModified() > 0;
  }
  exportBytes() {
    return new Uint8Array(this.db.export());
  }
  close() {
    this.db.close();
  }
};

// src/storage.ts
var IDB_NAME = "vault-sqlite-v1";
var IDB_STORE = "state";
var KEY_DEFAULT_DB = "default-db";
var KEY_LINKED_HANDLE = "linked-handle";
var SQLITE_EXT_RE = /\.(db|sqlite|sqlite3)$/i;
var PICKER_TYPES = [
  {
    description: "SQLite database",
    accept: { "application/vnd.sqlite3": [".db", ".sqlite", ".sqlite3"] }
  }
];
function openIdb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(IDB_STORE)) {
        req.result.createObjectStore(IDB_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("Could not open browser storage."));
  });
}
async function idbGet(key) {
  const idb = await openIdb();
  try {
    return await new Promise((resolve, reject) => {
      const tx = idb.transaction(IDB_STORE, "readonly");
      const req = tx.objectStore(IDB_STORE).get(key);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error ?? new Error("Could not read browser storage."));
    });
  } finally {
    idb.close();
  }
}
async function idbSet(key, value) {
  const idb = await openIdb();
  try {
    await new Promise((resolve, reject) => {
      const tx = idb.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).put(value, key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Could not write browser storage."));
    });
  } finally {
    idb.close();
  }
}
async function idbDelete(key) {
  const idb = await openIdb();
  try {
    await new Promise((resolve, reject) => {
      const tx = idb.transaction(IDB_STORE, "readwrite");
      tx.objectStore(IDB_STORE).delete(key);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error("Could not update browser storage."));
    });
  } finally {
    idb.close();
  }
}
function assertSqliteExtension(fileName) {
  if (!SQLITE_EXT_RE.test(fileName)) {
    throw new Error("SQLite file name must end with .db, .sqlite, or .sqlite3.");
  }
}
async function writeDiskFile(handle, bytes) {
  const permission = await handle.queryPermission({ mode: "readwrite" });
  if (permission !== "granted") {
    const requested = await handle.requestPermission({ mode: "readwrite" });
    if (requested !== "granted") {
      throw new Error(`Write permission denied for "${handle.name}".`);
    }
  }
  const writable = await handle.createWritable();
  await writable.write(bytes);
  await writable.close();
}
function supportsFilePicker() {
  return typeof window.showOpenFilePicker === "function" && typeof window.showSaveFilePicker === "function";
}
var VaultStorage = class {
  sql = null;
  db = null;
  mode = "browser";
  handle = null;
  needsReconnect = false;
  async ensureSql() {
    if (this.sql) return this.sql;
    if (typeof window.initSqlJs !== "function") {
      throw new Error("SQLite engine failed to load (vendor/sql-wasm-browser.js).");
    }
    this.sql = await window.initSqlJs({
      locateFile: () => "vendor/sql-wasm-browser.wasm"
    });
    return this.sql;
  }
  getState() {
    return {
      mode: this.mode,
      fileName: this.handle ? this.handle.name : null,
      needsReconnect: this.needsReconnect,
      supportsFilePicker: supportsFilePicker()
    };
  }
  async init() {
    const SQL = await this.ensureSql();
    const savedHandle = await idbGet(KEY_LINKED_HANDLE).catch(() => void 0);
    if (savedHandle) {
      this.handle = savedHandle;
      this.mode = "file";
      try {
        const perm = await savedHandle.queryPermission({ mode: "read" });
        if (perm === "granted") {
          await this.openFromHandle(SQL, savedHandle);
          this.needsReconnect = false;
          return this.getState();
        }
      } catch {
      }
      this.needsReconnect = true;
      return this.getState();
    }
    const storedBytes = await idbGet(KEY_DEFAULT_DB);
    this.db = new VaultDb(SQL, storedBytes);
    this.mode = "browser";
    this.handle = null;
    this.needsReconnect = false;
    return this.getState();
  }
  async openFromHandle(SQL, handle) {
    assertSqliteExtension(handle.name);
    const file2 = await handle.getFile();
    const bytes = new Uint8Array(await file2.arrayBuffer());
    const nextDb = new VaultDb(SQL, bytes);
    const prevDb = this.db;
    this.db = nextDb;
    prevDb?.close();
  }
  requireDb() {
    if (this.needsReconnect && this.handle) {
      throw new Error(`Click "Reconnect file" to reopen "${this.handle.name}".`);
    }
    if (!this.db) {
      throw new Error("SQLite database is not ready yet.");
    }
    return this.db;
  }
  async persist(bytes) {
    if (this.mode === "file" && this.handle) {
      await writeDiskFile(this.handle, bytes);
    } else {
      await idbSet(KEY_DEFAULT_DB, bytes);
    }
  }
  list(query = "") {
    return this.requireDb().list(query);
  }
  get(id) {
    return this.requireDb().get(id);
  }
  async create(label, encryption) {
    const db = this.requireDb();
    const prevBytes = db.exportBytes();
    const record = db.create(label, encryption);
    try {
      await this.persist(db.exportBytes());
    } catch (e) {
      const SQL = await this.ensureSql();
      db.close();
      this.db = new VaultDb(SQL, prevBytes);
      throw e;
    }
    return record;
  }
  async remove(id) {
    const db = this.requireDb();
    const prevBytes = db.exportBytes();
    const deleted = db.remove(id);
    if (!deleted) return false;
    try {
      await this.persist(db.exportBytes());
    } catch (e) {
      const SQL = await this.ensureSql();
      db.close();
      this.db = new VaultDb(SQL, prevBytes);
      throw e;
    }
    return true;
  }
  exportBytes() {
    return this.requireDb().exportBytes();
  }
  async reconnectLinkedFile() {
    if (!this.handle) throw new Error("No linked SQLite file to reconnect.");
    const SQL = await this.ensureSql();
    const perm = await this.handle.requestPermission({ mode: "readwrite" });
    if (perm !== "granted") {
      throw new Error(`Permission denied for "${this.handle.name}".`);
    }
    await this.openFromHandle(SQL, this.handle);
    this.mode = "file";
    this.needsReconnect = false;
    return this.getState();
  }
  async openDiskFile() {
    if (!window.showOpenFilePicker) {
      throw new Error("Your browser does not support linking local files. Use Import .db instead.");
    }
    const [handle] = await window.showOpenFilePicker({
      multiple: false,
      excludeAcceptAllOption: true,
      types: PICKER_TYPES
    });
    const SQL = await this.ensureSql();
    assertSqliteExtension(handle.name);
    const file2 = await handle.getFile();
    const bytes = new Uint8Array(await file2.arrayBuffer());
    const nextDb = new VaultDb(SQL, bytes);
    await idbSet(KEY_LINKED_HANDLE, handle);
    const prevDb = this.db;
    this.db = nextDb;
    this.handle = handle;
    this.mode = "file";
    this.needsReconnect = false;
    prevDb?.close();
    return this.getState();
  }
  async saveAndLinkDiskFile() {
    if (!window.showSaveFilePicker) {
      throw new Error("Your browser does not support linking local files. Use Export .db instead.");
    }
    const db = this.requireDb();
    const handle = await window.showSaveFilePicker({
      suggestedName: this.handle?.name || "vault.db",
      excludeAcceptAllOption: true,
      types: PICKER_TYPES
    });
    assertSqliteExtension(handle.name);
    const bytes = db.exportBytes();
    await writeDiskFile(handle, bytes);
    await idbSet(KEY_LINKED_HANDLE, handle);
    this.handle = handle;
    this.mode = "file";
    this.needsReconnect = false;
    return this.getState();
  }
  async importFileIntoBrowser(file2) {
    assertSqliteExtension(file2.name);
    const SQL = await this.ensureSql();
    const bytes = new Uint8Array(await file2.arrayBuffer());
    const nextDb = new VaultDb(SQL, bytes);
    await idbSet(KEY_DEFAULT_DB, nextDb.exportBytes());
    await idbDelete(KEY_LINKED_HANDLE);
    const prevDb = this.db;
    this.db = nextDb;
    this.handle = null;
    this.mode = "browser";
    this.needsReconnect = false;
    prevDb?.close();
    return this.getState();
  }
  async useBrowserStorage() {
    const SQL = await this.ensureSql();
    const storedBytes = await idbGet(KEY_DEFAULT_DB);
    const nextDb = new VaultDb(SQL, storedBytes);
    await idbDelete(KEY_LINKED_HANDLE);
    const prevDb = this.db;
    this.db = nextDb;
    this.handle = null;
    this.mode = "browser";
    this.needsReconnect = false;
    prevDb?.close();
    return this.getState();
  }
};

// src/zip.ts
var encoder3 = new TextEncoder();
var CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = (c & 1) !== 0 ? 3988292384 ^ c >>> 1 : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();
function crc32(bytes) {
  let crc = 4294967295;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 255] ^ crc >>> 8;
  }
  return (crc ^ 4294967295) >>> 0;
}
function dosDateTime(date) {
  const year = Math.min(2107, Math.max(1980, date.getFullYear()));
  const month = date.getMonth() + 1;
  const day = date.getDate();
  const hours = date.getHours();
  const minutes = date.getMinutes();
  const seconds = Math.floor(date.getSeconds() / 2);
  return {
    dosTime: hours << 11 | minutes << 5 | seconds,
    dosDate: year - 1980 << 9 | month << 5 | day
  };
}
function createZip(entries, date = /* @__PURE__ */ new Date()) {
  if (entries.length === 0) {
    throw new Error("ZIP archive must contain at least one file.");
  }
  const { dosTime, dosDate } = dosDateTime(date);
  const prepared = entries.map((entry) => {
    if (!entry.name || entry.name.startsWith("/") || entry.name.includes("..")) {
      throw new Error(`Invalid ZIP entry name: "${entry.name}".`);
    }
    const nameBytes = encoder3.encode(entry.name);
    const dataBytes = typeof entry.data === "string" ? encoder3.encode(entry.data) : entry.data;
    const crc = crc32(dataBytes);
    return { nameBytes, dataBytes, crc, offset: 0 };
  });
  let localTotal = 0;
  let cdTotal = 0;
  for (const item of prepared) {
    item.offset = localTotal;
    localTotal += 30 + item.nameBytes.length + item.dataBytes.length;
    cdTotal += 46 + item.nameBytes.length;
  }
  const totalSize = localTotal + cdTotal + 22;
  const out = new Uint8Array(new ArrayBuffer(totalSize));
  const view = new DataView(out.buffer);
  let pos = 0;
  for (const item of prepared) {
    view.setUint32(pos, 67324752, true);
    view.setUint16(pos + 4, 20, true);
    view.setUint16(pos + 6, 2048, true);
    view.setUint16(pos + 8, 0, true);
    view.setUint16(pos + 10, dosTime, true);
    view.setUint16(pos + 12, dosDate, true);
    view.setUint32(pos + 14, item.crc, true);
    view.setUint32(pos + 18, item.dataBytes.length, true);
    view.setUint32(pos + 22, item.dataBytes.length, true);
    view.setUint16(pos + 26, item.nameBytes.length, true);
    view.setUint16(pos + 28, 0, true);
    pos += 30;
    out.set(item.nameBytes, pos);
    pos += item.nameBytes.length;
    out.set(item.dataBytes, pos);
    pos += item.dataBytes.length;
  }
  const cdOffset = pos;
  for (const item of prepared) {
    view.setUint32(pos, 33639248, true);
    view.setUint16(pos + 4, 20, true);
    view.setUint16(pos + 6, 20, true);
    view.setUint16(pos + 8, 2048, true);
    view.setUint16(pos + 10, 0, true);
    view.setUint16(pos + 12, dosTime, true);
    view.setUint16(pos + 14, dosDate, true);
    view.setUint32(pos + 16, item.crc, true);
    view.setUint32(pos + 20, item.dataBytes.length, true);
    view.setUint32(pos + 24, item.dataBytes.length, true);
    view.setUint16(pos + 28, item.nameBytes.length, true);
    view.setUint16(pos + 30, 0, true);
    view.setUint16(pos + 32, 0, true);
    view.setUint16(pos + 34, 0, true);
    view.setUint16(pos + 36, 0, true);
    view.setUint32(pos + 38, 0, true);
    view.setUint32(pos + 42, item.offset, true);
    pos += 46;
    out.set(item.nameBytes, pos);
    pos += item.nameBytes.length;
  }
  view.setUint32(pos, 101010256, true);
  view.setUint16(pos + 4, 0, true);
  view.setUint16(pos + 6, 0, true);
  view.setUint16(pos + 8, prepared.length, true);
  view.setUint16(pos + 10, prepared.length, true);
  view.setUint32(pos + 12, cdTotal, true);
  view.setUint32(pos + 16, cdOffset, true);
  view.setUint16(pos + 20, 0, true);
  return out;
}

// src/app.ts
var $ = (id) => document.getElementById(id);
var password = $("password");
var saltInput = $("salt");
var saltCount = $("salt-count");
var genSaltBtn = $("gen-salt");
var genPqcKeysBtn = $("gen-pqc-keys");
var pqcPubFile = $("pqc-pub-file");
var pqcKeyFile = $("pqc-key-file");
var pqcPubBadge = $("pqc-pub-badge");
var pqcKeyBadge = $("pqc-key-badge");
var pqcStatus = $("pqc-status");
var input = $("input");
var output = $("output");
var copyOutputBtn = $("copy-output");
var file = $("file");
var labelInput = $("label");
var saveBtn = $("save");
var status = $("status");
var searchInput = $("search");
var refreshBtn = $("refresh");
var dbStatus = $("db-status");
var savedList = $("saved-list");
var savedTabCount = $("saved-tab-count");
var segWorkspace = document.getElementById("seg-workspace");
var settingsDetails = document.getElementById("seg-storage");
var tabButtons = Array.from(document.querySelectorAll('[role="tab"]'));
var tabPanels = Array.from(document.querySelectorAll('[role="tabpanel"]'));
var dbLocation = $("db-location");
var dbPathHint = $("db-path-hint");
var reconnectDbBtn = $("reconnect-db");
var openDbFileBtn = $("open-db-file");
var linkNewDbBtn = $("link-new-db");
var exportDbBtn = $("export-db");
var importDbBtn = $("import-db");
var importDbFile = $("import-db-file");
var useBrowserDbBtn = $("use-browser-db");
var settingsStatus = $("settings-status");
var buttons = [$("enc"), $("dec")];
var dbButtons = [reconnectDbBtn, openDbFileBtn, linkNewDbBtn, exportDbBtn, importDbBtn, useBrowserDbBtn];
var MAX_FILE = 100 * 1024 * 1024;
var storage = new VaultStorage();
var lastEncryptedPayload = null;
var pqcPublicKey = null;
var pqcSecretKey = null;
var searchTimer;
var storageReady = false;
function activateTab(tabId, focusTab = false) {
  for (const btn of tabButtons) {
    const active = btn.id === tabId;
    btn.setAttribute("aria-selected", active ? "true" : "false");
    btn.tabIndex = active ? 0 : -1;
    if (active && focusTab) btn.focus();
  }
  for (const panel of tabPanels) {
    const controlledBy = panel.getAttribute("aria-labelledby");
    panel.hidden = controlledBy !== tabId;
  }
}
for (const btn of tabButtons) {
  btn.onclick = () => activateTab(btn.id);
  btn.onkeydown = (e) => {
    const idx = tabButtons.indexOf(btn);
    if (e.key === "ArrowRight") {
      e.preventDefault();
      activateTab(tabButtons[(idx + 1) % tabButtons.length].id, true);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      activateTab(tabButtons[(idx - 1 + tabButtons.length) % tabButtons.length].id, true);
    }
  };
}
function setStatus(el, message, tone = "info") {
  el.textContent = message;
  if (message) {
    el.dataset.tone = tone;
  } else {
    delete el.dataset.tone;
  }
}
function updatePqcStatus(message, tone = "info") {
  pqcPubBadge.dataset.loaded = pqcPublicKey ? "true" : "false";
  pqcPubBadge.textContent = pqcPublicKey ? "Public key ready" : "Public key missing";
  pqcKeyBadge.dataset.loaded = pqcSecretKey ? "true" : "false";
  pqcKeyBadge.textContent = pqcSecretKey ? "Private key ready" : "Private key missing";
  if (message) {
    setStatus(pqcStatus, message, tone);
    return;
  }
  const bothMissing = !pqcPublicKey && !pqcSecretKey;
  const bothReady = Boolean(pqcPublicKey && pqcSecretKey);
  const autoTone = bothReady ? "success" : bothMissing ? "warning" : "info";
  const pubState = pqcPublicKey ? "Public key loaded" : "No public key";
  const keyState = pqcSecretKey ? "Private key loaded" : "No private key";
  setStatus(pqcStatus, `${pubState} \xB7 ${keyState}. Keys stay strictly on this device and are never stored in SQLite.`, autoTone);
}
function updateSaltCount() {
  saltCount.textContent = `${saltInput.value.length}/${SALT_LENGTH}`;
  saltCount.dataset.ready = saltInput.value.length === SALT_LENGTH ? "true" : "false";
}
function formatDate(iso) {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}
function download(data, name, type = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: name });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1e3);
}
function isAbortError(e) {
  return e instanceof DOMException && e.name === "AbortError";
}
function applyStorageState(state) {
  if (state.mode === "file" && state.fileName) {
    dbLocation.textContent = state.needsReconnect ? `Linked file (reconnect needed): ${state.fileName}` : `Linked file: ${state.fileName}`;
  } else {
    dbLocation.textContent = "Browser storage (IndexedDB)";
  }
  reconnectDbBtn.hidden = !state.needsReconnect;
  useBrowserDbBtn.disabled = state.mode === "browser" && !state.needsReconnect;
  openDbFileBtn.hidden = !state.supportsFilePicker;
  linkNewDbBtn.hidden = !state.supportsFilePicker;
  exportDbBtn.disabled = state.needsReconnect;
  dbPathHint.textContent = state.supportsFilePicker ? "SQLite runs locally in your browser (WASM). Open or save a linked .db/.sqlite/.sqlite3 file on disk, or use Export/Import." : "SQLite runs locally in your browser (WASM). Your browser does not support direct file linking; use Export .db and Import .db.";
}
function renderSavedList(items) {
  savedList.replaceChildren();
  if (items.length === 0) {
    const empty = document.createElement("li");
    empty.className = "saved-empty";
    empty.textContent = searchInput.value.trim() ? "No saved encryptions match that label." : "No saved encryptions yet.";
    savedList.appendChild(empty);
    return;
  }
  for (const item of items) {
    const li = document.createElement("li");
    li.className = "saved-item";
    const meta = document.createElement("div");
    meta.className = "saved-meta";
    const title = document.createElement("span");
    title.className = "saved-label";
    title.textContent = item.label;
    const time = document.createElement("time");
    time.className = "saved-date";
    time.dateTime = item.encrypted_at;
    time.title = item.encrypted_at;
    time.textContent = `Encrypted ${formatDate(item.encrypted_at)}`;
    meta.append(title, time);
    const actions = document.createElement("div");
    actions.className = "saved-actions";
    const loadBtn = document.createElement("button");
    loadBtn.type = "button";
    loadBtn.className = "small";
    loadBtn.textContent = "Load";
    loadBtn.onclick = () => loadRecord(item.id);
    const deleteBtn = document.createElement("button");
    deleteBtn.type = "button";
    deleteBtn.className = "danger small";
    deleteBtn.textContent = "Delete";
    deleteBtn.onclick = () => void deleteRecord(item);
    actions.append(loadBtn, deleteBtn);
    li.append(meta, actions);
    savedList.appendChild(li);
  }
}
function refreshSavedList() {
  if (!storageReady) return;
  const state = storage.getState();
  if (state.needsReconnect && state.fileName) {
    savedList.replaceChildren();
    savedTabCount.textContent = "!";
    setStatus(dbStatus, `Open Settings and click "Reconnect file" to load "${state.fileName}".`, "warning");
    settingsDetails.open = true;
    activateTab("tab-settings");
    return;
  }
  try {
    const items = storage.list(searchInput.value);
    renderSavedList(items);
    if (!searchInput.value.trim()) {
      savedTabCount.textContent = String(items.length);
    }
    setStatus(
      dbStatus,
      items.length === 1 ? "1 saved encryption." : `${items.length} saved encryptions.`,
      "info"
    );
  } catch (e) {
    savedList.replaceChildren();
    setStatus(dbStatus, e instanceof Error ? e.message : "Database unavailable.", "error");
  }
}
function loadRecord(id) {
  try {
    const record = storage.get(id);
    if (!record) throw new Error("Encryption not found.");
    file.value = "";
    input.value = record.encryption;
    output.value = "";
    copyOutputBtn.disabled = true;
    lastEncryptedPayload = null;
    saveBtn.disabled = true;
    let isWrapped = false;
    try {
      isWrapped = isVltQ(fromBase64(record.encryption));
    } catch {
      isWrapped = false;
    }
    if (isWrapped) {
      setStatus(
        status,
        `Loaded "${record.label}" (${formatDate(record.encrypted_at)}, VLTQ). Load your PQC private key, enter password and 12-char salt, then click Decrypt.`,
        pqcSecretKey ? "info" : "warning"
      );
      setStatus(dbStatus, `Loaded "${record.label}".`, "success");
    } else {
      setStatus(
        status,
        `Loaded "${record.label}" (${formatDate(record.encrypted_at)}). This entry is not VLTQ; only VLTQ decryption is allowed.`,
        "warning"
      );
      setStatus(dbStatus, `Loaded "${record.label}" (legacy format \u2014 cannot decrypt under VLTQ-only mode).`, "warning");
    }
    segWorkspace.open = true;
    activateTab("tab-crypto");
    if (!password.value) password.focus();
    else if (!saltInput.value) saltInput.focus();
  } catch (e) {
    setStatus(dbStatus, e instanceof Error ? e.message : "Could not load encryption.", "error");
  }
}
async function deleteRecord(item) {
  if (!window.confirm(`Delete "${item.label}"? This cannot be undone.`)) return;
  setStatus(dbStatus, "Deleting\u2026", "info");
  try {
    const deleted = await storage.remove(item.id);
    if (!deleted) throw new Error("Encryption not found.");
    refreshSavedList();
    setStatus(dbStatus, `Deleted "${item.label}".`, "success");
  } catch (e) {
    setStatus(dbStatus, e instanceof Error ? e.message : "Could not delete encryption.", "error");
  }
}
async function saveToDb() {
  if (!lastEncryptedPayload) {
    setStatus(status, "Encrypt text first before saving to SQLite.", "warning");
    return;
  }
  const label = labelInput.value.trim();
  if (!label) {
    setStatus(status, "Enter a label before saving to SQLite.", "warning");
    labelInput.focus();
    return;
  }
  saveBtn.disabled = true;
  setStatus(status, "Saving\u2026", "info");
  try {
    const created = await storage.create(label, lastEncryptedPayload);
    lastEncryptedPayload = null;
    setStatus(
      status,
      `Saved "${created.label}" (${formatDate(created.encrypted_at)}). Salt, password, and PQC keys were not stored.`,
      "success"
    );
    refreshSavedList();
  } catch (e) {
    saveBtn.disabled = false;
    setStatus(status, e instanceof Error ? e.message : "Could not save encryption.", "error");
  }
}
async function runDbAction(action, successMessage) {
  dbButtons.forEach((b) => b.disabled = true);
  setStatus(settingsStatus, "Working\u2026", "info");
  try {
    const state = await action();
    applyStorageState(state);
    refreshSavedList();
    setStatus(settingsStatus, successMessage(state), "success");
  } catch (e) {
    if (isAbortError(e)) {
      setStatus(settingsStatus, "Cancelled.", "info");
    } else {
      setStatus(settingsStatus, e instanceof Error ? e.message : "Could not update SQLite storage.", "error");
    }
    applyStorageState(storage.getState());
  } finally {
    const state = storage.getState();
    dbButtons.forEach((b) => b.disabled = false);
    useBrowserDbBtn.disabled = state.mode === "browser" && !state.needsReconnect;
    exportDbBtn.disabled = state.needsReconnect;
  }
}
async function initDb() {
  setStatus(dbStatus, "Loading SQLite\u2026", "info");
  try {
    const state = await storage.init();
    storageReady = true;
    applyStorageState(state);
    refreshSavedList();
  } catch (e) {
    const msg = e instanceof Error ? e.message : "Could not initialize SQLite.";
    dbLocation.textContent = "Unavailable";
    setStatus(dbStatus, msg, "error");
    setStatus(settingsStatus, msg, "error");
  }
}
async function run(encrypting) {
  buttons.forEach((b) => b.disabled = true);
  saveBtn.disabled = true;
  copyOutputBtn.disabled = true;
  output.value = "";
  lastEncryptedPayload = null;
  setStatus(status, "Working\u2026", "info");
  try {
    const pw = password.value;
    if (!pw) throw new Error("Enter a password.");
    if (encrypting && pw.length < 12) throw new Error("Use a password of at least 12 characters.");
    const salt = saltInput.value;
    if (encrypting) {
      validateSalt(salt);
      if (!pqcPublicKey) {
        throw new Error("Load a PQC public key (.pub.json) or generate a keypair. Only VLTQ encryption is allowed.");
      }
    }
    const f = file.files?.[0];
    if (f) {
      if (f.size > MAX_FILE) throw new Error("Choose a file under 100 MB.");
      const bytes = new Uint8Array(await f.arrayBuffer());
      if (encrypting) {
        const result = await encryptVltQ(bytes, pw, salt, pqcPublicKey);
        download(result, `${f.name}.vault`);
        setStatus(status, "Encrypted file downloaded (VLTQ; salt & PQC keys not embedded).", "success");
      } else {
        if (!isVltQ(bytes)) {
          throw new Error("Only VLTQ (post-quantum layered) encrypted files are accepted. Old formats are disabled.");
        }
        if (!pqcSecretKey) {
          throw new Error("Load your PQC private key (.key.json) to decrypt VLTQ data.");
        }
        const result = await decryptVltQ(bytes, pw, salt, pqcSecretKey);
        const name = f.name.endsWith(".vault") ? f.name.slice(0, -6) : `decrypted-${f.name}`;
        download(result, name);
        setStatus(status, "Decrypted VLTQ file downloaded.", "success");
      }
    } else {
      if (!input.value) throw new Error("Enter some text or choose a file.");
      if (encrypting) {
        const encryptedText = toBase64(
          await encryptVltQ(new TextEncoder().encode(input.value), pw, salt, pqcPublicKey)
        );
        output.value = encryptedText;
        copyOutputBtn.disabled = false;
        lastEncryptedPayload = encryptedText;
        saveBtn.disabled = false;
        setStatus(status, "Encrypted (VLTQ; salt & PQC keys not embedded). Enter a label and click Save to DB.", "success");
      } else {
        const payload = fromBase64(input.value);
        if (!isVltQ(payload)) {
          throw new Error("Only VLTQ (post-quantum layered) encrypted data is accepted. Old formats are disabled.");
        }
        if (!pqcSecretKey) {
          throw new Error("Load your PQC private key (.key.json) to decrypt VLTQ data.");
        }
        output.value = new TextDecoder().decode(await decryptVltQ(payload, pw, salt, pqcSecretKey));
        copyOutputBtn.disabled = false;
        setStatus(status, "Decrypted (VLTQ).", "success");
      }
    }
  } catch (e) {
    setStatus(status, e instanceof Error ? e.message : "Something went wrong.", "error");
  } finally {
    buttons.forEach((b) => b.disabled = false);
  }
}
buttons[0].onclick = () => void run(true);
buttons[1].onclick = () => void run(false);
saveBtn.onclick = () => void saveToDb();
copyOutputBtn.onclick = async () => {
  if (!output.value) return;
  try {
    await navigator.clipboard.writeText(output.value);
    setStatus(status, "Result copied to clipboard.", "success");
  } catch {
    output.select();
    setStatus(status, "Select and press Ctrl+C to copy the result.", "warning");
  }
};
genSaltBtn.onclick = () => {
  saltInput.value = generateSalt();
  updateSaltCount();
  saltInput.focus();
  saltInput.select();
  setStatus(status, "Generated 12-character plain-text salt. Save it safely \u2014 it is never stored.", "warning");
};
saltInput.oninput = updateSaltCount;
genPqcKeysBtn.onclick = () => {
  try {
    const kp = generatePqcKeyPair();
    const zipBytes = createZip([
      { name: "vault-pqc.pub.json", data: serializePublicKey(kp.publicKey) },
      { name: "vault-pqc.key.json", data: serializeSecretKey(kp.secretKey) }
    ]);
    download(zipBytes, "vault-pqc-keypair.zip", "application/zip");
    pqcPublicKey = kp.publicKey;
    updatePqcStatus(
      "Generated X-Wing (ML-KEM-768 + X25519) keypair and downloaded vault-pqc-keypair.zip (contains vault-pqc.pub.json + vault-pqc.key.json). Extract it and store vault-pqc.key.json safely offline!",
      "warning"
    );
  } catch (err) {
    updatePqcStatus(err instanceof Error ? err.message : "Could not generate PQC keypair.", "error");
  }
};
pqcPubFile.onchange = async () => {
  const chosen = pqcPubFile.files?.[0];
  if (!chosen) {
    pqcPublicKey = null;
    updatePqcStatus();
    return;
  }
  try {
    pqcPublicKey = parsePublicKeyJson(await chosen.text());
    updatePqcStatus(`Loaded public key "${chosen.name}". ${pqcSecretKey ? "Private key ready." : "Load private key to decrypt."}`, "success");
  } catch (err) {
    pqcPublicKey = null;
    pqcPubFile.value = "";
    updatePqcStatus(err instanceof Error ? err.message : "Invalid PQC public key file.", "error");
  }
};
pqcKeyFile.onchange = async () => {
  const chosen = pqcKeyFile.files?.[0];
  if (!chosen) {
    pqcSecretKey = null;
    updatePqcStatus();
    return;
  }
  try {
    pqcSecretKey = parseSecretKeyJson(await chosen.text());
    updatePqcStatus(`${pqcPublicKey ? "Public key ready." : "Load public key to encrypt."} Loaded private key "${chosen.name}".`, "success");
  } catch (err) {
    pqcSecretKey = null;
    pqcKeyFile.value = "";
    updatePqcStatus(err instanceof Error ? err.message : "Invalid PQC private key file.", "error");
  }
};
refreshBtn.onclick = refreshSavedList;
searchInput.oninput = () => {
  window.clearTimeout(searchTimer);
  searchTimer = window.setTimeout(refreshSavedList, 150);
};
reconnectDbBtn.onclick = () => void runDbAction(
  () => storage.reconnectLinkedFile(),
  (s) => `Connected to "${s.fileName}".`
);
openDbFileBtn.onclick = () => void runDbAction(
  () => storage.openDiskFile(),
  (s) => `Linked SQLite file "${s.fileName}".`
);
linkNewDbBtn.onclick = () => void runDbAction(
  () => storage.saveAndLinkDiskFile(),
  (s) => `Saved and linked SQLite file "${s.fileName}".`
);
exportDbBtn.onclick = () => {
  try {
    const bytes = storage.exportBytes();
    const name = storage.getState().fileName || "vault.db";
    download(bytes, name);
    setStatus(settingsStatus, `Exported "${name}".`, "success");
  } catch (e) {
    setStatus(settingsStatus, e instanceof Error ? e.message : "Could not export database.", "error");
  }
};
importDbBtn.onclick = () => importDbFile.click();
importDbFile.onchange = () => {
  const chosen = importDbFile.files?.[0];
  importDbFile.value = "";
  if (!chosen) return;
  void runDbAction(
    () => storage.importFileIntoBrowser(chosen),
    () => `Imported "${chosen.name}" into browser storage.`
  );
};
useBrowserDbBtn.onclick = () => void runDbAction(
  () => storage.useBrowserStorage(),
  () => "Switched to browser storage (IndexedDB)."
);
$("clear").onclick = () => {
  password.value = saltInput.value = labelInput.value = input.value = output.value = file.value = "";
  pqcPubFile.value = pqcKeyFile.value = "";
  pqcPublicKey = null;
  pqcSecretKey = null;
  lastEncryptedPayload = null;
  saveBtn.disabled = true;
  copyOutputBtn.disabled = true;
  updateSaltCount();
  updatePqcStatus("Keys stay strictly on this device and are never stored in SQLite.", "info");
  setStatus(status, "");
};
updateSaltCount();
if (!window.isSecureContext) {
  setStatus(status, "Open this page over HTTPS (or localhost). Encryption is unavailable on plain HTTP.", "error");
  buttons.forEach((b) => b.disabled = true);
  dbButtons.forEach((b) => b.disabled = true);
  dbLocation.textContent = "Unavailable (HTTPS required)";
} else {
  void initDb();
}
/*! Bundled license information:

@noble/curves/utils.js:
@noble/curves/abstract/modular.js:
@noble/curves/abstract/curve.js:
@noble/curves/abstract/edwards.js:
@noble/curves/abstract/montgomery.js:
@noble/curves/ed25519.js:
  (*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) *)

@noble/post-quantum/_hashes.js:
@noble/post-quantum/utils.js:
@noble/post-quantum/ml-kem.js:
@noble/post-quantum/hybrid.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/
