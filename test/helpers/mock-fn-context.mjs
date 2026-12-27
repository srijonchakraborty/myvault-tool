import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";

const LIB_DIR = path.resolve("functions-app/lib");
const FN_DIR = path.resolve("functions-app/functions");

export async function compileFunctionsBundle(tmpDir) {
  const aliasPlugin = {
    name: "mr-vault-lib-alias",
    setup(pluginBuild) {
      pluginBuild.onResolve({ filter: /^@lib\// }, (args) => {
        const name = args.path.slice("@lib/".length);
        return { path: path.join(LIB_DIR, `${name}.ts`) };
      });
      pluginBuild.onResolve({ filter: /^@seliseblocks\/client$/ }, () => {
        return { path: path.resolve("node_modules/@seliseblocks/client/dist/index.js") };
      });
    },
  };

  const fnFiles = fs.readdirSync(FN_DIR).filter((f) => f.endsWith(".ts"));
  const handlers = {};
  for (const file of fnFiles) {
    const id = file.replace(/\.ts$/, "");
    const outFile = path.join(tmpDir, `${id}.mjs`);
    await build({
      entryPoints: [path.join(FN_DIR, file)],
      bundle: true,
      format: "esm",
      platform: "node",
      target: "es2022",
      outfile: outFile,
      plugins: [aliasPlugin],
      logLevel: "silent",
    });
    const mod = await import(pathToFileURL(outFile).href);
    handlers[id] = mod.default;
  }
  return handlers;
}

export class FunctionThrowError extends Error {
  constructor(status, code, message, fix) {
    super(message);
    this.name = "FunctionThrowError";
    this.status = status;
    this.code = code;
    this.fix = fix;
  }
}

function assertSafeValue(value) {
  if (Array.isArray(value)) {
    value.forEach(assertSafeValue);
    return value;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) {
      if (k.startsWith("$") || k === "__proto__" || k === "constructor" || k === "prototype") {
        throw new FunctionThrowError(400, "FN_DB_UNSAFE_INPUT", `Unsafe key ${k}`);
      }
      assertSafeValue(v);
    }
  }
  return value;
}

function matchesFilter(doc, filter = {}) {
  for (const [k, expected] of Object.entries(filter)) {
    const actual = doc[k];
    if (expected && typeof expected === "object" && !Array.isArray(expected)) {
      if ("$gt" in expected && !(Number(actual) > Number(expected.$gt))) return false;
      if ("$lt" in expected && !(Number(actual) < Number(expected.$lt))) return false;
      if ("$ne" in expected && actual === expected.$ne) return false;
    } else if (actual !== expected) {
      return false;
    }
  }
  return true;
}

function applyProjection(doc, projection) {
  if (!projection || typeof projection !== "object") return { ...doc };
  const out = {};
  for (const [k, include] of Object.entries(projection)) {
    if (include) out[k] = doc[k];
  }
  return out;
}

export function createInMemoryPlatformState(overrides = {}) {
  const masterKek = overrides.masterKek ?? crypto.randomBytes(32).toString("base64");
  const mfaGrantSecret = overrides.mfaGrantSecret ?? crypto.randomBytes(32).toString("base64");
  const dbDocs = new Map();
  const gatewayDocs = new Map();
  const storageObjects = new Map();
  const storageDirs = new Map();
  const dirGrants = new Map();
  const iamUsers = overrides.iamUsers ?? [
    { itemId: "alice-1", email: "alice@example.com", firstName: "Alice", lastName: "Vault", displayName: "Alice", active: true, accountState: "Active", roles: { default: ["vault-org-admin"] } },
    { itemId: "bob-2", email: "bob@example.com", firstName: "Bob", lastName: "Member", displayName: "Bob", active: true, accountState: "Active", roles: { default: ["vault-member"] } },
    { itemId: "eve-3", email: "eve@example.com", firstName: "Eve", lastName: "Viewer", displayName: "Eve", active: true, accountState: "Active", roles: { default: ["vault-viewer"] } },
  ];
  const cacheCounters = new Map();
  const sentMails = [];
  const logs = [];
  let seq = 1;

  const getDbArr = (name) => {
    if (!dbDocs.has(name)) dbDocs.set(name, []);
    return dbDocs.get(name);
  };
  const getGwMap = (schema) => {
    if (!gatewayDocs.has(schema)) gatewayDocs.set(schema, new Map());
    return gatewayDocs.get(schema);
  };

  const state = {
    secrets: {
      VAULT_KEY_ENCRYPTION_MASTER_KEY: masterKek,
      VAULT_MFA_GRANT_SECRET: mfaGrantSecret,
      ...(overrides.secrets || {}),
    },
    config: {
      MFA_STEP_UP_ENABLED: "true",
      ...(overrides.config || {}),
    },
    mfaMode: "ok", // "ok" | "reject" | "generate_fail" | "no_id"
    mailMode: "ok", // "ok" | "fail"
    expectedOtp: "654321",
    dbDocs,
    gatewayDocs,
    storageObjects,
    storageDirs,
    dirGrants,
    iamUsers,
    sentMails,
    logs,
    makeContext(user, options = {}) {
      const caller = user === null ? null : {
        isAuthenticated: true,
        userId: "user-1",
        email: "alice@example.com",
        userName: "alice@example.com",
        displayName: "Alice",
        tenantId: "D3624fe80c197453893d2dbc478e8e76d",
        organizationId: "default",
        roles: ["clouduser"],
        impersonated: false,
        ...user,
      };
      const reqId = options.requestId || `req-${seq++}`;
      const callerId = caller?.userId || "anon";

      const dbScope = {
        collection(name) {
          const arr = getDbArr(name);
          return {
            async find(filter = {}, opts = {}) {
              let list = arr.filter((d) => matchesFilter(d, filter));
              if (opts.sort) {
                const [[field, dir]] = Object.entries(opts.sort);
                list = [...list].sort((a, b) => (Number(a[field]) - Number(b[field])) * dir);
              }
              if (typeof opts.skip === "number") list = list.slice(opts.skip);
              if (typeof opts.limit === "number") list = list.slice(0, opts.limit);
              const projected = list.map((d) => applyProjection(d, opts.projection));
              const byteLen = Buffer.byteLength(JSON.stringify(projected), "utf8");
              if (byteLen > 900 * 1024) {
                throw new FunctionThrowError(500, "FN_DB_TOO_LARGE", `DB answer exceeded 900 KB (${byteLen})`);
              }
              return projected;
            },
            async findOne(filter = {}, opts = {}) {
              const found = arr.find((d) => matchesFilter(d, filter));
              if (!found) return null;
              const projected = applyProjection(found, opts.projection);
              const byteLen = Buffer.byteLength(JSON.stringify(projected), "utf8");
              if (byteLen > 900 * 1024) {
                throw new FunctionThrowError(500, "FN_DB_TOO_LARGE", `DB answer exceeded 900 KB (${byteLen})`);
              }
              return projected;
            },
            async insertOne(doc) {
              const byteLen = Buffer.byteLength(JSON.stringify(doc), "utf8");
              if (byteLen > 900 * 1024) {
                throw new FunctionThrowError(500, "FN_DB_TOO_LARGE", `DB insert exceeded 900 KB (${byteLen})`);
              }
              const id = `oid-${seq++}`;
              arr.push({ _id: id, ...structuredClone(doc) });
              return { insertedId: id };
            },
            async insertMany(docs) {
              const ids = [];
              for (const d of docs) {
                const r = await this.insertOne(d);
                ids.push(r.insertedId);
              }
              return { insertedIds: ids };
            },
            async updateOne(filter, update, opts = {}) {
              const idx = arr.findIndex((d) => matchesFilter(d, filter));
              if (idx < 0) {
                if (opts?.upsert) {
                  const id = `oid-${seq++}`;
                  const inserted = {
                    _id: id,
                    ...structuredClone(filter && typeof filter === "object" ? filter : {}),
                    ...(update.$set ? structuredClone(update.$set) : {}),
                  };
                  arr.push(inserted);
                  return { matchedCount: 0, modifiedCount: 0, upsertedId: id };
                }
                return { matchedCount: 0, modifiedCount: 0, upsertedId: null };
              }
              const target = arr[idx];
              if (update.$set) Object.assign(target, structuredClone(update.$set));
              if (update.$inc) {
                for (const [k, delta] of Object.entries(update.$inc)) {
                  target[k] = Number(target[k] || 0) + Number(delta);
                }
              }
              return { matchedCount: 1, modifiedCount: 1, upsertedId: null };
            },
            async updateMany(filter, update) {
              let count = 0;
              for (const target of arr) {
                if (!matchesFilter(target, filter)) continue;
                if (update.$set) Object.assign(target, structuredClone(update.$set));
                if (update.$inc) {
                  for (const [k, delta] of Object.entries(update.$inc)) {
                    target[k] = Number(target[k] || 0) + Number(delta);
                  }
                }
                count++;
              }
              return { matchedCount: count, modifiedCount: count, upsertedId: null };
            },
            async deleteOne(filter) {
              const idx = arr.findIndex((d) => matchesFilter(d, filter));
              if (idx < 0) return { deletedCount: 0 };
              arr.splice(idx, 1);
              return { deletedCount: 1 };
            },
            async deleteMany(filter) {
              const before = arr.length;
              const kept = arr.filter((d) => !matchesFilter(d, filter));
              dbDocs.set(name, kept);
              return { deletedCount: before - kept.length };
            },
            async countDocuments(filter = {}) {
              return arr.filter((d) => matchesFilter(d, filter)).length;
            },
          };
        },
      };

      return {
        requestId: reqId,
        functionId: options.functionId || "vault-test",
        tenantId: "D3624fe80c197453893d2dbc478e8e76d",
        token: caller ? `tok-${callerId}` : undefined,
        user: caller,
        request: {
          method: "POST",
          path: options.path || "/api/fn/vault-test",
          headers: options.headers || { origin: "https://dxtabn-exboa.slsblx.com" },
          rawQuery: "",
          json: async () => ({}),
        },
        response: {},
        config: state.config,
        secrets: {
          async get(name) {
            if (!(name in state.secrets)) {
              throw new Error(`FN_SECRET_NOT_FOUND: ${name}`);
            }
            return state.secrets[name];
          },
        },
        cache: {
          async increment(key, delta = 1) {
            const next = (cacheCounters.get(key) || 0) + delta;
            cacheCounters.set(key, next);
            return next;
          },
        },
        db: {
          ...dbScope,
          safe: assertSafeValue,
          async transaction(work) {
            return work(dbScope);
          },
        },
        log: {
          info(msg, data) { logs.push({ level: "info", msg, data }); },
          warn(msg, data) { logs.push({ level: "warn", msg, data }); },
          error(msg, data) { logs.push({ level: "error", msg, data }); },
        },
        throwError(status, code, message, fix) {
          throw new FunctionThrowError(status, code, message, fix);
        },
        blocks: {
          baseUrl: options.baseUrl ?? undefined,
          iam: {
            async me() {
              if (!caller) throw new Error("Unauthenticated");
              return {
                data: {
                  itemId: caller.userId,
                  email: caller.email,
                  userName: caller.userName,
                  displayName: caller.displayName,
                  organizationId: caller.organizationId || "default",
                  roles: caller.roles || [],
                },
              };
            },
            users: {
              async exists(email) {
                const target = iamUsers.find((u) => String(u.email || "").toLowerCase() === String(email || "").toLowerCase());
                return { userId: target?.itemId || null, organizationIds: target ? Object.keys(target.roles || { default: [] }) : [] };
              },
              async get(id) {
                const target = iamUsers.find((u) => u.itemId === id);
                if (!target) throw new Error("User not found");
                return { data: structuredClone(target) };
              },
              async list(req = {}) {
                const q = String(req.search || "").trim().toLowerCase();
                const list = q
                  ? iamUsers.filter((u) => u.email.toLowerCase().includes(q) || (u.displayName || "").toLowerCase().includes(q))
                  : iamUsers;
                return { totalCount: list.length, data: structuredClone(list) };
              },
              async deactivate(req = {}) {
                if ((caller?.organizationId || "default") !== "default") {
                  throw new Error("default_organization_required");
                }
                const target = iamUsers.find((u) => u.itemId === req.userId);
                if (!target) throw new Error("User not found");
                target.active = false;
                target.accountState = "Inactive";
                return { isSuccess: true };
              },
              async activate(req = {}) {
                if ((caller?.organizationId || "default") !== "default") {
                  throw new Error("default_organization_required");
                }
                if (!req.reason || !String(req.reason).trim()) {
                  throw new Error("reason_required");
                }
                const target = iamUsers.find((u) => u.itemId === req.userId);
                if (!target) throw new Error("User not found");
                target.active = true;
                target.accountState = "Active";
                return { isSuccess: true };
              },
              async revokeAccess(req = {}) {
                const target = iamUsers.find((u) => u.itemId === req.userId);
                if (target && target.roles && typeof target.roles === "object") {
                  delete target.roles[req.organizationId || "default"];
                }
                return { isSuccess: true };
              },
            },
          },
          mfa: {
            async config() {
              return { enableMfa: true, userMfaType: [1, 2], requireMfaForAllUsers: true };
            },
            async generate() {
              if (state.mfaMode === "generate_fail") throw new Error("IAM MFA generate error");
              if (state.mfaMode === "no_id") return { isSuccess: true };
              return { isSuccess: true, mfaId: `mfa-${seq++}` };
            },
            async verify({ verificationCode }) {
              if (state.mfaMode === "reject") return { isSuccess: false, error: "invalid_code" };
              return verificationCode === state.expectedOtp
                ? { isSuccess: true }
                : { isSuccess: false, error: "wrong_code" };
            },
          },
          mail: {
            async send(req) {
              if (state.mailMode === "fail") {
                throw new Error("Blocks Mail 403 Forbidden: missing blocks-logic::mail::manage");
              }
              sentMails.push(structuredClone(req));
              return { isSuccess: true, messageId: `mail-${seq++}` };
            },
            async sendToAny(req) {
              if (state.mailMode === "fail") {
                throw new Error("Blocks Mail 403 Forbidden: missing blocks-logic::mail::send-any");
              }
              sentMails.push(structuredClone(req));
              return { isSuccess: true, messageId: `mail-${seq++}` };
            },
          },
          data: {
            collection(schemaName) {
              const map = getGwMap(schemaName);
              const findActiveMembership = (teamId, uid) => {
                if (!teamId) return null;
                const members = [...getGwMap("VaultTeamMember").values()];
                return members.find((m) => m.teamId === teamId && m.userId === uid && (m.status || "active") === "active") || null;
              };
              const canReadRecord = (rec) => {
                if (!rec) return false;
                if (rec.CreatedBy === callerId) return true;
                if (schemaName === "VaultTeamMember") {
                  if (rec.userId === callerId) return true;
                  const t = getGwMap("VaultTeam").get(rec.teamId);
                  return Boolean(t && t.ownerUserId === callerId);
                }
                const tid = schemaName === "VaultTeam" ? rec.ItemId : rec.teamId;
                return Boolean(tid && findActiveMembership(tid, callerId));
              };
              const canEditRecord = (rec) => {
                if (!rec) return false;
                if (schemaName === "VaultAuditLog") return false;
                if (rec.CreatedBy === callerId) return true;
                if (schemaName === "VaultTeamMember") {
                  const t = getGwMap("VaultTeam").get(rec.teamId);
                  return Boolean(t && t.ownerUserId === callerId);
                }
                const tid = schemaName === "VaultTeam" ? rec.ItemId : rec.teamId;
                const mem = findActiveMembership(tid, callerId);
                if (!mem) return false;
                if (schemaName === "VaultTeam" || schemaName === "VaultKeyPair") return mem.role === "owner";
                return mem.role === "owner" || mem.role === "editor";
              };
              const canDeleteRecord = (rec) => {
                if (!rec) return false;
                if (schemaName === "VaultAuditLog") return false;
                if (rec.CreatedBy === callerId) return true;
                if (schemaName === "VaultTeamMember") {
                  const t = getGwMap("VaultTeam").get(rec.teamId);
                  return Boolean(t && t.ownerUserId === callerId);
                }
                const tid = schemaName === "VaultTeam" ? rec.ItemId : rec.teamId;
                const mem = findActiveMembership(tid, callerId);
                return Boolean(mem && mem.role === "owner");
              };
              return {
                async list() {
                  const items = [...map.values()].filter(canReadRecord).map((r) => structuredClone(r));
                  return { data: { [`get${schemaName}s`]: { items } } };
                },
                async get(id) {
                  const rec = map.get(id);
                  if (!rec || !canReadRecord(rec)) return { data: { items: [] } };
                  return { data: { items: [structuredClone(rec)] } };
                },
                async create(doc) {
                  if (!caller) throw new Error("401");
                  const itemId = `gw-${seq++}`;
                  const stored = {
                    ItemId: itemId,
                    CreatedBy: callerId,
                    CreatedDate: new Date().toISOString(),
                    OrganizationId: caller.organizationId || "default",
                    ...structuredClone(doc),
                  };
                  map.set(itemId, stored);
                  return { itemId, isSuccess: true };
                },
                async update(id, patch) {
                  const rec = map.get(id);
                  if (!rec || !canEditRecord(rec)) throw new Error("404");
                  Object.assign(rec, structuredClone(patch));
                  return { itemId: id, isSuccess: true };
                },
                async delete(id) {
                  const rec = map.get(id);
                  if (!rec || !canDeleteRecord(rec)) throw new Error("404");
                  map.delete(id);
                  return { isSuccess: true };
                },
              };
            },
            objects: {
              async list() {
                return {
                  items: [...storageDirs.values()].map((d) => ({ ...d, type: "directory" })),
                };
              },
              async grantAccess(req) {
                if (!dirGrants.has(req.resourceId)) dirGrants.set(req.resourceId, new Set());
                if (req.principalId) dirGrants.get(req.resourceId).add(req.principalId);
                return { isSuccess: true };
              },
              async accessPolicies(resourceId) {
                const set = dirGrants.get(resourceId) || new Set();
                return [...set].map((principalId) => ({
                  policyItemId: `pol:${resourceId}:${principalId}`,
                  principalType: "User",
                  principalId,
                  permission: "Download",
                }));
              },
              async revokeAccess({ policyItemId, resourceId }) {
                const set = dirGrants.get(resourceId);
                if (set && typeof policyItemId === "string" && policyItemId.startsWith(`pol:${resourceId}:`)) {
                  const uid = policyItemId.slice(`pol:${resourceId}:`.length);
                  set.delete(uid);
                }
                return { isSuccess: true };
              },
            },
            directories: {
              async create(req) {
                const itemId = `dir-${seq++}`;
                storageDirs.set(itemId, { itemId, ...req });
                return { itemId };
              },
            },
            files: {
              async presignedUploadUrl(req) {
                const fileId = `file-${seq++}`;
                const fileVersionId = `ver-${seq++}`;
                storageObjects.set(fileId, {
                  fileId,
                  fileVersionId,
                  ownerUserId: callerId,
                  parentDirectoryId: req.parentDirectoryId || "",
                  accessModifier: req.accessModifier,
                  objectAccessLevel: req.objectAccessLevel,
                  inheritsParentAccess: req.inheritsParentAccess,
                  bytes: null,
                });
                return {
                  isSuccess: true,
                  fileId,
                  fileVersionId,
                  uploadUrl: `https://storage.local/upload/${fileId}`,
                  uploadCompletionRequired: false,
                };
              },
              async uploadToUrl({ url, body }) {
                const fileId = url.split("/").pop();
                const obj = storageObjects.get(fileId);
                if (!obj) throw new Error("Upload target missing");
                obj.bytes = new Uint8Array(body);
                return { ok: true };
              },
              async get(fileId) {
                const obj = storageObjects.get(fileId);
                const dirAllowed =
                  obj?.inheritsParentAccess &&
                  obj.parentDirectoryId &&
                  dirGrants.get(obj.parentDirectoryId)?.has(callerId);
                if (!obj || (obj.ownerUserId !== callerId && !dirAllowed) || !obj.bytes) {
                  throw new Error("403 Forbidden or Not Found");
                }
                return { downloadUrl: `https://storage.local/download/${fileId}` };
              },
              async delete({ fileId }) {
                const obj = storageObjects.get(fileId);
                if (!obj || obj.ownerUserId !== callerId) throw new Error("403");
                storageObjects.delete(fileId);
                return { isSuccess: true };
              },
            },
          },
        },
      };
    },
  };

  return state;
}

export async function withStorageFetchMock(state, fn) {
  const origFetch = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    const s = String(url);
    if (s.startsWith("https://storage.local/download/")) {
      const fileId = s.split("/").pop();
      const obj = state.storageObjects.get(fileId);
      if (!obj || !obj.bytes) {
        return new Response("Not Found", { status: 404 });
      }
      return new Response(obj.bytes, { status: 200 });
    }
    return origFetch(url, init);
  };
  try {
    return await fn();
  } finally {
    globalThis.fetch = origFetch;
  }
}
