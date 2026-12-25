import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { describe, it } from "node:test";

function walkFiles(dir) {
  if (!fs.existsSync(dir)) return [];
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) results.push(...walkFiles(full));
    else results.push(full);
  }
  return results;
}

describe("Mr. Vault security & platform guardrails (mr-vault)", () => {
  it("G-01: keeps zero cryptography primitives in frontend src/ and dist/", () => {
    const forbidden = [
      /@noble\/post-quantum/,
      /ml_kem768_x25519/,
      /crypto\.subtle/,
      /PBKDF2/,
      /AES-GCM/,
      /HKDF/,
    ];
    for (const dir of ["src", "dist"]) {
      for (const file of walkFiles(dir)) {
        if (!/\.(ts|js|mjs|html)$/.test(file)) continue;
        const text = fs.readFileSync(file, "utf8");
        for (const re of forbidden) {
          assert.equal(
            re.test(text),
            false,
            `Forbidden crypto pattern ${re} found in frontend file ${file}`
          );
        }
      }
    }
  });

  it("G-02: forbids raw fetch/curl calls against api.seliseblocks.com in src/ and dist/", () => {
    for (const file of [...walkFiles("src"), ...walkFiles("dist")]) {
      if (!/\.(ts|js|mjs)$/.test(file)) continue;
      if (file.endsWith("config.ts")) continue;
      const text = fs.readFileSync(file, "utf8");
      assert.equal(
        /fetch\s*\([^)]*api\.seliseblocks\.com/i.test(text),
        false,
        `Raw fetch against api.seliseblocks.com found in ${file}`
      );
    }
  });

  it("G-03: enforces firewall-safe default export syntax in functions-app/functions/*.ts", () => {
    const fnFiles = walkFiles("functions-app/functions").filter((f) => f.endsWith(".ts"));
    assert.ok(fnFiles.length >= 8, "Expected at least 8 backend vault functions");
    for (const file of fnFiles) {
      const text = fs.readFileSync(file, "utf8");
      assert.match(text, /export default async function\s*\(/, `Missing direct default export function in ${file}`);
      assert.equal(
        /^(?:const|let)\s+\w+[\s\S]*export default\s+\w+\s*;/m.test(text),
        false,
        `Firewall-blocked export pattern in ${file}`
      );
    }
  });

  it("G-04: forbids blocked Node built-in modules in functions-app/", () => {
    const blocked = [
      "http", "node:http", "https", "node:https", "http2", "node:http2",
      "net", "node:net", "tls", "node:tls", "dgram", "node:dgram",
      "dns", "node:dns", "dns/promises", "node:dns/promises",
      "child_process", "node:child_process", "worker_threads", "node:worker_threads",
      "cluster", "node:cluster", "vm", "node:vm", "inspector", "node:inspector",
      "v8", "node:v8", "module", "node:module", "repl", "node:repl",
      "wasi", "node:wasi", "trace_events", "node:trace_events",
    ];
    const files = walkFiles("functions-app").filter(
      (f) => f.endsWith(".ts") && !f.includes(".blocks-types")
    );
    for (const file of files) {
      const text = fs.readFileSync(file, "utf8");
      for (const mod of blocked) {
        const re = new RegExp(`from\\s+["']${mod.replace("/", "\\/")}["']`);
        assert.equal(re.test(text), false, `Blocked module "${mod}" imported in ${file}`);
      }
    }
  });

  it("G-05 & G-08: keeps all vault functions non-public and free of hardcoded secrets", () => {
    const cfgFiles = walkFiles("functions-app/.blocks/functions").filter((f) => f.endsWith(".json"));
    assert.ok(cfgFiles.length >= 8);
    for (const file of cfgFiles) {
      const cfg = JSON.parse(fs.readFileSync(file, "utf8"));
      assert.notEqual(cfg.visibility, "public", `Function config ${file} must not be public`);
      for (const route of cfg.routes || []) {
        assert.equal(typeof route, "object", `Route in ${file} must be { method, path }`);
        assert.match(route.path, /^\//, `Route path in ${file} must start with /`);
      }
    }

    const scanDirs = ["src", "functions-app/functions", "functions-app/lib", "blocks"];
    for (const dir of scanDirs) {
      for (const file of walkFiles(dir)) {
        if (!/\.(ts|js|mjs|json)$/.test(file)) continue;
        const text = fs.readFileSync(file, "utf8");
        assert.equal(/eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}\./.test(text), false, `Possible JWT in ${file}`);
        assert.equal(/clientSecret["']?\s*[:=]\s*["'][^"']+["']/i.test(text), false, `Possible clientSecret in ${file}`);
      }
    }
  });

  it("G-06: enforces Custom (3) owner-only RLS on all Vault* Data Gateway schemas", () => {
    const rules = JSON.parse(fs.readFileSync("blocks/data/rules.json", "utf8"));
    const schemas = ["VaultEntry", "VaultKeyPair", "VaultFile", "VaultShareLink", "VaultAuditLog"];
    for (const schemaName of schemas) {
      for (const op of [0, 1, 2, 3]) {
        const entry = rules.security.find((s) => s.schemaName === schemaName && s.operation === op);
        assert.ok(entry, `Missing security entry for ${schemaName} op=${op}`);
        assert.equal(entry.accessLevel, 3, `${schemaName} op=${op} must use Custom accessLevel (3)`);
      }
    }
    const auditEditAllow = rules.policies.filter(
      (p) => p.schemaName === "VaultAuditLog" && (p.operation === 2 || p.operation === 3) && p.isAllowPolicy
    );
    assert.equal(auditEditAllow.length, 0, "VaultAuditLog must remain append-only (no EDIT/DELETE allow policies)");
  });

  it("G-07: preserves intact AGENTS.md markers and project skill", () => {
    const agents = fs.readFileSync("AGENTS.md", "utf8");
    const starts = agents.match(/<!-- blocks-skills:start -->/g) || [];
    const ends = agents.match(/<!-- blocks-skills:end -->/g) || [];
    assert.equal(starts.length, 1);
    assert.equal(ends.length, 1);
    assert.equal(agents.includes("blocks-skills:distributable"), false);
    assert.equal(fs.existsSync(".agents/skills/mr-vault-security/SKILL.md"), true);
    assert.equal(fs.existsSync("docs/PLAN.md"), true);
    assert.equal(fs.existsSync("docs/ARCHITECTURE.md"), true);
    assert.equal(fs.existsSync("docs/GUARDRAILS.md"), true);
    assert.equal(fs.existsSync("docs/DEPLOYMENT.md"), true);
  });

  it("G-09: uses root-absolute asset URLs so nested SPA routes like /login/callback load CSS/JS", () => {
    for (const file of ["public/index.html", "dist/index.html"]) {
      const html = fs.readFileSync(file, "utf8");
      const assetAttrs = [...html.matchAll(/\b(?:href|src)=["']([^"']+)["']/gi)].map((m) => m[1]);
      for (const ref of assetAttrs) {
        if (/^(?:https?:|data:|mailto:|#)/i.test(ref)) continue;
        assert.equal(
          ref.startsWith("/"),
          true,
          `Relative asset URL "${ref}" in ${file} breaks nested routes like /login/callback`
        );
      }
    }
  });
});
