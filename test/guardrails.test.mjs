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
  it("G-01 [Zero Frontend Cryptography]: keeps zero cryptography primitives in frontend src/ and dist/", () => {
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

  it("G-02 [SDK-Only Platform Requests]: forbids raw fetch/curl calls against api.seliseblocks.com in src/ and dist/", () => {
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

  it("G-03 [Firewall-Safe Function Exports]: enforces direct default export syntax in functions-app/functions/*.ts", () => {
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

  it("G-04 [No Blocked Node Built-ins]: forbids blocked Node built-in modules in functions-app/", () => {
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

  it("G-05 & G-08 [No Hardcoded Secrets & Authenticated-Only Functions]: keeps vault functions non-public and secret-free", () => {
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

  it("G-06 [Owner & Team-Scoped Data Gateway RLS]: enforces Custom (3) RLS on all Vault* Data Gateway schemas", () => {
    const rules = JSON.parse(fs.readFileSync("blocks/data/rules.json", "utf8"));
    const schemas = ["VaultEntry", "VaultKeyPair", "VaultFile", "VaultShareLink", "VaultAuditLog", "VaultTeam", "VaultTeamMember"];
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

  it("G-07 [Intact Agent Rules & Docs Structure]: preserves AGENTS.md markers and project skill", () => {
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

  it("G-09 [Root-Absolute SPA Asset URLs]: ensures nested routes like /login/callback load CSS/JS", () => {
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

  it("G-10 [Full Module & Handler Test Coverage]: enforces unit tests for every backend lib, handler, and frontend SDK module", () => {
    const fnTestText = fs.readFileSync("test/functions.test.mjs", "utf8");
    const handlerTestText = fs.readFileSync("test/handlers.test.mjs", "utf8");
    const feTestText = fs.readFileSync("test/frontend.test.mjs", "utf8");

    const libFiles = walkFiles("functions-app/lib")
      .filter((f) => f.endsWith(".ts") && !f.endsWith(`${path.sep}index.ts`))
      .map((f) => path.basename(f));
    for (const libFile of libFiles) {
      assert.equal(
        fnTestText.includes(libFile),
        true,
        `Backend library ${libFile} must be covered in test/functions.test.mjs`
      );
    }

    const handlerIds = walkFiles("functions-app/functions")
      .filter((f) => f.endsWith(".ts"))
      .map((f) => path.basename(f, ".ts"));
    for (const id of handlerIds) {
      assert.equal(
        handlerTestText.includes(id),
        true,
        `Backend function handler "${id}" must be tested in test/handlers.test.mjs`
      );
    }

    const feFiles = walkFiles("src/lib/blocks")
      .filter((f) => f.endsWith(".ts"))
      .map((f) => path.basename(f));
    for (const feFile of feFiles) {
      assert.equal(
        feTestText.includes(feFile),
        true,
        `Frontend SDK module ${feFile} must be tested in test/frontend.test.mjs`
      );
    }
  });

  it("G-11 [Playwright Browser E2E & Zero-Crypto Trap]: enforces Playwright config, scripts, and zero-crypto assertions", () => {
    assert.equal(fs.existsSync("playwright.config.ts"), true, "playwright.config.ts is required");
    const e2eSpecs = walkFiles("test/e2e").filter((f) => f.endsWith(".spec.ts"));
    assert.ok(e2eSpecs.length >= 1, "At least one Playwright E2E spec in test/e2e/*.spec.ts is required");

    const pkg = JSON.parse(fs.readFileSync("package.json", "utf8"));
    assert.ok(pkg.scripts?.["test:e2e"], "package.json must define test:e2e");
    assert.ok(pkg.scripts?.["test:all"], "package.json must define test:all");
    assert.ok(pkg.devDependencies?.["@playwright/test"], "package.json must include @playwright/test");

    const e2eText = e2eSpecs.map((f) => fs.readFileSync(f, "utf8")).join("\n");
    assert.equal(e2eText.includes("crypto.subtle"), true, "Playwright E2E must assert zero crypto.subtle in browser");
    assert.equal(e2eText.includes("VAULT_KEY_ENCRYPTION_MASTER_KEY"), false, "Never hardcode real secret names/values as literals in E2E");
  });

  it("G-12 [Pre-Ship Verification Workflow Gate]: enforces documented Agent Change-Verification Workflow and docs sync", () => {
    assert.equal(fs.existsSync("docs/WORKFLOW.md"), true, "docs/WORKFLOW.md is required");
    assert.equal(
      fs.existsSync(".agents/workflows/change-verification.md"),
      true,
      ".agents/workflows/change-verification.md is required"
    );
    const workflow = fs.readFileSync(".agents/workflows/change-verification.md", "utf8");
    for (const cmd of ["npm run build", "npm run typecheck:functions", "blocks data validate", "npm test", "npm run test:e2e"]) {
      assert.equal(workflow.includes(cmd), true, `Agent workflow must require "${cmd}"`);
    }
  });

  it("G-13 [Active-User Kill-Switch & Zero Console Logging in Functions]: enforces requireActiveUser and blocks console.* leaks", () => {
    const fnFiles = walkFiles("functions-app/functions").filter((f) => f.endsWith(".ts"));
    assert.ok(fnFiles.length >= 11, "Expected all vault-* backend handlers");
    for (const file of fnFiles) {
      const text = fs.readFileSync(file, "utf8");
      assert.equal(
        /\brequireActiveUser\s*\(/.test(text),
        true,
        `Handler ${file} must call requireActiveUser() so mr_vault_user_blocks revocations apply immediately`
      );
    }

    const codeFiles = [
      ...fnFiles,
      ...walkFiles("functions-app/lib").filter((f) => f.endsWith(".ts")),
    ];
    for (const file of codeFiles) {
      const text = fs.readFileSync(file, "utf8");
      assert.equal(
        /\bconsole\.(?:log|warn|error|info|debug)\s*\(/.test(text),
        false,
        `Avoid console.* in ${file} to prevent secret/token leakage into Function logs`
      );
    }
  });

  it("G-14 [DOM XSS Hygiene, Strict CSP & Dynamic CAPTCHA]: blocks innerHTML sinks, unsafe CSP directives, and hardcoded site keys", () => {
    for (const file of walkFiles("src").filter((f) => f.endsWith(".ts"))) {
      const text = fs.readFileSync(file, "utf8");
      assert.equal(
        /\b(?:innerHTML|outerHTML)\b|document\.write\s*\(/.test(text),
        false,
        `Unsafe DOM sink found in ${file}; use textContent or DOM element builders`
      );
      assert.equal(
        /\bsitekey\s*:\s*["'`]/.test(text),
        false,
        `Hardcoded CAPTCHA sitekey found in ${file}; load dynamically from uiConfig()`
      );
    }

    const nginx = fs.readFileSync("nginx.conf", "utf8");
    const cspMatch = nginx.match(/add_header\s+Content-Security-Policy\s+"([^"]+)"/);
    assert.ok(cspMatch, "nginx.conf must define Content-Security-Policy");
    const csp = cspMatch[1];
    assert.equal(csp.includes("default-src 'none'"), true, "CSP must keep default-src 'none'");
    assert.equal(csp.includes("base-uri 'none'"), true, "CSP must keep base-uri 'none'");
    assert.equal(csp.includes("frame-ancestors 'none'"), true, "CSP must keep frame-ancestors 'none'");
    assert.equal(csp.includes("'unsafe-inline'"), false, "CSP must not allow 'unsafe-inline'");
    assert.equal(csp.includes("'unsafe-eval'"), false, "CSP must not allow 'unsafe-eval'");
    for (const directive of ["script-src", "frame-src", "style-src", "connect-src", "img-src"]) {
      const part = csp.split(";").map((s) => s.trim()).find((s) => s.startsWith(`${directive} `));
      assert.ok(part, `CSP missing ${directive} directive`);
      assert.equal(part.includes("https://hcaptcha.com"), true, `CSP ${directive} must allow https://hcaptcha.com`);
      assert.equal(part.includes("https://*.hcaptcha.com"), true, `CSP ${directive} must allow https://*.hcaptcha.com`);
    }

    const authTs = fs.readFileSync("src/lib/blocks/auth.ts", "utf8");
    assert.equal(authTs.includes("captchaCode"), true, "auth.ts must forward captchaCode on signup");
    assert.equal(authTs.includes("fetchCaptchaConfig"), true, "auth.ts must load CAPTCHA config dynamically via uiConfig()");
    const appTs = fs.readFileSync("src/app.ts", "utf8");
    assert.equal(appTs.includes("error_description"), true, "app.ts must inspect non-2xx auth.json() error_description");
    assert.equal(appTs.includes("isSuccess === false"), true, "app.ts must inspect non-2xx auth.json() isSuccess === false");
  });

  it("G-15 [Testing Workflow & Coding Best-Practices Skill Integrity]: keeps testing workflow, docs, and coding skill intact", () => {
    const skillPath = ".agents/skills/mr-vault-coding-best-practices/SKILL.md";
    assert.equal(fs.existsSync(".agents/workflows/testing.md"), true, ".agents/workflows/testing.md is required");
    assert.equal(fs.existsSync("docs/TESTING.md"), true, "docs/TESTING.md is required");
    assert.equal(fs.existsSync(skillPath), true, `${skillPath} is required`);

    const skill = fs.readFileSync(skillPath, "utf8");
    assert.match(skill, /^---\r?\n[\s\S]*?\bname:\s*mr-vault-coding-best-practices\b[\s\S]*?\bdescription:/, "Coding skill must have valid frontmatter");

    const testingWf = fs.readFileSync(".agents/workflows/testing.md", "utf8");
    for (const cmd of ["npm run build", "npm run typecheck:functions", "blocks data validate", "npm test", "npm run test:e2e"]) {
      assert.equal(testingWf.includes(cmd), true, `Testing workflow must include "${cmd}"`);
    }

    const agents = fs.readFileSync("AGENTS.md", "utf8");
    assert.equal(agents.includes("docs/TESTING.md"), true, "AGENTS.md must link docs/TESTING.md");
    assert.equal(agents.includes(".agents/workflows/testing.md"), true, "AGENTS.md must link .agents/workflows/testing.md");
    assert.equal(
      agents.includes(".agents/skills/mr-vault-coding-best-practices/SKILL.md"),
      true,
      "AGENTS.md must link mr-vault-coding-best-practices/SKILL.md"
    );
  });
});
