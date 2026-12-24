import fs from "node:fs";
import path from "node:path";
import { createVaultServer } from "./app.mjs";
import { AuthStore } from "./auth.mjs";
import { loadConfig, parseCliArgs } from "./config.mjs";
import { ServerVaultDb } from "./db.mjs";

function makeLogger(logPath) {
  return (message) => {
    const line = `[${new Date().toISOString()}] ${message}\n`;
    process.stdout.write(line);
    if (logPath) {
      try {
        fs.mkdirSync(path.dirname(logPath), { recursive: true });
        fs.appendFileSync(logPath, line, "utf8");
      } catch {
        // ignore log write failure
      }
    }
  };
}

async function main() {
  const cli = parseCliArgs();
  const config = loadConfig(cli);
  const log = makeLogger(config.logPath);

  fs.mkdirSync(config.dataDir, { recursive: true });
  const authStore = new AuthStore(config.authDbPath, {
    initialPasswordFile: config.initialPasswordFile,
  });

  const seeded = await authStore.ensureInitialAdmin(config.initialUser, config.initialPassword);
  if (seeded.seeded) {
    if (seeded.passwordFile) {
      log(`Seeded initial admin user '${seeded.username}'. Temporary password written to ${seeded.passwordFile}`);
    } else {
      log(`Seeded initial admin user '${seeded.username}' from configured initial password (must change on first login).`);
    }
  }

  const vaultDb = new ServerVaultDb(config);
  const server = createVaultServer({ config, authStore, vaultDb, log });

  server.listen(config.port, config.host, () => {
    const addr = server.address();
    const port = typeof addr === "object" && addr ? addr.port : config.port;
    log(`Vault backend listening on http://${config.host}:${port}${config.basePath}/ (DB: ${vaultDb.getInfo().dbPath})`);
  });

  const shutdown = () => {
    log("Shutting down Vault backend...");
    server.close(() => {
      try {
        vaultDb.close();
      } catch {
        // ignore
      }
      try {
        authStore.close();
      } catch {
        // ignore
      }
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 5000).unref();
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((err) => {
  process.stderr.write(`[${new Date().toISOString()}] FATAL: ${err instanceof Error ? err.stack || err.message : String(err)}\n`);
  process.exit(1);
});
