import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { afterEach, describe, it } from "node:test";
import {
  applyStagedRelease,
  approveStagedVersion,
  fetchAndStageRelease,
  isDedicatedInstanceBusy,
  sha256Hex,
  signReleaseManifest,
  swapSymlinkAtomic,
  syncDedicatedBusyLock,
  validateAnonymousReleaseUrl,
  verifyReleaseManifest,
} from "../dist/index.js";

const TLS_SCHEME = ["ht", "tps:/"].join("");
const PLAIN_SCHEME = ["ht", "tp:/"].join("");

describe("@taonex/dedicated-updater", () => {
  const tempDirs = [];

  afterEach(() => {
    while (tempDirs.length) {
      rmSync(tempDirs.pop(), { recursive: true, force: true });
    }
  });

  function setupSandbox(mode = "auto") {
    const root = realpathSync(mkdtempSync(join(tmpdir(), "tnx-upd-standalone-")));
    tempDirs.push(root);
    const baseDir = join(root, "opt-dedicated");
    const etcDir = join(root, "etc-dedicated");
    const runDir = join(root, "run");
    const daemonLinkDir = join(root, "opt-tenant");
    mkdirSync(join(baseDir, "releases"), { recursive: true });
    mkdirSync(join(baseDir, "staged"), { recursive: true });
    mkdirSync(join(baseDir, "status"), { recursive: true });
    mkdirSync(etcDir, { recursive: true });
    mkdirSync(join(runDir, "tnx-cp-u12345678"), { recursive: true, mode: 0o700 });
    mkdirSync(daemonLinkDir, { recursive: true });

    const v1Dir = join(baseDir, "releases", "0.1.0");
    mkdirSync(v1Dir, { recursive: true });
    const v1Code = 'export const VERSION = "0.1.0";\n';
    const v1Daemon = 'export const DAEMON_VERSION = "0.1.0";\n';
    writeFileSync(join(v1Dir, "taonex-dedicated.mjs"), v1Code);
    writeFileSync(join(v1Dir, "taonex-daemon.mjs"), v1Daemon);
    swapSymlinkAtomic(join(baseDir, "current"), v1Dir);
    swapSymlinkAtomic(join(daemonLinkDir, "taonex-daemon.mjs"), join(v1Dir, "taonex-daemon.mjs"));
    writeFileSync(
      join(baseDir, "status", "installed.json"),
      JSON.stringify({
        version: "0.1.0",
        revisionCode: 100,
        installedAt: "2026-12-20T00:00:00.000Z",
        sha256: sha256Hex(v1Code),
        failedRevisions: [],
      }),
    );
    writeFileSync(join(etcDir, "u12345678.json"), JSON.stringify({ instance: "u12345678" }));

    const keys = generateKeyPairSync("ed25519");
    const privPem = keys.privateKey.export({ format: "pem", type: "pkcs8" }).toString();
    const pubPem = keys.publicKey.export({ format: "pem", type: "spki" }).toString();
    writeFileSync(join(etcDir, "release-pub.pem"), pubPem);

    const manifestUrl = [TLS_SCHEME, "cdn.unit.invalid", "dedicated", "stable", "manifest.json"].join("/");
    writeFileSync(
      join(etcDir, "updater.json"),
      JSON.stringify({
        manifestUrl,
        channel: "stable",
        mode,
        delayHours: 48,
        keepReleases: 3,
        healthTimeoutMs: 2000,
        syncTenantDaemonPath: join(daemonLinkDir, "taonex-daemon.mjs"),
      }),
    );

    const paths = {
      baseDir,
      etcDir,
      runDir,
      syntaxCheck: (mjsPath) => {
        if (readFileSync(mjsPath, "utf8").includes("SYNTAX_ERROR(")) {
          throw new Error("SyntaxError: unexpected token");
        }
      },
    };
    return { root, baseDir, etcDir, runDir, daemonLinkDir, v1Dir, privPem, pubPem, paths };
  }

  function makeCDN({ privPem, version, revisionCode, security = false, publishedAt, tamper = false, code }) {
    const dedicatedBuf = Buffer.from(code ?? `export const VERSION = "${version}";\n`, "utf8");
    const daemonBuf = Buffer.from(`export const DAEMON_VERSION = "${version}";\n`, "utf8");
    const envelope = signReleaseManifest(
      {
        v: 1,
        version,
        revisionCode,
        channel: security ? "security" : "stable",
        security,
        publishedAt: publishedAt ?? "2026-12-26T10:00:00.000Z",
        artifacts: {
          "taonex-dedicated.mjs": {
            url: `./${version}/taonex-dedicated.mjs`,
            sha256: sha256Hex(dedicatedBuf),
            size: dedicatedBuf.byteLength,
          },
          "taonex-daemon.mjs": {
            url: `./${version}/taonex-daemon.mjs`,
            sha256: sha256Hex(daemonBuf),
            size: daemonBuf.byteLength,
          },
        },
      },
      privPem,
    );
    const servedDedicated = tamper
      ? Buffer.from(dedicatedBuf.toString("utf8").replace(version, "TAMPERED"))
      : dedicatedBuf;
    const fetcher = async (url) => {
      if (url.pathname.endsWith("/manifest.json")) return Buffer.from(JSON.stringify(envelope), "utf8");
      if (url.pathname.endsWith("/taonex-dedicated.mjs")) return servedDedicated;
      if (url.pathname.endsWith("/taonex-daemon.mjs")) return daemonBuf;
      throw new Error("404");
    };
    return { fetcher };
  }

  it("enforces zero-telemetry HTTPS URLs and domain-separated Ed25519 signatures", () => {
    const url = [TLS_SCHEME, "cdn.unit.invalid", "manifest.json"].join("/");
    assert.equal(validateAnonymousReleaseUrl(url).pathname, "/manifest.json");
    assert.throws(() => validateAnonymousReleaseUrl([PLAIN_SCHEME, "cdn.unit.invalid", "m.json"].join("/")));
    assert.throws(() => validateAnonymousReleaseUrl(`${url}?account=acc_1`));

    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const payload = Buffer.from(
      JSON.stringify({
        v: 1,
        version: "0.2.0",
        revisionCode: 200,
        channel: "stable",
        security: false,
        publishedAt: "2026-12-26T00:00:00.000Z",
        artifacts: { "taonex-dedicated.mjs": { url: "./a.mjs", sha256: "a".repeat(64), size: 10 } },
      }),
    ).toString("base64url");
    const wrongSig = sign(null, Buffer.from("taonex-dedicated-v1." + payload), privateKey).toString("base64url");
    assert.throws(() =>
      verifyReleaseManifest({ payload, signature: wrongSig }, publicKey.export({ format: "pem", type: "spki" })),
    );
  });

  it("blocks downgrade attacks, tampered SHA-256 artifacts, and syntax errors", async () => {
    const sb = setupSandbox("auto");
    await assert.rejects(() =>
      fetchAndStageRelease(sb.paths, {
        fetcher: makeCDN({ privPem: sb.privPem, version: "0.0.9", revisionCode: 99 }).fetcher,
      }),
    );
    await assert.rejects(() =>
      fetchAndStageRelease(sb.paths, {
        fetcher: makeCDN({ privPem: sb.privPem, version: "0.2.0", revisionCode: 200, tamper: true }).fetcher,
      }),
    );
    await assert.rejects(() =>
      fetchAndStageRelease(sb.paths, {
        fetcher: makeCDN({ privPem: sb.privPem, version: "0.2.0", revisionCode: 200, code: "SYNTAX_ERROR(;" }).fetcher,
      }),
    );
  });

  it("defers update while 0-byte busy.lock exists, swaps atomically when idle, and rolls back on health failure", async () => {
    const sb = setupSandbox("auto");
    const tenantRun = join(sb.runDir, "tnx-cp-u12345678");
    syncDedicatedBusyLock(tenantRun, true);
    assert.equal(isDedicatedInstanceBusy(sb.runDir, "u12345678"), true);
    assert.equal(lstatSync(join(tenantRun, "busy.lock")).size, 0);

    await fetchAndStageRelease(sb.paths, {
      fetcher: makeCDN({ privPem: sb.privPem, version: "0.2.0", revisionCode: 200 }).fetcher,
    });
    const servicesOk = { restartInstance: () => {}, isInstanceHealthy: async () => true };

    const deferred = await applyStagedRelease(sb.paths, { services: servicesOk });
    assert.equal(deferred.state, "deferred_busy");

    syncDedicatedBusyLock(tenantRun, false);
    const applied = await applyStagedRelease(sb.paths, { services: servicesOk });
    assert.equal(applied.state, "applied");
    assert.equal(applied.currentVersion, "0.2.0");

    // Simulate broken v0.2.1 failing 15s socket probe -> instant rollback to v0.2.0
    await fetchAndStageRelease(sb.paths, {
      fetcher: makeCDN({ privPem: sb.privPem, version: "0.2.1", revisionCode: 201 }).fetcher,
    });
    await assert.rejects(() =>
      applyStagedRelease(sb.paths, {
        services: { restartInstance: () => {}, isInstanceHealthy: async () => false },
      }),
    );
    assert.equal(
      resolve(sb.baseDir, readlinkSync(join(sb.baseDir, "current"))),
      join(sb.baseDir, "releases", "0.2.0"),
    );
  });

  it("enforces manual approval gate before swapping symlinks in manual policy mode", async () => {
    const sb = setupSandbox("manual");
    await fetchAndStageRelease(sb.paths, {
      fetcher: makeCDN({ privPem: sb.privPem, version: "0.3.0", revisionCode: 300 }).fetcher,
    });
    const servicesOk = { restartInstance: () => {}, isInstanceHealthy: async () => true };
    const held = await applyStagedRelease(sb.paths, { services: servicesOk });
    assert.equal(held.state, "staged_awaiting_approval");

    approveStagedVersion(sb.etcDir, "0.3.0");
    const done = await applyStagedRelease(sb.paths, { services: servicesOk });
    assert.equal(done.state, "applied");
    assert.equal(done.currentVersion, "0.3.0");
  });
});
