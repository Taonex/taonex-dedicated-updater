#!/usr/bin/env node
import { generateKeyPairSync } from "node:crypto";
import { readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, join } from "node:path";
import {
  applyStagedRelease,
  approveStagedVersion,
  fetchAndStageRelease,
  readPublicUpdateStatus,
  sha256Hex,
  signReleaseManifest,
  type UpdateChannel,
  type UpdaterPaths,
} from "./updater.js";

function argVal(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

function defaultPaths(args: string[]): UpdaterPaths {
  return {
    baseDir: argVal(args, "--base-dir") ?? process.env.TAONEX_DEDICATED_BASE_DIR ?? "/opt/taonex-dedicated",
    etcDir: argVal(args, "--etc-dir") ?? process.env.TAONEX_DEDICATED_ETC_DIR ?? "/etc/taonex-dedicated",
    runDir: argVal(args, "--run-dir") ?? process.env.TAONEX_DEDICATED_RUN_DIR ?? "/run",
    allowFileUrls: args.includes("--allow-file-urls") || process.env.TAONEX_UPDATER_ALLOW_FILE === "1",
  };
}

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.log(
      [
        "Usage: taonex-dedicated-updater <command> [options]",
        "",
        "Commands:",
        "  fetch                              Anonymous pull + Ed25519/SHA256 verification into staging (run as tnx-updater)",
        "  apply [--approve <ver>]            Offline verification + idle busy.lock drain + atomic swap + 15s rollback",
        "  approve <version>                  Approve a staged release under manual/security-only policy",
        "  status                             Print current verified update status JSON",
        "  keygen --out-priv <f> --out-pub <f> Generate an offline Ed25519 release signing keypair",
        "  sign-release --key <priv.pem> --version <v> --revision <n> --dedicated <file> [--daemon <file>] [--security] --out <manifest.json>",
      ].join("\n"),
    );
    return;
  }

  if (cmd === "keygen") {
    const outPriv = argVal(args, "--out-priv");
    const outPub = argVal(args, "--out-pub");
    if (!outPriv || !outPub) throw new Error("keygen requires --out-priv <path> and --out-pub <path>");
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    writeFileSync(outPriv, privateKey.export({ format: "pem", type: "pkcs8" }), { mode: 0o600 });
    writeFileSync(outPub, publicKey.export({ format: "pem", type: "spki" }), { mode: 0o644 });
    console.log(JSON.stringify({ ok: true, publicKeyFile: outPub }));
    return;
  }

  if (cmd === "sign-release") {
    const keyFile = argVal(args, "--key");
    const version = argVal(args, "--version");
    const revisionRaw = argVal(args, "--revision");
    const dedicatedFile = argVal(args, "--dedicated");
    const daemonFile = argVal(args, "--daemon");
    const outFile = argVal(args, "--out");
    const channel = (argVal(args, "--channel") ?? "stable") as UpdateChannel;
    const security = args.includes("--security") || channel === "security";
    const notes = argVal(args, "--notes");
    if (!keyFile || !version || !revisionRaw || !dedicatedFile || !outFile) {
      throw new Error("sign-release requires --key, --version, --revision, --dedicated, and --out");
    }
    const dedicatedBytes = readFileSync(dedicatedFile);
    const dedicatedUrl = argVal(args, "--dedicated-url") ?? `./${basename(dedicatedFile)}`;
    const artifacts: Parameters<typeof signReleaseManifest>[0]["artifacts"] = {
      "taonex-dedicated.mjs": {
        url: dedicatedUrl,
        sha256: sha256Hex(dedicatedBytes),
        size: statSync(dedicatedFile).size,
      },
    };
    if (daemonFile) {
      const daemonBytes = readFileSync(daemonFile);
      artifacts["taonex-daemon.mjs"] = {
        url: argVal(args, "--daemon-url") ?? `./${basename(daemonFile)}`,
        sha256: sha256Hex(daemonBytes),
        size: statSync(daemonFile).size,
      };
    }
    const envelope = signReleaseManifest(
      {
        v: 1,
        version,
        revisionCode: Number(revisionRaw),
        channel,
        security,
        publishedAt: argVal(args, "--published-at") ?? new Date().toISOString(),
        ...(notes ? { notes } : {}),
        artifacts,
      },
      readFileSync(keyFile, "utf8"),
    );
    writeFileSync(outFile, JSON.stringify(envelope, null, 2) + "\n", { mode: 0o644 });
    console.log(JSON.stringify({ ok: true, version, revisionCode: Number(revisionRaw), outFile }));
    return;
  }

  const paths = defaultPaths(args);

  if (cmd === "fetch") {
    const view = await fetchAndStageRelease(paths, {
      allowDowngrade: args.includes("--allow-downgrade"),
    });
    console.log(JSON.stringify(view));
    return;
  }

  if (cmd === "apply") {
    const view = await applyStagedRelease(paths, {
      approveVersion: argVal(args, "--approve"),
      forceBusy: args.includes("--force-busy"),
      allowDowngrade: args.includes("--allow-downgrade"),
    });
    console.log(JSON.stringify(view));
    return;
  }

  if (cmd === "approve") {
    const version = args[0];
    if (!version || version.startsWith("--")) {
      throw new Error("approve requires a version argument (e.g. taonex-dedicated-updater approve 0.2.0)");
    }
    approveStagedVersion(paths.etcDir, version);
    console.log(JSON.stringify({ ok: true, approvedVersion: version }));
    return;
  }

  if (cmd === "status") {
    const statusFile = join(paths.baseDir, "status", "update-status.json");
    const view = readPublicUpdateStatus(statusFile);
    console.log(JSON.stringify(view ?? { configured: false, state: "unconfigured" }, null, 2));
    return;
  }

  throw new Error(`unknown command: ${cmd}`);
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : "dedicated updater failed");
  process.exit(1);
});
