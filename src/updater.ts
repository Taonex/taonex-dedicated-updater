import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const RELEASE_SIGN_DOMAIN = "taonex-release-v1.";
const MAX_MANIFEST_BYTES = 64 * 1024;
const MAX_ARTIFACT_BYTES = 64 * 1024 * 1024;
const INSTANCE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const VERSION_RE = /^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9._-]+)?$/;

export type UpdateChannel = "stable" | "security";
export type UpdateMode = "auto" | "delayed" | "security-only" | "manual";

export interface ReleaseArtifactSpec {
  url: string;
  sha256: string;
  size: number;
}

export interface ReleaseManifestPayload {
  v: 1;
  version: string;
  revisionCode: number;
  channel: UpdateChannel;
  security: boolean;
  publishedAt: string;
  notes?: string;
  artifacts: {
    "taonex-dedicated.mjs": ReleaseArtifactSpec;
    "taonex-daemon.mjs"?: ReleaseArtifactSpec;
  };
}

export interface SignedReleaseEnvelope {
  payload: string;
  signature: string;
}

export interface UpdaterPolicy {
  manifestUrl: string;
  channel: UpdateChannel;
  mode: UpdateMode;
  delayHours: number;
  keepReleases: number;
  healthTimeoutMs: number;
  syncTenantDaemonPath?: string;
}

export interface InstalledReleaseState {
  version: string;
  revisionCode: number;
  installedAt: string;
  sha256: string;
  failedRevisions: number[];
}

export type PublicUpdateState =
  | "up_to_date"
  | "staged_ready"
  | "staged_awaiting_approval"
  | "staged_policy_hold"
  | "staged_delayed"
  | "deferred_busy"
  | "applied"
  | "rolled_back"
  | "error";

export interface PublicUpdateStatusView {
  state: PublicUpdateState;
  mode: UpdateMode;
  channel: UpdateChannel;
  currentVersion: string | null;
  currentRevisionCode: number;
  stagedVersion: string | null;
  stagedRevisionCode: number | null;
  stagedSecurity: boolean | null;
  stagedSha256: string | null;
  stagedPublishedAt: string | null;
  busyInstances: number;
  checkedAt: string;
  appliedAt: string | null;
  detail?: string;
}

function assertPlainObject(val: unknown, label: string): Record<string, unknown> {
  if (!val || typeof val !== "object" || Array.isArray(val)) {
    throw new Error(`invalid ${label}: expected object`);
  }
  return val as Record<string, unknown>;
}

function assertExactKeys(obj: Record<string, unknown>, allowed: readonly string[], label: string) {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) {
      throw new Error(`invalid ${label}: unexpected property "${k}"`);
    }
  }
}

function assertIsoDateTime(val: unknown, label: string): string {
  if (typeof val !== "string" || Number.isNaN(Date.parse(val))) {
    throw new Error(`invalid ${label}: expected ISO-8601 timestamp`);
  }
  return val;
}

function parseReleaseArtifact(raw: unknown, label: string): ReleaseArtifactSpec {
  const o = assertPlainObject(raw, label);
  assertExactKeys(o, ["url", "sha256", "size"], label);
  if (typeof o.url !== "string" || o.url.length < 1 || o.url.length > 1000) {
    throw new Error(`invalid ${label}.url`);
  }
  if (typeof o.sha256 !== "string" || !SHA256_RE.test(o.sha256)) {
    throw new Error(`invalid ${label}.sha256`);
  }
  if (
    typeof o.size !== "number" ||
    !Number.isInteger(o.size) ||
    o.size <= 0 ||
    o.size > MAX_ARTIFACT_BYTES
  ) {
    throw new Error(`invalid ${label}.size`);
  }
  return { url: o.url, sha256: o.sha256, size: o.size };
}

export function parseReleaseManifestPayload(raw: unknown): ReleaseManifestPayload {
  const o = assertPlainObject(raw, "manifest");
  assertExactKeys(
    o,
    ["v", "version", "revisionCode", "channel", "security", "publishedAt", "notes", "artifacts"],
    "manifest",
  );
  if (o.v !== 1) throw new Error("invalid manifest.v");
  if (typeof o.version !== "string" || o.version.length > 64 || !VERSION_RE.test(o.version)) {
    throw new Error("invalid manifest.version");
  }
  if (typeof o.revisionCode !== "number" || !Number.isInteger(o.revisionCode) || o.revisionCode <= 0) {
    throw new Error("invalid manifest.revisionCode");
  }
  if (o.channel !== "stable" && o.channel !== "security") {
    throw new Error("invalid manifest.channel");
  }
  if (typeof o.security !== "boolean") {
    throw new Error("invalid manifest.security");
  }
  const publishedAt = assertIsoDateTime(o.publishedAt, "manifest.publishedAt");
  if (o.notes !== undefined && (typeof o.notes !== "string" || o.notes.length > 2000)) {
    throw new Error("invalid manifest.notes");
  }
  const arts = assertPlainObject(o.artifacts, "manifest.artifacts");
  assertExactKeys(arts, ["taonex-dedicated.mjs", "taonex-daemon.mjs"], "manifest.artifacts");
  const dedicated = parseReleaseArtifact(
    arts["taonex-dedicated.mjs"],
    "manifest.artifacts[taonex-dedicated.mjs]",
  );
  const daemon =
    arts["taonex-daemon.mjs"] !== undefined
      ? parseReleaseArtifact(arts["taonex-daemon.mjs"], "manifest.artifacts[taonex-daemon.mjs]")
      : undefined;

  return {
    v: 1,
    version: o.version,
    revisionCode: o.revisionCode,
    channel: o.channel,
    security: o.security,
    publishedAt,
    ...(o.notes !== undefined ? { notes: o.notes as string } : {}),
    artifacts: {
      "taonex-dedicated.mjs": dedicated,
      ...(daemon ? { "taonex-daemon.mjs": daemon } : {}),
    },
  };
}

export function parseSignedReleaseEnvelope(raw: unknown): SignedReleaseEnvelope {
  const o = assertPlainObject(raw, "signedEnvelope");
  assertExactKeys(o, ["payload", "signature"], "signedEnvelope");
  if (typeof o.payload !== "string" || o.payload.length < 10 || o.payload.length > 65536) {
    throw new Error("invalid signedEnvelope.payload");
  }
  if (typeof o.signature !== "string" || o.signature.length < 40 || o.signature.length > 512) {
    throw new Error("invalid signedEnvelope.signature");
  }
  return { payload: o.payload, signature: o.signature };
}

export function parseUpdaterPolicy(raw: unknown): UpdaterPolicy {
  const o = assertPlainObject(raw, "updater.json");
  assertExactKeys(
    o,
    [
      "manifestUrl",
      "channel",
      "mode",
      "delayHours",
      "keepReleases",
      "healthTimeoutMs",
      "syncTenantDaemonPath",
    ],
    "updater.json",
  );
  if (typeof o.manifestUrl !== "string" || o.manifestUrl.length < 1 || o.manifestUrl.length > 1000) {
    throw new Error("invalid updater.json manifestUrl");
  }
  const channel: UpdateChannel =
    o.channel === undefined
      ? "stable"
      : o.channel === "stable" || o.channel === "security"
        ? o.channel
        : (() => {
            throw new Error("invalid updater.json channel");
          })();
  const mode: UpdateMode =
    o.mode === undefined
      ? "auto"
      : o.mode === "auto" || o.mode === "delayed" || o.mode === "security-only" || o.mode === "manual"
        ? o.mode
        : (() => {
            throw new Error("invalid updater.json mode");
          })();
  const delayHours = o.delayHours === undefined ? 48 : Number(o.delayHours);
  if (!Number.isFinite(delayHours) || delayHours < 0 || delayHours > 720) {
    throw new Error("invalid updater.json delayHours");
  }
  const keepReleases = o.keepReleases === undefined ? 3 : Number(o.keepReleases);
  if (!Number.isInteger(keepReleases) || keepReleases < 2 || keepReleases > 10) {
    throw new Error("invalid updater.json keepReleases");
  }
  const healthTimeoutMs = o.healthTimeoutMs === undefined ? 15_000 : Number(o.healthTimeoutMs);
  if (!Number.isInteger(healthTimeoutMs) || healthTimeoutMs < 1000 || healthTimeoutMs > 120_000) {
    throw new Error("invalid updater.json healthTimeoutMs");
  }
  if (
    o.syncTenantDaemonPath !== undefined &&
    (typeof o.syncTenantDaemonPath !== "string" || !o.syncTenantDaemonPath.startsWith("/"))
  ) {
    throw new Error("invalid updater.json syncTenantDaemonPath");
  }
  return {
    manifestUrl: o.manifestUrl,
    channel,
    mode,
    delayHours,
    keepReleases,
    healthTimeoutMs,
    ...(o.syncTenantDaemonPath ? { syncTenantDaemonPath: o.syncTenantDaemonPath as string } : {}),
  };
}

export function sha256Hex(buf: Buffer | string): string {
  return createHash("sha256").update(buf).digest("hex");
}

function signedMessage(payloadB64: string): Buffer {
  return Buffer.from(RELEASE_SIGN_DOMAIN + payloadB64, "utf8");
}

/**
 * Enforces credential-free, identifier-free anonymous release URLs.
 */
export function validateAnonymousReleaseUrl(rawUrl: string, opts: { allowFile?: boolean } = {}): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("invalid release URL");
  }
  const allowedProtocols = opts.allowFile ? ["https:", "file:"] : ["https:"];
  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new Error(`release URL must use HTTPS (got ${parsed.protocol})`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("release URL must not embed credentials");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("release URL must not include query parameters or fragments (zero-telemetry invariant)");
  }
  return parsed;
}

export function resolveArtifactUrl(
  manifestUrl: string,
  artifactUrl: string,
  opts: { allowFile?: boolean } = {},
): URL {
  const base = validateAnonymousReleaseUrl(manifestUrl, opts);
  const resolved = new URL(artifactUrl, base);
  return validateAnonymousReleaseUrl(resolved.toString(), opts);
}

export function signReleaseManifest(
  manifestInput: ReleaseManifestPayload,
  privateKeyPem: string | Buffer,
): SignedReleaseEnvelope {
  const validated = parseReleaseManifestPayload(manifestInput);
  const key = createPrivateKey(privateKeyPem);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error("release signing key must be Ed25519");
  }
  const payload = Buffer.from(JSON.stringify(validated), "utf8").toString("base64url");
  const signature = sign(null, signedMessage(payload), key).toString("base64url");
  return { payload, signature };
}

export function verifyReleaseManifest(
  envelopeInput: unknown,
  publicKeyPem: string | Buffer,
): { envelope: SignedReleaseEnvelope; manifest: ReleaseManifestPayload } {
  const envelope = parseSignedReleaseEnvelope(envelopeInput);
  const key = createPublicKey(publicKeyPem);
  if (key.asymmetricKeyType !== "ed25519") {
    throw new Error("release verification key must be Ed25519");
  }
  const sigBuf = Buffer.from(envelope.signature, "base64url");
  if (!verify(null, signedMessage(envelope.payload), key, sigBuf)) {
    throw new Error("release manifest Ed25519 signature verification failed");
  }
  let decoded: unknown;
  try {
    decoded = JSON.parse(Buffer.from(envelope.payload, "base64url").toString("utf8"));
  } catch {
    throw new Error("invalid release manifest JSON payload");
  }
  const manifest = parseReleaseManifestPayload(decoded);
  return { envelope, manifest };
}

function writeJsonAtomic(targetPath: string, data: unknown, mode = 0o644) {
  mkdirSync(dirname(targetPath), { recursive: true });
  const tmp = `${targetPath}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
  writeFileSync(tmp, JSON.stringify(data, null, 2) + "\n", { mode });
  chmodSync(tmp, mode);
  renameSync(tmp, targetPath);
}

export function swapSymlinkAtomic(linkPath: string, targetPath: string) {
  mkdirSync(dirname(linkPath), { recursive: true });
  const tmp = `${linkPath}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
  try {
    unlinkSync(tmp);
  } catch {
    /* ignore */
  }
  symlinkSync(targetPath, tmp);
  renameSync(tmp, linkPath);
}

/**
 * Updates the 0-byte `/run/tnx-cp-<id>/busy.lock` drain indicator (never inside `vm/`).
 */
export function syncDedicatedBusyLock(runtimeDir: string, isBusy: boolean): boolean {
  const lockPath = join(runtimeDir, "busy.lock");
  const st = lstatSync(lockPath, { throwIfNoEntry: false });
  if (st && (st.isSymbolicLink() || !st.isFile() || st.uid !== process.getuid?.())) {
    throw new Error("unexpected busy.lock path");
  }
  if (isBusy) {
    if (!st) {
      try {
        writeFileSync(lockPath, "", { mode: 0o600, flag: "wx" });
      } catch {
        /* already created */
      }
    }
    return true;
  }
  if (st) {
    try {
      unlinkSync(lockPath);
    } catch {
      /* already removed */
    }
  }
  return false;
}

export type AnonymousFetcher = (url: URL, maxBytes: number) => Promise<Buffer>;

export const defaultAnonymousFetcher: AnonymousFetcher = async (url: URL, maxBytes: number) => {
  if (url.protocol === "file:") {
    const filePath = fileURLToPath(url);
    const st = lstatSync(filePath);
    if (!st.isFile() || st.size > maxBytes) throw new Error("local release file exceeds size limit");
    return readFileSync(filePath);
  }
  const res = await fetch(url.toString(), {
    method: "GET",
    redirect: "follow",
    headers: {
      "user-agent": "taonex-dedicated-updater/1",
      accept: "application/octet-stream, application/json",
    },
  });
  if (res.url) {
    validateAnonymousReleaseUrl(res.url, { allowFile: false });
  }
  if (!res.ok) {
    throw new Error(`release fetch failed with HTTP ${res.status}`);
  }
  const lenHeader = res.headers.get("content-length");
  if (lenHeader && Number(lenHeader) > maxBytes) {
    throw new Error(`release payload exceeds maximum size (${lenHeader} > ${maxBytes})`);
  }
  const ab = await res.arrayBuffer();
  if (ab.byteLength > maxBytes) {
    throw new Error(`release payload exceeds maximum size (${ab.byteLength} > ${maxBytes})`);
  }
  return Buffer.from(ab);
};

export interface UpdaterPaths {
  baseDir: string;
  etcDir: string;
  runDir: string;
  allowFileUrls?: boolean;
  syntaxCheck?: (mjsPath: string) => void;
}

export function defaultSyntaxCheck(mjsPath: string) {
  execFileSync(process.execPath, ["--check", mjsPath], { stdio: "pipe", timeout: 15_000 });
}

export function loadInstalledState(baseDir: string): InstalledReleaseState {
  const installedFile = join(baseDir, "status", "installed.json");
  if (existsSync(installedFile)) {
    const raw = JSON.parse(readFileSync(installedFile, "utf8")) as InstalledReleaseState;
    return {
      version: String(raw.version),
      revisionCode: Number(raw.revisionCode) || 0,
      installedAt: String(raw.installedAt),
      sha256: String(raw.sha256),
      failedRevisions: Array.isArray(raw.failedRevisions)
        ? raw.failedRevisions.filter((n) => Number.isInteger(n) && n > 0)
        : [],
    };
  }
  const curMjs = join(baseDir, "current", "taonex-dedicated.mjs");
  if (existsSync(curMjs)) {
    const sha = sha256Hex(readFileSync(curMjs));
    return {
      version: "0.0.0-bootstrap",
      revisionCode: 0,
      installedAt: new Date(0).toISOString(),
      sha256: sha,
      failedRevisions: [],
    };
  }
  return {
    version: "0.0.0-none",
    revisionCode: 0,
    installedAt: new Date(0).toISOString(),
    sha256: "0".repeat(64),
    failedRevisions: [],
  };
}

export function loadPolicyAndPublicKey(etcDir: string): { policy: UpdaterPolicy; publicKeyPem: string } {
  const policy = parseUpdaterPolicy(JSON.parse(readFileSync(join(etcDir, "updater.json"), "utf8")));
  const publicKeyPem = readFileSync(join(etcDir, "release-pub.pem"), "utf8");
  return { policy, publicKeyPem };
}

function savePublicStatus(baseDir: string, view: PublicUpdateStatusView) {
  writeJsonAtomic(join(baseDir, "status", "update-status.json"), view, 0o644);
}

export function readPublicUpdateStatus(statusFile: string): PublicUpdateStatusView | undefined {
  if (!existsSync(statusFile)) return undefined;
  try {
    return JSON.parse(readFileSync(statusFile, "utf8")) as PublicUpdateStatusView;
  } catch {
    return undefined;
  }
}

export function isDedicatedInstanceBusy(runDir: string, instanceName: string): boolean {
  if (!INSTANCE_NAME_RE.test(instanceName)) throw new Error(`invalid instance name: ${instanceName}`);
  const lockPath = join(runDir, `tnx-cp-${instanceName}`, "busy.lock");
  const st = lstatSync(lockPath, { throwIfNoEntry: false });
  if (!st) return false;
  if (st.isSymbolicLink() || !st.isFile()) return true;
  return true;
}

export function discoverDedicatedInstances(etcDir: string): string[] {
  if (!existsSync(etcDir)) return [];
  const reserved = new Set(["updater.json"]);
  const names: string[] = [];
  for (const entry of readdirSync(etcDir)) {
    if (!entry.endsWith(".json") || reserved.has(entry)) continue;
    const name = entry.slice(0, -".json".length);
    if (INSTANCE_NAME_RE.test(name)) names.push(name);
  }
  return names.sort();
}

export async function fetchAndStageRelease(
  paths: UpdaterPaths,
  opts: { fetcher?: AnonymousFetcher; now?: () => Date; allowDowngrade?: boolean } = {},
): Promise<PublicUpdateStatusView> {
  const fetcher = opts.fetcher ?? defaultAnonymousFetcher;
  const now = opts.now ?? (() => new Date());
  const syntaxCheck = paths.syntaxCheck ?? defaultSyntaxCheck;
  const { policy, publicKeyPem } = loadPolicyAndPublicKey(paths.etcDir);
  const installed = loadInstalledState(paths.baseDir);
  const checkedAt = now().toISOString();

  const manifestUrl = validateAnonymousReleaseUrl(policy.manifestUrl, {
    allowFile: paths.allowFileUrls,
  });
  const rawEnvelopeBuf = await fetcher(manifestUrl, MAX_MANIFEST_BYTES);
  const { envelope, manifest } = verifyReleaseManifest(
    JSON.parse(rawEnvelopeBuf.toString("utf8")),
    publicKeyPem,
  );

  if (policy.channel === "security" && !manifest.security && manifest.channel !== "security") {
    const view: PublicUpdateStatusView = {
      state: "up_to_date",
      mode: policy.mode,
      channel: policy.channel,
      currentVersion: installed.revisionCode > 0 ? installed.version : null,
      currentRevisionCode: installed.revisionCode,
      stagedVersion: null,
      stagedRevisionCode: null,
      stagedSecurity: null,
      stagedSha256: null,
      stagedPublishedAt: null,
      busyInstances: 0,
      checkedAt,
      appliedAt: installed.revisionCode > 0 ? installed.installedAt : null,
      detail: `ignored non-security release ${manifest.version} on security channel`,
    };
    savePublicStatus(paths.baseDir, view);
    return view;
  }

  if (!opts.allowDowngrade && manifest.revisionCode < installed.revisionCode) {
    throw new Error(
      `refusing downgrade manifest revisionCode ${manifest.revisionCode} < installed ${installed.revisionCode}`,
    );
  }

  if (manifest.revisionCode === installed.revisionCode) {
    const view: PublicUpdateStatusView = {
      state: "up_to_date",
      mode: policy.mode,
      channel: policy.channel,
      currentVersion: installed.version,
      currentRevisionCode: installed.revisionCode,
      stagedVersion: null,
      stagedRevisionCode: null,
      stagedSecurity: null,
      stagedSha256: null,
      stagedPublishedAt: null,
      busyInstances: 0,
      checkedAt,
      appliedAt: installed.installedAt,
    };
    savePublicStatus(paths.baseDir, view);
    return view;
  }

  const dedicatedSpec = manifest.artifacts["taonex-dedicated.mjs"];
  if (installed.failedRevisions.includes(manifest.revisionCode)) {
    const view: PublicUpdateStatusView = {
      state: "rolled_back",
      mode: policy.mode,
      channel: policy.channel,
      currentVersion: installed.revisionCode > 0 ? installed.version : null,
      currentRevisionCode: installed.revisionCode,
      stagedVersion: manifest.version,
      stagedRevisionCode: manifest.revisionCode,
      stagedSecurity: manifest.security,
      stagedSha256: dedicatedSpec.sha256,
      stagedPublishedAt: manifest.publishedAt,
      busyInstances: 0,
      checkedAt,
      appliedAt: installed.revisionCode > 0 ? installed.installedAt : null,
      detail: `skipping revision ${manifest.revisionCode} due to prior failed health check`,
    };
    savePublicStatus(paths.baseDir, view);
    return view;
  }

  const releaseDir = join(paths.baseDir, "releases", manifest.version);
  const daemonSpec = manifest.artifacts["taonex-daemon.mjs"];
  const alreadyVerifiedOnDisk =
    existsSync(join(releaseDir, "taonex-dedicated.mjs")) &&
    sha256Hex(readFileSync(join(releaseDir, "taonex-dedicated.mjs"))) === dedicatedSpec.sha256 &&
    (!daemonSpec ||
      (existsSync(join(releaseDir, "taonex-daemon.mjs")) &&
        sha256Hex(readFileSync(join(releaseDir, "taonex-daemon.mjs"))) === daemonSpec.sha256));

  if (!alreadyVerifiedOnDisk) {
    mkdirSync(join(paths.baseDir, "staged"), { recursive: true });
    mkdirSync(join(paths.baseDir, "releases"), { recursive: true });
    const tmpDir = join(
      paths.baseDir,
      "staged",
      `.tmp-${manifest.version}-${randomBytes(6).toString("hex")}`,
    );
    mkdirSync(tmpDir, { mode: 0o755 });
    try {
      for (const [name, spec] of Object.entries(manifest.artifacts)) {
        if (!spec) continue;
        const artUrl = resolveArtifactUrl(policy.manifestUrl, spec.url, {
          allowFile: paths.allowFileUrls,
        });
        const bytes = await fetcher(artUrl, spec.size);
        if (bytes.byteLength !== spec.size) {
          throw new Error(`${name} size mismatch: expected ${spec.size}, got ${bytes.byteLength}`);
        }
        const actualSha = sha256Hex(bytes);
        if (actualSha !== spec.sha256) {
          throw new Error(`${name} SHA-256 mismatch: expected ${spec.sha256}, got ${actualSha}`);
        }
        const outFile = join(tmpDir, name);
        writeFileSync(outFile, bytes, { mode: 0o644 });
        if (name.endsWith(".mjs")) {
          syntaxCheck(outFile);
        }
      }
      writeFileSync(join(tmpDir, "manifest.sig.json"), JSON.stringify(envelope, null, 2) + "\n", {
        mode: 0o644,
      });
      rmSync(releaseDir, { recursive: true, force: true });
      renameSync(tmpDir, releaseDir);
    } catch (err) {
      rmSync(tmpDir, { recursive: true, force: true });
      throw err;
    }
  }

  writeJsonAtomic(join(paths.baseDir, "staged", "ready.json"), envelope, 0o644);
  const nextState: PublicUpdateState =
    policy.mode === "manual"
      ? "staged_awaiting_approval"
      : policy.mode === "security-only" && !manifest.security
        ? "staged_policy_hold"
        : "staged_ready";

  const view: PublicUpdateStatusView = {
    state: nextState,
    mode: policy.mode,
    channel: policy.channel,
    currentVersion: installed.revisionCode > 0 ? installed.version : null,
    currentRevisionCode: installed.revisionCode,
    stagedVersion: manifest.version,
    stagedRevisionCode: manifest.revisionCode,
    stagedSecurity: manifest.security,
    stagedSha256: dedicatedSpec.sha256,
    stagedPublishedAt: manifest.publishedAt,
    busyInstances: 0,
    checkedAt,
    appliedAt: installed.revisionCode > 0 ? installed.installedAt : null,
  };
  savePublicStatus(paths.baseDir, view);
  return view;
}

export interface ServiceController {
  restartInstance(instanceName: string): Promise<void> | void;
  isInstanceHealthy(instanceName: string, timeoutMs: number): Promise<boolean>;
}

export function createSystemdServiceController(runDir: string): ServiceController {
  return {
    restartInstance(instanceName: string) {
      if (!INSTANCE_NAME_RE.test(instanceName)) throw new Error(`invalid instance: ${instanceName}`);
      execFileSync("systemctl", ["try-reload-or-restart", `taonex-dedicated@${instanceName}.service`], {
        stdio: "pipe",
        timeout: 20_000,
      });
    },
    async isInstanceHealthy(instanceName: string, timeoutMs: number) {
      if (!INSTANCE_NAME_RE.test(instanceName)) return false;
      const deadline = Date.now() + timeoutMs;
      const sockPath = join(runDir, `tnx-cp-${instanceName}`, "client.sock");
      while (Date.now() <= deadline) {
        try {
          const active = execFileSync(
            "systemctl",
            ["is-active", `taonex-dedicated@${instanceName}.service`],
            { stdio: "pipe", timeout: 3_000 },
          )
            .toString("utf8")
            .trim();
          const st = lstatSync(sockPath, { throwIfNoEntry: false });
          if (active === "active" && st?.isSocket()) return true;
        } catch {
          /* service starting */
        }
        await new Promise((r) => setTimeout(r, 250));
      }
      return false;
    },
  };
}

function readApprovedVersion(etcDir: string): string | undefined {
  const f = join(etcDir, "approved-version");
  if (!existsSync(f)) return undefined;
  return readFileSync(f, "utf8").trim() || undefined;
}

export function approveStagedVersion(etcDir: string, version: string) {
  if (!VERSION_RE.test(version)) throw new Error("invalid version string");
  mkdirSync(etcDir, { recursive: true });
  const target = join(etcDir, "approved-version");
  const tmp = `${target}.tmp-${process.pid}`;
  writeFileSync(tmp, version + "\n", { mode: 0o644 });
  renameSync(tmp, target);
}

function pruneOldReleases(baseDir: string, keep: number, protectedTargets: Set<string>) {
  const releasesRoot = join(baseDir, "releases");
  if (!existsSync(releasesRoot)) return;
  const entries = readdirSync(releasesRoot)
    .map((name) => {
      const full = resolve(releasesRoot, name);
      let rev = 0;
      try {
        const sigFile = join(full, "manifest.sig.json");
        if (existsSync(sigFile)) {
          const env = JSON.parse(readFileSync(sigFile, "utf8")) as { payload?: string };
          if (env.payload) {
            const parsed = JSON.parse(Buffer.from(env.payload, "base64url").toString("utf8")) as {
              revisionCode?: number;
            };
            rev = parsed.revisionCode ?? 0;
          }
        }
      } catch {
        /* ignore */
      }
      return { name, full, rev };
    })
    .sort((a, b) => b.rev - a.rev);

  let kept = 0;
  for (const item of entries) {
    if (protectedTargets.has(item.full)) {
      kept++;
      continue;
    }
    if (kept < keep) {
      kept++;
      continue;
    }
    rmSync(item.full, { recursive: true, force: true });
  }
}

export async function applyStagedRelease(
  paths: UpdaterPaths,
  opts: {
    services?: ServiceController;
    instances?: string[];
    now?: () => Date;
    approveVersion?: string;
    forceBusy?: boolean;
    allowDowngrade?: boolean;
  } = {},
): Promise<PublicUpdateStatusView> {
  const now = opts.now ?? (() => new Date());
  const checkedAt = now().toISOString();
  const { policy, publicKeyPem } = loadPolicyAndPublicKey(paths.etcDir);
  const installed = loadInstalledState(paths.baseDir);
  const readyFile = join(paths.baseDir, "staged", "ready.json");

  if (opts.approveVersion) {
    approveStagedVersion(paths.etcDir, opts.approveVersion);
  }

  if (!existsSync(readyFile)) {
    const view: PublicUpdateStatusView = {
      state: "up_to_date",
      mode: policy.mode,
      channel: policy.channel,
      currentVersion: installed.revisionCode > 0 ? installed.version : null,
      currentRevisionCode: installed.revisionCode,
      stagedVersion: null,
      stagedRevisionCode: null,
      stagedSecurity: null,
      stagedSha256: null,
      stagedPublishedAt: null,
      busyInstances: 0,
      checkedAt,
      appliedAt: installed.revisionCode > 0 ? installed.installedAt : null,
    };
    savePublicStatus(paths.baseDir, view);
    return view;
  }

  const { manifest } = verifyReleaseManifest(
    JSON.parse(readFileSync(readyFile, "utf8")),
    publicKeyPem,
  );
  const dedicatedSpec = manifest.artifacts["taonex-dedicated.mjs"];

  if (!opts.allowDowngrade && manifest.revisionCode <= installed.revisionCode) {
    rmSync(readyFile, { force: true });
    const view: PublicUpdateStatusView = {
      state: "up_to_date",
      mode: policy.mode,
      channel: policy.channel,
      currentVersion: installed.version,
      currentRevisionCode: installed.revisionCode,
      stagedVersion: null,
      stagedRevisionCode: null,
      stagedSecurity: null,
      stagedSha256: null,
      stagedPublishedAt: null,
      busyInstances: 0,
      checkedAt,
      appliedAt: installed.installedAt,
    };
    savePublicStatus(paths.baseDir, view);
    return view;
  }

  if (installed.failedRevisions.includes(manifest.revisionCode)) {
    const view: PublicUpdateStatusView = {
      state: "rolled_back",
      mode: policy.mode,
      channel: policy.channel,
      currentVersion: installed.revisionCode > 0 ? installed.version : null,
      currentRevisionCode: installed.revisionCode,
      stagedVersion: manifest.version,
      stagedRevisionCode: manifest.revisionCode,
      stagedSecurity: manifest.security,
      stagedSha256: dedicatedSpec.sha256,
      stagedPublishedAt: manifest.publishedAt,
      busyInstances: 0,
      checkedAt,
      appliedAt: installed.revisionCode > 0 ? installed.installedAt : null,
      detail: `revision ${manifest.revisionCode} previously failed health check and was rolled back`,
    };
    savePublicStatus(paths.baseDir, view);
    return view;
  }

  const releaseDir = resolve(paths.baseDir, "releases", manifest.version);
  for (const [name, spec] of Object.entries(manifest.artifacts)) {
    if (!spec) continue;
    const filePath = join(releaseDir, name);
    const st = lstatSync(filePath, { throwIfNoEntry: false });
    if (!st || st.isSymbolicLink() || !st.isFile() || st.size !== spec.size) {
      throw new Error(`staged artifact ${name} missing or size mismatch`);
    }
    if (sha256Hex(readFileSync(filePath)) !== spec.sha256) {
      throw new Error(`staged artifact ${name} SHA-256 verification failed`);
    }
  }

  const approvedVersion = opts.approveVersion ?? readApprovedVersion(paths.etcDir);
  const explicitlyApproved = approvedVersion === manifest.version;

  if (policy.mode === "manual" && !explicitlyApproved) {
    const view: PublicUpdateStatusView = {
      state: "staged_awaiting_approval",
      mode: policy.mode,
      channel: policy.channel,
      currentVersion: installed.revisionCode > 0 ? installed.version : null,
      currentRevisionCode: installed.revisionCode,
      stagedVersion: manifest.version,
      stagedRevisionCode: manifest.revisionCode,
      stagedSecurity: manifest.security,
      stagedSha256: dedicatedSpec.sha256,
      stagedPublishedAt: manifest.publishedAt,
      busyInstances: 0,
      checkedAt,
      appliedAt: installed.revisionCode > 0 ? installed.installedAt : null,
      detail: `verified release ${manifest.version} staged; awaiting local owner approval`,
    };
    savePublicStatus(paths.baseDir, view);
    return view;
  }

  if (policy.mode === "security-only" && !manifest.security && !explicitlyApproved) {
    const view: PublicUpdateStatusView = {
      state: "staged_policy_hold",
      mode: policy.mode,
      channel: policy.channel,
      currentVersion: installed.revisionCode > 0 ? installed.version : null,
      currentRevisionCode: installed.revisionCode,
      stagedVersion: manifest.version,
      stagedRevisionCode: manifest.revisionCode,
      stagedSecurity: manifest.security,
      stagedSha256: dedicatedSpec.sha256,
      stagedPublishedAt: manifest.publishedAt,
      busyInstances: 0,
      checkedAt,
      appliedAt: installed.revisionCode > 0 ? installed.installedAt : null,
      detail: `feature release ${manifest.version} held by security-only policy`,
    };
    savePublicStatus(paths.baseDir, view);
    return view;
  }

  if (policy.mode === "delayed" && !manifest.security && !explicitlyApproved) {
    const ageMs = now().getTime() - Date.parse(manifest.publishedAt);
    const needMs = policy.delayHours * 3600_000;
    if (ageMs < needMs) {
      const remainingHours = Math.ceil((needMs - ageMs) / 3600_000);
      const view: PublicUpdateStatusView = {
        state: "staged_delayed",
        mode: policy.mode,
        channel: policy.channel,
        currentVersion: installed.revisionCode > 0 ? installed.version : null,
        currentRevisionCode: installed.revisionCode,
        stagedVersion: manifest.version,
        stagedRevisionCode: manifest.revisionCode,
        stagedSecurity: manifest.security,
        stagedSha256: dedicatedSpec.sha256,
        stagedPublishedAt: manifest.publishedAt,
        busyInstances: 0,
        checkedAt,
        appliedAt: installed.revisionCode > 0 ? installed.installedAt : null,
        detail: `soak window active (${remainingHours}h remaining)`,
      };
      savePublicStatus(paths.baseDir, view);
      return view;
    }
  }

  const instances = opts.instances ?? discoverDedicatedInstances(paths.etcDir);
  const busyCount = instances.filter((inst) => isDedicatedInstanceBusy(paths.runDir, inst)).length;
  if (busyCount > 0 && !opts.forceBusy) {
    const view: PublicUpdateStatusView = {
      state: "deferred_busy",
      mode: policy.mode,
      channel: policy.channel,
      currentVersion: installed.revisionCode > 0 ? installed.version : null,
      currentRevisionCode: installed.revisionCode,
      stagedVersion: manifest.version,
      stagedRevisionCode: manifest.revisionCode,
      stagedSecurity: manifest.security,
      stagedSha256: dedicatedSpec.sha256,
      stagedPublishedAt: manifest.publishedAt,
      busyInstances: busyCount,
      checkedAt,
      appliedAt: installed.revisionCode > 0 ? installed.installedAt : null,
      detail: `waiting for ${busyCount} active instance(s) to become idle`,
    };
    savePublicStatus(paths.baseDir, view);
    return view;
  }

  const currentLink = join(paths.baseDir, "current");
  const previousLink = join(paths.baseDir, "previous");
  let oldTarget: string | undefined;
  const curStat = lstatSync(currentLink, { throwIfNoEntry: false });
  if (curStat) {
    oldTarget = curStat.isSymbolicLink()
      ? resolve(dirname(currentLink), readlinkSync(currentLink))
      : realpathSync(currentLink);
  }

  let oldDaemonTarget: string | undefined;
  if (policy.syncTenantDaemonPath && manifest.artifacts["taonex-daemon.mjs"]) {
    const dStat = lstatSync(policy.syncTenantDaemonPath, { throwIfNoEntry: false });
    if (dStat?.isSymbolicLink()) {
      oldDaemonTarget = resolve(dirname(policy.syncTenantDaemonPath), readlinkSync(policy.syncTenantDaemonPath));
    }
  }

  const services = opts.services ?? createSystemdServiceController(paths.runDir);
  if (oldTarget && oldTarget !== releaseDir) {
    swapSymlinkAtomic(previousLink, oldTarget);
  }
  swapSymlinkAtomic(currentLink, releaseDir);
  if (policy.syncTenantDaemonPath && manifest.artifacts["taonex-daemon.mjs"]) {
    swapSymlinkAtomic(policy.syncTenantDaemonPath, join(releaseDir, "taonex-daemon.mjs"));
  }

  const restarted: string[] = [];
  let failedInstance: string | undefined;
  for (const inst of instances) {
    if (!opts.forceBusy && isDedicatedInstanceBusy(paths.runDir, inst)) {
      failedInstance = undefined;
      break;
    }
    try {
      await services.restartInstance(inst);
      restarted.push(inst);
      const healthy = await services.isInstanceHealthy(inst, policy.healthTimeoutMs);
      if (!healthy) {
        failedInstance = inst;
        break;
      }
    } catch {
      failedInstance = inst;
      break;
    }
  }

  if (failedInstance) {
    if (oldTarget) {
      swapSymlinkAtomic(currentLink, oldTarget);
    }
    if (policy.syncTenantDaemonPath && oldDaemonTarget) {
      swapSymlinkAtomic(policy.syncTenantDaemonPath, oldDaemonTarget);
    }
    for (const inst of restarted) {
      try {
        await services.restartInstance(inst);
      } catch {
        /* best-effort recovery */
      }
    }
    const updatedInstalled: InstalledReleaseState = {
      ...installed,
      failedRevisions: [...new Set([...installed.failedRevisions, manifest.revisionCode])].slice(-64),
    };
    writeJsonAtomic(join(paths.baseDir, "status", "installed.json"), updatedInstalled, 0o644);
    const rolledBackView: PublicUpdateStatusView = {
      state: "rolled_back",
      mode: policy.mode,
      channel: policy.channel,
      currentVersion: installed.revisionCode > 0 ? installed.version : null,
      currentRevisionCode: installed.revisionCode,
      stagedVersion: manifest.version,
      stagedRevisionCode: manifest.revisionCode,
      stagedSecurity: manifest.security,
      stagedSha256: dedicatedSpec.sha256,
      stagedPublishedAt: manifest.publishedAt,
      busyInstances: 0,
      checkedAt,
      appliedAt: installed.revisionCode > 0 ? installed.installedAt : null,
      detail: `instance ${failedInstance} failed socket health check; automatically rolled back`,
    };
    savePublicStatus(paths.baseDir, rolledBackView);
    throw new Error(rolledBackView.detail);
  }

  const appliedAt = now().toISOString();
  const nextInstalled: InstalledReleaseState = {
    version: manifest.version,
    revisionCode: manifest.revisionCode,
    installedAt: appliedAt,
    sha256: dedicatedSpec.sha256,
    failedRevisions: installed.failedRevisions,
  };
  writeJsonAtomic(join(paths.baseDir, "status", "installed.json"), nextInstalled, 0o644);
  rmSync(readyFile, { force: true });

  const protectedTargets = new Set<string>([releaseDir]);
  if (oldTarget) protectedTargets.add(oldTarget);
  pruneOldReleases(paths.baseDir, policy.keepReleases, protectedTargets);

  const appliedView: PublicUpdateStatusView = {
    state: "applied",
    mode: policy.mode,
    channel: policy.channel,
    currentVersion: manifest.version,
    currentRevisionCode: manifest.revisionCode,
    stagedVersion: null,
    stagedRevisionCode: null,
    stagedSecurity: null,
    stagedSha256: null,
    stagedPublishedAt: null,
    busyInstances: 0,
    checkedAt,
    appliedAt,
  };
  savePublicStatus(paths.baseDir, appliedView);
  return appliedView;
}
