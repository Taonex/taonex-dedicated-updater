# @taonex/dedicated-updater

Zero-dependency, **zero-privacy-leak** automatic release verifier, atomic applier, and Linux `systemd` mount-namespace isolation suite for **decentralized per-VM / per-tenant control planes**.

面向下放式独立 VM 专属控制面的**零依赖、零隐私接触**两段式自动更新与内核沙箱隔离底座。

## License / 开源与商业授权说明

Released under the **Taonex Non-Commercial & Personal Use License 1.0** (see [`LICENSE`](./LICENSE)):
- **个人非商业自用与安全审计免费**：个人开发者自建节点、学术研究以及客户安全团队审计代码免费开放。
- **商业使用需获取授权**：任何营利性企业生产部署、商业团队托管分发、或将其集成至商业产品 / SaaS 服务均需联系 Taonex（https://taonex.cloud）获取商业授权。

## Orthogonal 3-Process Trust Model / 三进程正交信任边界

To guarantee that automatic updates never inspect, touch, or exfiltrate private tenant data (`instance.db`, `vault.key`, SSH keys/configs, or agent tokens), network access and `/var/lib` filesystem visibility are physically separated at the Linux kernel level:

| Process / systemd Unit | Network Stack | `/var/lib` (Tenant DB, SSH Vault, Workspaces) Visibility | Role |
| :--- | :--- | :--- | :--- |
| `taonex-dedicated@<id>.service` (`User=tnx-cp-<id>`) | **`PrivateNetwork=yes` + `RestrictAddressFamilies=AF_UNIX` (100% offline)** | Private `0700` `/var/lib/tnx-cp-<id>` only; code `/opt/taonex-dedicated` is read-only (`ProtectSystem=strict`) | Runs dedicated control plane & touches 0-byte `/run/tnx-cp-<id>/busy.lock` while busy |
| `taonex-dedicated-fetch.service` (`User=tnx-updater`) | Outbound HTTPS `GET` only | **`TemporaryFileSystem=/var/lib:ro` + `TemporaryFileSystem=/run:ro` (empty read-only tmpfs in kernel mount namespace)** | Anonymous credential-free pull + offline Ed25519 signature (`taonex-release-v1.`) + monotonic `revisionCode` + SHA-256 + `node --check` |
| `taonex-dedicated-apply.service` | **`PrivateNetwork=yes` + `RestrictAddressFamilies=AF_UNIX` (100% offline)** | **`TemporaryFileSystem=/var/lib:ro` + `ProtectHome=yes` (even UID 0 sees an empty `/var/lib`)** | Offline Ed25519 & SHA-256 re-verification, policy check (`auto` / `delayed` / `security-only` / `manual`), 0-byte `busy.lock` drain, atomic symlink cutover & 15s socket health rollback |

**Core Invariant**: The process that reads private tenant data has **no network**; the process that fetches updates over HTTPS **cannot see `/var/lib` or `/run` at the kernel level**; the process that swaps symlinks and restarts units has **neither network nor `/var/lib` visibility**.

## Key Capabilities

1. **Zero-Telemetry Anonymous Pull**: Rejects plaintext HTTP, embedded credentials, `?query` parameters, and `#fragments` so release fetches never carry account or machine identifiers.
2. **Domain-Separated Offline Ed25519 Signatures (`taonex-release-v1.`)**: Release private keys stay offline (never stored on public routing servers), preventing supply-chain injection even if a CDN or routing server is compromised.
3. **Anti-Downgrade / Freeze Protection**: Strictly monotonic `revisionCode` prevents replay of older signed releases.
4. **Customer-Controlled Update Modes (`updater.json`)**:
   - `auto`: Idle-window automatic upgrade after cryptographic verification.
   - `delayed`: Configurable soak period (default `48h`) for feature releases, while `security: true` patches apply immediately when idle.
   - `security-only`: Auto-applies security patches only; holds feature updates for manual approval.
   - `manual`: Stages and verifies releases without restarting; applies only after local owner runs `taonex-dedicated-updater approve <version>`.
5. **15-Second Zero-Credential Health Rollback**: Probes `systemctl is-active` and `S_ISSOCK(/run/tnx-cp-<id>/client.sock)` without reading tenant tokens or databases; automatically restores `previous` symlink and records `failedRevisions` to block crash-loops on failure.

## CLI Usage

```bash
# 1. Generate an offline Ed25519 release signing keypair (keep release-priv.pem offline!)
taonex-dedicated-updater keygen --out-priv release-priv.pem --out-pub release-pub.pem

# 2. Sign a release bundle offline
taonex-dedicated-updater sign-release \
  --key release-priv.pem \
  --version 0.2.0 \
  --revision 2026122601 \
  --dedicated ./taonex-dedicated.mjs \
  --out ./manifest.json

# 3. Install hardened systemd units on a dedicated host or customer BYOC VM
sudo ./systemd/install-updater.sh ./release-pub.pem "<STATIC_HTTPS_MANIFEST_URL>" auto

# 4. Inspect verified status or approve a staged release in manual mode
taonex-dedicated-updater status
sudo taonex-dedicated-updater approve 0.2.0
```

## Build & Test

Zero runtime `node_modules` dependencies (pure Node.js `>= 22.0.0` standard library: `node:crypto`, `node:fs`, `node:child_process`).

```bash
npm install
npm run build
npm test
```
