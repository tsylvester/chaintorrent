# Dependency Subgroup: Neutral Streaming CAS, Ecosystem Wire-Head, Upstream Ingest & Client-Redirect Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Process-boundary adapter packages split across **`L1-CT` (`torrent-core`)** and **`L3` (`chaintorrent-pkg`)**, implementing `L1-CT` `cas-port` and `L3` `ecosystem-coordinate-port` / `package-host-port` & `ingest-port` from [cas-package-and-ingest-ports.md](./cas-package-and-ingest-ports.md) plus `L3` `redirect-port` from [host-service-and-redirect-ports.md](./host-service-and-redirect-ports.md).
Maps `4` Story-1 (`US-DEV-SELF-HOST`) packages — `L1-CT` neutral `u64` streaming `adapter-cas-filesystem` and `L3`-relocated PURL adapters `adapter-redirect-npm-cli` (evolved from `adapter-redirect-npm`, `Retired 2027-01-01` pre-PURL alias), `adapter-wire-npm` (evolved from `adapter-package-host-npm`, `Retired 2027-01-01` pre-PURL alias), and `adapter-ingest-npm` — at flat `<package>/<folder>` **source-unit** resolution (`16` flat node folders, `6` coverage-guided fuzz targets: `4` `settings` + `2` untrusted-wire `adapter` targets; zero `bench.rs`), accompanied by **`12` planned Phase 4 `L3` `chaintorrent-pkg` PURL peer adapter packages** (`adapter-wire-{cargo,pypi,git}`, `adapter-ingest-{cargo,pypi,git-mirror}`, and `adapter-redirect-{pnpm,yarn-berry,bun,cargo,pip,git}`).
Every adapter depends strictly inward on its owning family port, declared inner ports (`RedirectInnerSelectionPosture::None` + `filesystem-port` `ConsentedExternalPathGrant`/`ProvisionalBackupSwap` & `idempotency-store-port` on `adapter-redirect-npm-cli`; `filesystem-port`/`idempotency-store-port`/`hashing-port`/`storage-port` on `adapter-cas-filesystem`; `PackageHostInnerSelection::{Hashing,Storage,Cas}` on `adapter-wire-npm`; `IngestInnerSelection::{Hashing,Signature}` on `adapter-ingest-npm`), `L0`/`L1-CT` Ring 1 shared products, and lockfile-pinned libraries.
Each package keeps HTTP/TLS and client-config parser handles strictly private, reports spans/events directly via `tracing` with zero measured durations (asserting instrumentation exclusively through `L0` `ct-test-support` `telemetry-capture/capture` in `[dev-dependencies]` / optional `test-support`), and is imported in production code **only** by per-layer composition-root packages (`L2`/`L3` roots for `L1-CT` `adapter-cas-filesystem`; `L3` `chaintorrent-pkg` roots `ext-pkg-host` & `L3` onboarding shells/CLI for `L3` PURL adapters, `L0..L2 ↛ L3`).

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (`L0` `ct-boundary-wrappers` in `chain-foundation`, evolved from `boundary-wrappers`)
- **Consumed by:** `L1-CT` `adapter-cas-filesystem`, `L3` `adapter-redirect-npm-cli`, `adapter-wire-npm`, `adapter-ingest-npm` (and the `12` Phase 4 `L3` PURL peer adapters)

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (`L0` `ct-core-types` + `ct-crypto-merkle` in `chain-foundation` & `L1-CT` `chaintorrent-products` in `torrent-core`, split from `protocol-products`)
- **Consumed by:** `L1-CT` `adapter-cas-filesystem`, `L3` `adapter-redirect-npm-cli`, `adapter-wire-npm`, `adapter-ingest-npm` (and the `12` Phase 4 `L3` PURL peer adapters)

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture) (native-host-only `[dev-dependencies]` `L0` `ct-test-support` housing evolved `telemetry-capture` on `tracing-core >= 0.1.38`; `--exclude ct-test-support --target wasm32-unknown-unknown --no-default-features --locked` across the `7` production `L0` crates)
- **Consumed by (`dev-dependencies` / `test-support` only):** `adapter-redirect-npm-cli/adapter`, `adapter-cas-filesystem/adapter`, `adapter-wire-npm/adapter`, `adapter-ingest-npm/adapter` (plus the `12` Phase 4 `L3` PURL peer `adapter` folders)

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port) (`L1-CT` neutralized `filesystem-port`)
- **Consumed by:** `L3` `adapter-redirect-npm-cli` (`ConsentedExternalPathGrant` + `ProvisionalBackupSwap`, plus the `6` Phase 4 `L3` redirect peers), `L1-CT` `adapter-cas-filesystem` (`PlaintextCasStore`)

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `L3` `adapter-redirect-npm-cli` (plus the `6` Phase 4 `L3` redirect peers), `L1-CT` `adapter-cas-filesystem`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `L1-CT` `adapter-cas-filesystem`, `L3` `adapter-wire-npm`, `L3` `adapter-ingest-npm` (plus the `6` Phase 4 `L3` wire & ingest peers)

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `L3` `adapter-ingest-npm` (`ECDSA P-256` / `P-384` `secp256r1` release-attestation verification `LC08`, plus Phase 4 `L3` `adapter-ingest-{cargo,pypi,git-mirror}`)

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `L1-CT` `adapter-cas-filesystem`, `L3` `adapter-wire-npm` (plus Phase 4 `L3` `adapter-wire-{cargo,pypi,git}` via `ExtensionPrivateStore`)

### Import: host-service-and-redirect-ports
- **Upstream source:** [host-service-and-redirect-ports.md — Export: host-service-and-redirect-ports](./host-service-and-redirect-ports.md#export-host-service-and-redirect-ports) (`L3`-relocated `redirect-port` in `chaintorrent-pkg`)
- **Consumed by:** `L3` `adapter-redirect-npm-cli` (plus the `6` Phase 4 `L3` `adapter-redirect-{pnpm,yarn-berry,bun,cargo,pip,git}` peers)

### Import: cas-package-and-ingest-ports
- **Upstream source:** [cas-package-and-ingest-ports.md — Export: cas-package-and-ingest-ports](./cas-package-and-ingest-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `L1-CT` `adapter-cas-filesystem` (`cas-port`), `L3` `adapter-wire-npm` (`ecosystem-coordinate-port` / `package-host-port`, inner `cas-port`), `L3` `adapter-ingest-npm` (`ingest-port`) (plus the `6` Phase 4 `L3` wire & ingest peers)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-redirect-npm-cli/settings` | `L3` Adapter (`chaintorrent-pkg`, evolved from `adapter-redirect-npm`, `Retired 2027-01-01` pre-PURL alias): `.npmrc` `ConsentedExternalPathGrant` target bounds, loopback port bounds, `ProvisionalBackupSwap`/passthrough limits, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, SI-07, IC-06 bounded `npm` CLI `.npmrc` redirect settings admission |
| `adapter-redirect-npm-cli/declaration` | `L3` Adapter (`chaintorrent-pkg`, evolved from `adapter-redirect-npm`): static `RedirectMemberDeclaration` for `npm_cli` (`Compensable` finality, `RedirectInnerSelectionPosture::None`) | `adapter-redirect-npm-cli/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-07, IC-06 `npm` CLI redirect declaration |
| `adapter-redirect-npm-cli/error` | `L3` Adapter (`chaintorrent-pkg`, evolved from `adapter-redirect-npm`): thread-safe `NpmRedirectError` preserving inner `FilesystemError` and `IdempotencyStoreError` with single-use presence nonce recovery | `adapter-redirect-npm-cli/declaration`, [boundary-wrappers](#import-boundary-wrappers), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-07, IC-06, XA-04 `npm` CLI redirect error fidelity |
| `adapter-redirect-npm-cli/adapter` | `L3` Adapter (`chaintorrent-pkg`, evolved from `adapter-redirect-npm`): `IRedirectPort` (`invoke` + `observe_settlement`) over private `.npmrc` parser/writer, `filesystem-port/call` (`ConsentedExternalPathGrant` + `ProvisionalBackupSwap`), and `idempotency-store-port/call` (zero secret `_authToken` leakage, zero measured durations) | `adapter-redirect-npm-cli/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-07@v3, IC-06@v4, XA-03@v4, XA-04, RO-04, RO-05@v2 reversible `.npmrc` redirect conformance |
| `adapter-cas-filesystem/settings` | `L1-CT` Adapter (`torrent-core`): Content Object CAS root, quota/eviction policy, `ContentByteLimitPolicy` (`Unbounded \| Bounded { max_object_bytes: NonZeroU64 }` validated against `CasQuotaFormDescriptor`; package-preset caps `Retired 2027-01-01`), and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, PR-04, PR-05, PR-06 bounded neutral `u64` streaming CAS settings admission |
| `adapter-cas-filesystem/declaration` | `L1-CT` Adapter (`torrent-core`): static `CasMemberDeclaration` for `filesystem` (`ZeroSymlinks`, `IndependentFromSeedHostObligations`, `LocalRetainedZeroRemoteZeroAuth`, `u64` streaming Content Objects, `compensable`/`resumable` finality) | `adapter-cas-filesystem/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | PR-04, PR-05, PR-06 neutral filesystem CAS declaration |
| `adapter-cas-filesystem/error` | `L1-CT` Adapter (`torrent-core`): thread-safe `FilesystemCasError` preserving inner `FilesystemError`, `IdempotencyStoreError`, `HashingError`, and `StorageError` with single-use ticket recovery | `adapter-cas-filesystem/declaration`, [boundary-wrappers](#import-boundary-wrappers), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | PR-04, PR-05, PR-06, XA-04 filesystem CAS error fidelity |
| `adapter-cas-filesystem/adapter` | `L1-CT` Adapter (`torrent-core`): `ICasPort` over `{filesystem,idempotency-store,hashing,storage}-port/call` (`O(log N)` streaming `<= 1 MiB` verified-slice session & byte-range serve, atomic `{cas_root}/tmp/` temp-then-rename `CT-MERKLE-512-4K-V1` commit under `ContentByteLimitPolicy`, zero symlinks, zero-network hit serve, zero durations) | `adapter-cas-filesystem/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PR-04, PR-05, PR-06, XA-03@v3, XA-04, RO-04, RO-05@v2 neutral `u64` streaming Content Object CAS conformance |
| `adapter-wire-npm/settings` | `L3` Adapter (`chaintorrent-pkg`, evolved from `adapter-package-host-npm`, `Retired 2027-01-01` pre-PURL alias): loopback bind port, pre-parse request ceiling (`<= 2 MiB` frame), canonical registry host, alias-evidence policy, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, XA-02, PR-01, PR-02, PR-09 bounded npm wire-head settings admission |
| `adapter-wire-npm/declaration` | `L3` Adapter (`chaintorrent-pkg`, evolved from `adapter-package-host-npm`): static `PackageHostMemberDeclaration` for `npm` (`ReadOnlyResolutionAndCasServe`, `ZeroLocalMetadataStore`, PURL 5-axis coordinate, inner `hashing`/`storage`/`cas` selections) | `adapter-wire-npm/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, XA-02, PR-01, PR-02, PR-09 npm wire-head declaration |
| `adapter-wire-npm/error` | `L3` Adapter (`chaintorrent-pkg`, evolved from `adapter-package-host-npm`): thread-safe `NpmPackageHostError` preserving inner `HashingError`, `StorageError`, and `CasError` with misrouted single-use wrapper recovery | `adapter-wire-npm/declaration`, [boundary-wrappers](#import-boundary-wrappers), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09 npm wire-head error fidelity |
| `adapter-wire-npm/adapter` | `L3` Adapter (`chaintorrent-pkg`, from `adapter-package-host-npm`): `IPackageHostPort` over loopback HTTP, `{hashing,storage}-port/call`, & streaming `cas-port/call` (packuments, `dist-tags`, SRI `sha512`, local `dist.tarball` rewrite across `npm`/`pnpm`/`Yarn Berry`/`Bun`, `PR-02` competing-root refusal, `PR-09` synthesis, `fuzz/fuzz_targets/adapter.rs`, zero durations) | `adapter-wire-npm/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, RO-04, RO-05@v2 `L3` npm wire-head conformance |
| `adapter-ingest-npm/settings` | `L3` Adapter (`chaintorrent-pkg`): upstream registry URL, `ContentByteLimitPolicy` (`Unbounded \| Bounded { max_object_bytes: NonZeroU64 }`, zero inline control-frame cap), `IngestCallBudget` deadline/retry bounds, and attestation-scheme policy settings admission (`fuzz/fuzz_targets/settings.rs`) | [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, FF-01, PC-02, LC08, S30 bounded `L3` npm streaming ingest settings admission |
| `adapter-ingest-npm/declaration` | `L3` Adapter (`chaintorrent-pkg`): static `IngestMemberDeclaration` for `npm` (`ReadOnlyNonIrreversible`, `ZeroMaintainerCommitmentNoPublisherGrant`, PURL 5-axis coordinate, inner `hashing` & `signature` selections) | `adapter-ingest-npm/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | FF-01, PC-02, LC08, S30 `L3` npm ingest declaration |
| `adapter-ingest-npm/error` | `L3` Adapter (`chaintorrent-pkg`): thread-safe `NpmIngestError` confining HTTP/TLS handles locally, surfacing missing/exceeded `Content-Length` and `ContentByteLimitPolicy` refusals, and preserving inner `HashingError` and `SignatureError` | `adapter-ingest-npm/declaration`, [boundary-wrappers](#import-boundary-wrappers), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | FF-01, PC-02, XA-04, LC08, S30 `L3` npm ingest error fidelity |
| `adapter-ingest-npm/adapter` | `L3` Adapter (`chaintorrent-pkg`): `IIngestPort` over `0-RTT`-rejecting `rustls` HTTP, `hashing-port/call` (`CT-MERKLE-512-4K-V1` `O(log N)` streaming outboard + `ExternalDigest` check before swarm-miss serve, fail-closed missing-`Content-Length` byte count), & `signature-port/call` (`ECDSA P-256`/`P-384` `LC08` or `RecordedAbsence`; `fuzz/fuzz_targets/adapter.rs`, zero durations) | `adapter-ingest-npm/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | FF-01, PC-02, XA-04, XA-11, LC08, S30, RO-04, RO-05@v2 `L3` streaming upstream npm ingest conformance |

#### Planned Phase 4 `L3` `chaintorrent-pkg` PURL 5-Axis Peer Adapters (`12` Packages)

Alongside the `3` `L3` npm adapters above (`adapter-wire-npm`, `adapter-ingest-npm`, `adapter-redirect-npm-cli`), Phase 4 builds `12` peer adapter packages inside `L3` `chaintorrent-pkg` (`L0..L2 ↛ L3`, zero sibling concrete/adapter edges, wired solely by `L3` `ext-pkg-host` and `L3` onboarding shells/CLI):
- **Ecosystem wire-head peers (`3` packages over `ecosystem-coordinate-port` / `package-host-port`):** `adapter-wire-cargo` (Cargo sparse HTTP index `config.json` + sharded NDJSON + `.crate`), `adapter-wire-pypi` (PEP 691 JSON / PEP 503 HTML Simple API + multi-wheel `files[]`, treating legacy non-PEP-440 versions as opaque strings keyed by `(normalized_name, version, file_name)`), and `adapter-wire-git` (Git Smart HTTP `info/refs`, `git-upload-pack`, and `ProjectWrite`-gated `LoopbackHttpMethod::Post` `git-receive-pack` bound to `ProjectSubjectBinding::ProjectMembership` over `L1-CT` `Project` roster/delegations/DAG).
- **Upstream ingest & attestation peers (`3` packages over `ingest-port`):** `adapter-ingest-cargo`, `adapter-ingest-pypi` (PEP 740 provenance), and `adapter-ingest-git-mirror` (signed refs), each streaming `u64` Content Objects under `ContentByteLimitPolicy` with fail-closed missing-`Content-Length` byte counting and verifying `ExternalDigest` + `CT-MERKLE-512-4K-V1` root before serving downstream clients on swarm miss.
- **Client-redirection peers (`6` packages over `redirect-port` & `filesystem-port` `ConsentedExternalPathGrant`/`ProvisionalBackupSwap`):** `adapter-redirect-pnpm` (`.npmrc` / `config.yaml`), `adapter-redirect-yarn-berry` (`.yarnrc.yml` `npmRegistryServer`), `adapter-redirect-bun` (`bunfig.toml`), `adapter-redirect-cargo` (`.cargo/config.toml`, separating `[source.crates-io] replace-with` public mirroring from `[registries.<name>]` private crates), `adapter-redirect-pip` (`pip.conf` / `PIP_INDEX_URL`), and `adapter-redirect-git` (`~/.gitconfig` `url.<base>.insteadOf` / `pushInsteadOf`).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (L0 ct-boundary-wrappers, ct-core-types/ct-crypto-merkle, ct-test-support & L1-CT chaintorrent-products)"]
        u_proc["process-and-custody-ports.md (L1-CT neutralized filesystem & idempotency-store ports)"]
        u_cryp["cryptographic-delivery-families.md (L1-CT hashing & signature ports)"]
        u_stor["ledger-and-swarm-ports.md (L1-CT storage-port)"]
        u_hsvc["host-service-and-redirect-ports.md (L3 redirect-port)"]
        u_casp["cas-package-and-ingest-ports.md (L1-CT cas-port & L3 ecosystem-coordinate/package-host & ingest ports)"]
    end

    subgraph cas_pkg_pkgs["L1-CT Streaming CAS & L3 PURL Wire-Head, Ingest & Client-Redirect Adapter Packages (+ 12 Phase 4 L3 Peers)"]
        direction TB
        rd_s["adapter-redirect-npm-cli/settings"] --> rd_d["adapter-redirect-npm-cli/declaration"] --> rd_e["adapter-redirect-npm-cli/error"] --> rd_a["adapter-redirect-npm-cli/adapter"]
        cs_s["adapter-cas-filesystem/settings"] --> cs_d["adapter-cas-filesystem/declaration"] --> cs_e["adapter-cas-filesystem/error"] --> cs_a["adapter-cas-filesystem/adapter"]
        ph_s["adapter-wire-npm/settings"] --> ph_d["adapter-wire-npm/declaration"] --> ph_e["adapter-wire-npm/error"] --> ph_a["adapter-wire-npm/adapter"]
        ig_s["adapter-ingest-npm/settings"] --> ig_d["adapter-ingest-npm/declaration"] --> ig_e["adapter-ingest-npm/error"] --> ig_a["adapter-ingest-npm/adapter"]
    end

    u_found --> cas_pkg_pkgs
    u_proc --> rd_s
    u_proc --> cs_s
    u_cryp --> cs_s
    u_cryp --> ph_s
    u_cryp --> ig_s
    u_stor --> cs_s
    u_stor --> ph_s
    u_hsvc --> rd_s
    u_casp --> cs_s
    u_casp --> ph_s
    u_casp --> ig_s

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    cas_pkg_pkgs --> d_wf
    cas_pkg_pkgs --> d_shells
```

---

## Outbound Peer Connections

### Export: cas-package-ingest-and-redirect-adapters
- **Producers:** `L1-CT` (`torrent-core`) `adapter-cas-filesystem`; `L3` (`chaintorrent-pkg`) `adapter-redirect-npm-cli` (evolved from `adapter-redirect-npm`, `Retired 2027-01-01`), `adapter-wire-npm` (evolved from `adapter-package-host-npm`, `Retired 2027-01-01`), `adapter-ingest-npm` (plus `12` Phase 4 `L3` PURL peer packages `adapter-wire-{cargo,pypi,git}`, `adapter-ingest-{cargo,pypi,git-mirror}`, `adapter-redirect-{pnpm,yarn-berry,bun,cargo,pip,git}`)
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: cas-package-ingest-and-redirect-adapters](./workflows-and-composition.md#import-cas-package-ingest-and-redirect-adapters) (`L1-CT` `adapter-cas-filesystem` only in `L2` `chaintorrentd` / `apps/installer`; zero `L3` adapter edges in `L2`)
  - [shells-services-and-release.md — Import: cas-package-ingest-and-redirect-adapters](./shells-services-and-release.md#import-cas-package-ingest-and-redirect-adapters) (`L1-CT` `adapter-cas-filesystem` & `L3` PURL wire/ingest/redirect adapters in `L3` `ext-pkg-host` and `L3` onboarding shells/CLI; `L1-CT` `adapter-cas-filesystem` only in `L1-CT` `apps/calibration`)

---

## Threshold Splits

- **Folder split threshold:** All refined units in this subgroup (`16` internal nodes; expanding by `48` flat node folders when the `12` Phase 4 `L3` PURL peers refine) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions or Phase 4 `refine` passes push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges (or at Phase 3c/4 repository amputation), split along the zero-edge `L1-CT` / `L3` repository and PURL-seam boundaries into `cas-adapters.md` (`L1-CT` `torrent-core` `adapter-cas-filesystem`), `purl-wire-and-ingest-adapters.md` (`L3` `chaintorrent-pkg` `adapter-wire-{npm,cargo,pypi,git}` & `adapter-ingest-{npm,cargo,pypi,git-mirror}`), and `purl-client-redirect-adapters.md` (`L3` `chaintorrent-pkg` `adapter-redirect-{npm-cli,pnpm,yarn-berry,bun,cargo,pip,git}`).
