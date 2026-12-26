# Dependency Subgroup: CAS, Package-Host, Upstream Ingest & Redirect Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Process-boundary adapter packages implementing `redirect-port` from [host-service-and-redirect-ports.md](./host-service-and-redirect-ports.md) and `cas-port`, `package-host-port`, and `ingest-port` from [cas-package-and-ingest-ports.md](./cas-package-and-ingest-ports.md): `4` Story-1 (`US-DEV-SELF-HOST`) packages (`adapter-redirect-npm`, `adapter-cas-filesystem`, `adapter-package-host-npm`, `adapter-ingest-npm`) mapped completely at flat `<package>/<folder>` **source-unit** resolution (`16` flat node folders, `6` coverage-guided fuzz targets: `4` `settings` + `2` untrusted-wire `adapter` targets; zero `bench.rs`).
Every adapter depends strictly inward on its owning family port, declared inner ports (`RedirectInnerSelectionPosture::None` + `filesystem-port`/`idempotency-store-port` on `adapter-redirect-npm`; `filesystem-port`/`idempotency-store-port`/`hashing-port`/`storage-port` on `adapter-cas-filesystem`; `PackageHostInnerSelection::{Hashing,Storage,Cas}` on `adapter-package-host-npm`; `IngestInnerSelection::{Hashing,Signature}` on `adapter-ingest-npm`), Ring 1 shared products, and lockfile-pinned libraries (keeping HTTP/TLS and `.npmrc` parser handles strictly private, reporting spans/events directly via `tracing` with zero measured durations and asserting instrumentation exclusively through `telemetry-capture/capture` in `[dev-dependencies]` / optional `test-support`), and is imported in production code **only** by composition-root packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All four CAS, package-host, upstream ingest, and redirect adapter packages

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All four CAS, package-host, upstream ingest, and redirect adapter packages

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `adapter-redirect-npm/adapter`, `adapter-cas-filesystem/adapter`, `adapter-package-host-npm/adapter`, `adapter-ingest-npm/adapter`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `adapter-redirect-npm`, `adapter-cas-filesystem`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `adapter-redirect-npm`, `adapter-cas-filesystem`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `adapter-cas-filesystem`, `adapter-package-host-npm`, `adapter-ingest-npm`

### Import: signature-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: signature-port](./cryptographic-delivery-families.md#export-signature-port)
- **Consumed by:** `adapter-ingest-npm` (`ECDSA P-256` / `P-384` release-attestation verification `LC08`)

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port)
- **Consumed by:** `adapter-cas-filesystem`, `adapter-package-host-npm`

### Import: host-service-and-redirect-ports
- **Upstream source:** [host-service-and-redirect-ports.md — Export: host-service-and-redirect-ports](./host-service-and-redirect-ports.md#export-host-service-and-redirect-ports)
- **Consumed by:** `adapter-redirect-npm` (`redirect-port`)

### Import: cas-package-and-ingest-ports
- **Upstream source:** [cas-package-and-ingest-ports.md — Export: cas-package-and-ingest-ports](./cas-package-and-ingest-ports.md#export-cas-package-and-ingest-ports)
- **Consumed by:** `adapter-cas-filesystem` (`cas-port`), `adapter-package-host-npm` (`package-host-port`, inner `cas-port`), `adapter-ingest-npm` (`ingest-port`)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-redirect-npm/settings` | Adapter: `.npmrc` target bounds, loopback port bounds, backup-policy/passthrough limits, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | XA-01, SI-07, IC-06 bounded npm redirect settings admission |
| `adapter-redirect-npm/declaration` | Adapter: static `RedirectMemberDeclaration` for `npm` (`Compensable` finality, `RedirectInnerSelectionPosture::None`) | `adapter-redirect-npm/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-07, IC-06 npm redirect declaration |
| `adapter-redirect-npm/error` | Adapter: thread-safe `NpmRedirectError` preserving inner `FilesystemError` and `IdempotencyStoreError` with single-use presence nonce recovery | `adapter-redirect-npm/declaration`, [boundary-wrappers](#import-boundary-wrappers), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports) | SI-07, IC-06, XA-04 npm redirect error fidelity |
| `adapter-redirect-npm/adapter` | Adapter: `IRedirectPort` (`invoke` + `observe_settlement`) over private `.npmrc` parser/writer, `filesystem-port/call`, and `idempotency-store-port/call` (zero secret `_authToken` leakage, zero measured durations) | `adapter-redirect-npm/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [host-service-and-redirect-ports](#import-host-service-and-redirect-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SI-07@v3, IC-06@v4, XA-03@v4, XA-04, RO-04, RO-05@v2 reversible npm redirect conformance |
| `adapter-cas-filesystem/settings` | Adapter: plaintext CAS root, quota/eviction policy, tarball ceiling, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, PR-04, PR-05, PR-06 bounded plaintext CAS settings admission |
| `adapter-cas-filesystem/declaration` | Adapter: static `CasMemberDeclaration` for `filesystem` (`ZeroSymlinks`, `IndependentFromSeedHostObligations`, `LocalRetainedZeroRemoteZeroAuth`, compensable/resumable finality) | `adapter-cas-filesystem/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | PR-04, PR-05, PR-06 filesystem CAS declaration |
| `adapter-cas-filesystem/error` | Adapter: thread-safe `FilesystemCasError` preserving inner `FilesystemError`, `IdempotencyStoreError`, `HashingError`, and `StorageError` with single-use ticket recovery | `adapter-cas-filesystem/declaration`, [boundary-wrappers](#import-boundary-wrappers), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | PR-04, PR-05, PR-06, XA-04 filesystem CAS error fidelity |
| `adapter-cas-filesystem/adapter` | Adapter: `ICasPort` over `filesystem-port/call`, `idempotency-store-port/call`, `hashing-port/call`, and `storage-port/call` (atomic temp-then-rename `CT-MERKLE-512-4K-V1` commit, zero symlinks, zero-network hit serve, zero measured durations) | `adapter-cas-filesystem/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PR-04, PR-05, PR-06, XA-03@v3, XA-04, RO-04, RO-05@v2 atomic plaintext CAS conformance |
| `adapter-package-host-npm/settings` | Adapter: loopback bind port, pre-parse request ceiling, canonical registry host, alias-evidence policy, and deadline settings admission (`fuzz/fuzz_targets/settings.rs`) | [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, XA-02, PR-01, PR-02, PR-09 bounded npm package-host settings admission |
| `adapter-package-host-npm/declaration` | Adapter: static `PackageHostMemberDeclaration` for `npm` (`ReadOnlyResolutionAndCasServe`, `ZeroLocalMetadataStore`, inner `hashing`/`storage`/`cas` selections) | `adapter-package-host-npm/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, XA-02, PR-01, PR-02, PR-09 npm package-host declaration |
| `adapter-package-host-npm/error` | Adapter: thread-safe `NpmPackageHostError` preserving inner `HashingError`, `StorageError`, and `CasError` with misrouted single-use wrapper recovery | `adapter-package-host-npm/declaration`, [boundary-wrappers](#import-boundary-wrappers), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09 npm package-host error fidelity |
| `adapter-package-host-npm/adapter` | Adapter: `IPackageHostPort` over private loopback HTTP parser/listener, `hashing-port/call`, `storage-port/call`, and `cas-port/call` (`PR-02` fail-closed competing roots, `PR-09` portable canonical URLs, `fuzz/fuzz_targets/adapter.rs`, zero measured durations) | `adapter-package-host-npm/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-01, XA-02, XA-04@v2, PR-01, PR-02, PR-09, RO-04, RO-05@v2 local npm package-host conformance |
| `adapter-ingest-npm/settings` | Adapter: upstream registry URL, tarball ceiling, `IngestCallBudget` deadline/retry bounds, and attestation-scheme policy settings admission (`fuzz/fuzz_targets/settings.rs`) | [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | XA-01, FF-01, PC-02, LC08, S30 bounded npm ingest settings admission |
| `adapter-ingest-npm/declaration` | Adapter: static `IngestMemberDeclaration` for `npm` (`ReadOnlyNonIrreversible`, `ZeroMaintainerCommitmentNoPublisherGrant`, inner `hashing` & `signature` selections) | `adapter-ingest-npm/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | FF-01, PC-02, LC08, S30 npm ingest declaration |
| `adapter-ingest-npm/error` | Adapter: thread-safe `NpmIngestError` confining HTTP/TLS handles locally and preserving inner `HashingError` and `SignatureError` | `adapter-ingest-npm/declaration`, [boundary-wrappers](#import-boundary-wrappers), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports) | FF-01, PC-02, XA-04, LC08, S30 npm ingest error fidelity |
| `adapter-ingest-npm/adapter` | Adapter: `IIngestPort` over private `0-RTT`-rejecting `rustls` HTTP client, `hashing-port/call` (`CT-MERKLE-512-4K-V1`), and `signature-port/call` (`ECDSA P-256`/`P-384` `LC08`; `fuzz/fuzz_targets/adapter.rs`, zero measured durations) | `adapter-ingest-npm/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [signature-port](#import-signature-port), [cas-package-and-ingest-ports](#import-cas-package-and-ingest-ports), [telemetry-capture](#import-telemetry-capture) (`test-support`) | FF-01, PC-02, XA-04, XA-11, LC08, S30, RO-04, RO-05@v2 upstream npm ingest conformance |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (wrappers, products & test-support telemetry-capture)"]
        u_proc["process-and-custody-ports.md (filesystem & idempotency-store ports)"]
        u_cryp["cryptographic-delivery-families.md (hashing & signature ports)"]
        u_stor["ledger-and-swarm-ports.md (storage-port)"]
        u_hsvc["host-service-and-redirect-ports.md (redirect-port)"]
        u_casp["cas-package-and-ingest-ports.md (cas, package-host & ingest ports)"]
    end

    subgraph cas_pkg_pkgs["Redirect, CAS, Package-Host & Upstream Ingest Adapter Packages"]
        direction TB
        rd_s["adapter-redirect-npm/settings"] --> rd_d["adapter-redirect-npm/declaration"] --> rd_e["adapter-redirect-npm/error"] --> rd_a["adapter-redirect-npm/adapter"]
        cs_s["adapter-cas-filesystem/settings"] --> cs_d["adapter-cas-filesystem/declaration"] --> cs_e["adapter-cas-filesystem/error"] --> cs_a["adapter-cas-filesystem/adapter"]
        ph_s["adapter-package-host-npm/settings"] --> ph_d["adapter-package-host-npm/declaration"] --> ph_e["adapter-package-host-npm/error"] --> ph_a["adapter-package-host-npm/adapter"]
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
- **Producers:** `adapter-redirect-npm`, `adapter-cas-filesystem`, `adapter-package-host-npm`, `adapter-ingest-npm`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: cas-package-ingest-and-redirect-adapters](./workflows-and-composition.md#import-cas-package-ingest-and-redirect-adapters)
  - [shells-services-and-release.md — Import: cas-package-ingest-and-redirect-adapters](./shells-services-and-release.md#import-cas-package-ingest-and-redirect-adapters)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`16` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel adapter seam into `cas-and-redirect-adapters.md` (`adapter-redirect-npm`, `adapter-cas-filesystem`) and `package-host-and-ingest-adapters.md` (`adapter-package-host-npm`, `adapter-ingest-npm`).
