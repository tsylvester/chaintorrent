# Dependency Subgroup: Plaintext CAS, Package-Host & Upstream Ingest Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Three host and outside-service package-delivery boundary family port packages — atomic `bytes64` `CT-MERKLE-512-4K-V1` plaintext tarball CAS (`cas-port`, irreversible `+ reconcile`), loopback npm registry protocol and fail-closed alias/packument host (`package-host-port`), and upstream tarball + `ECDSA P-256` release-attestation intake (`ingest-port`, depending on `package-host-port/declaration`) — each exporting a `test-support` stateful `port_substitute`, mapped at flat `<package>/<folder>` **source-unit** resolution with zero concrete or adapter packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `cas-port`, `package-host-port`, `ingest-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `cas-port`, `package-host-port`, `ingest-port`

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `{cas,package-host,ingest}-port/{call,port_substitute}`, `cas-port/reconcile`, `package-host-port/acceptance`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `cas-port/{reconcile,port_substitute}`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `cas-port/declaration` | Family: `CasIdentifier` (`name()`: `filesystem`), `bytes64` `CT-MERKLE-512-4K-V1` root/pin/quota/zero-symlink forms, and `compensable`/`resumable` finality declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-04, PR-05, PR-06 declared atomic plaintext CAS forms |
| `cas-port/error` | Family: `CasDisposition`, `CasRefusalDetail`, and thread-safe `CasError` with single-use input recovery | `cas-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-04, PR-05, PR-06, XA-04 CAS verification and quota refusal dispositions |
| `cas-port/port` | Family: `dyn`-compatible `Send`-future `ICasPort` for verified atomic `CT-MERKLE-512-4K-V1` commit, immediate hit serve, live-project pinning, quota checks, and zero-symlink enforcement | `cas-port/declaration`, `cas-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-04, PR-05, PR-06 dynamically dispatchable plaintext CAS port |
| `cas-port/acceptance` | Family: CAS commitment-scheme, quota, zero-symlink, and finality acceptance function | `cas-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PR-04, PR-05, PR-06 pre-run and receipt CAS form check |
| `cas-port/call` | Family: single `cas-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `cas-port/declaration`, `cas-port/error`, `cas-port/port`, `cas-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PR-04, PR-05, PR-06 sole plaintext CAS entrypoint |
| `cas-port/reconcile` | Family: lapsed-lease atomic CAS commit and pin reconciliation over `idempotency-store-port/call` and `ICasPort` | `cas-port/declaration`, `cas-port/error`, `cas-port/port`, `cas-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, PR-04, PR-05 crash-safe CAS commit reconciliation |
| `cas-port/port_substitute` | Family (`test-support`): stateful in-memory `ICasPort` substitute simulating root mismatch, quota eviction, and symlink rejection plus port-contract runner | `cas-port/declaration`, `cas-port/error`, `cas-port/port`, `cas-port/acceptance`, `cas-port/call`, `cas-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | PR-04, PR-05, PR-06, XA-03 deterministic CAS integrity and quota verification |
| `package-host-port/declaration` | Family: `PackageHostIdentifier` (`name()`: `npm`), namespace/package-name identifier, pre-parse ceiling, evidence-checked alias (`PR-02`) & portable packument (`PR-09`) forms, member declaration, and `fuzz/fuzz_targets/declaration.rs` | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, PR-01, PR-02, PR-09 declared loopback registry and alias forms |
| `package-host-port/error` | Family: `PackageHostDisposition`, `PackageHostRefusalDetail` (competing-root refusal `PR-02`), and thread-safe `PackageHostError` | `package-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-04, PR-01, PR-02, PR-09 fail-closed competing-root refusal fidelity |
| `package-host-port/port` | Family: `dyn`-compatible `Send`-future `IPackageHostPort` serving loopback npm registry requests, fail-closed `PR-02` alias lookup, and zero-metadata-store `PR-09` packument synthesis | `package-host-port/declaration`, `package-host-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, PR-01, PR-02, PR-09 dynamically dispatchable package-host port |
| `package-host-port/acceptance` | Family: package-host namespace, pre-parse ceiling, and evidence-policy acceptance function | `package-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | IC-05, XA-01, PR-01, PR-02, PR-09 pre-run and receipt package-host form check |
| `package-host-port/call` | Family: single `package-host-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `package-host-port/declaration`, `package-host-port/error`, `package-host-port/port`, `package-host-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-01, PR-01, PR-02, PR-09 sole package-host entrypoint |
| `package-host-port/port_substitute` | Family (`test-support`): stateful in-memory `IPackageHostPort` substitute simulating competing roots and offline packument synthesis plus port-contract runner | `package-host-port/declaration`, `package-host-port/error`, `package-host-port/port`, `package-host-port/acceptance`, `package-host-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-01, PR-01, PR-02, PR-09 deterministic alias and packument verification |
| `ingest-port/declaration` | Family: `IngestIdentifier` (`name()`: `npm`), upstream tarball & `ECDSA P-256` release-attestation intake forms (`LC08`, `S30`) over `package-host-port/declaration`, member declaration, and `fuzz/fuzz_targets/declaration.rs` | `package-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01, PC-02, LC08, S30 declared upstream ingest and attestation forms |
| `ingest-port/error` | Family: `IngestDisposition`, `IngestRefusalDetail`, and thread-safe `IngestError` | `ingest-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01, PC-02, XA-04, LC08, S30 upstream ingest failure dispositions |
| `ingest-port/port` | Family: `dyn`-compatible `Send`-future `IIngestPort` fetching upstream tarballs and signed release attestations under declared bounds | `ingest-port/declaration`, `ingest-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01, PC-02, LC08, S30 dynamically dispatchable upstream ingest port |
| `ingest-port/acceptance` | Family: ingest namespace, attestation-scheme, and deadline-bound acceptance function | `ingest-port/declaration`, `package-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, FF-01, PC-02, LC08, S30 pre-run and receipt ingest form check |
| `ingest-port/call` | Family: single `ingest-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `ingest-port/declaration`, `ingest-port/error`, `ingest-port/port`, `ingest-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | FF-01, PC-02, LC08, S30 sole upstream ingest entrypoint |
| `ingest-port/port_substitute` | Family (`test-support`): stateful in-memory `IIngestPort` substitute simulating upstream outages, corrupted tarballs, and `P-256` attestations plus port-contract runner | `ingest-port/declaration`, `ingest-port/error`, `ingest-port/port`, `ingest-port/acceptance`, `ingest-port/call`, `package-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [telemetry-capture](#import-telemetry-capture) (`test-support`) | FF-01, PC-02, LC08, S30 deterministic upstream ingest and outage verification |

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
        u_tc["telemetry-capture (test-support)"]
        u_ids["idempotency-store-port"]
    end

    subgraph cas_pkg_ports["Plaintext CAS, Package-Host & Upstream Ingest Family Ports (source-unit)"]
        direction TB
        cas_d["cas-port/declaration"] --> cas_e["cas-port/error"] --> cas_p["cas-port/port"] --> cas_c["cas-port/call"] --> cas_s["cas-port/port_substitute"]
        cas_d --> cas_a["cas-port/acceptance"] --> cas_c
        cas_p --> cas_r["cas-port/reconcile"] --> cas_s
        cas_a --> cas_r

        ph_d["package-host-port/declaration"] --> ph_e["package-host-port/error"] --> ph_p["package-host-port/port"] --> ph_c["package-host-port/call"] --> ph_s["package-host-port/port_substitute"]
        ph_d --> ph_a["package-host-port/acceptance"] --> ph_c

        ing_d["ingest-port/declaration"] --> ing_e["ingest-port/error"] --> ing_p["ingest-port/port"] --> ing_c["ingest-port/call"] --> ing_s["ingest-port/port_substitute"]
        ing_d --> ing_a["ingest-port/acceptance"] --> ing_c
        ph_d --> ing_d
    end

    u_bw --> cas_pkg_ports
    u_pp --> cas_pkg_ports
    u_tc -.->|test-support| cas_pkg_ports
    u_ids --> cas_r

    subgraph downstream["Downstream Peer Consumers"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    cas_pkg_ports --> d_hcad
    cas_pkg_ports --> d_wf
    cas_pkg_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: cas-package-and-ingest-ports
- **Producers:** `cas-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`, `package-host-port/{declaration,error,port,acceptance,call,port_substitute}`, `ingest-port/{declaration,error,port,acceptance,call,port_substitute}`
- **Downstream consumers:**
  - [host-custody-and-submission-adapters.md — Import: cas-package-and-ingest-ports](./host-custody-and-submission-adapters.md#import-cas-package-and-ingest-ports)
  - [workflows-and-composition.md — Import: cas-package-and-ingest-ports](./workflows-and-composition.md#import-cas-package-and-ingest-ports)
  - [shells-services-and-release.md — Import: cas-package-and-ingest-ports](./shells-services-and-release.md#import-cas-package-and-ingest-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`19` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the independent package seam into `cas-ports.md` (`cas-port`) and `package-host-and-ingest-ports.md` (`package-host-port` upstream of `ingest-port`).
