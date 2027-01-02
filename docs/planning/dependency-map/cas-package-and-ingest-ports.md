# Dependency Subgroup: Neutral Content-Object CAS, Ecosystem-Coordinate Package-Host & Upstream Ingest Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Three process-boundary and outside-service content/package family port packages split across **`L1-CT` (`torrent-core`)** and **`L3` (`chaintorrent-pkg`)**:
- `L1-CT` neutral `u64` streaming Content Object CAS (`cas-port`, irreversible `+ reconcile`, `bytes64` `CT-MERKLE-512-4K-V1` `O(log N)` streaming outboard and `<= 1 MiB` verified-slice / `<= 2 MiB` wire-frame bounds over `L0` `ct-crypto-merkle` with zero logical-object cap beyond `u64` Merkle framing and adapter-configured `ContentByteLimitPolicy`);
- `L3`-relocated ECMA-427 PURL 5-axis coordinate and loopback wire-head resolution port (`package-host-port`, refactored in `L3` `chaintorrent-pkg` as `ecosystem-coordinate-port` / `package-host-port`) and `L3`-relocated streaming upstream artifact and release-attestation intake port (`ingest-port`, depending on `package-host-port/declaration`, enforcing fail-closed incremental byte counting when `Content-Length` is omitted or exceeded).
Each package exports a `test-support` stateful `port_substitute`, mapped at flat `<package>/<folder>` **source-unit** resolution with zero concrete or adapter packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (`L0` `ct-boundary-wrappers` in `chain-foundation`, evolved from `boundary-wrappers`)
- **Consumed by:** `L1-CT` `cas-port`; `L3` `package-host-port` (`ecosystem-coordinate-port`), `ingest-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (`L0` `ct-core-types` + `ct-canonical-frame` + `ct-crypto-merkle` in `chain-foundation` & `L1-CT` `chaintorrent-products` in `torrent-core`, split from `protocol-products`)
- **Consumed by:** `L1-CT` `cas-port`; `L3` `package-host-port` (`ecosystem-coordinate-port`), `ingest-port`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port) (`L1-CT` `torrent-core`)
- **Consumed by:** `cas-port/{reconcile,port_substitute}`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `cas-port/declaration` | `L1-CT` Family (`torrent-core`): `CasIdentifier` (`filesystem`), neutral `u64` Content Object (`0`-byte valid, optional opaque RFC 6838 `ContentDescriptor` never branched on by `L0`–`L2`), `bytes64` `CT-MERKLE-512-4K-V1` `O(log N)` streaming outboard & `<= 1 MiB` verified-slice (`<= 2 MiB` wire-frame) forms, `ContentByteLimitPolicy` (`Unbounded \| Bounded { max_object_bytes: NonZeroU64 }`) validated against `CasQuotaFormDescriptor`, pin/eviction/zero-symlink forms, and `compensable`/`resumable` finality (zero logical-object cap beyond `u64` Merkle framing; package-preset caps `Retired 2027-01-01`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-04, PR-05, PR-06 declared neutral `u64` streaming Content Object CAS forms |
| `cas-port/error` | `L1-CT` Family (`torrent-core`): `CasDisposition`, `CasRefusalDetail` (streaming slice/outboard mismatch, `ContentByteLimitPolicy`, and quota refusals), and thread-safe `CasError` with single-use input recovery | `cas-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-04, PR-05, PR-06, XA-04 streaming CAS verification and limit refusal dispositions |
| `cas-port/port` | `L1-CT` Family (`torrent-core`): `dyn`-compatible `Send`-future `ICasPort` exposing session-based `O(log N)` streaming verified-slice commit and byte-range read APIs (plus optional `<= 1 MiB` single-call fast path) over `L0` `ct-crypto-merkle`, immediate zero-network hit serve, live-project pinning, `ContentByteLimitPolicy`/quota checks, and zero-symlink enforcement | `cas-port/declaration`, `cas-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-04, PR-05, PR-06 dynamically dispatchable `u64` streaming Content Object CAS port |
| `cas-port/acceptance` | `L1-CT` Family (`torrent-core`): CAS `CT-MERKLE-512-4K-V1` streaming commitment-scheme, `ContentByteLimitPolicy`/quota alignment, zero-symlink, and finality acceptance function | `cas-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, PR-04, PR-05, PR-06 pre-run and receipt streaming CAS form check |
| `cas-port/call` | `L1-CT` Family (`torrent-core`): single `cas-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes plus producer/consumer contract runners behind `test-support` | `cas-port/declaration`, `cas-port/error`, `cas-port/port`, `cas-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | PR-04, PR-05, PR-06 sole neutral Content Object CAS entrypoint |
| `cas-port/reconcile` | `L1-CT` Family (`torrent-core`): lapsed-lease streaming CAS session commit and pin reconciliation over `idempotency-store-port/call` and `ICasPort` | `cas-port/declaration`, `cas-port/error`, `cas-port/port`, `cas-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | XA-03, PR-04, PR-05 crash-safe streaming CAS commit reconciliation |
| `cas-port/port_substitute` | `L1-CT` Family (`torrent-core`, `test-support`): stateful in-memory `ICasPort` substitute simulating streaming root/slice mismatch, `ContentByteLimitPolicy`/quota eviction, and symlink rejection plus port-contract runner | `cas-port/declaration`, `cas-port/error`, `cas-port/port`, `cas-port/acceptance`, `cas-port/call`, `cas-port/reconcile`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [idempotency-store-port](#import-idempotency-store-port) | PR-04, PR-05, PR-06, XA-03 deterministic streaming CAS integrity and policy verification |
| `package-host-port/declaration` | See [package-host-port/declaration ownership](#package-host-portdeclaration-ownership) below (`L3` `chaintorrent-pkg` `ecosystem-coordinate-port` / refactored `package-host-port`) | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, PR-01, PR-02, PR-09 declared `L3` PURL 5-axis coordinate, alias, and wire-head forms |
| `package-host-port/error` | `L3` Family (`chaintorrent-pkg`, `ecosystem-coordinate-port` / `package-host-port`): `PackageHostDisposition`, `PackageHostRefusalDetail` (competing-root refusal `PR-02` & `ProjectSubjectBinding` refusal), and thread-safe `PackageHostError` | `package-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, XA-04, PR-01, PR-02, PR-09 fail-closed competing-root refusal fidelity |
| `package-host-port/port` | `L3` Family (`chaintorrent-pkg`, `ecosystem-coordinate-port` / `package-host-port`): `dyn`-compatible `Send`-future `IPackageHostPort` serving loopback ecosystem wire-head requests, fail-closed `PR-02` `AliasResolutionRecord` lookup, and zero-metadata-store `PR-09` metadata synthesis over streaming Content Object slices | `package-host-port/declaration`, `package-host-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, XA-02, PR-01, PR-02, PR-09 dynamically dispatchable `L3` PURL coordinate and wire-head port |
| `package-host-port/acceptance` | `L3` Family (`chaintorrent-pkg`, `ecosystem-coordinate-port` / `package-host-port`): PURL 5-axis coordinate, `ExternalDigest`, pre-parse ceiling, `ProjectSubjectBinding`, and evidence-policy acceptance function | `package-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, XA-01, PR-01, PR-02, PR-09 pre-run and receipt PURL coordinate and wire-head form check |
| `package-host-port/call` | `L3` Family (`chaintorrent-pkg`, `ecosystem-coordinate-port` / `package-host-port`): single `package-host-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `package-host-port/declaration`, `package-host-port/error`, `package-host-port/port`, `package-host-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, PR-01, PR-02, PR-09 sole `L3` ecosystem-coordinate and wire-head entrypoint |
| `package-host-port/port_substitute` | `L3` Family (`chaintorrent-pkg`, `test-support`): stateful in-memory `IPackageHostPort` substitute simulating competing roots, `ExternalDigest` verification, and offline metadata synthesis plus port-contract runner | `package-host-port/declaration`, `package-host-port/error`, `package-host-port/port`, `package-host-port/acceptance`, `package-host-port/call`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-01, PR-01, PR-02, PR-09 deterministic PURL alias and metadata synthesis verification |
| `ingest-port/declaration` | `L3` Family (`chaintorrent-pkg`): `IngestIdentifier` (`npm`, `cargo`, `pypi`, `git_mirror`), streaming `u64` Content Object (`<= 1 MiB` slice / `<= 2 MiB` frame, zero inline control-frame payload cap, adapter `ContentByteLimitPolicy`) & release-attestation (`ECDSA P-256`/`P-384` `LC08`, PEP 740, signed refs, or `RecordedAbsence`, `S30`) intake forms over `package-host-port/declaration`, member declaration, and `fuzz/fuzz_targets/declaration.rs` | `package-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01, PC-02, LC08, S30 declared `L3` streaming upstream ingest and attestation forms |
| `ingest-port/error` | `L3` Family (`chaintorrent-pkg`): `IngestDisposition`, `IngestRefusalDetail` (including missing/exceeded `Content-Length` byte-count and `ContentByteLimitPolicy` refusals), and thread-safe `IngestError` | `ingest-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01, PC-02, XA-04, LC08, S30 upstream streaming ingest failure dispositions |
| `ingest-port/port` | `L3` Family (`chaintorrent-pkg`): `dyn`-compatible `Send`-future `IIngestPort` streaming upstream Content Objects (`O(log N)` `CT-MERKLE-512-4K-V1` outboard + `ExternalDigest` check, fail-closed incremental byte counting when `Content-Length` is omitted or exceeded) and signed release attestations under declared bounds | `ingest-port/declaration`, `ingest-port/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01, PC-02, LC08, S30 dynamically dispatchable `L3` streaming upstream ingest port |
| `ingest-port/acceptance` | `L3` Family (`chaintorrent-pkg`): ingest PURL coordinate, `ContentByteLimitPolicy`, attestation-scheme, and deadline-bound acceptance function | `ingest-port/declaration`, `package-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | IC-05, FF-01, PC-02, LC08, S30 pre-run and receipt streaming ingest form check |
| `ingest-port/call` | `L3` Family (`chaintorrent-pkg`): single `ingest-port` family call entrypoint plus producer/consumer contract runners behind `test-support` | `ingest-port/declaration`, `ingest-port/error`, `ingest-port/port`, `ingest-port/acceptance`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01, PC-02, LC08, S30 sole `L3` upstream ingest entrypoint |
| `ingest-port/port_substitute` | `L3` Family (`chaintorrent-pkg`, `test-support`): stateful in-memory `IIngestPort` substitute simulating upstream outages, omitted/exceeded `Content-Length`, corrupted Content Object streams, and `P-256`/PEP 740/signed-ref attestations plus port-contract runner | `ingest-port/declaration`, `ingest-port/error`, `ingest-port/port`, `ingest-port/acceptance`, `ingest-port/call`, `package-host-port/declaration`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | FF-01, PC-02, LC08, S30 deterministic streaming upstream ingest and outage verification |

#### package-host-port/declaration ownership

- Relocated to **`L3` `chaintorrent-pkg`** as `ecosystem-coordinate-port` / refactored `package-host-port` (`L0..L2 ↛ L3`), declaring `PackageHostIdentifier` (`npm`, `cargo`, `pypi`, `git`) and the ECMA-427 PURL 5-axis coordinate `(ecosystem_id, Option<namespace>, canonical_name, Option<version_or_ref>, Option<artifact_qualifier>)`.
- Owns algorithm-tagged `ExternalDigest` (`Sha256`, `Sha512`, `Blake2b256`, `Sha1Legacy`), pre-parse request ceiling (`<= 2 MiB` wire frame, zero inline artifact payload ceiling; monolithic inline response ceilings `Retired 2027-01-01`), fail-closed `PR-02` `AliasResolutionRecord`, portable zero-metadata-store `PR-09` metadata synthesis forms, optional `ProjectSubjectBinding` (`PublicAliasEscrow` for public registry mirrors vs. `ProjectMembership` binding Git `ProjectWrite` `LoopbackHttpMethod::Post` `git-receive-pack` and private reads to `L1-CT`'s `Project` record, membership roster, writer delegations, and transition DAG), member declaration, and `fuzz/fuzz_targets/declaration.rs`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers (L0 ct-boundary-wrappers)"]
        u_pp["protocol-products (L0 ct-core-types/ct-crypto-merkle & L1-CT chaintorrent-products)"]
        u_ids["idempotency-store-port (L1-CT)"]
    end

    subgraph cas_pkg_ports["L1-CT Neutral u64 Streaming CAS & L3 PURL Coordinate / Ingest Family Ports (source-unit)"]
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
    u_ids --> cas_r

    subgraph downstream["Downstream Peer Consumers"]
        d_oirsc["onboarding-identity-and-resolution-stage-concretes.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    cas_pkg_ports --> d_oirsc
    cas_pkg_ports --> d_hcad
    cas_pkg_ports --> d_wf
    cas_pkg_ports --> d_shells
```

---

## Outbound Peer Connections

### Export: cas-package-and-ingest-ports
- **Producers:** `L1-CT` `cas-port/{declaration,error,port,acceptance,call,reconcile,port_substitute}`; `L3` (`chaintorrent-pkg`) `package-host-port/{declaration,error,port,acceptance,call,port_substitute}` (`ecosystem-coordinate-port` / refactored `package-host-port`), `ingest-port/{declaration,error,port,acceptance,call,port_substitute}`
- **Downstream consumers:**
  - [cas-package-ingest-and-redirect-adapters.md — Import: cas-package-and-ingest-ports](./cas-package-ingest-and-redirect-adapters.md#import-cas-package-and-ingest-ports)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: cas-package-and-ingest-ports](./onboarding-identity-and-resolution-stage-concretes.md#import-cas-package-and-ingest-ports)
  - [host-custody-and-submission-adapters.md — Import: cas-package-and-ingest-ports](./host-custody-and-submission-adapters.md#import-cas-package-and-ingest-ports)
  - [workflows-and-composition.md — Import: cas-package-and-ingest-ports](./workflows-and-composition.md#import-cas-package-and-ingest-ports)
  - [shells-services-and-release.md — Import: cas-package-and-ingest-ports](./shells-services-and-release.md#import-cas-package-and-ingest-ports)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup (`19` internal nodes) are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges (or at Phase 3c/4 repository amputation), split cleanly along the zero-edge `L1-CT` / `L3` repository boundary into `cas-ports.md` (`L1-CT` `torrent-core` `cas-port`) and `package-host-and-ingest-ports.md` (`L3` `chaintorrent-pkg` `ecosystem-coordinate-port` / `package-host-port` upstream of `ingest-port`).
