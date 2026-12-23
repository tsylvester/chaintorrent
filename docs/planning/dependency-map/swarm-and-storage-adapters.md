# Dependency Subgroup: Swarm Transport, Peer Discovery, Embedded Storage & Seed-Host Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Process-boundary adapter packages implementing `storage-port`, `transport-port`, `discovery-port`, and `seed-host-port` from [ledger-and-swarm-ports.md](./ledger-and-swarm-ports.md): `adapter-storage-redb`, `adapter-transport-rqbit`, `adapter-discovery-{local,dht,pex,tracker,seeder-map}`, and `adapter-seed-host-{owned,rqbit}`. Mapped completely at flat `<package>/<folder>` **source-unit** resolution. Every adapter package depends strictly inward on upstream family ports, shared products, and vendor libraries (keeping `redb` and `librqbit` types private, exchanging only data products between transport and discovery with zero shared engine handle, and running reusable producer/consumer/port contract runners), and is consumed **only** by composition-root packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** All nine swarm and storage adapter packages

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec)
- **Consumed by:** `adapter-storage-redb`, `adapter-seed-host-owned`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** All nine swarm and storage adapter packages

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture)
- **Consumed by (`dev-dependencies` / `test-support` only):** `adapter-storage-redb/adapter`, `adapter-transport-rqbit/adapter`, `adapter-discovery-{local,dht,pex,tracker,seeder-map}/adapter`, `adapter-seed-host-{owned,rqbit}/adapter`

### Import: entropy-port
- **Upstream source:** [process-and-custody-ports.md — Export: entropy-port](./process-and-custody-ports.md#export-entropy-port)
- **Consumed by:** `adapter-seed-host-rqbit` (random streaming Merkle custody-challenge leaf selection `SW-04`)

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `adapter-transport-rqbit`, `adapter-discovery-{local,dht,pex,tracker,seeder-map}`, `adapter-seed-host-{owned,rqbit}`

### Import: filesystem-port
- **Upstream source:** [process-and-custody-ports.md — Export: filesystem-port](./process-and-custody-ports.md#export-filesystem-port)
- **Consumed by:** `adapter-storage-redb`, `adapter-seed-host-owned`

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `adapter-seed-host-owned`, `adapter-seed-host-rqbit`

### Import: hashing-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: hashing-port](./cryptographic-delivery-families.md#export-hashing-port)
- **Consumed by:** `adapter-transport-rqbit`, `adapter-seed-host-owned`, `adapter-seed-host-rqbit`

### Import: chain-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: chain-port](./ledger-and-swarm-ports.md#export-chain-port)
- **Consumed by:** `adapter-discovery-seeder-map`

### Import: storage-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: storage-port](./ledger-and-swarm-ports.md#export-storage-port)
- **Consumed by:** `adapter-storage-redb`, `adapter-seed-host-owned`

### Import: transport-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: transport-port](./ledger-and-swarm-ports.md#export-transport-port)
- **Consumed by:** `adapter-transport-rqbit`, `adapter-seed-host-owned`

### Import: discovery-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: discovery-port](./ledger-and-swarm-ports.md#export-discovery-port)
- **Consumed by:** `adapter-discovery-{local,dht,pex,tracker,seeder-map}`

### Import: seed-host-port
- **Upstream source:** [ledger-and-swarm-ports.md — Export: seed-host-port](./ledger-and-swarm-ports.md#export-seed-host-port)
- **Consumed by:** `adapter-seed-host-{owned,rqbit}`

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `adapter-storage-redb/settings` | Adapter: settings admission (database path and cache bounds) | [storage-port](#import-storage-port) | XA-03 bounded storage settings admission |
| `adapter-storage-redb/declaration` | Adapter: static `StorageDeclaration` for `redb` | `adapter-storage-redb/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [storage-port](#import-storage-port) | XA-03 `redb` storage declaration |
| `adapter-storage-redb/error` | Adapter: thread-safe `RedbStorageError` confining `redb` vendor handles locally | `adapter-storage-redb/declaration`, [filesystem-port](#import-filesystem-port), [storage-port](#import-storage-port) | XA-03 vendor-free thread-safe storage error |
| `adapter-storage-redb/adapter` | Adapter: `redb` transactional `IStoragePort` implementation over `filesystem-port/call` (additive-versioned tables across all 6 `ST-02` store roots, zero persisted errors), running port-contract tests | `adapter-storage-redb/settings`, `adapter-storage-redb/declaration`, `adapter-storage-redb/error`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [storage-port](#import-storage-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03, SW-05, ST-02 crash-consistent embedded storage conformance |
| `adapter-transport-rqbit/settings` | Adapter: settings admission (listen interface/port, UPnP/NAT flag, peer limits, peer-encryption requirement, backoff ceiling) | [transport-port](#import-transport-port) | SW-01 bounded transport settings admission |
| `adapter-transport-rqbit/declaration` | Adapter: static `TransportDeclaration` for `librqbit` overlay | `adapter-transport-rqbit/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [transport-port](#import-transport-port) | SW-01, SW-06 transport form declaration |
| `adapter-transport-rqbit/error` | Adapter: thread-safe `RqbitTransportError` carrying inner `HashingError` and `ClockError` unchanged | `adapter-transport-rqbit/declaration`, [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [transport-port](#import-transport-port) | SW-01, EC-02 transport and piece-verification error fidelity |
| `adapter-transport-rqbit/piece_verifier` | Adapter (`pub(crate)`): post-SHA-1 streaming Merkle piece verification (`CT-MERKLE-512-4K-V1` and classical `BLAKE3`/`Bao`) via `hashing-port/call` | `adapter-transport-rqbit/declaration`, `adapter-transport-rqbit/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | SW-01, SW-06, EC-02 per-piece Merkle verification before completion |
| `adapter-transport-rqbit/adapter` | See [adapter-transport-rqbit/adapter ownership](#adapter-transport-rqbitadapter-ownership) below | `adapter-transport-rqbit/settings`, `adapter-transport-rqbit/declaration`, `adapter-transport-rqbit/error`, `adapter-transport-rqbit/piece_verifier`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [transport-port](#import-transport-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-01, SW-06, XA-10 swarm object transport port conformance |
| `adapter-discovery-local/settings` | Adapter: local LAN broadcast/mDNS backoff-ceiling settings admission | [discovery-port](#import-discovery-port) | SW-02, XA-10 local discovery settings admission |
| `adapter-discovery-local/declaration` | Adapter: static `DiscoveryDeclaration` for `local` | `adapter-discovery-local/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [discovery-port](#import-discovery-port) | SW-02 local discovery declaration |
| `adapter-discovery-local/error` | Adapter: thread-safe `LocalDiscoveryError` | `adapter-discovery-local/declaration`, [clock-port](#import-clock-port), [discovery-port](#import-discovery-port) | SW-02 local discovery error fidelity |
| `adapter-discovery-local/adapter` | Adapter: local-network `IDiscoveryPort` implementation over locator data products | `adapter-discovery-local/settings`, `adapter-discovery-local/declaration`, `adapter-discovery-local/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [discovery-port](#import-discovery-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-02 local peer discovery conformance |
| `adapter-discovery-dht/settings` | Adapter: mainline DHT bootstrap and backoff-ceiling settings admission | [discovery-port](#import-discovery-port) | SW-02, XA-10 DHT settings admission |
| `adapter-discovery-dht/declaration` | Adapter: static `DiscoveryDeclaration` for `dht` | `adapter-discovery-dht/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [discovery-port](#import-discovery-port) | SW-02 DHT discovery declaration |
| `adapter-discovery-dht/error` | Adapter: thread-safe `DhtDiscoveryError` | `adapter-discovery-dht/declaration`, [clock-port](#import-clock-port), [discovery-port](#import-discovery-port) | SW-02 DHT error fidelity |
| `adapter-discovery-dht/adapter` | Adapter: DHT `IDiscoveryPort` implementation consuming locator data products (zero `adapter-transport-rqbit` dependency) | `adapter-discovery-dht/settings`, `adapter-discovery-dht/declaration`, `adapter-discovery-dht/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [discovery-port](#import-discovery-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-02 DHT peer discovery conformance |
| `adapter-discovery-pex/settings` | Adapter: peer-exchange backoff-ceiling settings admission | [discovery-port](#import-discovery-port) | SW-02, XA-10 PEX settings admission |
| `adapter-discovery-pex/declaration` | Adapter: static `DiscoveryDeclaration` for `pex` | `adapter-discovery-pex/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [discovery-port](#import-discovery-port) | SW-02 PEX discovery declaration |
| `adapter-discovery-pex/error` | Adapter: thread-safe `PexDiscoveryError` | `adapter-discovery-pex/declaration`, [clock-port](#import-clock-port), [discovery-port](#import-discovery-port) | SW-02 PEX error fidelity |
| `adapter-discovery-pex/adapter` | Adapter: peer-exchange `IDiscoveryPort` implementation over locator data products | `adapter-discovery-pex/settings`, `adapter-discovery-pex/declaration`, `adapter-discovery-pex/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [discovery-port](#import-discovery-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-02 PEX peer discovery conformance |
| `adapter-discovery-tracker/settings` | Adapter: tracker endpoint list and backoff-ceiling settings admission | [discovery-port](#import-discovery-port) | SW-02, XA-10 tracker settings admission |
| `adapter-discovery-tracker/declaration` | Adapter: static `DiscoveryDeclaration` for `tracker` | `adapter-discovery-tracker/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [discovery-port](#import-discovery-port) | SW-02 tracker discovery declaration |
| `adapter-discovery-tracker/error` | Adapter: thread-safe `TrackerDiscoveryError` | `adapter-discovery-tracker/declaration`, [clock-port](#import-clock-port), [discovery-port](#import-discovery-port) | SW-02 tracker error fidelity |
| `adapter-discovery-tracker/adapter` | Adapter: HTTP/UDP tracker `IDiscoveryPort` implementation over locator data products | `adapter-discovery-tracker/settings`, `adapter-discovery-tracker/declaration`, `adapter-discovery-tracker/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [discovery-port](#import-discovery-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-02 tracker peer discovery conformance |
| `adapter-discovery-seeder-map/settings` | Adapter: deployment-locator query limit and backoff-ceiling settings admission | [discovery-port](#import-discovery-port) | SW-02, XA-10 seeder-map settings admission |
| `adapter-discovery-seeder-map/declaration` | Adapter: static `DiscoveryDeclaration` for Layer-2 `seeder_map` (`BS16`) declaring read-only inner `chain-port` magnet-sufficient `Deployment.locators` lookup (`BS20`, zero Layer-1 raw `ip:port` or static seeder snapshots `BX09`, `BX12`) | `adapter-discovery-seeder-map/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-port](#import-chain-port), [discovery-port](#import-discovery-port) | SW-02, BS16, BS20 Layer-2 seeder-map and locator-hint discovery declaration |
| `adapter-discovery-seeder-map/error` | Adapter: `SeederMapDiscoveryError` carrying inner `ChainError` unchanged | `adapter-discovery-seeder-map/declaration`, [chain-port](#import-chain-port), [clock-port](#import-clock-port), [discovery-port](#import-discovery-port) | SW-02 inner chain error fidelity |
| `adapter-discovery-seeder-map/adapter` | Adapter: Layer-2 `IDiscoveryPort` implementation (`BS16`) resolving authenticated `Hash-Card` magnet-sufficient `Deployment.locators` (`SwarmLocatorProduct` hints `BS20`) via `chain-port/call` without Layer-1 `ip:port` or static seeder-map writes (`BX09`, `BX12`) | `adapter-discovery-seeder-map/settings`, `adapter-discovery-seeder-map/declaration`, `adapter-discovery-seeder-map/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [chain-port](#import-chain-port), [discovery-port](#import-discovery-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-02, BS16, BS20 Layer-2 seeder-map and deployment-locator discovery conformance |
| `adapter-seed-host-owned/settings` | Adapter: ciphertext store root, quota, upload/download bandwidth, schedule window, and battery/metered pause settings admission | [seed-host-port](#import-seed-host-port) | SW-05, ST-06 owned seed-host settings admission |
| `adapter-seed-host-owned/declaration` | Adapter: static `SeedHostDeclaration` for `owned` (`compensable`/`resumable` finality, inner `filesystem-port`, `storage-port`, `transport-port`, `hashing-port`, `idempotency-store-port` selections) | `adapter-seed-host-owned/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [seed-host-port](#import-seed-host-port) | SW-03, SW-05, PR-05 owned seed-host declaration |
| `adapter-seed-host-owned/error` | Adapter: `OwnedSeedHostError` carrying inner port errors unchanged with single-use input recovery | `adapter-seed-host-owned/declaration`, [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [hashing-port](#import-hashing-port), [seed-host-port](#import-seed-host-port) | SW-03 owned seed-host error fidelity |
| `adapter-seed-host-owned/adapter` | Adapter: `bytes64`-root-keyed local ciphertext store and session-independent `ISeedHostPort` implementation (`obligated`/`voluntary` retention, `3.125%` outboards, lease-fenced custody) | `adapter-seed-host-owned/settings`, `adapter-seed-host-owned/declaration`, `adapter-seed-host-owned/error`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [seed-host-port](#import-seed-host-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-03, SW-05, SW-07, ST-06, PR-05 owned ciphertext seed-host conformance |
| `adapter-seed-host-rqbit/settings` | Adapter: delegated `rqbit` HTTP endpoint and backoff-ceiling settings admission | [seed-host-port](#import-seed-host-port) | SW-04, XA-10 delegated seed-host settings admission |
| `adapter-seed-host-rqbit/declaration` | Adapter: static `SeedHostDeclaration` for delegated `rqbit` (`compensable`/`resumable` finality, inner `entropy-port`, `hashing-port`, and `idempotency-store-port` selections) | `adapter-seed-host-rqbit/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [seed-host-port](#import-seed-host-port) | SW-04 delegated seed-host declaration |
| `adapter-seed-host-rqbit/error` | Adapter: `DelegatedRqbitSeedHostError` carrying inner `EntropyError`, `HashingError`, and `IdempotencyStoreError` unchanged | `adapter-seed-host-rqbit/declaration`, [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [seed-host-port](#import-seed-host-port) | SW-04 delegated custody-challenge error fidelity |
| `adapter-seed-host-rqbit/adapter` | Adapter: external `rqbit` HTTP `ISeedHostPort` implementation verifying delegated custody through random Option C1 (`CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`) streaming Merkle chunk challenges via `entropy-port/call` and `hashing-port/call` | `adapter-seed-host-rqbit/settings`, `adapter-seed-host-rqbit/declaration`, `adapter-seed-host-rqbit/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [seed-host-port](#import-seed-host-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-04 Option C1 delegated custody-challenge conformance |

#### adapter-transport-rqbit/adapter ownership

- Implements `ITransportPort` over `librqbit` workspace overlay (`https://github.com/tsylvester/rqbit`, branch `chaintorrent-overlay`), keeping `librqbit` types strictly private inside `adapter-transport-rqbit`, creating independent swarm torrents per ciphertext and per-live-set sidecar object, injecting candidate peer data products received in call payloads, and verifying every piece through `adapter-transport-rqbit/piece_verifier`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (wrappers, codecs, products & test-support telemetry-capture)"]
        u_proc["process-and-custody-ports.md (entropy, clock, filesystem, idempotency-store ports)"]
        u_hash["cryptographic-delivery-families.md (hashing-port)"]
        u_swp["ledger-and-swarm-ports.md (chain, storage, transport, discovery, seed-host ports)"]
    end

    subgraph st_tr["Storage & Swarm Transport Adapter Packages"]
        direction TB
        st_s["adapter-storage-redb/settings"] --> st_d["adapter-storage-redb/declaration"] --> st_e["adapter-storage-redb/error"] --> st_a["adapter-storage-redb/adapter"]
        tr_s["adapter-transport-rqbit/settings"] --> tr_d["adapter-transport-rqbit/declaration"] --> tr_e["adapter-transport-rqbit/error"] --> tr_pv["adapter-transport-rqbit/piece_verifier"] --> tr_a["adapter-transport-rqbit/adapter"]
    end

    subgraph disc_pkgs["Peer Discovery Adapter Packages"]
        direction TB
        dl_s["adapter-discovery-local/settings"] --> dl_d["adapter-discovery-local/declaration"] --> dl_e["adapter-discovery-local/error"] --> dl_a["adapter-discovery-local/adapter"]
        dd_s["adapter-discovery-dht/settings"] --> dd_d["adapter-discovery-dht/declaration"] --> dd_e["adapter-discovery-dht/error"] --> dd_a["adapter-discovery-dht/adapter"]
        dp_s["adapter-discovery-pex/settings"] --> dp_d["adapter-discovery-pex/declaration"] --> dp_e["adapter-discovery-pex/error"] --> dp_a["adapter-discovery-pex/adapter"]
        dt_s["adapter-discovery-tracker/settings"] --> dt_d["adapter-discovery-tracker/declaration"] --> dt_e["adapter-discovery-tracker/error"] --> dt_a["adapter-discovery-tracker/adapter"]
        dm_s["adapter-discovery-seeder-map/settings"] --> dm_d["adapter-discovery-seeder-map/declaration"] --> dm_e["adapter-discovery-seeder-map/error"] --> dm_a["adapter-discovery-seeder-map/adapter"]
    end

    subgraph seed_pkgs["Seed-Host Adapter Packages"]
        direction TB
        so_s["adapter-seed-host-owned/settings"] --> so_d["adapter-seed-host-owned/declaration"] --> so_e["adapter-seed-host-owned/error"] --> so_a["adapter-seed-host-owned/adapter"]
        sr_s["adapter-seed-host-rqbit/settings"] --> sr_d["adapter-seed-host-rqbit/declaration"] --> sr_e["adapter-seed-host-rqbit/error"] --> sr_a["adapter-seed-host-rqbit/adapter"]
    end

    u_found --> st_tr
    u_proc --> st_tr
    u_hash --> tr_d
    u_swp --> st_tr
    u_found --> disc_pkgs
    u_proc --> disc_pkgs
    u_swp --> disc_pkgs
    u_found --> seed_pkgs
    u_proc --> seed_pkgs
    u_hash --> seed_pkgs
    u_swp --> seed_pkgs

    subgraph downstream["Downstream Peer Consumers (Composition Roots Only)"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    st_a --> d_wf
    tr_a --> d_wf
    disc_pkgs --> d_wf
    seed_pkgs --> d_wf
    st_a --> d_shells
    tr_a --> d_shells
    disc_pkgs --> d_shells
    seed_pkgs --> d_shells
```

---

## Outbound Peer Connections

### Export: swarm-and-storage-adapters
- **Producers:** `adapter-storage-redb`, `adapter-transport-rqbit`, `adapter-discovery-local`, `adapter-discovery-dht`, `adapter-discovery-pex`, `adapter-discovery-tracker`, `adapter-discovery-seeder-map`, `adapter-seed-host-owned`, `adapter-seed-host-rqbit`
- **Downstream consumers:**
  - [workflows-and-composition.md — Import: swarm-and-storage-adapters](./workflows-and-composition.md#import-swarm-and-storage-adapters)
  - [shells-services-and-release.md — Import: swarm-and-storage-adapters](./shells-services-and-release.md#import-swarm-and-storage-adapters)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the zero-edge parallel adapter seam into `storage-transport-and-seed-host-adapters.md` (`adapter-storage-redb`, `adapter-transport-rqbit`, `adapter-seed-host-{owned,rqbit}`) and `peer-discovery-adapters.md` (`adapter-discovery-{local,dht,pex,tracker,seeder-map}`).
