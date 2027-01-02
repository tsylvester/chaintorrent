# Dependency Subgroup: Swarm Transport, Peer Discovery, Embedded Storage & Seed-Host Adapters

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** `L1-CT` `torrent-core` process-boundary adapter packages implementing `storage-port`, `transport-port`, `discovery-port`, and `seed-host-port` from [ledger-and-swarm-ports.md](./ledger-and-swarm-ports.md): `8` Story-1 (`US-DEV-SELF-HOST`) packages (`adapter-storage-redb`, `adapter-transport-rqbit`, `adapter-discovery-{local,dht,pex,tracker,seeder-map}`, `adapter-seed-host-owned`; `33` flat node folders) and `1` `Stories: none` package (`adapter-seed-host-rqbit`; `4` flat node folders).
Mapped completely at flat `<package>/<folder>` **source-unit** resolution (`9` `L1-CT` packages, `37` flat node folders, `9` `settings` fuzz targets; zero `bench.rs`, zero `L1-TC`/`L2`/`L3` edges).
Every adapter package depends strictly inward on `L1-CT` family ports, Phase 2a `L0`/`L1-CT` shared products & `BS33` framing (`L0` `ct-boundary-wrappers`, `ct-canonical-frame` zero `alloy-*`, `ct-core-types`, and `L1-CT` `chaintorrent-products`), and registry-published vendor libraries — retiring root `[patch.crates-io]` in Phase 3a via OSI-licensed `crates.io` `chaintorrent-librqbit` (`package = "chaintorrent-librqbit"`, kept strictly private inside `adapter-transport-rqbit`; `[patch.crates-io]` `librqbit` git fork `Retired 2027-01-01`) and upstream `tracing-core >= 0.1.38`.
Enforces Surface 4 stored on-disk data compatibility (`store_format_version` + `required_extensions[]` hard-refusal store manifest, per-record `@vN` `BS33` `encoding_version` tags, and mandatory two-release `@vN` write rollout) on `adapter-storage-redb` and Surface 5 `multistream-select` `/chaintorrent/<subproto>/<M.m.p>` wire protocol IDs (optimistic proposal, `na` fallback, concurrent multi-version stream handlers), exchanges only data products between transport and discovery with zero shared engine handle, uses split `clock-port` direct no-deadline time reads vs. separate deadlined retry waits, reports spans/events directly via `tracing` with zero measured durations (asserted strictly through `L0` `ct-test-support` `telemetry-capture/capture` in `[dev-dependencies]` / optional `test-support`), runs reusable producer/consumer/port contract runners, and is consumed **only** by composition-root packages.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers) (Phase 2a `L0` `ct-boundary-wrappers`)
- **Consumed by:** All nine `L1-CT` swarm and storage adapter packages

### Import: canonical-codec
- **Upstream source:** [foundation-and-core-primitives.md — Export: canonical-codec](./foundation-and-core-primitives.md#export-canonical-codec) (Phase 2a `L0` `ct-canonical-frame` `BS33` only — zero `alloy-*` / zero `L1-CT` `ct-canonical-codec-evm`)
- **Consumed by:** `adapter-storage-redb`, `adapter-seed-host-owned`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products) (Phase 2a `L0` `ct-core-types` & `L1-CT` outside-in 20-slot `BS33` `chaintorrent-products`)
- **Consumed by:** All nine `L1-CT` swarm and storage adapter packages

### Import: telemetry-capture
- **Upstream source:** [foundation-and-core-primitives.md — Export: telemetry-capture](./foundation-and-core-primitives.md#export-telemetry-capture) (Phase 2a native-only `[dev-dependencies]` `L0` `ct-test-support` on `tracing` `0.1.45` + `tracing-core >= 0.1.38`, zero `[patch.crates-io]`)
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
| `adapter-storage-redb/settings` | Adapter (`L1-CT` `torrent-core`): settings admission (holder-scoped `ST-02` roots, database path, cache bounds, call deadline; `fuzz/fuzz_targets/settings.rs`) | [storage-port](#import-storage-port) | XA-01, XA-03@v2, ST-02 bounded storage settings admission |
| `adapter-storage-redb/declaration` | Adapter (`L1-CT` `torrent-core`): static `StorageDeclaration` for `redb` declaring Surface 4 `store_format_version` + `required_extensions[]` manifest and per-record `@vN` `BS33` retention | `adapter-storage-redb/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [storage-port](#import-storage-port) | XA-03@v2, SW-05@v2, ST-02 `redb` Surface 4 storage declaration |
| `adapter-storage-redb/error` | Adapter (`L1-CT` `torrent-core`): thread-safe `RedbStorageError` confining `redb` vendor handles locally | `adapter-storage-redb/declaration`, [filesystem-port](#import-filesystem-port), [storage-port](#import-storage-port) | XA-03@v2, XA-04@v4 vendor-free thread-safe storage error |
| `adapter-storage-redb/adapter` | Adapter (`L1-CT` `torrent-core`): `redb` transactional `IStoragePort` over `filesystem-port/call` enforcing Surface 4 `store_manifest` (`store_format_version` + `required_extensions[]` hard refusal), per-record `@vN` `BS33` `ct-canonical-frame` tags, and two-release `@vN` write rollout across all 6 `ST-02` roots (zero persisted errors, zero measured durations) | `adapter-storage-redb/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [storage-port](#import-storage-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | XA-03@v2, XA-04@v4, SW-05@v2, ST-02, RO-04, RO-05@v2 Surface 4 crash-consistent embedded storage conformance |
| `adapter-transport-rqbit/settings` | Adapter (`L1-CT` `torrent-core`): settings admission (listen interface/port, UPnP/NAT flag, peer limits, peer-encryption requirement, Surface 5 `/chaintorrent/<subproto>/<M.m.p>` wire bounds, backoff ceiling; `fuzz/fuzz_targets/settings.rs`) | [transport-port](#import-transport-port) | XA-01, SW-01@v3, XA-10@v3 bounded transport settings admission |
| `adapter-transport-rqbit/declaration` | Adapter (`L1-CT` `torrent-core`): static `TransportDeclaration` for Phase 3a published `chaintorrent-librqbit` (`[patch.crates-io]` `Retired 2027-01-01`) and Surface 5 `/chaintorrent/<subproto>/<M.m.p>` wire protocol IDs | `adapter-transport-rqbit/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port), [transport-port](#import-transport-port) | SW-01@v3, SW-06@v2, EC-02@v3 transport form declaration |
| `adapter-transport-rqbit/error` | Adapter (`L1-CT` `torrent-core`): thread-safe `RqbitTransportError` carrying inner `HashingError` and `ClockError` unchanged | `adapter-transport-rqbit/declaration`, [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [transport-port](#import-transport-port) | SW-01@v3, SW-06@v2, EC-02@v3, XA-04@v4 transport and piece-verification error fidelity |
| `adapter-transport-rqbit/piece_verifier` | Adapter (`L1-CT` `torrent-core`, `pub(crate)`): post-SHA-1 streaming Merkle piece verification (`L0` `ct-crypto-merkle` `CT-MERKLE-512-4K-V1` and classical `BLAKE3`/`Bao`) via `hashing-port/call` | `adapter-transport-rqbit/declaration`, `adapter-transport-rqbit/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [hashing-port](#import-hashing-port) | SW-01@v3, SW-06@v2, EC-02@v3 per-piece Merkle verification before completion |
| `adapter-transport-rqbit/adapter` | See [adapter-transport-rqbit/adapter ownership](#adapter-transport-rqbitadapter-ownership) below | `adapter-transport-rqbit/settings`, `adapter-transport-rqbit/declaration`, `adapter-transport-rqbit/error`, `adapter-transport-rqbit/piece_verifier`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [hashing-port](#import-hashing-port), [transport-port](#import-transport-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-01@v3, SW-06@v2, EC-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2 swarm object transport port conformance |
| `adapter-discovery-local/settings` | Adapter (`L1-CT` `torrent-core`): local LAN broadcast/mDNS backoff-ceiling settings admission (`fuzz/fuzz_targets/settings.rs`) | [discovery-port](#import-discovery-port) | XA-01, SW-02@v3, XA-10@v3 local discovery settings admission |
| `adapter-discovery-local/declaration` | Adapter (`L1-CT` `torrent-core`): static `DiscoveryDeclaration` for `local` | `adapter-discovery-local/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [discovery-port](#import-discovery-port) | SW-02@v2 local discovery declaration |
| `adapter-discovery-local/error` | Adapter (`L1-CT` `torrent-core`): thread-safe `LocalDiscoveryError` | `adapter-discovery-local/declaration`, [clock-port](#import-clock-port), [discovery-port](#import-discovery-port) | SW-02@v2, XA-04@v4 local discovery error fidelity |
| `adapter-discovery-local/adapter` | Adapter (`L1-CT` `torrent-core`): local-network `IDiscoveryPort` over locator data products and Surface 5 `/chaintorrent/<subproto>/<M.m.p>` wire framing (zero measured durations) | `adapter-discovery-local/settings`, `adapter-discovery-local/declaration`, `adapter-discovery-local/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [discovery-port](#import-discovery-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2 local peer discovery conformance |
| `adapter-discovery-dht/settings` | Adapter (`L1-CT` `torrent-core`): mainline DHT bootstrap and backoff-ceiling settings admission (`fuzz/fuzz_targets/settings.rs`) | [discovery-port](#import-discovery-port) | XA-01, SW-02@v3, XA-10@v3 DHT settings admission |
| `adapter-discovery-dht/declaration` | Adapter (`L1-CT` `torrent-core`): static `DiscoveryDeclaration` for `dht` | `adapter-discovery-dht/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [discovery-port](#import-discovery-port) | SW-02@v2 DHT discovery declaration |
| `adapter-discovery-dht/error` | Adapter (`L1-CT` `torrent-core`): thread-safe `DhtDiscoveryError` | `adapter-discovery-dht/declaration`, [clock-port](#import-clock-port), [discovery-port](#import-discovery-port) | SW-02@v2, XA-04@v4 DHT error fidelity |
| `adapter-discovery-dht/adapter` | Adapter (`L1-CT` `torrent-core`): DHT `IDiscoveryPort` consuming locator data products (zero `adapter-transport-rqbit` dependency, zero measured durations) | `adapter-discovery-dht/settings`, `adapter-discovery-dht/declaration`, `adapter-discovery-dht/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [discovery-port](#import-discovery-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2 DHT peer discovery conformance |
| `adapter-discovery-pex/settings` | Adapter (`L1-CT` `torrent-core`): peer-exchange backoff-ceiling settings admission (`fuzz/fuzz_targets/settings.rs`) | [discovery-port](#import-discovery-port) | XA-01, SW-02@v3, XA-10@v3 PEX settings admission |
| `adapter-discovery-pex/declaration` | Adapter (`L1-CT` `torrent-core`): static `DiscoveryDeclaration` for `pex` | `adapter-discovery-pex/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [discovery-port](#import-discovery-port) | SW-02@v2 PEX discovery declaration |
| `adapter-discovery-pex/error` | Adapter (`L1-CT` `torrent-core`): thread-safe `PexDiscoveryError` | `adapter-discovery-pex/declaration`, [clock-port](#import-clock-port), [discovery-port](#import-discovery-port) | SW-02@v2, XA-04@v4 PEX error fidelity |
| `adapter-discovery-pex/adapter` | Adapter (`L1-CT` `torrent-core`): peer-exchange `IDiscoveryPort` over locator data products and Surface 5 `multistream-select` `/chaintorrent/<subproto>/<M.m.p>` (`/chaintorrent/meshsub/1.1.0`, optimistic proposal, `na` fallback, concurrent multi-version handlers, zero measured durations) | `adapter-discovery-pex/settings`, `adapter-discovery-pex/declaration`, `adapter-discovery-pex/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [discovery-port](#import-discovery-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2 PEX peer discovery conformance |
| `adapter-discovery-tracker/settings` | Adapter (`L1-CT` `torrent-core`): tracker endpoint list and backoff-ceiling settings admission (`fuzz/fuzz_targets/settings.rs`) | [discovery-port](#import-discovery-port) | XA-01, SW-02@v3, XA-10@v3 tracker settings admission |
| `adapter-discovery-tracker/declaration` | Adapter (`L1-CT` `torrent-core`): static `DiscoveryDeclaration` for `tracker` | `adapter-discovery-tracker/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [discovery-port](#import-discovery-port) | SW-02@v2 tracker discovery declaration |
| `adapter-discovery-tracker/error` | Adapter (`L1-CT` `torrent-core`): thread-safe `TrackerDiscoveryError` | `adapter-discovery-tracker/declaration`, [clock-port](#import-clock-port), [discovery-port](#import-discovery-port) | SW-02@v2, XA-04@v4 tracker error fidelity |
| `adapter-discovery-tracker/adapter` | Adapter (`L1-CT` `torrent-core`): HTTP/UDP tracker `IDiscoveryPort` implementation over locator data products (zero measured durations) | `adapter-discovery-tracker/settings`, `adapter-discovery-tracker/declaration`, `adapter-discovery-tracker/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [discovery-port](#import-discovery-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-02@v3, XA-04@v4, XA-10@v3, RO-04, RO-05@v2 tracker peer discovery conformance |
| `adapter-discovery-seeder-map/settings` | Adapter (`L1-CT` `torrent-core`): deployment-locator query limit and backoff-ceiling settings admission (`fuzz/fuzz_targets/settings.rs`) | [discovery-port](#import-discovery-port) | XA-01, SW-02@v3, BS16@v2, BS20@v2, XA-10@v3 seeder-map settings admission |
| `adapter-discovery-seeder-map/declaration` | Adapter (`L1-CT` `torrent-core`): static `DiscoveryDeclaration` for Layer-2 `seeder_map` (`BS16@v2`) declaring read-only inner `chain-port` magnet-sufficient `deployment_locators` lookup (`BS20@v2`, zero Layer-1 raw `ip:port` or static seeder snapshots `BX09`, `BX12`) | `adapter-discovery-seeder-map/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-port](#import-chain-port), [discovery-port](#import-discovery-port) | SW-02@v2, BS16@v2, BS20@v2, BX09, BX12 Layer-2 seeder-map and locator-hint discovery declaration |
| `adapter-discovery-seeder-map/error` | Adapter (`L1-CT` `torrent-core`): `SeederMapDiscoveryError` carrying inner `ChainError` and `ClockError` unchanged | `adapter-discovery-seeder-map/declaration`, [chain-port](#import-chain-port), [clock-port](#import-clock-port), [discovery-port](#import-discovery-port) | SW-02@v2, XA-04@v4 inner chain error fidelity |
| `adapter-discovery-seeder-map/adapter` | Adapter (`L1-CT`): Layer-2 `IDiscoveryPort` (`BS16@v2`) resolving `L0` `HashCardProduct` / 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` `deployment_locators` (`SwarmLocatorProduct` `BS20@v2`, zero `alloy-*`) via `chain-port/call` (no Layer-1 `ip:port` `BX09`/`BX12`) | `adapter-discovery-seeder-map/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [chain-port](#import-chain-port), [discovery-port](#import-discovery-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-02@v3, BS16@v2, BS20@v2, BX09, BX12, XA-04@v4, XA-10@v3, RO-04, RO-05@v2 Layer-2 seeder-map conformance |
| `adapter-seed-host-owned/settings` | Adapter (`L1-CT` `torrent-core`): ciphertext store root, quota, upload/download bandwidth, schedule window, and battery/metered pause settings admission (`fuzz/fuzz_targets/settings.rs`) | [seed-host-port](#import-seed-host-port) | XA-01, SW-05@v2, ST-06, RO-07 owned seed-host settings admission |
| `adapter-seed-host-owned/declaration` | Adapter (`L1-CT` `torrent-core`): static `SeedHostDeclaration` for `owned` (`compensable`/`resumable` finality, inner `filesystem-port`, `storage-port`, `transport-port`, `hashing-port`, `idempotency-store-port` selections) | `adapter-seed-host-owned/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [seed-host-port](#import-seed-host-port) | SW-03@v2, SW-05@v2, SW-07, PR-05 owned seed-host declaration |
| `adapter-seed-host-owned/error` | Adapter (`L1-CT` `torrent-core`): `OwnedSeedHostError` carrying inner port errors unchanged with single-use input recovery | `adapter-seed-host-owned/declaration`, [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [hashing-port](#import-hashing-port), [seed-host-port](#import-seed-host-port) | SW-03@v2, XA-04@v4 owned seed-host error fidelity |
| `adapter-seed-host-owned/adapter` | Adapter (`L1-CT`): `bytes64`-root-keyed local ciphertext store & session-independent `ISeedHostPort` (`obligated`/`voluntary`, `3.125%` `O(log N)` streaming outboards, `@vN` `BS33` `ct-canonical-frame`, lease custody, zero durations) | `adapter-seed-host-owned/{settings,declaration,error}`, [boundary-wrappers](#import-boundary-wrappers), [canonical-codec](#import-canonical-codec), [protocol-products](#import-protocol-products), [clock-port](#import-clock-port), [filesystem-port](#import-filesystem-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [storage-port](#import-storage-port), [transport-port](#import-transport-port), [seed-host-port](#import-seed-host-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-03@v2, SW-05@v2, SW-07, ST-06, PR-05, XA-03@v2, XA-04@v4, XA-10@v3, RO-04, RO-05@v2 owned seed-host conformance |
| `adapter-seed-host-rqbit/settings` | Adapter (`L1-CT` `torrent-core`, `Stories: none`): delegated `rqbit` HTTP endpoint and backoff-ceiling settings admission (`fuzz/fuzz_targets/settings.rs`) | [seed-host-port](#import-seed-host-port) | XA-01, SW-04@v2, XA-10@v3 delegated seed-host settings admission |
| `adapter-seed-host-rqbit/declaration` | Adapter (`L1-CT` `torrent-core`, `Stories: none`): static `SeedHostDeclaration` for delegated `rqbit` (`compensable`/`resumable` finality, inner `entropy-port`, `hashing-port`, and `idempotency-store-port` selections) | `adapter-seed-host-rqbit/settings`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [seed-host-port](#import-seed-host-port) | SW-04@v2, XA-03@v2 delegated seed-host declaration |
| `adapter-seed-host-rqbit/error` | Adapter (`L1-CT` `torrent-core`, `Stories: none`): `DelegatedRqbitSeedHostError` carrying inner `EntropyError`, `ClockError`, `HashingError`, and `IdempotencyStoreError` unchanged | `adapter-seed-host-rqbit/declaration`, [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [seed-host-port](#import-seed-host-port) | SW-04@v2, XA-04@v4 delegated custody-challenge error fidelity |
| `adapter-seed-host-rqbit/adapter` | Adapter (`L1-CT` `torrent-core`, `Stories: none`): external `rqbit` HTTP `ISeedHostPort` verifying delegated custody through random Option C1 (`CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`) streaming Merkle chunk challenges via `entropy-port/call` and `hashing-port/call` (zero measured durations) | `adapter-seed-host-rqbit/settings`, `adapter-seed-host-rqbit/declaration`, `adapter-seed-host-rqbit/error`, [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [entropy-port](#import-entropy-port), [clock-port](#import-clock-port), [idempotency-store-port](#import-idempotency-store-port), [hashing-port](#import-hashing-port), [seed-host-port](#import-seed-host-port), [telemetry-capture](#import-telemetry-capture) (`test-support`) | SW-04@v2, SW-07, XA-03@v2, XA-04@v4, XA-10@v3, RO-04, RO-05@v2 Option C1 delegated custody-challenge conformance |

#### adapter-transport-rqbit/adapter ownership

- Implements `ITransportPort` in `L1-CT` `torrent-core` over Phase 3a published `crates.io` `chaintorrent-librqbit` (`package = "chaintorrent-librqbit"`, or upstreamed `librqbit`, retiring the root `[patch.crates-io]` `librqbit` git fork `Retired 2027-01-01`), keeping all `chaintorrent-librqbit` / `librqbit` types strictly private inside `adapter-transport-rqbit`.
- Negotiates Surface 5 per-stream `multistream-select` protocol IDs (`/chaintorrent/<subproto>/<M.m.p>`) with optimistic proposal, `na` fallback, and concurrent multi-version stream handlers, creating independent swarm torrents per ciphertext and per-live-set sidecar object, injecting `CandidatePeerProduct` data forms received in call payloads, and verifying every piece through `adapter-transport-rqbit/piece_verifier`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_found["foundation-and-core-primitives.md (L0 ct-boundary-wrappers, ct-canonical-frame BS33, ct-core-types, ct-test-support & L1-CT chaintorrent-products)"]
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
