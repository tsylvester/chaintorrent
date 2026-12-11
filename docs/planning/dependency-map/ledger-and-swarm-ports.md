# Dependency Subgroup: Ledger State, Embedded Storage & Swarm Family Ports

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Family port packages for ledger state and archive reads (`chain-port`, including 2-of-3 quorum view aggregation), local embedded transactional storage (`storage-port`), swarm object transport (`transport-port`), peer discovery (`discovery-port`), and ciphertext seed hosting (`seed-host-port`). All five packages are external-service or process-boundary family ports exporting stateful `port_substitute` implementations and reusable port-contract test runners behind `test-support`, with zero concrete or adapter packages and zero cross-family engine capability sharing (`transport-port` and `discovery-port` exchange only locator and verified-piece data products). Mapped at flat `<package>/<folder>` **source-unit** resolution.

---

## Inbound Peer Connections

### Import: boundary-wrappers
- **Upstream source:** [foundation-and-core-primitives.md — Export: boundary-wrappers](./foundation-and-core-primitives.md#export-boundary-wrappers)
- **Consumed by:** `chain-port`, `storage-port`, `transport-port`, `discovery-port`, `seed-host-port`

### Import: protocol-products
- **Upstream source:** [foundation-and-core-primitives.md — Export: protocol-products](./foundation-and-core-primitives.md#export-protocol-products)
- **Consumed by:** `chain-port`, `storage-port`, `transport-port`, `discovery-port`, `seed-host-port`

### Import: clock-port
- **Upstream source:** [process-and-custody-ports.md — Export: clock-port](./process-and-custody-ports.md#export-clock-port)
- **Consumed by:** `chain-port/quorum_view` (`τ_soft` freshness check)

### Import: idempotency-store-port
- **Upstream source:** [process-and-custody-ports.md — Export: idempotency-store-port](./process-and-custody-ports.md#export-idempotency-store-port)
- **Consumed by:** `seed-host-port/reconcile`

### Import: chain-forms-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: chain-forms-port](./cryptographic-delivery-families.md#export-chain-forms-port)
- **Consumed by:** `chain-port/declaration`, `chain-port/acceptance`

### Import: envelope-port
- **Upstream source:** [cryptographic-delivery-families.md — Export: envelope-port](./cryptographic-delivery-families.md#export-envelope-port)
- **Consumed by:** `chain-port/declaration` (recovered calldata/event envelope product forms)

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `chain-port/declaration` | See [chain-port/declaration ownership](#chain-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products), [chain-forms-port](#import-chain-forms-port), [envelope-port](#import-envelope-port) | LC-03, LC-04, LC-06, BS23, BS30 pre-fold service-declaration and authorization view forms |
| `chain-port/error` | Family: `ChainDisposition`, `ChainRefusalDetail`, `ServiceDeclarationRefusal`, and `ChainError` carrying opaque member source | `chain-port/declaration` | Distinct pre-fold service-declaration vs post-admission value refusals |
| `chain-port/port` | Family: `dyn`-compatible `IChainPort` (authorization views, state/event proof verification, archive envelope recovery, fee estimation) returning heap-allocated `Send` future | `chain-port/declaration`, `chain-port/error` | LC-04, CD-04, LC-06 dynamically dispatchable chain state port |
| `chain-port/acceptance` | Family: chain slot form acceptance checking `chain-forms` alignment and service-read chain capabilities | `chain-port/declaration`, [chain-forms-port](#import-chain-forms-port) | IC-05 fold and receipt chain form check |
| `chain-port/call` | Family: single `chain-port` family call entrypoint | `chain-port/port`, `chain-port/acceptance` | Sole chain state and archive read entrypoint |
| `chain-port/quorum_view` | Family: 2-of-3 quorum view aggregation across configured RPC endpoints at a common settlement reference within `τ_soft` via `clock-port/call` (`ct_getProof` & `receipts_root_64B` verified) | `chain-port/call`, [clock-port](#import-clock-port) | XA-06 quorum authorization and event view failing closed on divergence or staleness |
| `chain-port/port_substitute` | Family (`test-support`): stateful in-memory `IChainPort` substitute simulating settlement tiers (`INCLUDED`, `SOFT`, `HARD`, `SETTLED`), reorgs, and stale/divergent nodes plus port-contract runner | `chain-port/port` | XA-06, EC-08 deterministic tier, reorg, and quorum-refusal verification |
| `storage-port/declaration` | Family: `StorageIdentifier` (`name()`), table/transaction/checkpoint form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | XA-03, SW-05 declared transactional storage forms |
| `storage-port/error` | Family: `StorageDisposition`, `StorageRefusalDetail`, and `StorageError` | `storage-port/declaration` | XA-03 storage failure dispositions |
| `storage-port/port` | Family: `dyn`-compatible `IStoragePort` for crash-consistent tables, transactions, and checkpoints with zero vendor leakage | `storage-port/declaration`, `storage-port/error` | XA-03, SW-05 dynamically dispatchable embedded storage port |
| `storage-port/acceptance` | Family: storage table-schema and transaction form acceptance function | `storage-port/declaration` | Pre-run and receipt storage form check |
| `storage-port/call` | Family: single `storage-port` family call entrypoint | `storage-port/port`, `storage-port/acceptance` | XA-03 sole embedded storage entrypoint |
| `storage-port/port_substitute` | Family (`test-support`): stateful transactional in-memory `IStoragePort` substitute simulating crash rollback and conflict refusals plus port-contract runner | `storage-port/port` | XA-03 deterministic transaction and rollback verification |
| `transport-port/declaration` | See [transport-port/declaration ownership](#transport-portdeclaration-ownership) below | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-01, SW-06, EC-02 locator and verified-piece product forms (zero engine handle leaked) |
| `transport-port/error` | Family: `TransportDisposition`, `TransportRefusalDetail`, and `TransportError` | `transport-port/declaration` | SW-01, SW-06 transport and piece-verification failure dispositions |
| `transport-port/port` | Family: `dyn`-compatible `ITransportPort` exchanging infohash locator products, peer-address products, and streaming-Merkle-verified piece payloads | `transport-port/declaration`, `transport-port/error` | SW-01, SW-06 dynamically dispatchable swarm transport port |
| `transport-port/acceptance` | Family: transport locator-form and commitment-scheme acceptance function | `transport-port/declaration` | IC-05, SW-01 pre-run and receipt transport form check |
| `transport-port/call` | Family: single `transport-port` family call entrypoint | `transport-port/port`, `transport-port/acceptance` | SW-01 sole swarm object transport entrypoint |
| `transport-port/port_substitute` | Family (`test-support`): stateful in-memory swarm `ITransportPort` substitute simulating peer transfers, corrupted pieces, and disconnects plus port-contract runner | `transport-port/port` | SW-01, EC-02 deterministic piece-corruption refusal verification |
| `discovery-port/declaration` | Family: `DiscoveryIdentifier` (`name()`: `local`, `dht`, `pex`, `tracker`, `seeder_map`), locator-query and peer-set product form descriptors, and member declaration | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-02 declared peer-discovery locator and peer-address product forms |
| `discovery-port/error` | Family: `DiscoveryDisposition`, `DiscoveryRefusalDetail`, and `DiscoveryError` | `discovery-port/declaration` | SW-02 non-authoritative discovery failure dispositions |
| `discovery-port/port` | Family: `dyn`-compatible `IDiscoveryPort` consuming locator data products and returning source-tagged candidate peer products | `discovery-port/declaration`, `discovery-port/error` | SW-02 dynamically dispatchable peer-discovery port |
| `discovery-port/acceptance` | Family: discovery locator-form acceptance function | `discovery-port/declaration` | Pre-run and receipt discovery form check |
| `discovery-port/admit_peers` | Family: peer-address validation and first-arrival deduplication helper refusing malformed or bogon endpoints | `discovery-port/declaration` | SW-02 malicious and malformed peer-address filtering |
| `discovery-port/aggregate` | Family: concurrent union across configured discovery identifiers where no single source is authoritative | `discovery-port/port`, `discovery-port/admit_peers`, `discovery-port/acceptance` | SW-02 resilient multi-source peer aggregation |
| `discovery-port/call` | Family: single `discovery-port` family call entrypoint | `discovery-port/port`, `discovery-port/aggregate`, `discovery-port/acceptance` | SW-02 sole peer-discovery entrypoint |
| `discovery-port/port_substitute` | Family (`test-support`): stateful in-memory `IDiscoveryPort` substitute injecting overlapping, unavailable, and malicious peer sets plus port-contract runner | `discovery-port/port` | SW-02 deterministic discovery resilience verification |
| `seed-host-port/declaration` | Family: `SeedHostIdentifier` (`name()`: `owned`, `rqbit`), `bytes64`-keyed ciphertext custody/holding-reason (`obligated`, `voluntary`) forms, and `compensable`/`resumable` finality declarations | [boundary-wrappers](#import-boundary-wrappers), [protocol-products](#import-protocol-products) | SW-03, SW-04, SW-05, SW-07, PR-05 declared ciphertext seed-host forms and finality |
| `seed-host-port/error` | Family: `SeedHostDisposition`, `SeedHostRefusalDetail`, and `SeedHostError` with single-use input recovery | `seed-host-port/declaration` | SW-03, SW-04 seed-host failure and custody-challenge refusal dispositions |
| `seed-host-port/port` | Family: `dyn`-compatible `ISeedHostPort` for ciphertext pin/evict/seed lifecycle and verified-streaming Merkle custody challenges | `seed-host-port/declaration`, `seed-host-port/error` | SW-03, SW-04, SW-07 dynamically dispatchable seed-host port |
| `seed-host-port/acceptance` | Family: seed-host commitment-scheme, quota, and finality acceptance function | `seed-host-port/declaration` | Pre-run and receipt seed-host form check |
| `seed-host-port/call` | Family: single `seed-host-port` family call entrypoint supporting `Fresh` and `ResumeByKey` envelopes | `seed-host-port/port`, `seed-host-port/acceptance` | SW-03 sole ciphertext seed-host entrypoint |
| `seed-host-port/reconcile` | Family: lapsed-lease seed-host custody reconciliation entrypoint over `idempotency-store-port/call` and `ISeedHostPort` | `seed-host-port/port`, [idempotency-store-port](#import-idempotency-store-port) | XA-03, SW-03 crash-safe seeding custody reconciliation |
| `seed-host-port/port_substitute` | Family (`test-support`): stateful in-memory `ISeedHostPort` substitute simulating quota eviction and failed custody challenges plus port-contract runner | `seed-host-port/port`, `seed-host-port/reconcile` | SW-04, SW-05 deterministic custody-challenge and quota verification |

#### chain-port/declaration ownership

- Declares `ChainIdentifier` (`name()`: `base`, `pq`), pre-fold service-read form descriptors (chain id, registry/entitlement contract bindings, `$0.00` public-plaintext policy on `Base` `LC-03`, `bytes64` `pq_key_commitment` support, `Chain_PQ` ~2 s BFT tiers and `B_freeze` snapshot state), `SettlementReference`, `AttemptContext` over `protocol-products/key_commitment`, and three-state authorization view products.

#### transport-port/declaration ownership

- Declares `TransportIdentifier` (`name()`: `rqbit`), `bytes64`-root-to-locator translation products, per-object swarm transfer envelopes (ciphertext and each live parameter set's header sidecar transferred as independent swarm objects), and verified-piece output products — passing strictly typed data objects across family boundaries with zero engine handle shared with `discovery-port` ([composition.md](../../agents/composition.md), [families.md](../../agents/families.md)).

---

## Dependencies

```mermaid
flowchart TB
    subgraph upstream["Upstream Peer Imports"]
        u_bw["boundary-wrappers"]
        u_pp["protocol-products"]
        u_clk["clock-port"]
        u_ids["idempotency-store-port"]
        u_cf["chain-forms-port"]
        u_env["envelope-port"]
    end

    subgraph chain_storage["chain-port & storage-port"]
        direction TB
        ch_d["chain-port/declaration"] --> ch_e["chain-port/error"] --> ch_p["chain-port/port"] --> ch_c["chain-port/call"] --> ch_q["chain-port/quorum_view"]
        ch_d --> ch_a["chain-port/acceptance"] --> ch_c
        ch_p --> ch_s["chain-port/port_substitute"]

        st_d["storage-port/declaration"] --> st_e["storage-port/error"] --> st_p["storage-port/port"] --> st_c["storage-port/call"]
        st_d --> st_a["storage-port/acceptance"] --> st_c
        st_p --> st_s["storage-port/port_substitute"]
    end

    subgraph swarm_ports["transport-port, discovery-port & seed-host-port"]
        direction TB
        tr_d["transport-port/declaration"] --> tr_e["transport-port/error"] --> tr_p["transport-port/port"] --> tr_c["transport-port/call"]
        tr_d --> tr_a["transport-port/acceptance"] --> tr_c
        tr_p --> tr_s["transport-port/port_substitute"]

        di_d["discovery-port/declaration"] --> di_e["discovery-port/error"] --> di_p["discovery-port/port"] --> di_g["discovery-port/aggregate"] --> di_c["discovery-port/call"]
        di_d --> di_a["discovery-port/acceptance"] --> di_g
        di_d --> di_adm["discovery-port/admit_peers"] --> di_g
        di_p --> di_s["discovery-port/port_substitute"]

        sh_d["seed-host-port/declaration"] --> sh_e["seed-host-port/error"] --> sh_p["seed-host-port/port"] --> sh_c["seed-host-port/call"]
        sh_d --> sh_a["seed-host-port/acceptance"] --> sh_c
        sh_p --> sh_r["seed-host-port/reconcile"] --> sh_s["seed-host-port/port_substitute"]
    end

    u_bw --> ch_d
    u_pp --> ch_d
    u_cf --> ch_d
    u_env --> ch_d
    u_clk --> ch_q
    u_bw --> st_d
    u_pp --> st_d
    u_bw --> swarm_ports
    u_pp --> swarm_ports
    u_ids --> sh_r

    subgraph downstream["Downstream Peer Consumers"]
        d_swad["swarm-and-storage-adapters.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    ch_c --> d_swad
    st_c --> d_swad
    tr_c --> d_swad
    di_c --> d_swad
    sh_c --> d_swad
    ch_q --> d_hcad
    st_c --> d_hcad
    tr_c --> d_hcad
    di_c --> d_hcad
    sh_c --> d_hcad
    ch_q --> d_wf
    st_c --> d_wf
    tr_c --> d_wf
    di_c --> d_wf
    sh_c --> d_wf
    ch_c --> d_shells
    sh_c --> d_shells
```

---

## Outbound Peer Connections

### Export: chain-port
- **Producers:** `chain-port/declaration`, `chain-port/error`, `chain-port/port`, `chain-port/acceptance`, `chain-port/call`, `chain-port/quorum_view`, `chain-port/port_substitute`
- **Downstream consumers:**
  - [swarm-and-storage-adapters.md — Import: chain-port](./swarm-and-storage-adapters.md#import-chain-port)
  - [host-custody-and-submission-adapters.md — Import: chain-port](./host-custody-and-submission-adapters.md#import-chain-port)
  - [workflows-and-composition.md — Import: chain-port](./workflows-and-composition.md#import-chain-port)
  - [shells-services-and-release.md — Import: chain-port](./shells-services-and-release.md#import-chain-port)

### Export: storage-port
- **Producers:** `storage-port/declaration`, `storage-port/error`, `storage-port/port`, `storage-port/acceptance`, `storage-port/call`, `storage-port/port_substitute`
- **Downstream consumers:**
  - [swarm-and-storage-adapters.md — Import: storage-port](./swarm-and-storage-adapters.md#import-storage-port)
  - [host-custody-and-submission-adapters.md — Import: storage-port](./host-custody-and-submission-adapters.md#import-storage-port)
  - [workflows-and-composition.md — Import: storage-port](./workflows-and-composition.md#import-storage-port)
  - [shells-services-and-release.md — Import: storage-port](./shells-services-and-release.md#import-storage-port)

### Export: transport-port
- **Producers:** `transport-port/declaration`, `transport-port/error`, `transport-port/port`, `transport-port/acceptance`, `transport-port/call`, `transport-port/port_substitute`
- **Downstream consumers:**
  - [swarm-and-storage-adapters.md — Import: transport-port](./swarm-and-storage-adapters.md#import-transport-port)
  - [host-custody-and-submission-adapters.md — Import: transport-port](./host-custody-and-submission-adapters.md#import-transport-port)
  - [workflows-and-composition.md — Import: transport-port](./workflows-and-composition.md#import-transport-port)
  - [shells-services-and-release.md — Import: transport-port](./shells-services-and-release.md#import-transport-port)

### Export: discovery-port
- **Producers:** `discovery-port/declaration`, `discovery-port/error`, `discovery-port/port`, `discovery-port/acceptance`, `discovery-port/admit_peers`, `discovery-port/aggregate`, `discovery-port/call`, `discovery-port/port_substitute`
- **Downstream consumers:**
  - [swarm-and-storage-adapters.md — Import: discovery-port](./swarm-and-storage-adapters.md#import-discovery-port)
  - [host-custody-and-submission-adapters.md — Import: discovery-port](./host-custody-and-submission-adapters.md#import-discovery-port)
  - [workflows-and-composition.md — Import: discovery-port](./workflows-and-composition.md#import-discovery-port)
  - [shells-services-and-release.md — Import: discovery-port](./shells-services-and-release.md#import-discovery-port)

### Export: seed-host-port
- **Producers:** `seed-host-port/declaration`, `seed-host-port/error`, `seed-host-port/port`, `seed-host-port/acceptance`, `seed-host-port/call`, `seed-host-port/reconcile`, `seed-host-port/port_substitute`
- **Downstream consumers:**
  - [swarm-and-storage-adapters.md — Import: seed-host-port](./swarm-and-storage-adapters.md#import-seed-host-port)
  - [host-custody-and-submission-adapters.md — Import: seed-host-port](./host-custody-and-submission-adapters.md#import-seed-host-port)
  - [workflows-and-composition.md — Import: seed-host-port](./workflows-and-composition.md#import-seed-host-port)
  - [shells-services-and-release.md — Import: seed-host-port](./shells-services-and-release.md#import-seed-host-port)
