# ChainTorrent Deferred Layer-2 Network & Daemon Requirements (`[Network-TRD]` Preservation Backlog)

Last updated: 2026-12-08 (`Stage 3d` persistent preservation shift complete from [background-concept-audit-scratchpad.md](./background-concept-audit-scratchpad.md), synchronized with `Log 20` of [blockchain-research-notebook.md](./blockchain-research-notebook.md) and [blockchain.md](./blockchain.md)).

## Purpose, Architectural Boundary, and Deferral Posture

This persistent document preserves the complete consolidated **Layer-2 Network, Swarm, Gossip, Mesh, Privacy, and Local Daemon** requirements (`UN-01`–`UN-05.5`: `31` atomic unique properties across `5` dependency trees, accounting for `61 / 61` raw Stage 1 Network and cross-layer `SEG` inputs across all `23` documents in `docs/background-concept/`) for future `[Network-TRD]` specification and implementation once the Layer-1 Chain protocol (`[Chain-TRD]`, [blockchain.md](./blockchain.md)) is complete.

Per ChainTorrent's **Three-Layer Architectural Firewall** (`BS09`, `BS11`, `BS15`–`BS21`, `BS33`–`BS39`, `BX03`, `BX06`–`BX15`) and Stage 3 **Differential-Grain Proximity Methodology**:
- **Implementation Deferral:** Internal Layer-2 wire formats, swarm scheduling algorithms, physical-mesh link drivers, local/federated `AppView` indexer engines, and spatial/consumption privacy internals are **deferred** until Layer-1 Chain protocol development concludes.
- **Zero-Loss Requirement Preservation:** `100%` of the Stage 2 consolidated `UN` specifications, dependency edges, sorting rationales, mathematical formulas (`LinkCost`, `Planar Laplace`, `MLS-Exporter` geo-tags), numeric NFR targets, `User Decision` markers, and Stage 1 / `SEG` provenance citations are preserved verbatim below so nothing extracted from `docs/background-concept/` is lost.
- **Verified Non-Blocking Layer-1 Chain Seams:** During Stage 3 (`BQ14`, `Log 20`), all `5` Network trees were audited at coarse architectural-interface grain against [blockchain.md](./blockchain.md) and [blockchain-research-notebook.md](./blockchain-research-notebook.md); every Layer-1 hook, header root, light-client checkpoint, precompile, and escrow state machine required by Layer 2 is now locked on Layer 1 with **zero blocking constraints**.

## Stage 3 Coarse Chain-to-Network Non-Blocking Seam Matrix (`Trees 1–5`)

| Network Dependency Tree (`31` Nodes) | Verified Layer-1 Chain Enablement Anchors in [blockchain.md](./blockchain.md) (`Log 20`) | Non-Blocking Status |
| --- | --- | --- |
| **Tree 1 (`7` nodes: `UN-01`–`UN-01.5`)** — Encrypted CAS Swarm Storage, Off-Chain Manifest/Preview Sidecars, Multi-Peer/Direct PQ Transport, Ordered & Live Fanout Streaming, Symmetric Voucher Streaming, Headless Self-Seeding Node | Seeder Agnosticism & zero read-path gatekeepers (`BS01`); canonical `Hash-Card` `asset_root_64B` + optional off-chain `manifest_root_64B` & `preview_root_64B` (`BS35`); V2+ rolling `StreamChannel` epoch-root anchors (`BS35`); genesis/upgrade reproducible node `Hash-Card` anchors (`LC09`, `BS35`); cross-era `ConsumerPays` & `PublisherPays` (`seeder_rewards`) `VoucherChannelEscrow` (`BS32`, `BS38`, `BE89`). | **Verified Non-Blocking** (`7 / 7` nodes preserved). |
| **Tree 2 (`7` nodes: `UN-02`–`UN-02.4`)** — Off-Chain `Kademlia` DHT & `Pkarr`/`Iroh` Discovery, `LinkCost` Routing, `BEP-40` Subnet/Eclipse Defense, Multi-Medium Physical Meshes, Edge/IoT Profile, ISP-Outage Emergency Header Relay, E2EE Multi-Modal Mesh Streams | Magnet-sufficient `Hash-Card`s omitting raw `ip:port` (`BX09`) & static seeder snapshots (`BX12`), zero consensus geo-mining (`BX10`), `BS16`/`BS17`/`BS20`; header `validators_hash_64B` / `next_validators_hash_64B` + signed `EpochValidatorSetCheckpoint` bundles enabling offline physical-mesh compact-header self-verification (`BS34`). | **Verified Non-Blocking** (`7 / 7` nodes preserved). |
| **Tree 3 (`6` nodes: `UN-03`–`UN-03.3b`)** — `/chaintorrent/meshsub/1.1.0` `Merkle-CRDT` Gossip Overlay, Portable Profile/Trust Repositories, Anonymized-Cohort Offer Topics, `AppView` Search/`Labeler` Indexers, Reputation + Escrow-Receipt Correlation, Community `PoL` Vouching Graph | Shared domain-agnostic `CT-METAREF-V1` unsigned-ID (`X33`) schema (`BS11`, `BS15`, `BS24`, `BS35`, `BX08`); `receipts_root_64B`-proven `ct_getEvents` / `ct_subscribeEvents` (`BS30`) for verified escrow-receipt reputation indexing; pluggable multi-issuer `IPersonhoodCredentialAdapter` `"Envelope"` (`BS13`, `BS37`, `BE88`). | **Verified Non-Blocking** (`6 / 6` nodes preserved). |
| **Tree 4 (`4` nodes: `UN-04`–`UN-04.3`)** — Consumption & Read-Path Privacy Overlay, Client Spatial Privacy Filter (`Planar Laplace` + `Uber H3`), Headerless PQ-`MLS` + Spatial PQ-ZKP Geo-Tags, Serverless PQ Blinded `PSI` Rendezvous | Unlinkably sponsored ephemeral per-asset 64-byte principal onboarding + fixed `cSHAKE256-512` `CT-JMT-512` `Entitlement` leaf layout `(asset_root_64B, token_id, owner_64B, interval_index, valid_until)` directly provable in PQ-ZK (`0x0C` `pqStarkVerify` / `LNP22`, `BS09`, `BS21`, `BS36`); `PSI` is 100% off-chain P2P. | **Verified Non-Blocking** (`4 / 4` nodes preserved). |
| **Tree 5 (`7` nodes: `UN-05`–`UN-05.5`)** — Multi-Profile Daemon & `2-of-3` Quorum Failover/Resync, Voluntary Operator Pinning/Denylists/Gateway Delisting, Opt-In Resource/Battery/ISP Governance & Supply-Gap/TCO Estimator, Sandboxed `blockchain://` & `X-Distributed-Available` Gateway, Telemetry, Layer-2 Security Gate | `< 4 KiB` `ct_getProof`, `ct_getEvents`, adapter-paginated zero-lock `evaluateAuthorizationBatch`, and monotonic `ISettlementAdapter` tiers (`LC05`, `LC06`, `BS23`, `BS30`, `BS36`); constitutional prohibition against consensus-mandated global content blocklists or `Hash-Card` deletion (`BS26`, `BS35`, `BX14`). | **Verified Non-Blocking** (`7 / 7` nodes preserved). |

---

## Consolidated Layer-2 Network Dependency Forest (`UN-01`–`UN-05`, `31` Atomic Unique Properties)

Every child node below explicitly declares its intra-layer (`UN`) and cross-layer (`UC`) prerequisites (`Depends on`), states how overlapping raw Stage 1 Network (`Dxx-Nyy`) and `SEG-C2N` items were sorted and deduplicated into that atomic `[Network-TRD]` property (or split across layers into `UC` / `SEG-N2A`), and preserves `100%` of the specification detail, source module/type names, protocol formulas, NFR bounds, section citations, and `User Decision` notes from all `53` Stage 1 `Dxx-Nyy` entries, `5` `SEG-C2N-01`..`05` inflows, and `3` `SEG-A2N-01`..`03` inflows.

---

### Tree 1 — Seeder-Agnostic Content-Addressed P2P Swarm Storage, Wire/Manifest Schemas, Ordered Streaming, & Voucher Channels (`7` Nodes)

- **Dependency Topology (`Tree 1`):**
  - `UN-01` [Root: Seeder-Agnostic, Cloud-Independent Encrypted CAS Swarm Storage & Mandatory Pre-Use Merkle Verification] *(depends on `UC-01`, `UC-03`)*
    - `UN-01.1` [Deterministic Byte-Level P2P Wire & Off-Chain Slice/Component Manifest Sidecar Schemas + Preview Blob CAS] *(also depends on `UC-01.1`)*
    - `UN-01.2` [Multi-Peer Swarm & Direct Encrypted P2P Transfer Modes With Automatic Chunk-Error Failover] *(depends on `UN-01.1`)*
      - `UN-01.3` [Prioritized In-Order Progressive Streaming Pipeline With Pipelining, Buffer Management, & Startup/Jitter/Throughput NFRs]
        - `UN-01.3a` [Million-Viewer High-Fanout Live P2P Broadcast Stream Dissemination] *(also depends on `UC-03.4`)*
      - `UN-01.4` [Symmetric Off-Chain Cumulative Pairwise Bandwidth & Hosted-Service Voucher Streaming (`ConsumerPays` & `PublisherPays`)] *(also depends on `UN-01.3`, `UC-06.2`, `UC-06.2a`, `UC-06.3a`)*
    - `UN-01.5` [Headless Rust Node Runtime, Self-Seeding Protocol/Developer Bootstrap, & Multi-Region Redundancy (`≥ 5` Seeders / `> 99.9%` Availability)] *(also depends on `UC-03.5`)*

- **`UN-01` [Root] — Seeder-Agnostic, Cloud-Independent Content-Addressed Encrypted Swarm Storage & Mandatory Pre-Use Merkle Verification (`CT-MERKLE-512-4K-V1`):**
  - *Depends on:* `UC-01`, `UC-03` (foundational Layer-2 ciphertext swarm root anchored to Layer-1 `asset_root_64B` / `Hash-Card` commitments).
  - *Sorting & deduplication rationale:* Consolidates all nine baseline statements establishing keyless ciphertext hosting (**Seeder Agnosticism**), daemon seeder piece-serving, cloud-free P2P mesh replication (`"Chain-Torrent Distribution"`), and mandatory pre-use Merkle chunk verification (`D02-N02`, `D04-N01`, `D05-N01`, `D07-N01`, `D08-N01`, `D12-N01`, `D15-N01`, `D18-N01`, `D20-N01`), while separating wire/manifest schemas (`UN-01.1`), streaming order (`UN-01.3`), bandwidth vouchers (`UN-01.4`), proximity routing (`UN-02.1`), and voluntary pruning/caching (`UN-05.1`, `UN-05.2a`) into dependent child nodes.
  - *Full un-summarized specification:*
    - Enforce strict **Seeder Agnosticism** (`BS01`, `"seed but no key"`): P2P storage and seeder peers remain strictly untrusted ciphertext-transport nodes that never generate, custody, or receive plaintext symmetric content keys or threshold `SCK` key shares, keeping daemon/node seeder storage, peer discovery, connection management, slice transfer, and swarm piece-serving completely decoupled from content-access token or license-purchase gating.
    - Distribute and replicate chunked encrypted content blobs and software component artifacts (including packages `≥ 100 MB` with high availability and fast retrieval, component source/binaries, test suites, and documentation) across a self-healing, censorship-resistant content-addressed P2P block/content mesh (`"Chain-Torrent Distribution"`, keyed by immutable `asset_root_64B` and incentivized by seeder rewards/reputation) surviving offline nodes with zero reliance on centralized cloud hosts (such as `AWS`) or centralized package-registry single points of failure.
    - Verify every retrieved chunk's hash and `CT-MERKLE-512-4K-V1` Merkle proof against the immutable on-chain `Hash-Card` root prior to local decryption, execution, or build use.
  - *Stage 1 & `SEG` provenance:* `D02-N02` (`Phase 2`), `D04-N01` (`Distributed Oracle Considerations`), `D05-N01` (`p2p-network`), `D07-N01` (`Exec Summary`, `§3.3`, `§7 Phase 4`), `D08-N01` (`Distributed Storage Architecture`, `Milestone 1.3`; `User Decision`), `D12-N01` (`Blockchain-Based Contract Registry`, `UCP Integration`, `Technical Implementation`), `D15-N01` (`§1`, `§4`), `D18-N01` (`§3.3`, `§3.5`, `§3.6`, `§8`), `D20-N01` (`Turns 1, 2`).

- **`UN-01.1` — Deterministic Byte-Level P2P Wire & Off-Chain Slice/Component Manifest Sidecar Schemas + Preview Blob CAS:**
  - *Depends on:* `UN-01`, `UC-01.1`, `UC-03`.
  - *Sorting & deduplication rationale:* Unifies `D03-N01`'s byte-level P2P message and torrent-equivalent slice-manifest schema requirements with `SEG-C2N-03`'s off-chain component sub-manifest sidecars and pre-purchase preview blob CAS storage (keeping routine peer-review gossip from `SEG-C2N-03` in `UN-03`).
  - *Full un-summarized specification:*
    - Define deterministic, canonical byte-level formats for Layer-2 P2P protocol messages (available-slice advertisements, chunk request/transfer negotiation, and structured transport error handling) and off-chain torrent-equivalent slice/component manifest sidecars (carrying detailed chunk tables and `interface`/`implementation`/`test`/`doc`/`coverage` artifact sub-manifests separated from compact `UC-03` on-chain `Hash-Card` roots).
    - Store and serve both off-chain manifest sidecars and large pre-purchase preview/sample blobs directly in Layer-2 content-addressed P2P swarm CAS.
  - *Stage 1 & `SEG` provenance:* `D03-N01` (`[0.2]`, `Phase 1`, `Phase 2`), `SEG-C2N-03` (from `D03-C03`, `D08-C01`, `D20-C01`, `D22-C01`).

- **`UN-01.2` — Multi-Peer Swarm & Direct Encrypted P2P Transfer Modes With Automatic Chunk-Error Failover:**
  - *Depends on:* `UN-01`, `UN-01.1`.
  - *Sorting & deduplication rationale:* Isolates the slice-exchange transport mechanics shared across `D03-N01`, `D17-N01`, and `D22-N01` (swarm vs. direct P2P transfer modes and chunk-level failover/reliability feedback), distinct from peer discovery (`UN-02`) and `LinkCost` ranking (`UN-02.1`).
  - *Full un-summarized specification:*
    - Support both BitTorrent-style multi-peer parallel swarm slice transfers and direct encrypted peer-to-peer transfers over post-quantum authenticated/encrypted transport channels (`RFC 10024` `SecP384r1MLKEM1024` + `ML-DSA-87`).
    - Automatically fail over across candidate seeders upon per-chunk hash-verification failures, timeouts, or transfer errors while updating local peer-delivery reliability scores.
  - *Stage 1 & `SEG` provenance:* `D03-N01` (`[0.2]`, `Phase 1`, `Phase 2`), `D17-N01` (`Multi-Access Content Distribution`, `Self-Bootstrapping Developer Network`), `D22-N01` (`§5.5`, `§11.1`, `§11.3`).

- **`UN-01.3` — Prioritized In-Order Progressive Streaming Pipeline With Request Pipelining, Buffer Management, & Startup/Jitter/Throughput NFRs:**
  - *Depends on:* `UN-01`, `UN-01.1`, `UN-01.2`.
  - *Sorting & deduplication rationale:* Combines all sequential/ordered progressive piece-streaming, request-pipelining, buffer-management, and playback latency/jitter NFR requirements (`D02-N01`, `D03-N02`, `D20-N01`, `D23-N01`), separating incremental bandwidth-voucher exchange into `UN-01.4` and live million-viewer fanout into `UN-01.3a`.
  - *Full un-summarized specification:*
    - Support sequential/preferentially ordered P2P chunk delivery as close to real time as possible so consumers progressively verify, locally decrypt, and play or reassemble streamed media and packages without waiting for full-asset download.
    - Combine request pipelining, adaptive buffer management, local caching, and low-latency peer selection to satisfy quantified Layer-2 NFR acceptance bounds on streaming start time (`< X ms`), playback jitter (`< Y ms`), maximum download throughput, fast consumer-expected content loading, and concurrent stream scalability under node churn.
  - *Stage 1 & `SEG` provenance:* `D02-N01` (`Phases 0, 1`; `User Decision`), `D03-N02` (`[0.2]`, `[0.3]`, `Phase 4`), `D20-N01` (`Turns 1, 2`), `D23-N01` (`§3`, `§4 Technical Complexity`, `§4 UX — Performance`).

- **`UN-01.3a` — Million-Viewer High-Fanout Live P2P Broadcast Stream Dissemination:**
  - *Depends on:* `UN-01.3`, `UC-03.4`.
  - *Sorting & deduplication rationale:* Captures `D04-N02` as a specialized live-broadcast fanout child of `UN-01.3` paired with `UC-03.4` rolling live-stream channel root anchors.
  - *Full un-summarized specification:*
    - Support low-latency, high-fanout P2P live-chunk relay and swarm tree/mesh distribution scaling to millions of concurrent live-video and live-event viewers without central origin servers or per-chunk Layer-1 ledger bottlenecks.
  - *Stage 1 & `SEG` provenance:* `D04-N02` (`Initial Design & Challenge`, `Conclusion`; `User Decision`).

- **`UN-01.4` — Symmetric Off-Chain Cumulative Pairwise Bandwidth & Hosted-Service Voucher Streaming (`ConsumerPays` & `PublisherPays`):**
  - *Depends on:* `UN-01.2`, `UN-01.3`, `UC-06.2`, `UC-06.2a`, `UC-06.3a`.
  - *Sorting & deduplication rationale:* Deduplicates all off-chain bandwidth/service micropayment voucher handshake, incremental streaming validation, QoS accounting, and `PublisherPays` `seeder_rewards` symmetry items (`D01-N01`, `D02-N01`, `D02-N02`, `D03-N01`, `D22-N02`, `SEG-C2N-02`), while folding the Layer-1 smart-contract voucher-channel escrow lifecycle into `UC-06.2a` (`SEG-N2C-01`) and segmenting client QoS/earnings UI views to `SEG-N2A-04`.
  - *Full un-summarized specification:*
    - Negotiate bandwidth serving terms and exchange incremental, cumulative monotonic `ML-DSA-87` micropayment vouchers (`BS25`, `BS32`, `BS38`) off-chain over Layer-2 `ISwarmTransportAdapter` / RPC channels during progressive chunk streaming and per-call remote hosted component/API invocations, validating incremental vouchers during streaming and accumulating off-chain prior to batched `UC-06.2` / `UC-06.2a` on-chain settlement.
    - Enforce full `Pays` vs. `Paid` directional symmetry: accept publisher/advertiser-sponsored bandwidth vouchers (`PublisherPays` `seeder_rewards` for promotional trailers, demos, and previews at zero viewer egress charge) identically alongside leecher-funded bandwidth vouchers (`ConsumerPays`) so seeders receive full `LinkCost` egress compensation without acting as content-license gatekeepers, while recording per-chunk delivery QoS and seeder bandwidth tracking/reporting and earnings accounting (with client QoS/earnings dashboards segmented to `SEG-N2A-04`).
  - *Stage 1 & `SEG` provenance:* `D01-N01` (`§3.2 seeder_rewards`; `User Decision`), `D02-N01` (`Phases 0, 1`; `User Decision`), `D02-N02` (`Phase 2`), `D03-N01` (`[0.2]`, `Phase 1`, `Phase 2`), `D22-N02` (`§8.3`, `§11.3`, `§11.4`), `SEG-C2N-02` (from `D01-C02`, `D08-C04`, `D18-C03`, `D20-C02`, `D22-C02`).

- **`UN-01.5` — Headless Rust Node Runtime, Self-Seeding Protocol/Developer Bootstrap, & Multi-Region Redundancy (`≥ 5` Seeders / `> 99.9%` Availability):**
  - *Depends on:* `UN-01`, `UC-03.5`.
  - *Sorting & deduplication rationale:* Combines the headless Rust daemon swarm-hosting, developer self-seeding redundancy targets (`≥ 5` seeders, `> 99.9%` availability), and swarm-distributed protocol binary update requirements across `D09-N01`, `D09-N02`, `D18-N01`, and `D19-N01`.
  - *Full un-summarized specification:*
    - Deliver a headless Rust node/daemon runtime enabling developer and operator nodes to create, seed, and fetch encrypted package swarms directly, maintain multi-seeder geographic redundancy (`≥ 5` distributed seeders target for popular packages across regions and `> 99.9%` package chunk availability target), and automatically self-seed and cryptographically verify genesis- and governed-upgrade-anchored (`UC-03.5`, `BS35`) ChainTorrent node software releases across the swarm.
  - *Stage 1 & `SEG` provenance:* `D09-N01` (`Steps 1.2, 2.1, 2.2`, `Risk Mitigation`), `D09-N02` (`Step 6.2`, `Success Metrics`), `D18-N01` (`§3.3`, `§3.5`, `§3.6`, `§8`), `D19-N01` (`§2.1`, `§9`; `User Decision`).

---

### Tree 2 — Off-Chain Discovery, `LinkCost` Routing, Subnet/Eclipse Defense, & Multi-Medium Physical Meshes (`7` Nodes)

- **Dependency Topology (`Tree 2`):**
  - `UN-02` [Root: Off-Chain `Kademlia` DHT, `EndpointId -> Transport` Mutable Resolution (`Pkarr`/`Iroh`), & Resilient Multi-Operator Bootstrap (`IPeerDiscoveryAdapter`)] *(depends on `UN-01`)*
    - `UN-02.1` [Composite `LinkCost` Seeder & Multi-Hop Route Selection With Dynamic Link-Quality Updates & Area-Invalidated LRU Route Caching]
    - `UN-02.2` [Subnet-Diversity Sybil & Eclipse-Attack Mitigation (`BEP-40` Canonical Peer Priority & Outbound Mesh Quotas)] *(depends on `UN-02.1`)*
    - `UN-02.3` [Pluggable Multi-Medium Self-Healing Physical & Local Mesh Transports (`ISwarmTransportAdapter`)]
      - `UN-02.3a` [Lightweight Low-Latency Edge, Embedded Router, & Resource-Constrained IoT Transport Profile]
      - `UN-02.3b` [ISP-Outage-Resilient Local Physical-Mesh Compact Block Header & `Merkle-CRDT` Emergency Relay] *(also depends on `UN-03`, `UC-02.2c`)*
    - `UN-02.4` [E2EE Multi-Modal Real-Time P2P & Multi-Hop Mesh Media/Data Streaming Transport] *(depends on `UN-02.1`, `UN-02.3`)*

- **`UN-02` [Root] — Off-Chain `Kademlia` DHT, `EndpointId -> Transport` Mutable Resolution (`Pkarr`/`Iroh`), & Resilient Multi-Operator Bootstrap (`IPeerDiscoveryAdapter`):**
  - *Depends on:* `UN-01`.
  - *Sorting & deduplication rationale:* Groups all peer-discovery, off-chain seeder-availability/capacity advertisement, multi-operator bootstrap, and post-partition reconnection items (`D02-N03`, `D03-N01`, `D09-N01`, `D17-N01`, `D22-N01`, `D23-N01`) at the discovery root, keeping routing cost scoring (`UN-02.1`), Sybil/eclipse slot defense (`UN-02.2`), and physical radio/LAN transports (`UN-02.3`) cleanly modular underneath.
  - *Full un-summarized specification:*
    - Isolate all continuous seeder-availability updates, available-slice bitfields, and peer bandwidth/storage-capacity advertisements strictly in Layer-2 `Kademlia` DHT (`BEP-5`), `GossipSub`, and signed mutable endpoint overlays (`Iroh`/`Pkarr` `asset_root_64B -> EndpointId -> live QUIC ip:port / relay / mesh_addr`, `BS16`, `BS20`) so high-churn routing metadata never touches Layer-1 blocks (`BX09`, `BX12`).
    - Deploy resilient, multi-operator bootstrap node infrastructure and initial peer-bootstrapping strategies so new, developer, or returning nodes reliably join the P2P swarm and DHT, automatically synchronize chain and swarm availability state, and reconnect/resynchronize automatically after network partitions with zero single point of failure.
  - *Stage 1 & `SEG` provenance:* `D02-N03` (`Phase 4`), `D03-N01` (`[0.2]`, `Phase 1`, `Phase 2`), `D09-N01` (`Steps 1.2, 2.1, 2.2`, `Risk Mitigation`), `D17-N01` (`Multi-Access Content Distribution`, `Self-Bootstrapping Developer Network`), `D22-N01` (`§5.5`, `§11.1`, `§11.3`), `D23-N01` (`§3`, `§4 Technical Complexity`, `§4 UX — Performance`).

- **`UN-02.1` — Composite `LinkCost` Seeder & Multi-Hop Route Selection With Dynamic Link-Quality Updates & Area-Invalidated LRU Route Caching:**
  - *Depends on:* `UN-02`.
  - *Sorting & deduplication rationale:* Deduplicates the six overlapping proximity-caching, reliability-weighted, budget-aware, and topology/latency/capacity routing rules (`D03-N02`, `D08-N01`, `D13-N03` `GeospatialIndexingSystem`, `D18-N02`, `D22-N01`, `D23-N01`) into ChainTorrent's unified `BS20` `LinkCost` selector + dynamic LRU route cache.
  - *Full un-summarized specification:*
    - Select candidate swarm seeders and multi-hop mesh content routes (`GeospatialIndexingSystem`) within the leecher's budget by minimizing ChainTorrent's composite Layer-2 `LinkCost` function (`LinkCost(peer) = α·PricePerMiB + β·SmoothedRTT_ms + γ·MeshHopCount + δ·CoarseGeoPenalty(H3_dist)`, `BS20`), factoring in bandwidth price, measured smoothed RTT/latency and link bandwidth, network/mesh topology hop count, peer upload/storage capacity, sustained historical delivery reliability/reputation, and optional coarse `Uber H3` spatial proximity (naturally favoring nearby proximity-cached seeders for popular components and media).
    - Maintain dynamic link-quality updates and area-invalidated LRU route caches for low-latency peer and multi-hop route switching under churn.
  - *Stage 1 & `SEG` provenance:* `D03-N02` (`[0.2]`, `[0.3]`, `Phase 4`), `D08-N01` (`Distributed Storage Architecture`, `Milestone 1.3`; `User Decision`), `D13-N03` (`GeospatialIndexingSystem`), `D18-N02` (`§2.1.1`, `§3.4`; `User Decision`), `D22-N01` (`§5.5`, `§11.1`, `§11.3`), `D23-N01` (`§3`, `§4 Technical Complexity`, `§4 UX — Performance`).

- **`UN-02.2` — Subnet-Diversity Sybil & Eclipse-Attack Mitigation (`BEP-40` Canonical Peer Priority & Outbound Mesh Quotas):**
  - *Depends on:* `UN-02`, `UN-02.1`.
  - *Sorting & deduplication rationale:* Separates `D17-N02`'s peer-diversity eclipse defense here under `UN-02.1` routing while pairing its live anomaly-monitoring half with `UN-05.4` daemon telemetry.
  - *Full un-summarized specification:*
    - Defend DHT lookups, swarm peer slots, and gossip meshes against single-subnet Sybil slot exhaustion, eclipse attacks, and network isolation via diverse peer-connection selection (`BEP-40` `CRC32-C` masked IP-subnet canonical peer priority, `BS20`, and `GossipSub v1.1` outbound mesh quotas, `BS24`).
  - *Stage 1 & `SEG` provenance:* `D17-N02` (`Security and Privacy`, `Month 12`).

- **`UN-02.3` — Pluggable Multi-Medium Self-Healing Physical & Local Mesh Transports (`ISwarmTransportAdapter`):**
  - *Depends on:* `UN-01`, `UN-02`.
  - *Sorting & deduplication rationale:* Captures `D13-N01` (`PhysicalMeshLayer`, `MeshTopologyManager`, `SecureMeshCommunication`) as the physical/local transport adapter branch below `UN-01`/`UN-02`, enabling `UN-02.3a` IoT/router profiles and `UN-02.3b` ISP-outage emergency relay.
  - *Full un-summarized specification:*
    - Support pluggable Layer-2 physical and local mesh transports (`PhysicalMeshLayer`, `MeshTopologyManager`, `SecureMeshCommunication`)—including `Ethernet LAN` discovery, `Wi-Fi Direct`, `Bluetooth/BLE Mesh`, `Yggdrasil`/`Reticulum`-class overlays, rural/emergency `LoRaWAN`, and future satellite/IoT links (`BS17`)—behind `ISwarmTransportAdapter` and `IPeerDiscoveryAdapter` with automatic link-capability negotiation, redundant backup routes, self-healing failover, and post-quantum authenticated/encrypted mesh channels (`ML-KEM-1024` + `ML-DSA-87`).
  - *Stage 1 & `SEG` provenance:* `D13-N01` (`PhysicalMeshLayer`, `MeshTopologyManager`, `SecureMeshCommunication`).

- **`UN-02.3a` — Lightweight Low-Latency Edge, Embedded Router, & Resource-Constrained IoT Transport Profile:**
  - *Depends on:* `UN-02.3`, `UN-01`.
  - *Sorting & deduplication rationale:* Combines `D08-N02`'s edge/IoT component-deployment transport with `D22-N03`'s embedded router/IoT node transport profile.
  - *Full un-summarized specification:*
    - Provide a lightweight P2P/daemon chunk-retrieval and low-latency messaging transport profile suitable for deploying verified software components and operating embedded node profiles on edge hardware, home routers, and resource-constrained IoT nodes.
  - *Stage 1 & `SEG` provenance:* `D08-N02` (`Milestone 4.3`; `User Decision`), `D22-N03` (`§7.1`–`§7.4`, `§9.3`, `§12.2`, `§13.1`).

- **`UN-02.3b` — ISP-Outage-Resilient Local Physical-Mesh Compact Block Header & `Merkle-CRDT` Emergency Relay:**
  - *Depends on:* `UN-02.3`, `UN-03`, `UC-02.2c`.
  - *Sorting & deduplication rationale:* Splits `D13-N05` cleanly at the Layer-1/Layer-2 seam: Layer-2 local physical-mesh relay lives here in `UN-02.3b`, while the Layer-1 requirement that relayed compact headers be offline self-verifiable against epoch `ValidatorRegistry` checkpoints is folded into `UC-02.2c` (`SEG-N2C-03`, `BS34`).
  - *Full un-summarized specification:*
    - Relay self-verifiable compact block headers (`UC-02.2c`, `BS34`) and offline-mergeable `Merkle-CRDT` community and emergency messages over local physical mesh links (`Wi-Fi Direct`, `BLE`, `LoRaWAN`, `Ethernet LAN`, `Reticulum`/`Yggdrasil`) so neighborhood communication and local CAS verification continue operating when upstream ISP or internet infrastructure fails (`BS11`, `BS24`).
  - *Stage 1 & `SEG` provenance:* `D13-N05` (`Month 4`, `Use Cases — Emergency Response`).

- **`UN-02.4` — E2EE Multi-Modal Real-Time P2P & Multi-Hop Mesh Media/Data Streaming Transport:**
  - *Depends on:* `UN-02`, `UN-02.1`, `UN-02.3`.
  - *Sorting & deduplication rationale:* Splits `D10-N03` (`MultiModalCommunicationSystem`, `VoiceVideoSystem`) across the Layer-2/Layer-3 boundary: Layer-2 owns the E2EE P2P/multi-hop real-time stream transport and congestion telemetry here in `UN-02.4`, while end-user call interfaces, adaptive codec bitrate control, and `Video -> Voice -> Text` UX fallback are segmented to `SEG-N2A-02` (`UA-04.4`).
  - *Full un-summarized specification:*
    - Provide peer-to-peer and multi-hop mesh E2EE real-time media and data transport channels (`MultiModalCommunicationSystem`, `VoiceVideoSystem` supporting 1:1 and post-quantum `MLS`-encrypted group text, voice, video, screen-sharing, and file-sharing streams) optimized for mesh conditions via multi-hop mesh path routing and live link-quality/bandwidth degradation signaling (paired with adaptive codec selection and `Video -> Voice -> Text` UX fallback in `SEG-N2A-02`).
  - *Stage 1 & `SEG` provenance:* `D10-N03` (`MultiModalCommunicationSystem`, `VoiceVideoSystem`).

---

### Tree 3 — Layer-2 `Merkle-CRDT` Gossip Overlays & Pluggable Local / Federated `AppView` Indexers (`6` Nodes)

- **Dependency Topology (`Tree 3`):**
  - `UN-03` [Root: Asynchronous Layer-2 `Merkle-CRDT` Gossip Overlay (`/chaintorrent/meshsub/1.1.0`) for `CT-METAREF-V1` Posts & Backward-Mapped Interactions] *(depends on `UN-01`, `UN-02`, `UC-03.2`)*
    - `UN-03.1` [Cross-Application Portable Identity Profile Cards, Follow/Block Lists, Endorsements, & Trust-Graph Repositories] *(also depends on `UC-01.3`)*
    - `UN-03.2` [Anonymized-Cohort & Declared-Interest Promotional Offer Dissemination Topics]
    - `UN-03.3` [Pluggable Local & Federated `AppView` Schema-Namespaced Search, Feed, & Underserved-Swarm Indexers]
      - `UN-03.3a` [Layer-2 Reputation Input Indexing Combining Signed Review Metareferences With Verified On-Chain Escrow Receipts] *(also depends on `UN-05`, `UC-02.2b`, `UC-06.3`)*
      - `UN-03.3b` [Off-Chain Anti-Collusion Social-Vouching Graph Sync & Sybil-Resistance Indexing for Community `PoL` Issuers] *(also depends on `UN-03.1`, `UC-05`)*

- **`UN-03` [Root] — Asynchronous Layer-2 `Merkle-CRDT` Gossip Overlay (`/chaintorrent/meshsub/1.1.0`) for `CT-METAREF-V1` Posts & Backward-Mapped Interactions:**
  - *Depends on:* `UN-01`, `UN-02`, `UC-03.2`.
  - *Sorting & deduplication rationale:* Deduplicates all off-chain social post, reaction, follow, comment, review, and peer-review synchronization requirements (`D03-N03`, `D10-N01` `ContentPost`/`SocialInteraction`/`RealTimeSyncSystem`, `D18-N02`, `D23-N01`, and the peer-review half of `SEG-C2N-03`) into one domain-agnostic `GossipSub v1.1` + `Merkle-CRDT` root, with specialized profile/trust graphs (`UN-03.1`), ad-cohort topics (`UN-03.2`), and local/`AppView` indexers (`UN-03.3`–`UN-03.3b`) branching beneath it.
  - *Full un-summarized specification:*
    - Synchronize non-consensus author-signed `CT-METAREF-V1` posts (`ContentPost`, referencing off-chain swarm CAS media blobs) and all high-frequency backward-mapped interactions (`SocialInteraction`, `RealTimeSyncSystem`—covering `reactions`, `follows`, nested `comments`, `shares`, `quotes`, `remixes`, `RSVPs`, `service quotes/reviews`, routine community `peer-review`/quality attestations, and `reports`) in real time over Layer-2 `libp2p GossipSub v1.1` (`/chaintorrent/meshsub/1.1.0` with sustained peer-reliability and `P1–P7` topic scoring, `BS24`).
    - Resolve concurrent and offline-partitioned updates deterministically via join-semilattice `Merkle-CRDT` DAGs (`BS11`, `BS15`) so social, rating, and community traffic never bloats Layer-1 consensus blocks (`BX08`).
  - *Stage 1 & `SEG` provenance:* `D03-N03` (`[0.2]`, `Phase 2`; `User Decision`), `D10-N01` (`ContentPost`, `SocialInteraction`, `RealTimeSyncSystem`), `D18-N02` (`§2.1.1`, `§3.4`; `User Decision`), `D23-N01` (`§3`, `§4 Technical Complexity`, `§4 UX — Performance`), `SEG-C2N-03` (from `D08-C03`).

- **`UN-03.1` — Cross-Application Portable Identity Profile Cards, Follow/Block Lists, Endorsements, & Trust-Graph Repositories:**
  - *Depends on:* `UN-03`, `UC-01.3`.
  - *Sorting & deduplication rationale:* Merges `D14-N01` (portable cross-application social relationships and signed reputation graphs) with `D17-N03` (mutable off-chain user profile cards, follow/block lists, endorsements, and explicit trust edges).
  - *Full un-summarized specification:*
    - Store and synchronize mutable user identity profile cards (`display_name`, `bio`, swarm avatar content hash, specializations, endorsements, visibility/contact preferences), `follow_list` and `block_list` edges, and cross-application portable user relationship and signed trust/reputation graphs over open Layer-2 `CT-METAREF-V1` / `Merkle-CRDT` repositories strictly outside Layer-1 consensus block headers (`BS13`, `BS15`, `BX08`).
  - *Stage 1 & `SEG` provenance:* `D14-N01` (`Core Insight`, `Strategic Design §2`), `D17-N03` (`Identity and Social Layer`, `Month 2`).

- **`UN-03.2` — Anonymized-Cohort & Declared-Interest Promotional Offer Dissemination Topics:**
  - *Depends on:* `UN-03`.
  - *Sorting & deduplication rationale:* Isolates the Layer-2 P2P gossip/topic routing mechanism of `D01-N02` (`anonymized_cohorts`, `interest_signal_matching`) while segmenting the user-facing local offer-matching UI into `SEG-N2A-04` (pairing with `D01-A05` in `UA-06.2`).
  - *Full un-summarized specification:*
    - Route targeted `ads.*` (`PublisherPays`) promotional offers over Layer-2 gossip and discovery topics partitioned strictly by anonymized cohorts (`anonymized_cohorts`) and declared-interest channels (`interest_signal_matching`) so eligible clients discover offers locally without leaking per-user behavioral telemetry, clickstreams, or identity profiles to relays or advertisers (`BS09`, with local client offer-matching UX segmented to `SEG-N2A-04`).
  - *Stage 1 & `SEG` provenance:* `D01-N02` (`§2.3 anonymized_cohorts`, `interest_signal_matching`, `Critique #6`; `User Decision`).

- **`UN-03.3` — Pluggable Local & Federated `AppView` Schema-Namespaced Search, Feed, `Labeler`/Fact-Check, & Underserved-Swarm Indexers:**
  - *Depends on:* `UN-03`, `UN-02`.
  - *Sorting & deduplication rationale:* Unifies `D01-N03` (`ucp.*`, `ads.*`, `component.*` schema-namespaced `AppView` indexing), `D20-N04` (off-chain universal keyword search, ratings, multi-lens feed sorting, and underserved-swarm discovery), and `SEG-A2N-03` (propagation and `AppView` indexing of signed third-party `Labeler` moderation labels, takedown/delisting advisories, and citizen fact-check `CT-METAREF-V1` records feeding `UA-04.2` lenses), separating reputation/escrow-receipt correlation (`UN-03.3a`) and `PoL` social-vouching graph scoring (`UN-03.3b`) into dedicated children.
  - *Full un-summarized specification:*
    - Index immutable, versioned `ucp.*`, `ads.*`, and `component.*` schema-tagged records, signed third-party `Labeler` moderation labels, takedown/delisting notices, and community fact-checking `CT-METAREF-V1` metareferences, cross-format universal keyword/full-text search, creator/tag/price/community-rating filtering, trending/curated multi-lens feed sorting, voluntary engagement metrics, and underserved-swarm supply-gap discovery inside Layer-2 local (`redb`/SQLite) and federated `AppView` indexers completely outside Layer-1 consensus RPCs and `FinalizeBlock` execution (`BS15`, `BX08`).
  - *Stage 1 & `SEG` provenance:* `D01-N03` (`Tensions #1 & #3`, `Integration Model`; `User Decision`), `D20-N04` (`Turns 7, 8`), plus folded `SEG-A2N-03` (`D03-A05`: `[0.2]`, `User Decision`; `D21-A03`: `§5.2`, `§5.4`, `§8`; `D22-A05`: `§13.1`, `§13.3`; `D23-A03`: `§4 Regulatory and Legal`, `§4 Content Moderation`).

- **`UN-03.3a` — Layer-2 Reputation Input Indexing Combining Signed Review Metareferences With Verified On-Chain Escrow Receipts:**
  - *Depends on:* `UN-03.3`, `UN-05`, `UC-02.2b`, `UC-06.3`.
  - *Sorting & deduplication rationale:* Combines `D10-N05` (`ReputationSystem`) and `D01-N03`'s advertiser/creator reputation backlink indexing so Layer-2 indexers join off-chain `CT-METAREF-V1` reviews with verified Layer-1 `receipts_root_64B` settlement proofs for Layer-3 `AppView` reputation lenses.
  - *Full un-summarized specification:*
    - Index signed service, content, advertiser, creator, and community review `CT-METAREF-V1` metareferences and reputation backlinks (`ReputationSystem`) alongside cryptographically verified Layer-1 escrow-settlement receipts (`receipts_root_64B`) in Layer-2 local and federated `AppView` indexers to feed user-selected Layer-3 reputation lenses without storing any consensus-enforced global social-credit score on Layer 1 (`D10-X02`).
  - *Stage 1 & `SEG` provenance:* `D01-N03` (`Tensions #1 & #3`, `Integration Model`; `User Decision`), `D10-N05` (`ReputationSystem`; `User Decision`).

- **`UN-03.3b` — Off-Chain Anti-Collusion Social-Vouching Graph Sync & Sybil-Resistance Indexing for Community `PoL` Issuers:**
  - *Depends on:* `UN-03.1`, `UN-03.3`, `UC-05`.
  - *Sorting & deduplication rationale:* Incorporates `SEG-C2N-04` (segmented out of `D14-C01` and `D17-C01`) under `UN-03.1`/`UN-03.3` so community social-vouching edges and anti-collusion Sybil graph computations run in Layer-2 overlays feeding `UC-05` `IPersonhoodCredentialAdapter` issuers.
  - *Full un-summarized specification:*
    - Synchronize signed community vouching edges over Layer-2 repositories and compute weighted anti-collusion social-graph Sybil-resistance scores in Layer-2 `PoL` indexer overlays to feed non-state community-verification `IPersonhoodCredentialAdapter` issuers (`UC-05`, `BS13`, `BS37`) without bloating Layer-1 consensus state.
  - *Stage 1 & `SEG` provenance:* `SEG-C2N-04` (from `D14-C01`, `D17-C01`).

---

### Tree 4 — Layer-2 Consumption, Spatial, Subgroup Geo-ZKP, & Blinded Rendezvous Privacy Overlays (`4` Nodes)

- **Dependency Topology (`Tree 4`):**
  - `UN-04` [Root: Layer-2 Consumption & Read-Path Privacy Overlay (Ephemeral Per-Asset Identities, PQ-ZK Entitlement Proofs, & Relay/Query Privacy `BS09`)] *(depends on `UN-01`, `UN-02`, `UC-04`, `UC-04.2a`)*
    - `UN-04.1` [Client-Side Spatial Privacy Filter (Privacy Zones, Planar Laplace `ε`-Geo-Indistinguishability, Coarse `Uber H3`, Temporal Cloaking, `k`-Anonymity, & Rotating Local IDs)] *(depends on `UN-02`, `UN-02.3`)*
      - `UN-04.2` [Subgroup-Indecipherable Headerless Post-Quantum `MLS` + Spatial PQ-ZKP Geo-Tag Overlay (`BS21`)] *(also depends on `UN-03`, `UC-02.3b`)*
    - `UN-04.3` [Serverless Post-Quantum Blinded Mutual-Interest Rendezvous / 2-Party Private Set Intersection (`PSI`) Protocol] *(depends on `UN-02`, `UN-04`)*

- **`UN-04` [Root] — Layer-2 Consumption & Read-Path Privacy Overlay (Ephemeral Per-Asset Identities, PQ-ZK Entitlement Proofs, & Relay/Query Privacy `BS09`):**
  - *Depends on:* `UN-01`, `UN-02`, `UC-04`, `UC-04.2a`.
  - *Sorting & deduplication rationale:* Deduplicates all four consumption-privacy and private-catalog read-privacy items (`D07-N02`, `D10-N02` `PrivacyLevel::Anonymous`, `D18-N03`, `D21-N02`) at the Layer-2 privacy root, while folding the Layer-1 sponsored ephemeral-principal onboarding and ZK-provable `CT-JMT-512` `Entitlement` leaf requirements directly into `UC-04.2a` (`SEG-N2C-02`, `BS36`).
  - *Full un-summarized specification:*
    - Protect user reading, streaming, and package-consumption privacy across public and V2 private catalogs without centralized DRM servers or opaque RingCT base-layer state (`BX03`): combine off-chain/ephemeral per-asset overlay identities (`UC-04.2a`, plus `PrivacyLevel::Anonymous` unlinkable persona sessions `UC-05.2`), zero-knowledge entitlement-ownership proofs for private-catalog or peer interactions without exposing private keys or linking content consumption to real-world identities, and optional V2 Layer-2 relay/read transport privacy (`Dandelion++` stem-and-fluff relay and `2-of-3` quorum / PIR read queries, `BS09`, `BS36`).
  - *Stage 1 & `SEG` provenance:* `D07-N02` (`§3.2`), `D10-N02` (`PrivacyLevel::Anonymous`), `D18-N03` (`§3.2`), `D21-N02` (`§4c`, `§8`).

- **`UN-04.1` — Client-Side Spatial Discovery Privacy Filter (Privacy Zones, Planar Laplace `ε`-Geo-Indistinguishability, Coarse `Uber H3`, Temporal Cloaking, `k`-Anonymity, & Rotating Local IDs):**
  - *Depends on:* `UN-02`, `UN-02.3`.
  - *Sorting & deduplication rationale:* Combines `D13-N04` (`PrivacyPreservingLocation`, `LocationPrivacyManager`) with the `Public` and `Invisible` visibility tiers of `D10-N02` (`LocationMonitoringSystem`, `PrivacyLevel`, `StorageArchitecture`), separating subgroup-encrypted `Community`/`Friends`/`Private` `MLS` + PQ-ZKP geo-tags into child node `UN-04.2`.
  - *Full un-summarized specification:*
    - Protect spatial discovery at Layer 2 (`PrivacyPreservingLocation`, `LocationPrivacyManager`, `LocationMonitoringSystem`, `StorageArchitecture`) before emitting any `PrivacyLevel::Public` or local proximity query or location tag: enforce user-defined sensitive privacy zones, formal **Planar Laplace `ε`-geo-indistinguishability** perturbation + **`Uber H3` coarse cell truncation** (`BS18`, replacing naive uniform-circle fuzzing `D13-X01`), trajectory privacy-budget accounting, temporal cloaking, and `k`-anonymity thresholds; keep `PrivacyLevel::Invisible` subscriptions 100% passive and local-only; and rotate temporary ephemeral BLE/local-discovery peer IDs.
  - *Stage 1 & `SEG` provenance:* `D10-N02` (`LocationMonitoringSystem`, `PrivacyLevel`, `StorageArchitecture`), `D13-N04` (`PrivacyPreservingLocation`, `LocationPrivacyManager`).

- **`UN-04.2` — Subgroup-Indecipherable Headerless Post-Quantum `MLS` + Spatial PQ-ZKP Geo-Tag Overlay (`BS21`):**
  - *Depends on:* `UN-03`, `UN-04.1`, `UC-02.3b`.
  - *Sorting & deduplication rationale:* Isolates the `Community`, `Friends`, and `Private` subgroup cryptographic geo-tag overlay of `D10-N02` (`BQ06` Gate 4 / `BS21`) depending on both `UN-03` (`GossipSub`) and `UN-04.1` (`H3`/Planar Laplace inputs).
  - *Full un-summarized specification:*
    - Enforce cryptographic visibility and location privacy for `PrivacyLevel::Community`, `Friends`, and `Private` social tiers (`LocationMonitoringSystem`, `StorageArchitecture`) over public Layer-2 `GossipSub` feeds (`BS21`): derive per-epoch subgroup keys via post-quantum `MLS-Exporter` (`ML-KEM-1024` + `ML-DSA-87` with `RFC 9420` §11.3 subgroup branching), omit cleartext `GroupID`/`Epoch` headers in favor of blinded `KMAC256` rendezvous tags + fixed-size `AE1`-pseudorandom geo ciphertexts (indistinguishable from uniform random noise to non-members), and attach optional post-quantum spatial ZKPs (`LNP22` or hash-STARK over `C_geo`) proving containment or proximity predicates in zero knowledge.
  - *Stage 1 & `SEG` provenance:* `D10-N02` (`LocationMonitoringSystem`, `PrivacyLevel`, `StorageArchitecture`).

- **`UN-04.3` — Serverless Post-Quantum Blinded Mutual-Interest Rendezvous / 2-Party Private Set Intersection (`PSI`) Protocol:**
  - *Depends on:* `UN-02`, `UN-04`.
  - *Sorting & deduplication rationale:* Splits `D10-N04` (`DatingDiscoverySystem`) across the Layer-2/Layer-3 boundary: Layer-2 provides the domain-agnostic serverless PQ blinded `PSI` P2P rendezvous protocol here in `UN-04.3`, while Layer-3 dating/personal swipe and gradual-introduction UI workflows are segmented to `SEG-N2A-03` (`UA-05.5`).
  - *Full un-summarized specification:*
    - Provide a domain-agnostic, serverless post-quantum blinded mutual-interest rendezvous / Private Set Intersection (`PSI`) protocol over Layer-2 P2P (`DatingDiscoverySystem`) so unilateral personal, social-introduction, or dating interest signals ("right-swipes") remain cryptographically hidden from peers, gossip relays, and indexers unless both parties mutually match (with Layer-3 dating/introduction UX segmented to `SEG-N2A-03`).
  - *Stage 1 & `SEG` provenance:* `D10-N04` (`DatingDiscoverySystem`; `User Decision`).

---

### Tree 5 — Daemon Autonomy, Resource/Power Governance, Quorum Chain Sync, Local Gateway, & Hardening (`7` Nodes)

- **Dependency Topology (`Tree 5`):**
  - `UN-05` [Root: Multi-Profile Daemon Runtime (`Personal`/`Community`/`Commercial`/`Edge-IoT`), Intermittent-Uptime Resilience, & `2-of-3` Quorum Chain-RPC Failover/Resync] *(depends on `UN-01`, `UN-02`, `UC-01.4`, `UC-02.2b`)*
    - `UN-05.1` [Voluntary Operator Local Content-Pinning, Eviction, & Autonomous Hash-Denylist Policy]
      - `UN-05.2` [Strict Opt-In Seeding Governance, Granular Resource/Battery/ISP-Cap Enforcement, & Dynamic Peer Role State Machine]
        - `UN-05.2a` [Privacy-Safe Aggregate Supply-Gap / 24h-Demand Pre-Caching & TCO-Realistic Seeding Profitability Estimator] *(also depends on `UN-02.1`, `UN-03.3`)*
    - `UN-05.3` [Optional Sandboxed Local Daemon HTTP/WebSocket & `blockchain://<asset_root>` Gateway With Web2 `https://` Origin Fallback Proxy]
    - `UN-05.4` [Decentralized Operator Telemetry, Swarm/Consensus Health & Anomaly Alerting, & Incident-Response Readiness] *(also depends on `UN-02.2`)*
    - `UN-05.5` [Large-Scale Adversarial Swarm/Economics Simulation, Stress/Partition Testing, & P2P/Daemon Boundary Fuzzing & Audits (`[Network-TRD]` NFR Gate)] *(depends on `UN-01`–`UN-05.4`)*

- **`UN-05` [Root] — Multi-Profile Daemon Runtime (`Personal` / `Community` / `Commercial` / `Edge-IoT`), Intermittent-Uptime Resilience, & `2-of-3` Quorum Chain-RPC Failover/Resync:**
  - *Depends on:* `UN-01`, `UN-02`, `UC-01.4`, `UC-02.2b`.
  - *Sorting & deduplication rationale:* Combines the multi-profile daemon runtime and consumer-hardware intermittent-uptime resilience of `D21-N01` and `D22-N03` with the `2-of-3` quorum RPC failover, crash/reorg cache resync, and live contract event-listener slice of `SEG-C2N-01` (routing the operator telemetry half of `SEG-C2N-01` to `UN-05.4`).
  - *Full un-summarized specification:*
    - Support `Personal`-device, `Shared Community`, `High-Performance Commercial`, and `Embedded Router/IoT` daemon node profiles engineered for intermittent consumer-hardware uptime, bandwidth sharing, and collaborative local caching without requiring datacenter-grade single-node availability.
    - Implement multi-endpoint RPC failover and `2-of-3` independent quorum state/event proof verification (`ct_getProof`, `ct_getEvents`, `LC06`, `XA-06`), graceful RPC error/unreliability handling, live contract transfer-event listeners for local cache invalidation, and deterministic local cache resynchronization across daemon crashes or chain reorganizations according to `ISettlementAdapter` confirmation tiers.
  - *Stage 1 & `SEG` provenance:* `D21-N01` (`§2c`, `§3`, `§5.5`, `§6`), `D22-N03` (`§7.1`–`§7.4`, `§9.3`, `§12.2`, `§13.1`), `SEG-C2N-01` (from `D03-C02`, `D03-C07`, `D15-C03`, `D16-C02`).

- **`UN-05.1` — Voluntary Operator Local Content-Pinning, Eviction, Public-Gateway Delisting, & Autonomous Hash-Denylist Policy:**
  - *Depends on:* `UN-05`, `UN-01`.
  - *Sorting & deduplication rationale:* Deduplicates all autonomous operator storage-policy, optional pruning, pinned-hash priority, voluntary local illegal-hash denylist, and jurisdictional public-gateway delisting items (`D03-N04`, `D18-N01`, `D18-N02`, `D20-N03`, `D22-N04`, plus folded `SEG-A2N-03`).
  - *Full un-summarized specification:*
    - Keep bulk content hosting optional and prunable across nodes: preserve autonomous local storage and serving policy for P2P seeders, relays, and public HTTP gateways so individual operators configure pinned priority hashes, retention/eviction rules, personal content-serving policies, optional jurisdictional takedown / `DMCA` public-gateway delisting, and voluntary local known-illegal-content hash denylists—enforcing operator-level storage and compliance boundaries locally without mutating Layer-1 `Hash-Card` state, seizing held bearer `Entitlement`s, or introducing any consensus-mandated global blocklist (`D18-X02`).
  - *Stage 1 & `SEG` provenance:* `D03-N04` (`[0.2]`; `User Decision`), `D18-N01` (`§3.3`, `§3.5`, `§3.6`, `§8`), `D18-N02` (`§2.1.1`, `§3.4`; `User Decision`), `D20-N03` (`Turn 10`; `User Decision`), `D22-N04` (`§8.2`–`§8.7`, `§9.4`), plus folded `SEG-A2N-03` (`D03-A05`: `[0.2]`, `User Decision`; `D21-A03`: `§5.2`, `§5.4`, `§8`; `D23-A03`: `§4 Regulatory and Legal`, `§4 Content Moderation`).

- **`UN-05.2` — Strict Opt-In Seeding Governance, Granular Resource/Battery/ISP-Cap Enforcement, & Dynamic Peer Role State Machine:**
  - *Depends on:* `UN-05`, `UN-05.1`.
  - *Sorting & deduplication rationale:* Merges `D13-N02` (`DynamicStateManager`), `D20-N03` (`UserResourceConfig`), `D22-N04` (including `§8.5` viral auto-seeding), and `D23-N02` (opt-in personal/mobile resource limits), while segmenting user-facing settings/dashboard views to `SEG-N2A-04`.
  - *Full un-summarized specification:*
    - Keep personal-device and mobile server/seeding modes—including opt-in auto-seeding of visited public packages that turns consenting viral-content viewers into instant swarm seeders (`§8.5`, unconditionally disabled on private catalogs `BS09`)—strictly **opt-in**, enforcing explicit daemon caps (`UserResourceConfig`) on storage quota, CPU/compute budget, upload bandwidth, peak-hour throttles, monthly ISP data caps, QoS/geo-serving range, and minimum bandwidth-voucher rates.
    - Dynamically transition daemon peer state (`DynamicStateManager`) across `Seeding`, `Listening`, `Hybrid`, and `Offline` roles according to live device battery/power level, available bandwidth/storage headroom, and local swarm content scarcity (with user-facing budget controls segmented to `SEG-N2A-04`).
  - *Stage 1 & `SEG` provenance:* `D13-N02` (`DynamicStateManager`), `D20-N03` (`Turn 10` `UserResourceConfig`; `User Decision`), `D22-N04` (`§8.2`–`§8.7`, `§9.4`), `D23-N02` (`§4 Economic Viability`, `§4 Security`, `§4 Resource Consumption`).

- **`UN-05.2a` — Privacy-Safe Aggregate Supply-Gap / 24h-Demand Pre-Caching & TCO-Realistic Seeding Profitability Estimator:**
  - *Depends on:* `UN-05.2`, `UN-02.1`, `UN-03.3`.
  - *Sorting & deduplication rationale:* Combines `D18-N01` (market demand vs. rare-archive preservation), `D20-N03` (`IntelligentCaching` / `find_understored_content`), `D22-N04` (aggregate 24-hour demand pre-caching), and `D23-N02` (honest TCO modeling), segmenting client ROI charts to `SEG-N2A-04`.
  - *Full un-summarized specification:*
    - Optimize voluntary seeder cache allocation (`IntelligentCaching`) using privacy-safe **aggregate** swarm supply-gap discovery (`find_understored_content`), preservation-tier scarcity (sustaining rare archives alongside market-replicated popular swarms), and aggregate 24-hour demand signals (strictly forbidding per-friend viewing-habit surveillance `D20-X03` / `D22-X04`), while modeling electricity, bandwidth, ISP-cap, and hardware-wear Total Cost of Ownership (`TCO`) honestly inside local cache-profitability estimators (with user ROI dashboards segmented to `SEG-N2A-04`).
  - *Stage 1 & `SEG` provenance:* `D18-N01` (`§3.3`, `§3.5`, `§3.6`, `§8`), `D20-N03` (`Turn 10` `IntelligentCaching`; `User Decision`), `D22-N04` (`§8.2`–`§8.7`, `§9.4`), `D23-N02` (`§4 Economic Viability`, `§4 Resource Consumption`).

- **`UN-05.3` — Optional Sandboxed Local Daemon HTTP/WebSocket & `blockchain://<asset_root>` Gateway, `X-Distributed-Available` Origin-Upgrade Handshake, & Web2 `https://` Fallback Proxy:**
  - *Depends on:* `UN-05`, `UN-01`.
  - *Sorting & deduplication rationale:* Consolidates the local daemon protocol/gateway runtime, `X-Distributed-Available` Web2-to-P2P upgrade discovery handshake (`SEG-A2N-02`), gateway-level delisting boundary (`SEG-A2N-03`), and process-isolation boundary across `D20-N02` (`PersonalWebNode`), `D22-N03`, and `D23-N02`, while segmenting browser paid-checkout UI, `/my/*` vault application workflows, and client `WASM` web-app packaging/UX to `SEG-N2A-01` / `UA-02.4`.
  - *Full un-summarized specification:*
    - Expose an optional, process-sandboxed local daemon HTTP/WebSocket and `blockchain://<asset_root>` gateway (`PersonalWebNode`) serving locally cached or swarm-fetched verified decrypted packages (plus authenticated local `/my/*` encrypted personal-vault transport endpoints and isolated `WASM` execution sandboxes) to standard web browsers, supporting `X-Distributed-Available` HTTP response-header / origin-to-`asset_root` upgrade discovery (`DistributedWebEnhancer`), enforcing operator gateway-delisting policies (`UN-05.1`), gating unauthorized paid requests before serving plaintext, and proxying/falling back cleanly to traditional `https://` Web2 origins when no distributed version exists—hardening personal-node runtimes and vault boundaries against malware escape or local user-data exposure (with browser purchase-redirect UX, vault app workflows, and `WebsitePackage` `WASM` web-app hosting in `SEG-N2A-01` / `UA-02.4`).
  - *Stage 1 & `SEG` provenance:* `D20-N02` (`Turn 9` `PersonalWebNode`; `User Decision`), `D22-N03` (`§7.1`–`§7.4`, `§9.3`, `§12.2`, `§13.1`), `D23-N02` (`§4 Security`), plus folded `SEG-A2N-02` (`D20-A02`: `Turn 9`, `User Decision`; `D22-A02`: `§7.3`, `§7.5`, `§12.1`, `§12.3`; `D23-A02`: `§3`, `§4 Adoption`, `§5`) and `SEG-A2N-03` (`D03-A05`).

- **`UN-05.4` — Decentralized Operator Telemetry, Swarm/Consensus Health & Anomaly Alerting, & Incident-Response Readiness:**
  - *Depends on:* `UN-05`, `UN-02.2`.
  - *Sorting & deduplication rationale:* Deduplicates all daemon/operator health-monitoring, structured-logging, availability-metric (`> 99.9%`), eclipse-anomaly alerting, and node incident-response items (`D02-N04`, `D09-N02`, `D17-N02`, `SEG-C2N-01`).
  - *Full un-summarized specification:*
    - Provide decentralized daemon/operator health monitoring, structured logging, real-time anomaly/eclipse-attack detection, and alerting across active peer counts, package chunk availability (`> 99.9%` target), swarm throughput, and consensus/quorum RPC connectivity without centralized database intermediaries, paired with operational node incident-response procedures.
  - *Stage 1 & `SEG` provenance:* `D02-N04` (`Guiding Principles, Phases 2, 4`; `User Decision`), `D09-N02` (`Step 6.2`, `Success Metrics`), `D17-N02` (`Security and Privacy`, `Month 12`), `SEG-C2N-01` (from `D09-C01`, `D22-C05`).

- **`UN-05.5` [Root-Spanning `[Network-TRD]` NFR Gate] — Large-Scale Adversarial Swarm/Economics Simulation, Stress/Partition Testing, Daemon `SAST`/`DAST`/Dependency/Penetration Testing, & P2P/Daemon Boundary Fuzzing & Audits:**
  - *Depends on:* `UN-01`–`UN-05.4`.
  - *Sorting & deduplication rationale:* Combines `D02-N04`, `D06-N01`, `SEG-C2N-05`, and `SEG-A2N-01` (the Rust daemon `SAST`/`DAST`, dependency-vulnerability audit, and penetration-test half of `D06-A02`) into the pre-release Layer-2 verification and hardening gate (while folding `D06-N01`'s on-chain seeder reward settlement contract verification slice into `UC-08.1` via `SEG-N2C-01`).
  - *Full un-summarized specification:*
    - Validate Layer-2 P2P slice-transfer integration with local CAS storage and seeder voucher accounting; verify swarm routing, high-concurrency streaming throughput, and seeder economics under large-scale multi-node adversarial network simulations, stress/load tests, and partition/churn fault-tolerance scenarios; and subject the Rust daemon codebase and all P2P swarm/gossip wire protocols and local daemon HTTP/RPC/IPC boundary interfaces to threat modeling, automated `SAST`/`DAST`, parser/cryptographic input fuzzing, third-party dependency vulnerability auditing, penetration testing, and external security audits across iterative phased rollouts.
  - *Stage 1 & `SEG` provenance:* `D02-N04` (`Guiding Principles, Phases 2, 4`; `User Decision`), `D06-N01` (`§2`, `§3`, `§5`, `Phase 2`), `SEG-C2N-05` (from `D23-C03`), plus folded `SEG-A2N-01` (`D06-A02`: `§4`, `Phase 4`).

---

## Cross-Layer Segmentation Reference Ledger (`Network <-> Chain` & `Network <-> Application`)

- **Outflows Promoted to Layer-1 Chain ([blockchain.md](./blockchain.md) & [blockchain-research-notebook.md](./blockchain-research-notebook.md) `Log 20`):**
  - `SEG-N2C-01` (`D01-N01`, `D06-N01`, `D22-N02`, `SEG-C2N-02`) → `UC-06.2a` (`BS38` `VoucherChannelEscrow` state machine) & `UC-08.1` (`BS39` testnet E2E voucher-settlement verification).
  - `SEG-N2C-02` (`D07-N02`, `D18-N03`, `D21-N02`) → `UC-04.2a` (`BS36` unlinkably sponsored ephemeral per-asset 64-byte principal onboarding & PQ-ZK-provable `CT-JMT-512` `Entitlement` leaf layout).
  - `SEG-N2C-03` (`D13-N05`) → `UC-02.2c` (`BS34` header `validators_hash_64B` / `next_validators_hash_64B` + signed `EpochValidatorSetCheckpoint` bundles for offline physical-mesh compact-header self-verification).
- **Outflows Preserved in Layer-3 Application ([application-deferred-requirements.md](./application-deferred-requirements.md)):**
  - `SEG-N2A-01` (`D20-N02`, `D22-N03`, `D23-N02`) → `UA-02.4` (browser paid-checkout redirect UX, `/my/*` personal vault workflows, and `WebsitePackage` `WASM` web-app hosting).
  - `SEG-N2A-02` (`D10-N03`) → `UA-04.4` (end-user multi-modal E2EE voice/video/screen-share call UX, adaptive codec selection, and `Video -> Voice -> Text` UI fallback).
  - `SEG-N2A-03` (`D10-N04`) → `UA-05.5` (mutual-match-gated personal/dating `"right-swipe"` & gradual introduction UX consuming `UN-04.3` blinded `PSI`).
  - `SEG-N2A-04` (`D01-N02`, `D20-N03`, `D22-N02`, `D22-N04`, `D23-N02`) → `UA-01.1` & `UA-06.2` (seeder resource-budget, honest `TCO`/`ROI`, per-chunk QoS earnings, and local cohort offer-matching UX).

## Complete `53 + 8` Stage-1 Network, `SEG-C2N`, & Folded `SEG-A2N` Provenance Disposition Matrix

| Source | Stage 1 Network (`53`), `SEG-C2N` (`5`), & Folded `SEG-A2N` (`3`) IDs -> Full-Detail `UN` (`31` Nodes) / Promoted `UC` (`SEG-N2C`) / `SEG-N2A` (`4`) Targets (`61 / 61` Accounted For) |
| --- | --- |
| `D01` | `D01-N01` -> `UN-01.4`, `SEG-N2C-01 [-> UC-06.2a]`; `D01-N02` -> `UN-03.2`, `SEG-N2A-04`; `D01-N03` -> `UN-03.3`, `UN-03.3a` |
| `D02` | `D02-N01` -> `UN-01.3`, `UN-01.4`; `D02-N02` -> `UN-01`, `UN-01.4`; `D02-N03` -> `UN-02`; `D02-N04` -> `UN-05.4`, `UN-05.5` |
| `D03` | `D03-N01` -> `UN-01.1`, `UN-01.2`, `UN-01.4`, `UN-02`; `D03-N02` -> `UN-01.3`, `UN-02.1`; `D03-N03` -> `UN-03`; `D03-N04` -> `UN-05.1` |
| `D04` | `D04-N01` -> `UN-01`; `D04-N02` -> `UN-01.3a` |
| `D05` | `D05-N01` -> `UN-01` |
| `D06` | `D06-N01` -> `UN-05.5`, `SEG-N2C-01 [-> UC-08.1]` |
| `D07` | `D07-N01` -> `UN-01`; `D07-N02` -> `UN-04`, `SEG-N2C-02 [-> UC-04.2a]` |
| `D08` | `D08-N01` -> `UN-01`, `UN-02.1`; `D08-N02` -> `UN-02.3a` |
| `D09` | `D09-N01` -> `UN-01.5`, `UN-02`; `D09-N02` -> `UN-01.5`, `UN-05.4` |
| `D10` | `D10-N01` -> `UN-03`; `D10-N02` -> `UN-04`, `UN-04.1`, `UN-04.2`; `D10-N03` -> `UN-02.4`, `SEG-N2A-02`; `D10-N04` -> `UN-04.3`, `SEG-N2A-03`; `D10-N05` -> `UN-03.3a` |
| `D11` | *(0 Stage 1 Network entries)* |
| `D12` | `D12-N01` -> `UN-01` |
| `D13` | `D13-N01` -> `UN-02.3`; `D13-N02` -> `UN-05.2`; `D13-N03` -> `UN-02.1`; `D13-N04` -> `UN-04.1`; `D13-N05` -> `UN-02.3b`, `SEG-N2C-03 [-> UC-02.2c]` |
| `D14` | `D14-N01` -> `UN-03.1` |
| `D15` | `D15-N01` -> `UN-01` |
| `D16` | *(0 Stage 1 Network entries)* |
| `D17` | `D17-N01` -> `UN-01.2`, `UN-02`; `D17-N02` -> `UN-02.2`, `UN-05.4`; `D17-N03` -> `UN-03.1` |
| `D18` | `D18-N01` -> `UN-01`, `UN-01.5`, `UN-05.1`, `UN-05.2a`; `D18-N02` -> `UN-02.1`, `UN-03`, `UN-05.1`; `D18-N03` -> `UN-04`, `SEG-N2C-02 [-> UC-04.2a]` |
| `D19` | `D19-N01` -> `UN-01.5` |
| `D20` | `D20-N01` -> `UN-01`, `UN-01.3`; `D20-N02` -> `UN-05.3`, `SEG-N2A-01`; `D20-N03` -> `UN-05.1`, `UN-05.2`, `UN-05.2a`, `SEG-N2A-04`; `D20-N04` -> `UN-03.3` |
| `D21` | `D21-N01` -> `UN-05`; `D21-N02` -> `UN-04`, `SEG-N2C-02 [-> UC-04.2a]` |
| `D22` | `D22-N01` -> `UN-01.2`, `UN-02`, `UN-02.1`; `D22-N02` -> `UN-01.4`, `SEG-N2C-01 [-> UC-06.2a]`, `SEG-N2A-04`; `D22-N03` -> `UN-02.3a`, `UN-05`, `UN-05.3`, `SEG-N2A-01`; `D22-N04` -> `UN-05.1`, `UN-05.2`, `UN-05.2a`, `SEG-N2A-04` |
| `D23` | `D23-N01` -> `UN-01.3`, `UN-02`, `UN-02.1`, `UN-03`; `D23-N02` -> `UN-05.2`, `UN-05.2a`, `UN-05.3`, `SEG-N2A-01`, `SEG-N2A-04` |
| `SEG-C2N` | `SEG-C2N-01` -> `UN-05`, `UN-05.4`; `SEG-C2N-02` -> `UN-01.4`, `SEG-N2C-01 [-> UC-06.2a]`; `SEG-C2N-03` -> `UN-01.1`, `UN-03`; `SEG-C2N-04` -> `UN-03.3b`; `SEG-C2N-05` -> `UN-05.5` |
| `SEG-A2N` | `SEG-A2N-01` (`D06-A02` daemon slice) -> `UN-05.5`; `SEG-A2N-02` (`D20-A02`, `D22-A02`, `D23-A02` `X-Distributed-Available` handshake) -> `UN-05.3`; `SEG-A2N-03` (`D03-A05`, `D21-A03`, `D22-A05`, `D23-A03` `Labeler`/fact-check indexing & gateway delisting) -> `UN-03.3`, `UN-05.1`, `UN-05.3` |
