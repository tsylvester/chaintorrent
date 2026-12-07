# ChainTorrent Blockchain Specification: Ledger, Consensus, and Execution Framework

## Overview and Invariant Requirements

The ChainTorrent Blockchain Specification defines the distributed ledger, consensus, execution, fee-market, networking, state-storage, and cross-chain migration architecture required to support the Transactable Key Protocol ([cryptography.md](cryptography.md)) and the ChainTorrent application lifecycle ([MVP Scope.md](<MVP Scope.md>), [MVP Application Requirements.md](<MVP Application Requirements.md>)).

*Specification status:* Current as of `Log 18` (`BQ01`–`BQ12` complete) in [blockchain-research-notebook.md](blockchain-research-notebook.md). Upstream post-quantum cryptographic constraints (`LC01`–`LC09`, `S31`, `S41`–`S45`, `X25`, `X27`, `X32`, `X33` in [cryptography-critical-path.md](cryptography-critical-path.md)) and Phase A–C ledger/overlay decisions (`BS01`–`BS26`, `BX01`–`BX12`) are consolidated here across strict Layer-1, Layer-2, and Layer-3 architectural boundaries to guide authoring of the Chain TRD, Network/Daemon TRD, and Application PRDs. Remaining pre-mainnet benchmark calibrations are isolated in [Open Problems](#open-problems).

### Statement Classes

Every rule in this specification belongs to exactly one of four classes, matching [cryptography.md, Statement Classes](cryptography.md#statement-classes). Consensus and state-transition engineering is uniquely vulnerable to silent drift where a prototype client default is mistaken for a validity rule, or an unresolved benchmark threshold reads as settled prose.

| Class | What it means | What an implementer may do |
| --- | --- | --- |
| **Normative invariant** | a property the chain and its adapters are defined by; violating it breaks ChainTorrent's security, economic, or availability guarantees | nothing — satisfy it |
| **Defined behavior** | a concrete wire format, opcode, precompile, state transition, or consensus rule fixed for deterministic agreement across nodes and clients | implement bit-for-bit as written |
| **Required but unresolved** | the chain must deliver the property, and an empirical benchmark or parameter calibration remains open in [blockchain-research-notebook.md](blockchain-research-notebook.md) | do not invent one silently; measure and promote explicitly |
| **Implementation choice** | a node operator or adapter implementation may satisfy the contract freely without affecting consensus validity or wire interoperability | choose freely among conforming mechanisms |

Two consequences govern chain work. First, any divergence on a **Defined behavior** across validators causes an immediate consensus split. Second, every **Required but unresolved** calibration item blocks mainnet parameter freeze rather than inviting ad-hoc constants in node code.

### Three-Layer Architectural Firewall (`[Chain-TRD]` / `[Network-TRD]` / `[App-PRD]`)

To prevent application UX features or high-churn P2P routing tables from polluting consensus validity rules, ChainTorrent enforces a strict three-layer protocol boundary (`BS11`, `BS15`–`BS21`, `BX06`–`BX12`):

| Layer | Target Document | Authoritative Scope | Explicitly Excluded From This Layer |
| --- | --- | --- | --- |
| **Layer 1: Scarcity & Anchor Ledger** | `[Chain-TRD]` | `CometBFT` (`ABCI 2.0`) `ML-DSA-87` BFT consensus, `IValidatorPowerAdapter` (Era-1 PoA → Era-2 PoL + `WindowPoSt`), `QRVM` 512-bit execution, `CT-JMT-512` state + `MMR` ancestry roots, atomic `T1`–`T4` settlements, magnet-sufficient `Hash-Card` & high-stakes `CT-METAREF-V1` anchors, 3D vector metering, `B_freeze` genesis import. | Raw `ip:port` seeder endpoints (`BX09`), static seeder snapshots (`BX12`), high-volume social feeds, GPS/RF location proofs (`BX10`), UI vertical schemas (`BX08`), private key material (`BS01`). |
| **Layer 2: Swarm, Gossip, & Local Indexer** | `[Network-TRD]` | Content-addressed `CT-MERKLE-512-4K-V1` piece swarm, DHT + `Iroh`/`Pkarr` live `EndpointId → ip:port` resolution, additive **Nearest-Neighbor + Link-Cost** seeder selection (`BEP-40` hardened), `/chaintorrent/meshsub/1.1.0` (`GossipSub v1.1`) **`Merkle-CRDT`** social/community sync, LAN/`Yggdrasil`/`Reticulum` mesh transports, **`MLS` + PQ-ZKP subgroup-indecipherable geo-tags** & Planar Laplace privacy. | Finalizing non-monotonic 1:1 bearer `Entitlement` resales offline (`BX06`) or minting unbonded consensus power from location claims (`BX10`). |
| **Layer 3: Application Lenses & UI/UX** | `[App-PRD]` | Package manager CLI, desktop/mobile catalog & reader clients, `AppView` thread/reaction/rating aggregators, user-selected moderation labelers, multi-location watchlists, geofence alerts, proximity feed sliders, and AI concierge workflows. | Defining consensus state transitions, bypassing `2-of-3` quorum authorization views (`XA-06`), or coupling consensus block headers to UI verticals (`BX08`). |

### Consensus and Ordering Invariants

* **Consensus Orders Scarcity and Never Holds Secrets (normative invariant):** Consensus establishes the canonical ordering of entitlement mints, grants, payment locks, settlements, claims, and key bindings. Neither validators, proposers, nor contract execution ever generate, hold, or release private decryption material ([cryptography.md, Roles](cryptography.md#terminology)).
* **Post-Quantum Native Authority From Genesis on `Chain_PQ` (normative invariant, `LC01`):** On `Chain_PQ`, transaction sender authentication, validator block/vote signatures, and consensus randomness/leader election must rely exclusively on post-quantum primitives (`ML-DSA-87` primary target), with zero classical signature fallback or temporary classical transaction windows.
* **Non-PoW, Non-PoS Consensus Continuity Across Era 1 and Era 2 (normative invariant, `BS19`, `BX02`, `BX11`):** `Chain_PQ` never relies on Proof-of-Work (`BX02`) or capital-weighted Proof-of-Stake (`BX11`). Consensus block voting (`CometBFT` `ABCI 2.0`) decouples strictly from validator-power calculation (`IValidatorPowerAdapter`): **Era 1 (`Chain_PQ` v1, pre-token)** operates under governed Proof-of-Authority / Federated validator weights with zero native token requirement, and transitions cleanly via `FinalizeBlockResponse.validator_updates` (`H → H+2`) to **Era 2 (`Chain_PQ` v2)** Proof-of-Life (`PoL`) + `WindowPoSt` Seeder-Retention consensus when PoL-derived native token issuance launches.
* **Deterministic Settlement Tier Monotonicity (normative invariant, `LC05`):** Every chain concrete must map its consensus progression monotonically onto `INCLUDED`, `SOFT`, `HARD`, and `SETTLED` via `ISettlementAdapter`. On `Chain_PQ`, `HARD` finality must complete within interactive bounds (`~1.5–2.0 s` target, `≤ 4 s` ceiling) so seller credential destruction at `HARD` bounds dual-decryption lag to a single commit window.
* **Safety Over Premature `HARD` Promotion (normative invariant, `BS04`):** Under network partition or asynchronous delay, `Chain_PQ` must halt `HARD` advancement rather than finalize conflicting histories; offline/partitioned meshes may continue serving local CAS reads and merging commutative Layer-2 `Merkle-CRDT` records, while 1:1 `Entitlement` transfers remain `PENDING_SETTLEMENT` until quorum commit (`BS11`, `BX06`).

### State and Execution Invariants

* **Collision-Resistant Principal and Address Width (normative invariant, `LC04`, `X32`):** Native account, contract, and identity identifiers on `Chain_PQ` are 64 bytes (`512` bits, Category 5 collision resistance; `≥ 32 B` floor across any admissible PQ chain concrete). Truncated 20-byte key-hash addresses are non-conforming.
* **Native 512-Bit Commitment Alignment (defined behavior for `Chain_PQ`, `S41`):** Storage keys, storage values, stack words, and event topics natively accommodate 64-byte (`512`-bit) raw digests (`asset_root`, `parameter_set_digest`, `envelope_digest`, `key_commitment`, `did_anchor`) without lossy scalar reduction.
* **Delivery-Gated Atomic State Transitions (normative invariant, `LC02`, `LC03`, `X25`):** Ownership of an entitlement changes if and only if the settlement transaction supplies the full recipient envelope `E_n` and delivery proof `π` to contract execution and the bound delivery verifier accepts them in the same atomic state transition that advances the interval counter and settles payment.
* **Signature-Byte Independence of Transaction and Replay Identifiers (normative invariant, `X33`):** Transaction identifiers (`txid`), idempotency keys, and contract replay nullifiers must be computed strictly over canonical unsigned intent fields and explicit sequence nonces/interval counters, never over signature bytes.
* **Deterministic, Metered Precompile Execution (normative invariant):** Every native cryptographic precompile and VM opcode executes deterministically across CPU architectures with bounded worst-case execution time reflected in its resource cost schedule.

### Economic, Fee, and Sponsorship Invariants

* **Read-Path Zero Ledger Cost (normative invariant):** Per-attempt authorization (`evaluateAuthorization` and `evaluateAuthorizationBatch`) is a pure read-only state view requiring zero on-chain transactions, zero gas spend, and zero validator coordination per read.
* **First-Class Fee Sponsorship and Tokenless Era-1 Operation (normative invariant, `LC07`, `BS06`, `BS22`, `BS25`):** The fee/quota-paying principal is structurally separable from the authorizing identity signer via both per-transaction `Sponsorship Envelope`s and account-level `QuotaAllowance`s (`PeriodicAllowance` + `AllowedMsgAllowance`). In Era 1 (pre-token), free-path developer flows run on protocol-metered `QuotaAllowance`s gated by `IPersonhoodCredentialAdapter` / relayer policies while commercial `T2`–`T4` trades settle in external/bridged assets via `IPaymentAssetAdapter`.
* **Three-Dimensional Vector Resource Metering + Refundable State Quotas (defined behavior, `BS07`, `BS22`):** Blocks meter `[exec_gas, transient_witness_bytes, archive_bytes]` on independent `EIP-7706`-style exponential base-fee/quota curves alongside `99.9%`-refundable `StateSlotQuota` deposits (`StorageFund` in Era 2), decoupling prunable `320–676 KiB` `T3` proof bandwidth (`π`) from permanent state rent. Exact mainnet fee/quota constants remain gated on live `QRVM` + `0x0A` hardware benchmarking (`Q15`).

### Data Availability, History, and Migration Invariants

* **Permanent Envelope Recoverability vs. Prunable Proofs (defined behavior, `LC02`, `LC06`, `BS08`, `BS23`):** Every accepted settlement's encrypted credential envelope `E_n` (`52–94 KiB`) remains deterministically retrievable by `(contract, token_id, interval_index)` from archive history, whereas zero-knowledge proof bytes `π` (`170–582+ KiB`) commit under a segregated `witness_root_64B` and are pruned after the rolling `HARD` checkpoint window on non-archival nodes (`75–85%` raw disk savings).
* **Bounded Proof States With Full Historical Ancestry (defined behavior, `BS12`, `BS23`):** Every block header commits both a 512-bit shard-prefixed Jellyfish Sparse Merkle `state_root_64B` (`CT-JMT-512`) and a 512-bit Merkle Mountain Range `ancestry_mmr_root_64B` (`MMR`), enabling selective-interest nodes to verify current authorization state (`O(log_16 N)`, `< 4 KiB`) and arbitrary prior block linkage (`O(log H)`) without storing linear block history.
* **Magnet-Sufficient `Hash-Card`s & Zero On-Chain Seeder Snapshots (normative invariant, `BS20`, `BX09`, `BX12`):** Because `Hash-Card` commitments carry self-sufficient content-addressed swarm discovery metadata (`asset_root_64B` + magnet-equivalent hints), neither volatile `ip:port` endpoints (`BX09`) nor static point-in-time seeder maps (`BX12`) are written to Layer-1 blocks for peer discovery; live seeder resolution and nearest-neighbor/link-cost selection run entirely in Layer 2.
* **Multi-Operator Quorum State Independence (normative invariant, `LC06`, `R13`):** Chain state and finality references must be independently servable and verifiable across multiple competing node operators so clients enforce 2-of-3 quorum state views (`XA-06`) with no single-operator read veto.
* **Offline-Holder-Safe, Quantum-Non-Forgeable Cross-Chain Migration (normative invariant, `LC09`, `S31`, `S43`, `X33`):** Transitioning from Stage 1 (`Base`, restricted strictly to `$0.00` already-public plaintext) to Stage 2 (`Chain_PQ`) via a `HARD`-finalized `B_freeze` snapshot must require zero action before `B_freeze` from offline holders, grant zero migration authority to `secp256k1` signatures, and require zero re-encryption of existing swarm ciphertexts (`R11`).

### Architectural and Governance Invariants

* **Capability-Only Adapter Isolation (normative invariant):** Application workflows consume chains exclusively through `adapters/chain-forms` (`IChainForms`) and `adapters/chain` (`ISettlementAdapter`, `IEntitlementStateAdapter`), never embedding chain-specific transaction encodings, RPC dialects, or VM word widths above the adapter boundary.
* **Open, Reproducible Verifier TCB (normative invariant, `LC09`):** Every consensus engine, virtual machine, native opcode, cryptographic precompile, and snapshot importer must build reproducibly from open-source code with published test vectors and zero closed-source build stubs.
* **Upgrade Governance Cannot Seize or Retroactively Revoke Entitlements (normative invariant):** Protocol upgrades and `AdapterRegistry` additions may bind new cryptographic suites, precompiles, and fee parameters, but no governance path may confiscate existing bearer entitlements, alter canonical `asset_root` records, or interpose a read-path intermediary.

### Core Philosophy

* **Purpose-Built Ledger, Not General-Purpose Speculation:** `Chain_PQ` exists to sequence scarcity, verify post-quantum credential delivery (`C12-MP` + `E77`/`E84`), anchor content/identity commitments, and settle creator and seeder value flows at sub-second-to-few-second interactive latency. General smart-contract programmability (`LC03`) serves adapter extensibility and future market mechanics rather than unrestrained state-bloat externalities.
* **Chain Holds Commitments and Envelopes; Swarm Holds Bulk Bytes:** The ledger never stores package tarballs, media pieces, or header sidecars. It stores compact 64-byte roots, interval counters, signer/key commitments, and settlement history (`E_n`).
* **Two-Stage Pragmatism (`Base → Chain_PQ`):** Launching Stage 1 on `Base` proves developer distribution, local CAS reuse, First Finder escrow, and relayer ergonomics immediately on `$0.00` public plaintext without HNDL exposure (`S23`), while engineering `Chain_PQ` purposefully rather than rushing an under-specified consensus network to mainnet.

### Terminology

#### Objects

| Term | What it is | Lifecycle |
| --- | --- | --- |
| **Principal / Account ID** | 64-byte collision-resistant identifier (`bytes64` on `Chain_PQ`; `bytes20` on Stage 1 `Base`) naming an EOA or contract account | derived deterministically from genesis key commitment or contract creation; permanent |
| **Signed Intent** | canonical domain-separated payload binding `(chain_id, target_contract, signer_id, nonce, expiry, call_payload)` signed by an admitted device/account key | verified in contract or native account logic; nonce spent once (`X33`) |
| **Sponsorship Envelope** | transaction wrapper binding a sponsor's fee commitment and `ML-DSA-87` signature around a sender's authenticated transaction or intent | validated at mempool ingress and block execution; charges gas to sponsor |
| **Settlement Payload (`T3`)** | atomic calldata carrying `(statement, E_n, π)` for mint, grant, replacement, or resale | verified inside `0x0A`; `E_n` indexed for archive recovery; `π` eligible for post-`HARD` pruning |
| **Settlement Reference** | opaque, monotonically orderable chain checkpoint (`(height, block_hash, tier)` under `ISettlementAdapter`) | queried by clients before every decryption attempt |
| **State Root (`CT-JMT-512`)** | 64-byte (`512`-bit) `cSHAKE256-512` root of the shard-prefixed 16-ary Jellyfish Sparse Merkle world state | committed in every header; serves `< 4 KiB` `ct_getProof` inclusion/non-inclusion proofs |
| **Ancestry Root (`MMR`)** | 64-byte (`512`-bit) Merkle Mountain Range root over all prior block headers (`FlyClient` construction) | committed in every header; gives `O(log H)` ancestry linkage with `< 2 KiB` peak state |
| **`CT-METAREF-V1` Envelope** | domain-agnostic signed typed record (`id_unsigned_64B`, `author_64B`, `kind`, `schema_nsid`, `refs_64B[]`, `payload`) | anchored on Layer 1 only for high-stakes package advisories/attestations; synced via Layer-2 `Merkle-CRDT` gossip for social/community threads |
| **Subgroup-Private ZKP Geo-Tag** | Layer-2 `GroupID`-free `MLS-Exporter` `AE1` ciphertext + blinded `KMAC256` rendezvous tag + optional PQ-ZKP (`LNP22`/STARK) over `C_geo` | carried exclusively on Layer-2 gossip messages; indecipherable random noise to unauthorized peers (`BS21`) |
| **`B_freeze` Snapshot** | canonical `HARD`-finalized Stage 1 `Base` state export at cutover block `B_freeze`, filtered through `ML-DSA-87` calldata self-signature verification | imported once at `Chain_PQ` genesis (`LC09`, `S43`, `BS26`) |

#### Roles

| Role | Responsibility | Authority limit |
| --- | --- | --- |
| **Validator** | proposes blocks, executes deterministic `QRVM` transitions and precompiles, signs `CometBFT` votes under `ML-DSA-87` weighted by `IValidatorPowerAdapter` (Era-1 PoA; Era-2 `PoL + WindowPoSt`) | cannot forge user intents, censor finalized state under `> 2/3` honest voting power, or inspect encrypted credentials |
| **Archive / Quorum RPC Operator** | retains full `CT-JMT-512` state, `MMR` peaks, and indexed `E_n` settlement history; serves `evaluateAuthorizationBatch` + `ct_getProof` | never trusted unilaterally; clients verify `ct_getProof` against `2-of-3` operator quorum headers (`XA-06`) |
| **Sponsor / Relayer** | co-signs or funds onboarding, `ANS-104`-style bundled metadata, and free-path grant fulfillments under Era-1 `QuotaAllowance` or Era-2 fee policy | cannot alter signed intent payloads, claim entitlements, or gate read-path decryption |
| **Swarm Seeder (Layer 2)** | serves `CT-MERKLE-512-4K-V1` encrypted chunks over QUIC/mesh (`EndpointId`); optionally proves retention via Era-2 `WindowPoSt` audits and prices egress via payment channels | holds zero plaintext keys unless independently entitled; live `ip:port` never written to Layer 1 (`BX09`) |

#### Units

| Unit | Definition | Role in resource model |
| --- | --- | --- |
| **Slot / Block** | discrete consensus commit interval (`~1–2 s` target on `Chain_PQ`) | unit of finality progression and `Bounded Lag` |
| **Compute Gas** | deterministic measure of VM opcode and native precompile CPU work | bounds block execution latency (e.g., `125k` gas `0x03` `ML-DSA-87`; `0x0A` `E77` verifier) |
| **Witness / Proof Bytes** | transient `T1` PoP (`75–112 KiB`) and `T3` delivery proof `π` (`170–582+ KiB`) bytes | bounds P2P block propagation bandwidth without permanent state-trie rent |
| **Archive / State Bytes** | retained `E_n` history (`52–94 KiB`) and active 64-byte world-state slots | bounds long-term disk and state-tree memory growth |

---

## Blockchain and Overlay Primitives

### State Model, Shard-Prefix Keying, and Parallel Execution (Layer 1 — `[Chain-TRD]`)

* **Adopted VM & account substrate (`theQRL/go-qrl` `QRVM` reference, `S43`, `S45`, `BS23`):** Account-based smart-contract world state (`AddressLength = 64`, `WordBits = 512`, `StorageValue64Length = 64`), supporting native `ML-DSA-87` accounts and programmable multi-device identity contracts (`IKeyCustodyAdapter` keyed by `(scheme_id: uint16, key_commitment: bytes64)`).
* **Shard-Prefix Keyed `CT-JMT-512` Topology (`BS11`, `BS23`):** `Chain_PQ` v1 launches as a single logical shard (`shard_prefix = ε`), keying every `CT-JMT-512` leaf by `(shard_prefix ‖ principal_64B ‖ slot_key_64B)` and enforcing cross-contract call Clean Seams so V2 horizontal scaling can activate `TON`-style dynamic binary prefix splitting and merging (`p ↔ p0, p1`) without rehashing state leaves or migrating contract storage layouts.
* **Two-Phase Multi-Core Block Execution (`BS05`, `BS23`):** Validators execute `ProcessProposal` and `FinalizeBlock` in two deterministic parallel stages: (1) **Stateless Proof Pool**, verifying all `0x03` (`ML-DSA-87`), `0x09` (`T1` PoP), and `0x0A` (`E77` `T3` delivery) proofs across all CPU cores simultaneously, followed by (2) **`Block-STM` Optimistic Multi-Version Execution** (accelerated by optional transaction read/write state-access hints and a per-writable-contract `24M` gas hotspot cap) guaranteeing preset-order determinism without abort storms.

### Two-Era Non-PoW / Non-PoS BFT Consensus (`ABCI 2.0`, Layer 1 — `[Chain-TRD]`)

* **Consensus Engine (`LC01`, `LC05`, `BS04`, `BS19`):** Single-slot deterministic `CometBFT` (`ABCI 2.0`: `PrepareProposal` → `ProcessProposal` → `ExtendVote`/`VerifyVoteExtension` → `FinalizeBlock`, `next_block_delay = 0`, `n ≥ 3f + 1`) achieving **`~1.5–2.0 s` `HARD` finality** (`≤ 4 s` ceiling) under pure `ML-DSA-87` (`FIPS 204`) validator votes, replacing `go-qrl`'s legacy 60-second Casper beacon gadget.
* **Pluggable `IValidatorPowerAdapter` (`BS13`, `BS14`, `BS19`, `BX02`, `BX11`):** Because `ABCI 2.0` `FinalizeBlockResponse.validator_updates` (`H → H+2` activation) is completely token-agnostic, `Chain_PQ` transitions cleanly across two eras without relying on PoW or PoS:
  - **Era 1 (`Chain_PQ` v1 — Pre-Token Federated / PoA BFT):** On-chain `ValidatorRegistry` assigns equal/governed voting power across `N = 21–64` institutional, ecosystem, and independent validators (`≥ 2/3` supermajority admission/eviction, bounded epoch vote expiry, `EIP-225`-style `1-in-(N/2 + 1)` proposer anti-monopoly rotation, and immediate `Misbehavior` double-sign ejection). Zero staked token is required.
  - **Era 2 (`Chain_PQ` v2 — Proof-of-Life + Seeder-Retention BFT):** Upon V2 PoL native token launch, `IValidatorPowerAdapter` computes validator weight from active `IPersonhoodCredentialAdapter` human nullifiers (no biometric root keys `BX07`, no mandatory hardware enclaves `P09`) combined logarithmically with verified `WindowPoSt`-style `CT-MERKLE-512-4K-V1` seeder chunk retention and uptime reputation.
* **`ML-DSA-87` Committee Sizing & Post-Quantum `RANDAO` (`BS03`, `BS19`):** Validator `2,592 B` `ML-DSA-87` public keys are cached in state and omitted from per-block `CommitInfo`; at `N = 64` (`LastCommit ≈ 294 KiB`, 8-core verify `≈ 1.0 ms`) up to **`N_max = 100` active validators per shard** (`LastCommit ≈ 459 KiB`, 8-core verify `≈ 1.6 ms`), single-slot `2.0 s` `HARD` finality holds without classical `BLS` aggregation. Epoch committee rotation and proposer randomness use commit-reveal `cSHAKE256-512` `RANDAO` inside `ABCI 2.0` `ExtendVote` (`S31`), scaling beyond `100` PoL validators in V2 via multi-shard committee assignment or PQ-STARK vote aggregation.

### Execution Environment, Virtual Machine, and Native Precompiles (Layer 1 — `[Chain-TRD]`)

* **VM baseline (`LC03`, `S43`, `S45`):** 512-bit-word `QRVM` / Hyperion-compatible smart-contract execution with `MaxCodeSize ≥ 65,536 B` and `MaxInitCodeSize ≥ 131,072 B`.
* **Native hashing opcode (`S45`):** 64-byte (`uint512`) `CSHAKE256_512` / `SHAKE256_512` opcode replacing `go-qrl`'s legacy 32-byte `KECCAK256` (`0x20`) bottleneck for storage-slot derivation, `CT-JMT-512` node hashing, and on-chain Merkle commitments.
* **Defined native precompiles (`LC01`, `LC02`, `LC08`, `Q15`):**
  - `0x03` `mldsaVerify`: pure `FIPS 204` `ML-DSA-87` (`125,000` gas reference) and `ML-DSA-65` with `ctx` (`0..255 B`) and weak-key rejection.
  - `0x06` `shake256hash` & `0x08` `kmac256`: variable-length `FIPS 202` `SHAKE256` and `SP 800-185` `KMAC256` (`2,208` gas reference for short derivations).
  - `0x09` `ctMlwePopVerify`: buyer `T1` `Module-LWE` short-key proof-of-possession verifier (`75–112 KiB` QROM proof).
  - `0x0A` `ctMlweDeliverVerify`: native 7-layer incomplete NTT (`p, q_2 ≡ 5 mod 8`, `p | q`) / radix-`2^{18}` Montgomery verifier for `LNP22` (`E77`) + `E81` `I_ν`-omitted `MLWE` stream envelope + `E84` 4-round 512-bit QROM Fiat–Shamir exact (`c_bar = 1, α_slack = 1`) delivery proofs (`~0.29–0.57 ms` 3 GHz scalar CPU in Regime B), registered alongside `AdapterRegistry` slots for `Regime A` (`MLWE`-only tall statistical binding) agility.
  - `0x0B` `p256Verify` & `p384Verify`: isolated contract-only verification for upstream `ECDSA P-256` (`npm`) / `P-384` ingest attestations (`LC08`) and `RFC 10073` hybrid-floor contract signers (`S40`), strictly forbidden for transaction sender authentication.

### Transaction Format, Two-Stage Mempool, and Witness Segregation (Layer 1 — `[Chain-TRD]`)

* **Payload, `txid`, and Sponsorship Rules (`LC02`, `LC07`, `X33`, `S44`, `S45`, `BS06`):** `txMaxSize ≥ 1.5 MiB` for atomic single-transaction `T3` delivery; `txid` computed strictly over canonical unsigned intent fields + explicit `(signer_64B, nonce)` (`X33`); supports both per-tx `Sponsorship Envelope`s (`sponsorAddr`, `sponsorSig`, `maxSponsorUnits`, `validUntil`), account-level `QuotaAllowance`s (`PeriodicAllowance` + `AllowedMsgAllowance`), and `ANS-104`-adapted relayer record bundles (`id` computed over unsigned payload per `X33`).
* **Segregated Witness Envelope (`BS08`, `BS23`):** Transactions separate `(UnsignedIntent, E_n)` from `(Signatures, ProofWitness_π)` so `E_n` commits under `tx_envelope_root_64B` for permanent archive indexing while `π` commits under `witness_root_64B` for post-`HARD` pruning.
* **Two-Stage Mempool Ingress Anti-DoS (`BS22`):** Stage A (`< 150 µs` synchronous ingress) enforces `size ≤ 1.5 MiB`, nonce freshness, Era-1 `QuotaAllowance` / Era-2 fee solvency, and `0x03 ML-DSA-87` sender/sponsor signature validity before admitting a transaction to Stage B's bounded multi-core `0x09`/`0x0A` verification worker pool and P2P relay.

### 3D Vector Metering, Tokenless Era-1 Quotas, and Era-2 PoL Tokenomics (Layer 1 — `[Chain-TRD]`)

* **3D Vector Gas + Refundable Storage Quotas (`BS07`, `BS22`):** Adapting `EIP-7706`, blocks enforce independent `[exec_gas, transient_witness_bytes, archive_bytes]` targets and hard caps (`[30M/60M gas, 2 MiB/8 MiB witness, 512 KiB/1.5 MiB archive]` reference profile) with exponential base-fee/quota tâtonnement, plus `99.9%`-refundable `StateSlotQuota` deposits for active `CT-JMT-512` slots.
* **Era 1 (Pre-Token) vs. Era 2 (PoL Native Token) Settlement (`BS22`, `BS25`):**
  - *Era 1:* Zero native token exists; free-path developer installs/publishes spend renewable `QuotaAllowance` credits bound to `IPersonhoodCredentialAdapter` nullifiers and authorized relayers, while paid `T2`–`T4` catalog trades settle principal and protocol fees in external/bridged assets (`USDC`, `ETH`, etc.) via `IPaymentAssetAdapter`.
  - *Era 2:* Launching PoL activates native token minting strictly from (1) **Active Proof-of-Life human existence claims** and (2) **Scarcity-weighted `WindowPoSt` `CT-MERKLE-512-4K-V1` seeder chunk-preservation proofs** (`5,256 B` audit packets), paired with `EIP-7706` congestion base-fee burning, a yield-bearing `StorageFund`, and off-chain voucher channels for market egress bandwidth (preventing self-leech wash-trading of protocol inflation). Optional UCOP `Citizen Share` / personal-currency reserves run strictly as unprivileged `QRVM` contracts.

### 3-Root Block Header, Bounded Proofs, and Quorum RPCs (Layer 1 — `[Chain-TRD]`)

* **3-Root 512-Bit Header & Selective Node Tiers (`LC06`, `BS12`, `BS23`):** Every header commits `state_root_64B` (`CT-JMT-512`), `ancestry_mmr_root_64B` (`MMR`), and `witness_root_64B` alongside `tx_envelope_root_64B`. *Selective-Interest Nodes* hold `< 4 KiB` of active root peaks + owned `CT-JMT-512` branches; *Pruned Full Validators* drop `π` witnesses past the rolling `HARD` window; *Quorum Archive Operators* retain complete `(contract, token_id, interval_index) → E_n` indices.
* **Standardized `ct_getProof` & Quorum Reads (`LC06`, `XA-06`, `BS23`):** JSON-RPC / gRPC endpoints over `RFC 10024` `SecP384r1MLKEM1024` (`0x11ED`) TLS 1.3 + pinned `ML-DSA-87` channels expose finality tiers, `evaluateAuthorizationBatch`, archive `E_n` lookup, and `ct_getProof` (`1.5–3.5 KiB` 512-bit `CT-JMT-512` + `MMR` inclusion/non-inclusion proofs verified directly against `2-of-3` quorum headers).

### Compact Block Relay, Link-Cost Swarm Routing, Social `Merkle-CRDT` Gossip, and ZKP Geo-Tags (Layer 1 P2P & Layer 2 Overlay — `[Network-TRD]`)

* **Layer-1 `0-RTT` Compact Block Relay (`BS24`):** Over PQ-authenticated QUIC (`0x11ED` + `ML-DSA-87`), proposers broadcast `BIP 152`-style `CT-CompactBlock` frames (`header + 8B KMAC nonce + 8B short_txids`, `< 12 KiB`), reconstructing multi-megabyte `T3` blocks in `0` extra RTTs from mempool-verified transactions and using Reed–Solomon erasure-coded witness chunks to heal mempool misses within `< 150 ms`.
* **Layer-2 Nearest-Neighbor + Link-Cost Seeder Selection (`BS16`, `BS20`, `BX09`, `BX12`):** Seeders announce `asset_root_64B → EndpointId` in the Layer-2 DHT and resolve live `QUIC` `ip:port` / relays via signed `Pkarr`/`Iroh` packets (`ISwarmTransportAdapter` also supporting local LAN, Wi-Fi Direct, `Yggdrasil`, and `Reticulum` meshes, `BS17`). Leechers select peers by minimizing `LinkCost(peer) = α·PricePerMiB + β·SmoothedRTT_ms + γ·MeshHopCount + δ·CoarseGeoPenalty(H3_dist)` subject to `BEP-40` `CRC32-C` subnet-diversity priority—harmonizing nearest-neighbor locality with bandwidth transmission pricing.
* **Layer-2 Social `Merkle-CRDT` Gossip (`BS11`, `BS15`, `BS24`, `BX08`):** Non-consensus `CT-METAREF-V1` social posts, threaded comments, reactions, and community boards sync asynchronously across `/chaintorrent/meshsub/1.1.0` (`libp2p GossipSub v1.1` with `P1–P7` peer scoring and `PRUNE` peer exchange) as join-semilattice `Merkle-CRDT` DAGs, splinting cleanly offline and merging deterministically without touching Layer-1 consensus; all feeds, moderation lenses, and vertical views live in Layer 3 (`[App-PRD]`).
* **Layer-2 Subgroup-Indecipherable + Post-Quantum ZKP Geo-Tags (`BS18`, `BS21`, `BX10`):** Public spatial queries apply local **Planar Laplace (`ε`-geo-indistinguishability)** + coarse `Uber H3` truncation (`res 4–6`). Private social circles and `RFC 9420` §11.3 branched subgroups run post-quantum `MLS` (`ML-KEM-1024` + `ML-DSA-87`), derive epoch keys via `§8.5 MLS-Exporter`, strip cleartext `GroupID`/`Epoch` headers (`§16.4.1`), and publish `(blind_rendezvous_16B, nonce_24B, ct_geo_padded)` so unauthorized gossip peers observe only uniform random noise, optionally attaching a post-quantum NIZK (`LNP22` or `RISC Zero` hash-STARK receipt over `C_geo = cSHAKE256-512("CT-GEO-CMT-V1" ‖ h3_cell ‖ r_blind)`) whenever spatial validity or containment must be proved in zero-knowledge.

---

## Security Properties

* **Post-Quantum Transaction and Consensus Unforgeability (`LC01`, `S31`):** No polynomial-time quantum adversary can forge an account signature, validator block vote, or `B_freeze` migration claim without breaking `ML-DSA-87` (`FIPS 204`, Category 5) or `cSHAKE256-512`.
* **BFT Consensus Safety and Non-PoW/Non-PoS Continuity (`LC05`, `BS19`):** With `< 1/3` Byzantine voting power under `IValidatorPowerAdapter` (Era-1 PoA; Era-2 `PoL + WindowPoSt`), two conflicting blocks never both attain `HARD` finality; under network synchrony with `> 2/3` honest voting power, valid sponsored and self-funded settlements finalize within `~1.5–2.0 s` (`≤ 4 s` ceiling).
* **Subgroup-Indecipherable Spatial Privacy (`BS18`, `BS21`):** No observer on the Layer-2 gossip overlay lacking a social subgroup's `MLS-Exporter` epoch key can distinguish a subgroup geo-tag `(blind_rendezvous_16B, nonce_24B, ct_geo_padded)` or its optional post-quantum ZKP from uniform random noise or link it to a `GroupID`.
* **Atomic Verifiable Settlement (`LC02`, `X25`):** Payment release and entitlement interval advancement occur if and only if `0x0A` `ctMlweDeliverVerify` confirms `E_n` deterministically decrypts under the buyer's `0x09`-verified `T1` key to an exact (`c_bar = 1, α_slack = 1`) valid `C12-MP` credential.
* **Replay and Quantum Signature-Malleability Immunity (`X33`):** Re-signing or mauling the classical half of any `RFC 10073` hybrid signature cannot replay an intent, create a duplicate `txid`, or bypass voucher nullifiers.
* **Collision-Resistant State and Identity Binding (`LC04`, `S41`, `X32`):** All account IDs, content roots, key commitments, and transcript hashes provide 256-bit classical and Category 5 post-quantum collision/preimage margins.
* **Censorship Resistance and Read-Path Independence (`LC06`, `R08`, `R13`):** No validator, sponsor, or RPC operator sits on the decryption read path; any single RPC operator's equivocation or censorship is detected and rejected by the client's 2-of-3 quorum view.
* **Non-Deniable Cross-Chain Continuity (`LC09`, `S43`):** Every valid Stage 1 `Base` entitlement and Day-1 `pq_key_commitment` survives `B_freeze` into `Chain_PQ` genesis without online holder action or `secp256k1` bridge trust.

---

## Protocol and Lifecycle Flow

### Phase 1: `Base` Freeze, Snapshot Verification, and `Chain_PQ` Genesis (`LC09`, `S43`)

1. Stage 1 `Base` contracts reach a scheduled (or `Q17a` emergency) `HARD`-finalized block `B_freeze`; in-flight `T2` payment locks without `T3` delivery refund cleanly.
2. The open-source snapshot builder extracts all canonical `asset_root`, namespace alias, parameter-set, entitlement interval, and `pq_key_commitment` records at `B_freeze`, independently re-verifying every embedded `ML-DSA-87` calldata self-signature on rotations and dual-signed `CT-CLAIM-VOUCHER-V1` claims.
3. Validators initialize `Chain_PQ` genesis with the deterministic 512-bit state root of the verified snapshot; offline holders retain ownership immediately under their `ML-DSA-87` commitments.

### Phase 2: Transaction Ingress, Sponsorship, and Mempool Admission

1. A client constructs a canonical intent or settlement payload (`T1`–`T4`, First Finder registration, or `CT-CLAIM-VOUCHER-V1` claim) signed under its admitted `ML-DSA-87` key; for free-path operations, the relayer/sponsor attaches a `Sponsorship Envelope` under policy limits.
2. Receiving nodes validate transaction size (`≤ 1.5 MiB`), nonce freshness, fee/sponsor balance, and `ML-DSA-87` sender/sponsor signatures before admitting the transaction to the propagation pool and scheduling precompile-heavy payloads.

### Phase 3: Compact Block Proposal, Two-Phase Parallel Execution, and BFT Commit

1. The `ABCI 2.0` `PrepareProposal` proposer assembles transactions within 3D vector limits (`[exec_gas, transient_witness_bytes, archive_bytes]`) and broadcasts a `< 12 KiB` `CT-CompactBlock` (`HeaderAndShortIDs`) over PQ-QUIC, healing any mempool misses via Reed–Solomon erasure-coded witness chunks (`BS24`).
2. Validators run parallel multi-core `0x03`/`0x09`/`0x0A` verification followed by `Block-STM` `QRVM` execution, verify the 3-root 512-bit header (`CT-JMT-512` `state_root_64B`, `MMR` `ancestry_mmr_root_64B`, `witness_root_64B`), and exchange `ML-DSA-87` `Prevote`/`Precommit` messages (`ExtendVote` `cSHAKE256-512` `RANDAO`); at `> 2/3` quorum, the block attains `HARD` finality (`~1.5–2.0 s`).

### Phase 4: Verifiable Quorum Reads, Link-Cost Swarm Fetch, and Witness Pruning

1. Conforming clients verify `ct_getProof` (`< 4 KiB` `CT-JMT-512` state proofs) and `evaluateAuthorizationBatch` across 2-of-3 independent RPC endpoints (`XA-06`) at `HARD` within `τ_soft`; sellers observe outbound transfers reaching `HARD` and zeroize in-memory credentials.
2. Leechers resolve `Hash-Card` `asset_root_64B` seeders in Layer 2 via DHT/`Pkarr` and fetch `CT-MERKLE-512-4K-V1` pieces from lowest-`LinkCost` (`RTT + Topology + Geo + Price`) peers; reader devices recover `E_n` from archive RPCs while pruned validators discard `π` witnesses past the rolling retention window.

---

## Security and Operational Considerations

* **Two-Stage Mempool DoS Isolation (`BS22`):** Rejecting invalid `ML-DSA-87` signatures, stale nonces, or unfunded `QuotaAllowance`/fee wrappers in `< 150 µs` (Stage A) before queuing `0x09`/`0x0A` lattice verifiers or P2P relay bounds CPU and bandwidth amplification on `350–676 KiB` `T3` payloads.
* **`ML-DSA-87` Committee Ceiling (`BS03`, `BS19`):** Omitting cached `2,592 B` validator pubkeys from `CommitInfo` caps `LastCommit` at `~294 KiB` (`N = 64`) to `~459 KiB` (`N = 100`); scaling active `PoL` validators past `100` in Era 2 uses multi-shard `p ↔ p0, p1` committee rotation or PQ-STARK vote-signature aggregation rather than unbounded single-header signature lists.
* **State Bloat vs. Archive Separation (`BS07`, `BS22`, `BS23`):** Refundable `StateSlotQuota` deposits bound active `CT-JMT-512` RAM/SSD growth, segregated `witness_root_64B` pruning reclaims `75–85%` of `T3` proof bytes on non-archival nodes, and keeping social `CT-METAREF-V1` traffic and seeder maps off Layer 1 prevents ledger bloat.
* **Claim and Settlement Ordering / MEV:** Because `CT-CLAIM-VOUCHER-V1` binds `claimant_identity` and `T3` binds exact `(buyer, seller, token_id, interval, E_n)`, front-running a claim or stealing a credential envelope reverts by cryptographic construction; mempool ordering affects only First Finder race ties (`State-Locked Escrow Registration`) and latency.
* **Client Determinism in Lattice Precompiles:** Native `0x09`/`0x0A` NTT and norm-bound verifiers must use integer-only, constant-rule arithmetic with strict canonical encoding rejection (no floating-point, no platform-dependent limb behavior).

---

## Network Governance, Upgrades, and Ecosystem Evolution

* **Constitutional Scope Firewall (`BS26`):** Governance is strictly restricted to additive `AdapterRegistry` admissions, 3D vector fee/quota parameters, `IValidatorPowerAdapter` Era-1/Era-2 transition scheduling, and coordinated open-source (`LC09`) binary upgrade heights; no governance action can confiscate bearer `Entitlement`s, rewrite `asset_root` records, or insert a decryption gatekeeper.
* **Adaptive Turnout Timelock + Veto Firewall (`BS26`):** Proposals passing with low voter turnout enter an extended `Pending` timelock (`14 days` baseline, shortening toward `48 hours` only under `≥ 50%` turnout and `≥ 75%` urgent security supermajority). If `≥ 5%` of active `PoL` identities (or Era-1 quorum/validator operators) signal veto opposition during `Pending`, execution freezes (`VetoSignalling`) and requires `≥ 67%` supermajority re-ratification or cancellation.
* **Era 1 → Era 2 Validator Decentralization Trajectory (`BS19`, `BS25`):** `Chain_PQ` launches without PoW or PoS under federated/PoA `IValidatorPowerAdapter` (`N = 21–64`) and activates permissionless `PoL + WindowPoSt Seeder-Retention` validator weighting + PoL-derived native token issuance in V2 via `ABCI 2.0` `ValidatorUpdate` with zero consensus-engine replacement.

---

## Open Problems

All twelve foundational blockchain research tracks (`BQ01`–`BQ12`, `Logs 1–18` in [blockchain-research-notebook.md](blockchain-research-notebook.md)) are closed at the architectural level. Only empirical implementation-phase calibrations remain before `Chain_PQ` mainnet parameter freeze:

1. **Live Precompile & `CT-JMT-512` Hardware Gas Calibration (`Q15`, `[Chain-TRD]`):** Benchmark reference Rust/Go implementations of `0x03`, `0x08`, `0x09`, `0x0A` (both `Regime B` and `Regime A`), and 512-bit `CT-JMT-512` Merkle updates on target validator hardware to lock exact gas constants and Era-1 free-path `QuotaAllowance` replenishment rates.
2. **Era-2 `IPersonhoodCredentialAdapter` Genesis Issuer Set (`[Chain-TRD]` / Governance):** Select the concrete V2 launch combination of post-quantum personhood issuers/ceremonies (e.g., ZK government eID credentials, synchronous human-liveness ceremonies, social-graph vouching) and epochal renewal intervals prior to Era-2 token activation.
3. **Post-Quantum `MLS` Cipher Suite & Geo-ZKP Circuit Standardization (`[Network-TRD]`):** Track IETF `MLS` post-quantum cipher suite registration (`ML-KEM-1024` + `ML-DSA-87` + `SHAKE256`/`KMAC256`) and benchmark `LNP22` vs. `RISC Zero` hash-STARK proving latency on mobile/desktop client hardware for V2 subgroup-private ZKP geo-tags.
