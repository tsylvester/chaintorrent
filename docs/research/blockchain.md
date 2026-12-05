# ChainTorrent Blockchain Specification: Ledger, Consensus, and Execution Framework

## Overview and Invariant Requirements

The ChainTorrent Blockchain Specification defines the distributed ledger, consensus, execution, fee-market, networking, state-storage, and cross-chain migration architecture required to support the Transactable Key Protocol ([cryptography.md](cryptography.md)) and the ChainTorrent application lifecycle ([MVP Scope.md](<MVP Scope.md>), [MVP Application Requirements.md](<MVP Application Requirements.md>)).

*Draft status:* This document is an initial architectural framework organized around the same structural concerns as [cryptography.md](cryptography.md). Settled cryptographic and launch-chain constraints (`LC01`–`LC09`, `S31`, `S43`–`S45`, `X25`, `X27`, `X32`, `X33` in [cryptography-critical-path.md](cryptography-critical-path.md)) are anchored here; open consensus, virtual-machine, networking, storage, and economic mechanisms remain explicitly marked **Required but unresolved** while primary research progresses in [blockchain-research-notebook.md](blockchain-research-notebook.md).

### Statement Classes

Every rule in this specification belongs to exactly one of four classes, matching [cryptography.md, Statement Classes](cryptography.md#statement-classes). Consensus and state-transition engineering is uniquely vulnerable to silent drift where a prototype client default is mistaken for a validity rule, or an unresolved economic mechanism reads as settled prose.

| Class | What it means | What an implementer may do |
| --- | --- | --- |
| **Normative invariant** | a property the chain and its adapters are defined by; violating it breaks ChainTorrent's security, economic, or availability guarantees | nothing — satisfy it |
| **Defined behavior** | a concrete wire format, opcode, precompile, state transition, or consensus rule fixed for deterministic agreement across nodes and clients | implement bit-for-bit as written |
| **Required but unresolved** | the chain must deliver the property, and the protocol mechanism achieving it is under active investigation in [blockchain-research-notebook.md](blockchain-research-notebook.md) | do not invent one silently; resolve in research and promote explicitly |
| **Implementation choice** | a node operator or adapter implementation may satisfy the contract freely without affecting consensus validity or wire interoperability | choose freely among conforming mechanisms |

Two consequences govern chain work. First, any divergence on a **Defined behavior** across validators causes an immediate consensus split. Second, every **Required but unresolved** item blocks mainnet protocol freeze rather than inviting ad-hoc defaults in node code.

### Consensus and Ordering Invariants

* **Consensus Orders Scarcity and Never Holds Secrets (normative invariant):** Consensus establishes the canonical ordering of entitlement mints, grants, payment locks, settlements, claims, and key bindings. Neither validators, proposers, nor contract execution ever generate, hold, or release private decryption material ([cryptography.md, Roles](cryptography.md#terminology)).
* **Post-Quantum Native Authority From Genesis on `Chain_PQ` (normative invariant, `LC01`):** On `Chain_PQ`, transaction sender authentication, validator block/vote signatures, and consensus randomness/leader election must rely exclusively on post-quantum primitives (`ML-DSA-87` primary target), with zero classical signature fallback or temporary classical transaction windows.
* **Deterministic Settlement Tier Monotonicity (normative invariant, `LC05`):** Every chain concrete must map its consensus progression monotonically onto `INCLUDED`, `SOFT`, `HARD`, and `SETTLED` via `ISettlementAdapter`. On `Chain_PQ`, `HARD` finality must complete within interactive bounds (`~1–2 s` target, `≤ 4 s` ceiling) so seller credential destruction at `HARD` bounds dual-decryption lag to a single commit window.
* **Safety Over Premature `HARD` Promotion (normative invariant):** Under network partition or asynchronous delay, `Chain_PQ` must halt `HARD` advancement rather than finalize conflicting histories; a reverted `HARD` checkpoint would cause honest sellers to destroy credentials for transfers that subsequently vanished.

### State and Execution Invariants

* **Collision-Resistant Principal and Address Width (normative invariant, `LC04`, `X32`):** Native account, contract, and identity identifiers on `Chain_PQ` are 64 bytes (`512` bits, Category 5 collision resistance; `≥ 32 B` floor across any admissible PQ chain concrete). Truncated 20-byte key-hash addresses are non-conforming.
* **Native 512-Bit Commitment Alignment (defined behavior for `Chain_PQ`, `S41`):** Storage keys, storage values, stack words, and event topics natively accommodate 64-byte (`512`-bit) raw digests (`asset_root`, `parameter_set_digest`, `envelope_digest`, `key_commitment`, `did_anchor`) without lossy scalar reduction.
* **Delivery-Gated Atomic State Transitions (normative invariant, `LC02`, `LC03`, `X25`):** Ownership of an entitlement changes if and only if the settlement transaction supplies the full recipient envelope `E_n` and delivery proof `π` to contract execution and the bound delivery verifier accepts them in the same atomic state transition that advances the interval counter and settles payment.
* **Signature-Byte Independence of Transaction and Replay Identifiers (normative invariant, `X33`):** Transaction identifiers (`txid`), idempotency keys, and contract replay nullifiers must be computed strictly over canonical unsigned intent fields and explicit sequence nonces/interval counters, never over signature bytes.
* **Deterministic, Metered Precompile Execution (normative invariant):** Every native cryptographic precompile and VM opcode executes deterministically across CPU architectures with bounded worst-case execution time reflected in its resource cost schedule.

### Economic, Fee, and Sponsorship Invariants

* **Read-Path Zero Ledger Cost (normative invariant):** Per-attempt authorization (`evaluateAuthorization` and `evaluateAuthorizationBatch`) is a pure read-only state view requiring zero on-chain transactions, zero gas spend, and zero validator coordination per read.
* **First-Class Fee Sponsorship Separation (normative invariant, `LC07`):** The fee-paying principal (sponsor/paymaster/relayer) is structurally separable from the authorizing principal (identity signer) so newly created developer identities can register bindings, request batched grants, and receive sponsored grants with zero native token balance.
* **Multi-Dimensional Resource Pricing (required but unresolved, `Q15`):** Execution compute, transient settlement proof bytes (`π`), permanently indexed envelope history bytes (`E_n`), and active state-trie bytes impose fundamentally different costs on validators and archive nodes and must be priced without sovereign L1 rollup-rent distortion so free-path dependency closures remain economically sustainable.

### Data Availability, History, and Migration Invariants

* **Permanent Envelope Recoverability vs. Prunable Proofs (defined behavior target, `LC02`, `LC06`):** Every accepted settlement's encrypted credential envelope `E_n` (`52–94 KiB`) must remain deterministically retrievable by `(contract, token_id, interval_index)` from archive history so holders and reader devices can recover credentials without third-party custody, whereas zero-knowledge proof bytes `π` (`170–582+ KiB`) carry no post-finality read value and may be separated for post-`HARD` pruning on non-archival full nodes.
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
| **State Root** | 64-byte (`512`-bit) cryptographic commitment over the global world state at a given block height | committed in every block header; enables light/quorum state proofs |
| **`B_freeze` Snapshot** | canonical `HARD`-finalized Stage 1 `Base` state export at cutover block `B_freeze`, filtered through `ML-DSA-87` calldata self-signature verification | imported once at `Chain_PQ` genesis (`LC09`, `S43`) |

#### Roles

| Role | Responsibility | Authority limit |
| --- | --- | --- |
| **Validator** | proposes blocks, executes deterministic state transitions and precompiles, signs BFT consensus votes under `ML-DSA-87` | cannot forge user intents, censor finalized state under `≥ 2/3` honest stake, or inspect encrypted credentials |
| **Archive / Quorum RPC Operator** | retains full state and indexed `E_n` settlement history; serves `evaluateAuthorizationBatch` and finality references | never trusted unilaterally; clients require 2-of-3 operator quorum (`XA-06`) |
| **Sponsor / Relayer** | co-signs or funds onboarding, batched grant requests, and free-path grant fulfillments under rate/budget policy | cannot alter signed intent payloads, claim entitlements, or gate read-path decryption |

#### Units

| Unit | Definition | Role in resource model |
| --- | --- | --- |
| **Slot / Block** | discrete consensus commit interval (`~1–2 s` target on `Chain_PQ`) | unit of finality progression and `Bounded Lag` |
| **Compute Gas** | deterministic measure of VM opcode and native precompile CPU work | bounds block execution latency (e.g., `125k` gas `0x03` `ML-DSA-87`; `0x0A` `E77` verifier) |
| **Witness / Proof Bytes** | transient `T1` PoP (`75–112 KiB`) and `T3` delivery proof `π` (`170–582+ KiB`) bytes | bounds P2P block propagation bandwidth without permanent state-trie rent |
| **Archive / State Bytes** | retained `E_n` history (`52–94 KiB`) and active 64-byte world-state slots | bounds long-term disk and state-tree memory growth |

---

## Blockchain Primitives

### State Model and Account Architecture

* **Adopted baseline (`theQRL/go-qrl` `QRVM` reference substrate, `S43`, `S45`):** Account-based smart-contract world state (`AddressLength = 64`, `WordBits = 512`, `StorageValue64Length = 64`), supporting both native `ML-DSA-87` accounts and programmable multi-device identity contract accounts (`IKeyCustodyAdapter` root/reader/read-delegate/signer sets keyed by `(scheme_id: uint16, key_commitment: bytes64)`).
* **Required but unresolved:** Whether state-access lists or object-style explicit read/write declarations (cf. Solana / Sui / EIP-2930) should be mandated on `Chain_PQ` transactions to enable parallel `0x03`/`0x09`/`0x0A` precompile verification and non-conflicting entitlement settlement execution across CPU cores.

### Consensus Protocol and Finality Gadget

* **Normative target (`LC01`, `LC05`):** Single-slot Byzantine Fault Tolerant Proof-of-Stake (BFT PoS, `n ≥ 3f + 1`) achieving deterministic `HARD` finality in `~1–2 s` (`≤ 4 s` bound) with `ML-DSA-87` validator signatures and post-quantum leader election / randomness.
* **Required but unresolved (`BQ02`):** Concrete BFT consensus engine selection and adaptation (e.g., CometBFT / Tendermint vs. HotStuff / Mysticeti DAG-BFT vs. replacing `go-qrl`'s 60 s beacon-slot Casper gadget), validator set size ceiling under `4,627 B` `ML-DSA-87` vote signatures (since `ML-DSA-87` lacks non-interactive BLS-style constant-size signature aggregation), equivocation slashing rules, and validator rotation mechanics.

### Execution Environment, Virtual Machine, and Native Precompiles

* **VM baseline (`LC03`, `S43`, `S45`):** 512-bit-word `QRVM` / Hyperion-compatible smart-contract execution with `MaxCodeSize ≥ 65,536 B` and `MaxInitCodeSize ≥ 131,072 B`.
* **Native hashing opcode (`S45`):** 64-byte (`uint512`) `CSHAKE256_512` / `SHAKE256_512` opcode replacing `go-qrl`'s legacy 32-byte `KECCAK256` (`0x20`) bottleneck for storage-slot derivation and on-chain Merkle commitments.
* **Required native precompiles (`LC01`, `LC02`, `LC08`, `Q15`):**
  - `0x03` `mldsaVerify`: pure `FIPS 204` `ML-DSA-87` (`125,000` gas reference) and `ML-DSA-65` with `ctx` (`0..255 B`) and weak-key rejection.
  - `0x06` `shake256hash` & `0x08` `kmac256`: variable-length `FIPS 202` `SHAKE256` and `SP 800-185` `KMAC256` (`2,208` gas reference for short derivations).
  - `0x09` `ctMlwePopVerify`: buyer `T1` `Module-LWE` short-key proof-of-possession verifier (`75–112 KiB` QROM proof).
  - `0x0A` `ctMlweDeliverVerify`: native 7-layer incomplete NTT (`p, q_2 ≡ 5 mod 8`, `p | q`) / radix-`2^{18}` Montgomery verifier for `LNP22` (`E77`) + `E81` `I_ν`-omitted `MLWE` stream envelope + `E84` 4-round 512-bit QROM Fiat–Shamir exact (`c_bar = 1, α_slack = 1`) delivery proofs (`~0.29–0.57 ms` 3 GHz scalar CPU in Regime B).
  - `0x0B` `p256Verify` & `p384Verify`: isolated contract-only verification for upstream `ECDSA P-256` (`npm`) / `P-384` ingest attestations (`LC08`) and `RFC 10073` hybrid-floor contract signers (`S40`), strictly forbidden for transaction sender authentication.
* **Required but unresolved:** Exact gas calibration schedule across `0x08`–`0x0B`, whether `0x0A` wires both `Regime B` (`MLWE + MSIS`) and `Regime A` (plain `MLWE` tall statistically binding) at genesis, and whether `Chain_PQ` omits pairing precompiles entirely (`Alternative B` pure-PQ only) or exposes EIP-2537 `BLS12-381` for optional `Alternative D`.

### Transaction Format, Mempool, and Sponsorship Envelope

* **Payload and signature rules (`LC02`, `LC07`, `X33`, `S44`, `S45`):** `txMaxSize ≥ 1.5 MiB` to carry single-transaction atomic `T3` settlements across all verified Cat 3/5 ROM and QROM regimes; `txid` computed strictly over canonical unsigned payload + explicit nonce (`X33`); first-class sponsorship fields (`sponsorAddr`, `sponsorSig`, `maxSponsorFee`, `validUntil`) alongside contract-account support.
* **Required but unresolved (`BQ03`, `BQ05`):** Two-stage mempool validation rules (fast `ML-DSA-87` + balance/sponsorship pre-check before queuing `0x09`/`0x0A` verification) to prevent CPU/bandwidth DoS from invalid `350–676 KiB` proofs, and witness/envelope payload segregation (`E_n` vs. prunable `π`).

### Fee Market, Resource Metering, and Native Token Economics

* **Required but unresolved (`BQ03`, `BQ06`, `Q15`):** Multi-dimensional EIP-1559-style or localized fee-market design pricing compute gas, transient proof bytes, permanent archive `E_n` bytes, and active state storage (`storage deposit / rent` vs. one-time fee); validator staking yield, issuance/burn curve, slashing distribution, and alignment with post-MVP seeder compensation ([cryptography.md, Seeder Compensation](cryptography.md#seeder-compensation)).

### P2P Networking, Block Propagation, and State Commitment Tree

* **Required but unresolved (`BQ04`, `BQ05`):** Authenticated post-quantum P2P transport handshake, compact-block / erasure-coded turbine/chuck propagation for multi-megabyte blocks containing concurrent `T3` lattice proofs under a `~2 s` slot budget, 512-bit Merkle/SMT state-tree structure over `cSHAKE256-512`, and historical witness pruning policy.

### RPC, Quorum State Reads, and Archive Indexing

* **Defined boundary (`LC06`, `XA-06`, `Q17h`):** JSON-RPC / gRPC state-read interface exposing block finality tier (`INCLUDED` / `SOFT` / `HARD` / `SETTLED`), paginated `evaluateAuthorizationBatch` view execution, deterministic `(contract, token_id, interval_index) → E_n` archive lookup, and `RFC 10024` `SecP384r1MLKEM1024` (`0x11ED`) TLS 1.3 + pinned `ML-DSA-87` daemon channels.
* **Required but unresolved:** Standardized state-proof format (`eth_getProof` 512-bit analogue) allowing light/daemon quorum clients to verify `evaluateAuthorization` directly against block-header state roots rather than relying purely on full-RPC execution agreement.

---

## Security Properties

* **Post-Quantum Transaction and Consensus Unforgeability (`LC01`, `S31`):** No polynomial-time quantum adversary can forge an account signature, validator block vote, or `B_freeze` migration claim without breaking `ML-DSA-87` (`FIPS 204`, Category 5) or `cSHAKE256-512`.
* **BFT Consensus Safety and Bounded Finality (`LC05`):** With `< 1/3` Byzantine stake, two conflicting blocks never both attain `HARD` finality; under network synchrony with `> 2/3` honest stake, valid sponsored and self-funded settlements finalize within the published latency bound.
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

### Phase 3: Block Proposal, Parallel/Deterministic Execution, and BFT Commit

1. The slot proposer assembles non-conflicting transactions within block gas and witness-byte ceilings and broadcasts the proposal (using compact/erasure-coded propagation — *mechanism unresolved, `BQ05`*).
2. Validators execute state transitions and `0x03`/`0x06`/`0x08`–`0x0B` precompiles deterministically, verify the resulting 64-byte state root, and exchange `ML-DSA-87` BFT votes; upon `≥ 2/3` commit quorum, the block attains `HARD` finality (`~1–2 s`).

### Phase 4: Quorum State Reads, Envelope Recovery, and Witness Pruning

1. Conforming clients query 2-of-3 independent RPC endpoints (`XA-06`) for `evaluateAuthorizationBatch` at `HARD` (or deployment-declared `minSettlementTier`) within `τ_soft`; sellers observe outbound transfers reaching `HARD` and zeroize in-memory credentials.
2. New reader devices fetch `E_n` by `(contract, token_id, interval_index)` from archive RPCs; pruned full nodes discard finalized `π` proof witnesses after the configured retention window while preserving `E_n` and world state.

---

## Security and Operational Considerations

* **Large-Proof Mempool DoS:** A `350–676 KiB` `T3` transaction rejected late in execution wastes P2P bandwidth and CPU; mempool ingress ordering, sender/sponsor stake or fee-precharge rules, and peer scoring must bound unverified byte amplification (`BQ03`, `BQ05`).
* **`ML-DSA-87` Consensus Signature Bandwidth:** Unlike BLS12-381 signatures (`48–96 B`, constant-size aggregation), `ML-DSA-87` signatures are `4,627 B` each and do not natively aggregate (`100` validators = `~452 KiB` of raw commit signatures per 2 s block unless bounded by committee sizing, threshold lattice schemes, or succinct PQ aggregation — `BQ02`).
* **State Bloat vs. Historical Envelope Growth:** Active world state (kept in fast SSD/RAM by all validators) must be protected against unbounded dust growth via storage deposits or rent (`BQ03`), distinct from append-only `E_n` archive logs.
* **Claim and Settlement Ordering / MEV:** Because `CT-CLAIM-VOUCHER-V1` binds `claimant_identity` and `T3` binds exact `(buyer, seller, token_id, interval, E_n)`, front-running a claim or stealing a credential envelope reverts by cryptographic construction; mempool ordering affects only First Finder race ties (`State-Locked Escrow Registration`) and latency.
* **Client Determinism in Lattice Precompiles:** Native `0x09`/`0x0A` NTT and norm-bound verifiers must use integer-only, constant-rule arithmetic with strict canonical encoding rejection (no floating-point, no platform-dependent limb behavior).

---

## Network Governance, Upgrades, and Ecosystem Evolution

*Framed for architectural completeness; governed by research resolution in [blockchain-research-notebook.md](blockchain-research-notebook.md).*

* **Explicit Coordinated Upgrades vs. Forkless Runtime Blobs:** How `Chain_PQ` ships new precompiles or consensus parameter updates while preserving `LC09` open-TCB auditability (`BQ07`).
* **`AdapterRegistry` Lifecycle:** Adding successor cryptographic verifiers (`Regime A` fallback, future succinctly folded lattice proofs, or post-`P-256` upstream registry verifiers) without migrating `Registry` or `Entitlement` state.
* **Validator Decentralization Trajectory:** Transitioning from launch validator set to permissionless PoS delegation/staking without compromising `~2 s` BFT finality (`BQ02`, `BQ06`).

---

## Open Problems

Tracked and investigated in [blockchain-research-notebook.md](blockchain-research-notebook.md):

1. **BFT Consensus & Validator Signature Scaling (`BQ02`):** Reconciling `~1–2 s` single-slot BFT finality with `4,627 B` non-aggregatable `ML-DSA-87` validator votes across a decentralized validator set.
2. **Multi-Dimensional Fee Market & `Q15` Free-Path Subsidy (`BQ03`):** Designing separate fee dimensions for compute gas, prunable `π` proof bytes, permanent `E_n` archive bytes, and state-slot deposits so sponsored developer installs remain cheap while spam is expensive.
3. **512-Bit State Trie, Parallel Execution, & Witness Pruning (`BQ04`):** Selecting the 64-byte-digest state commitment structure (Merkle Patricia vs. Sparse Merkle Tree vs. flat state + Merkle commitment), parallel transaction scheduling (explicit access lists vs. optimistic OCC), and `E_n` vs. `π` storage split.
4. **High-Throughput P2P Block Propagation (`BQ05`):** Propagating multi-megabyte blocks carrying concurrent `350–676 KiB` `T3` settlements globally within a `~2 s` BFT slot budget (compact blocks / erasure-coded turbine / witness-separated gossip).
5. **Native Tokenomics, Staking, & Seeder Compensation Alignment (`BQ06`):** Connecting validator security economics, fee burn/redistribution, storage deposits, and V2 Sybil-resistant seeder retention/compensation stake.
6. **Governance, Upgrade Model, & `B_freeze` Cutover Tooling (`BQ07`):** Specifying deterministic `Base → Chain_PQ` snapshot verification, validator coordination, and upgrade governance.
