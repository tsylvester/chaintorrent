<!-- Template: synthesis_system_architecture.md -->
# Architecture Summary
How the ChainTorrent MVP and its post-quantum cryptographic readiness are designed, synthesized from [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), the [MVP Execution Trace](../research/MVP%20Execution%20Trace.md), and the upstream planning baseline: the [revised business case](business-case-revised.md), [feature specifications](feature-spec.md), [success metrics](success-metrics.md), [technical approach](technical-approach.md), [technical feasibility assessment](technical-feasibility.md), [non-functional requirements review](non-functional-requirements.md), [risk register](risk-register.md), [dependency map](dependency-map.md), and [product requirements](product-requirements.md).
Those documents and the repository governance standards in [docs/agents](../agents/) are authoritative; this document arranges them as a system design and predicates nothing on descendant planning or implementation artifacts.

The system is a protocol client and its supporting off-read-path services. Each deployment produces one canonical ciphertext plus one public header sidecar per live parameter set, seeded to a peer swarm and committed on chain by three 64-byte (`512`-bit) verified-streaming Merkle roots: ciphertext and sidecar under the deployment's publisher-selectable `commitment_scheme_id`, and `Public` plaintext universally under `CT-MERKLE-512-4K-V1` (`4 KiB` leaves over `cSHAKE256-512` on raw bytes alone, decoupled from per-deployment piece geometry).

An entitlement is a single-owner bearer asset bound to the asset rather than to any deployment: the initial delivery ships the full post-quantum cryptographic suite (`lattice-capability`, `concrete-kem-c12-mp`, `concrete-kem-dual-c12-bls12-381`, `concrete-envelope-{mlwe,ml-kem-pairwise}`, `concrete-proof-lnp22-ve`, `concrete-signature-ml-dsa-87`) alongside the public-plaintext `Base` launch deployment (`adapter-chain-base`, restricted strictly to `$0.00` already-public plaintext plus the already-public open-source project dogfood package, `LC-03`, `S23`) and stores mandatory initial `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation-guarded, `X33`) anchors while deferring post-quantum target-chain (`Chain_PQ`) integration and confidential paid catalogs to V2+ behind `chain-port`. Each ownership interval receives a native credential inside settlement, and every decryption attempt is authorized locally from a fresh quorum state view with zero read-path services.

# Architecture

## Layers and the decentralization boundary

The specification defines decentralization per layer and draws one boundary from it: a centralized service may exist as a convenience, business, gateway, indexer, or application, but no service may become an unavoidable authority over a property the protocol defines as decentralized. Content distribution, entitlement ownership and transfer, transaction ordering, decryption authorization, content governance, and discovery are decentralized in stated senses; content identity is rights-holder asserted. The relayer, claim verifier, and project seed host are permitted by that rule and named as scaffolding.

## Implementation rings

Every workspace package holds **flat child node folders** directly beneath its library module root (`src/lib.rs` in Rust; `src/` in TypeScript) with zero nested node folders, zero `provides`/`index` barrel files, and zero package-root re-exports ([workplan-structure.md](../agents/standards/structure/workplan-structure.md), [boundaries.md](../agents/standards/structure/boundaries.md)). Packages partition strictly across three dependency rings with compile-time edges pointing downward to upstream ports and products ([families.md](../agents/standards/families.md), [dependency-map.md](dependency-map.md)):

- **Upstream shared-product, algebraic-capability, and family-port ring.** Multi-family boundary products live in shared-product packages (`boundary-wrappers`, `protocol-products`) with zero host, chain SDK, wallet, transport, or storage dependencies; operations over algebraic value types live in algebraic-capability packages (`canonical-codec`, `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`) below the concretes generic over them; and every bounded product transform or process boundary defines a family-port package (`*-port`, including application plan-stage ports `*-stage-port`) exposing zero concrete or vendor types.
- **Concrete and adapter implementation ring.** Each selectable in-process concrete (one thin package per concrete identifier) and each process-boundary adapter (`concrete-*`, `adapter-*`) is its own package depending strictly inward on its family port, declared inner-call family ports, shared products, algebraic capabilities, and wrapped third-party libraries (keeping vendor types and external-runtime smart-contract counterparts private). Zero production code outside composition roots imports a concrete or adapter package.
- **Orchestrator and composition-root ring.** `plan-orchestrator` (`error`, `plan_intake`, `fold`, `saga_runner`, `completer`) and `settings-catalogue` depend solely on upstream products and family ports, while deployable and developer composition-root packages (`apps/*` in Rust; `shells/*` in TypeScript) wire concretes and adapters into named plans, initialize the direct workspace instrumentation collector, and execute named plan tests.

## Family ports, product wrappers, pre-fold DAG fold, and saga custody

- **Families versus algebraic capabilities.** A family is a bounded transform from named input products to named output products behind a dynamically dispatchable port package (`*-port`), ordered leaf-to-entry across flat node folders: `declaration` → `error` → `dyn`-compatible `port` → `acceptance` → `call` (exporting producer/consumer contract runners behind `test-support`), plus `reconcile` (where irreversible) and a stateful in-memory `port_substitute` with a reusable port-contract runner behind `test-support` ([families.md](../agents/standards/families.md), [mocks.md](../agents/standards/testing/mocks.md)).
  Lattice/Gaussian/proof arithmetic (`lattice-capability`), curve/scalar arithmetic (`pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`), and canonical byte codecs (`canonical-codec`) operate over value types and are algebraic capabilities rather than families; each selectable curve/backend or lattice instantiation has its own concrete identifier and thin `concrete-*` package stating the capability choice as a closed form property checked by the fold, while pure-PQ packages carry zero `pairing-capability` dependency.
- **Product wrappers, secret wrappers, and single-use custody.** Every product crossing a family boundary is a closed bounded form descriptor plus a private canonical encoding in `protocol-products`, built solely via its owning form encoder and read solely via its receipt-decoder conformance check after family `acceptance` succeeds ([types.md](../agents/standards/code/types.md)). Secret-bearing encodings and typed-view properties stay inside `boundary-wrappers/secret_wrapper` (zeroizing on drop, exposing keyed digests for idempotency fingerprinting without raw-byte exposure, and rendering only form descriptors in `Debug`/`Display` and `toString`/`toJSON`/inspect), while single-use products cross inside move-only `!Clone` `boundary-wrappers/single_use_wrapper` instances borrowed during decode and committed once upon durable store custody or non-irreversible output emission.
- **Five-phase composition-root lifecycle.** No runtime side effect or non-service-reading construction precedes plan admission ([dependency-injection.md](../agents/standards/code/dependency-injection.md)):
  - *Plan intake & settings admission:* `plan-orchestrator/plan_intake` narrows untrusted configuration, maps member names to typed identifiers by total spelling, refuses declaration-graph inner-selection cycles (`CompositionRefusal`), and runs every member's `settings` admission (including zero-setting admissions refusing extra keys, `ConfigurationRefusal`).
  - *Pre-fold declaration collection:* The composition root collects static declarations and constructs ahead of the fold **only** read-only `service_declaration` readers on `adapter-chain-base` (`ServiceDeclarationRefusal` on failure, zero mutations).
  - *The DAG fold:* `plan-orchestrator/fold` folds the plan over declarations and plan parameters alone, running per-stage family `acceptance`, checking inner service-adapter form expectations, enforcing single-use single-consumer uniqueness and crash-repetition admission, and verifying `compensable`/`terminal`/`resumable` finality ordering across the DAG.
  - *Post-fold construction & wiring:* Once admitted, the composition root constructs remaining concretes and adapters deepest-inner-first, passing each concrete solely its own declared inner family `call` and passing each stage's `call` its constructed members keyed by identifier.
  - *Driving adapters & saga execution:* Driving adapters (`adapter-package-host-npm`, `adapter-ipc-*`, service listeners) validate inbound messages against fold-admitted intake forms (`ValueRefusal` on mismatch) and invoke `plan-orchestrator/saga_runner`. Irreversible stages record `StageIdempotencyKey`, keyed-digest `InputFingerprint`, `at-rest-cipher-port`-encrypted single-use custody, and explicit `IntentNonce`/`VoucherNonce` (`X33`) under monotonic `FencingToken` leases in `idempotency-store-port`, write data-only outcome records on settlement, compensate provisionally committed stages in reverse topological order on later refusal, and reconcile lapsed leases via `plan-orchestrator/completer`, family `reconcile` entrypoints, and `operator-escalation-port` ([errors-and-returns.md](../agents/standards/code/errors-and-returns.md)).

## Context view

```mermaid
flowchart TB
    subgraph machine["Developer machine"]
        direction TB
        pm["npm / pnpm / yarn / bun"]
        ext["shells/vscode-extension (TypeScript shell)"]
        boot["shells/npm-bootstrap (npx chaintorrent)"]
        desk["apps/desktop (Tauri 2)"]
        cli["apps/cli (clap)"]
        inst["apps/installer: pre-fold DAG fold & compensable onboarding/repair/update/uninstall sagas"]
        daemon["apps/daemon: plan-orchestrator pre-fold DAG fold, saga_runner & completer; package host, CAS, resolution, First Finder, authorization, decryption, seed-host control, SI-20 cache-only mode"]
        custody["Custody store (adapter-custody-keyring + concrete-custody-q17g-pairing)"]
        idem["Idempotency & saga store (adapter-idempotency-store-redb + adapter-at-rest-cipher-aes-gcm)"]
        cas["Plaintext CAS (adapter-cas-filesystem, CT-MERKLE-512-4K-V1)"]
        cstore["Ciphertext store (adapter-seed-host-owned / rqbit)"]
        pm -->|registry protocol| daemon
        ext --> inst
        boot --> inst
        ext -->|authenticated XA-02 IPC| daemon
        desk -->|authenticated XA-02 IPC| daemon
        cli -->|authenticated XA-02 IPC| daemon
        daemon --> custody
        daemon --> idem
        daemon --> cas
        daemon --> cstore
    end

    subgraph swarm["Peer swarm"]
        peers["Other daemons and BitTorrent-compatible clients"]
        seedhost["apps/seed-host (XA-11 TLS 1.3)"]
    end

    subgraph chain["Base ($0.00 public launch + Day-1 bytes64 ML-DSA-87 PQ anchors)"]
        contracts["Private chain-adapter counterpart (adapter-chain-base Solidity suite): registry, decoupled commitments, parameter sets, PoP envelope keys, entitlements, escrow, CT-CLAIM-VOUCHER-V1 claims, AdapterRegistry verifiers (Base pairing & RIP-7212 P-256 precompiles)"]
        rpc["Quorum RPC nodes (chain-port/quorum_view 2-of-3 agreement)"]
    end

    subgraph services["Off-read-path project services (XA-11 RFC 10024 TLS 1.3 0x11ED/0x11EC + pinned ML-DSA-87)"]
        relayer["apps/relayer (sponsorship)"]
        verifier["apps/claim-verifier (vouchers)"]
        site["Static education site + apps/wasm-demo"]
    end

    upstream["npm registry (adapter-ingest-npm, ECDSA P-256 attestation)"]

    daemon <-->|ciphertext and sidecars by bytes64 root| peers
    daemon <-->|ciphertext and sidecars by bytes64 root| seedhost
    daemon -->|2-of-3 quorum views, explicit-nonce settlements| rpc
    rpc --> contracts
    daemon -->|as-is tarball, release attestation, metadata| upstream
    daemon -->|sponsored binding + PQ anchor, batched grant requests, free mints| relayer
    relayer --> contracts
    daemon -->|CT-CLAIM-VOUCHER-V1 vouchers| verifier
    verifier --> contracts
```

## The cryptographic construction, stated once

**Security floor, symmetric cipher, sponge TCB, and decoupled Merkle commitments (`P16`, `Q11`, `Q17a`–`Q17c`, `S40`, `S41`).** NIST Category 5 is the primary target and Category 3 is the minimum floor; pure post-quantum is the primary target and classical+PQ hybrid is the minimum floor, pairing Category 5 hybrids strictly with **`P-384`** (`0x11ED`, `0x0051`, OID `.49`; `X25519MLKEM768` `0x11EC` confined to the Category 3 TLS floor). Payload encryption uses `AES-256-CTR` (`64`-bit IV ‖ `64`-bit block counter, Category 5).

Digests, XOF, and KDF standardize on raw `64`-byte (`512`-bit) non-scalar byte digests (`2` EVM words), `SHAKE256` XOF (`FIPS 202`), and **`cSHAKE256-512` + `KMAC256` (`NIST SP 800-185`)** in a single `Keccak-f[1600]` sponge TCB (`419.5 MiB/s` 1-core leaf hash, `2.96 µs` KDF, `E93`). Streaming commitments use **`CT-MERKLE-512-4K-V1`** (`4 KiB`-leaf 512-bit tree, `3.125%` outboard, `u64le(i)` leaf index, `u64le(total_len)` in `is_root`, `0`-byte root check, `Public`/`Keyed`/`Absent`) with universal content-identity decoupling: `Public` `asset_root` and local CAS keys are universally `CT-MERKLE-512-4K-V1` over raw bytes alone, while per-deployment `ciphertext_root` and `sidecar_root` `commitment_scheme_id` are publisher-selectable.

**Post-quantum cryptographic suite (`lattice-capability` + `concrete-kem-c12-mp` + `concrete-envelope-mlwe` + `concrete-proof-lnp22-ve`, `S35`–`S39`, `S44`, `S45`, `E93`, `E94`).** Over `R_p = Z_p[X]/(X^{256}+1)` (`p ≡ 5 mod 8`), `concrete-kem-c12-mp` (`Alternative B` asset scope, zero `pairing-capability` dependency) generates `[MP12]` trapdoor `T_0` as issuance secret (`A = [A_0 | A_1]`, `A_0 = [I_ν | ...]`, public `z_pub = (z_top, 2, m_2)` or Planted-Bézout `(1+fg, f)` tail, `R_Z` erased), stores `e_{rest} = (a_{tail}, b_1, b_2)` (`26.9–32.3 KiB` Cat 3 / `35.0–44.6 KiB` Cat 5) reconstructing `a_head` mod `p`, reissues via 1D integer Gaussian `e' = e + r·z_pub` keeping `(2a - z_top·b_1, m_2·b_1 - 2b_2)` **identically constant across `∞` resales** (`R09`), and verifies `SHAKE256`-derandomized `FO` capsules (`45.6–53.7 KiB` Cat 3 / `61.2–75.8 KiB` Cat 5, `~1.5–1.8%` of `4 MiB` piece groups) in **0 extra sidecar bytes**.

`concrete-envelope-mlwe` registers `Module-LWE` `(seed_B, t_B)` (`3.8–6.6 KiB`) with mandatory `T1` short-key PoP (`75–112 KiB` QROM) and masks `e_{rest}` in `52.5–94.1 KiB`, while `concrete-proof-lnp22-ve` proves exact (`c_bar = 1, α_slack = 1`) linear validity over `Z` via `E77` `ABDLOP` binary-decomposition norm proofs and `E84` 512-bit round-chained QROM Fiat–Shamir (7-layer NTT or `d_{zkp}=128` radix-`2^{18}` `uint64` split, zero outer `FS[Π^t]` repetition `X31`): **1-step deterministic buyer decryption and zero `E_o` envelope chaining across mint and sale** (`223–350 KiB` Regime B QROM at `~0.29–0.57 ms` 3 GHz verifier CPU; `422–676 KiB` Regime A QROM), independently confirmed within `< 5.1%` (`E94`).

**Classical `Base` public-plaintext launch suite and optional `Alternative D` (`S23`, `S32`).** Per-curve thin concrete packages (`concrete-kem-bb1-{bls12-381,bn254}-{arkworks,halo2curves}`, `concrete-envelope-elgamal-*`, and `E_o`-chained `concrete-proof-schnorr-*` generic over algebraic-capability packages `pairing-capability`, `hash-to-scalar-capability`, and `pairing-protocol-capability`) rest on SXDH + decisional BDH-3b (preserving QROM delivery soundness `S24` while losing confidentiality retroactively to quantum adversaries `S23`), confining classical `Base` strictly to `$0.00` public plaintext (plus the public dogfood package), while **`Alternative D`** (`concrete-kem-dual-c12-bls12-381` `C11a` + `C12-MP` `KMAC256` dual-PRF combiner, `S32`) preserves optional classical `tokenId` attribution (`S27`, `X34`).

# Services

Every network service the project operates sits off the read path as replaceable scaffolding, while empirical calibration and full-stack multi-participant E2E runs execute in unshipped downstream composition roots (`publish = false`).

| Composition root | Runtime & distribution | Responsibility | What it must never become |
| --- | --- | --- | --- |
| `apps/daemon` (local daemon & package host) | Shipped Rust service (`tokio`), single instance per machine | Driving loopback npm registry and `XA-02` IPC endpoints, `plan-orchestrator` fold/saga/completer execution, `CT-MERKLE-512-4K-V1` CAS, encrypted acquisition, credential custody, per-attempt quorum authorization, decryption, seed-host control, and direct instrumentation collector | A component another machine depends on |
| `apps/relayer` (relayer / paymaster) | Shipped Rust service (`XA-11` `rustls` `RFC 10024` TLS 1.3 `0x11ED`/`0x11EC`, pinned `ML-DSA-87`), ERC-4337 EntryPoint v0.7 on `Base` | Orchestrates free-path sponsorship plans (`plan-orchestrator`), batched grant requests/fulfilments, initial `(scheme_id, key_commitment: bytes64)` + `pq_key_commitment` binding, and device admission/revocation under global per-window budgets, liability caps, and per-identity limits (`LC-10`, `RO-01`) | Anything on the paid path (`RO-02`) or the read path |
| `apps/claim-verifier` (claim verifier) | Shipped Rust service (`XA-11` TLS 1.3 `0x11ED`/`0x11EC`) | Orchestrates claimant verification against npm metadata, Sigstore provenance, and GitHub OAuth; emits `CT-CLAIM-VOUCHER-V1` under `ML-DSA-87` (`ctx = "chaintorrent.claim-voucher.v1"`), spending `voucher_nonce` explicitly (`X33`) against revocable `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)` keys and dual-signing on `Base` (`PC-03`, `PC-07`) | A single mandatory authority; it is one implementation behind `claim-verifier-port` |
| `apps/seed-host` + static site + `apps/wasm-demo` | Shipped Rust service (`XA-11` TLS 1.3 `0x11ED`/`0x11EC`) plus static site and `wasm-bindgen` browser read-path root | Persistent first seeder and credential-holding asset-scope grantor (`SW-08`) of the core closure; optional relayer and discovery endpoint; no-account education site and shared-crate browser read-path demonstration | A privileged seeder or a host any client must reach |
| `apps/calibration` (empirical calibration root) | Unshipped developer-only Rust composition root (`publish = false`, excluded from end-user installers) | Strictly downstream of all application ports, concretes, adapters, and plans: drives async multi-plan sweeps across classical and post-quantum suites and `Base` Sepolia, capturing gas/timings, tuning `16 KiB` / `4 MiB` piece-group defaults, and emitting JSON release evidence (`CD-07`, `AS-21`) | An upstream owner of parallel transforms, hex vector files, or `CR-*` application requirements |
| `apps/harness-demo` (full-stack E2E runner) | Unshipped isolated Rust E2E composition root (`publish = false`, executed outside package checks per [e2e.md](../agents/standards/testing/scopes/e2e.md)) | Multi-participant `Anvil` / `Base` Sepolia runner, fault injection, Day-1 `bytes64` `pq_key_commitment` & `ML-DSA-87` rotation-guard verification, and clean-machine `AS-01`–`AS-30` verification (`XA-05`, `XA-07`) | An owner of application requirements or a substitute for package unit/contract/plan checks |

Deferred services, recorded so their boundaries are designed now: an account service owning onboarding state, preferences, a device roster, and optionally an end-to-end encrypted recovery backup of `holder_seed` (never an entitlement); an outbound-only `XA-11` rendezvous relaying sessions pinned under pure `ML-DSA-87` keys; a remote head over `XA-02` IPC; and a hosted instance declared as a separate read-path-dependent mode.

# Components

Grouped strictly by the three architectural package rings ([boundaries.md](../agents/standards/structure/boundaries.md), [families.md](../agents/standards/families.md), [dependency-map.md](dependency-map.md)).

**Upstream shared-product and algebraic-capability packages (not families).** Pure Rust packages at the root of the workspace graph with zero process-boundary dependencies:

| Package | Architectural role | Flat child node folders & owned contract |
| --- | --- | --- |
| `boundary-wrappers` | Shared-product | `secret_wrapper` (zeroize-on-drop, keyed digest for idempotency fingerprinting, form-descriptor-only `Debug`/`Display`, test-only constant-time equality), `single_use_wrapper` (move-only `!Clone`, borrow-only receipt decode, single `commit`), `idempotency_primitives` (`StageIdempotencyKey`, monotonic `FencingToken`, `InputFingerprint`, data-only outcome-record envelopes) |
| `canonical-codec` | Algebraic-capability | `field_frame` (`FieldFrame` + `ICanonicalWordCodec` deterministic field-count and per-index field-kind framing), `evm_abi` (32-byte word canonical EVM ABI via pure-data `alloy-primitives` + `alloy-sol-types`, `bytes20` and two-word `bytes64`) |
| `protocol-products` | Shared-product | `deployment_identity`, `piece_geometry`, `merkle_commitment`, `key_commitment`, `swarm_locators`, `credential_forms`, `capsule_and_key_forms`, `envelope_and_pop_forms`, `delivery_statements`, `intent_and_voucher_forms`, and `compatibility_suite`: closed bounded form descriptors, private canonical encodings, form encoders, receipt-decoder conformance checks, and `test-support` multi-sample seeded form builders + shrinking malformed-encoding generators with persisted regression replay |
| `lattice-capability` | Algebraic-capability | `ntt_ring` (`bench.rs`), `discrete_gaussian` (`bench.rs`), `mp12_trapdoor` (`bench.rs`), `c12_mp_kem`, `abdlop_commitment`, `mlwe_envelope_pop`, `lnp22_ve_prover`, and `lnp22_ve_verifier`: pure-Rust structured-lattice (`R_p = Z_p[X]/(X^{256}+1)`), `[MP12]` trapdoor, `ABDLOP`, short-key PoP, and `E77`+`E84` QROM Fiat–Shamir operations with zero `pairing-capability` dependency |
| `pairing-capability` | Algebraic-capability | `pairing_trait` (`IPairingCapability` generic trait with `&self, params, payload` methods and curve/verifier-form/target-encoding identifiers) plus `{bn254,bls12_381}_{arkworks,halo2curves}` implementations proven against exact `(p^12 - 1)/r` Miller-loop and CFRG vectors (`CR-10`, per-folder `bench.rs`) |
| `hash-to-scalar-capability` | Algebraic-capability | `scalar_hash_trait` (`IHashToScalarCapability` mapping domain-tagged bytes into a `params`-named scalar modulus with zero `pairing` dependency) and `keccak256_scalar` (`bench.rs`) |
| `pairing-protocol-capability` | Algebraic-capability | `bb1_kem`, `elgamal_envelope`, `schnorr_prover`, and `schnorr_verifier`: generic classical Boneh–Boyen KEM, pairing ElGamal + Schnorr PoP, and `E_o`-chained Schnorr delivery-proof prover/verifier arithmetic generic over `IPairingCapability` and `IHashToScalarCapability` |

**Upstream family-port packages (`*-port`) and separate implementation-ring packages (`concrete-*`, `adapter-*`).** Each family-port package holds flat leaf-to-entry folders (`declaration` → `error` → `dyn`-compatible `port` → `acceptance` → `call` → `reconcile` where irreversible → `test-support` `port_substitute` and contract runners); each concrete or adapter package (`settings` → `declaration` or `service_declaration` → `error` → `concrete` or `adapter`) wraps one selectable implementation and is imported solely by composition roots:

| Family-port package | `dyn`-compatible port & family surface | Separate `concrete-*` / `adapter-*` package(s) | Declared form, inner-call, & finality properties |
| --- | --- | --- | --- |
| `entropy-port` | `IEntropyPort` returning `secret_wrapper` random byte products + `port_substitute` | `adapter-entropy-os` (`getrandom`/`rand_core`, zero-setting admission refusing extra keys) | Draw-width bounds (`CR-05`) |
| `clock-port` | `IClockPort` for lease issue times, `τ_soft`/`τ_wallet` freshness, and retry windows + advancing `port_substitute` | `adapter-clock-os` | Monotonic and wall-clock timestamp forms (`XA-06`, `XA-10`) |
| `filesystem-port` | `IFilesystemPort` for principal-permissioned directories, reads, atomic temp-then-rename writes, `reconcile`, + `port_substitute` | `adapter-filesystem-os` | Path/permission forms; `compensable`/`resumable` finality (`SI-05`, `PR-04`) |
| `idempotency-store-port` | `IIdempotencyStorePort` enforcing monotonic `FencingToken` leases, single-use custody, and data-only outcome records + `port_substitute` | `adapter-idempotency-store-redb` (`redb` over `clock-port`, `filesystem-port`, `at-rest-cipher-port`) | Retention/lease bounds, superseded-token rejection, `LiveLeaseConflict`/`KeyPayloadMismatch`/`AlreadyClaimedSingleUseOutput`/`ReplayedFailure` (`XA-03`) |
| `at-rest-cipher-port` | `IAtRestCipherPort` encrypting custodied secret encodings at rest with erasure on claim/expiry + `port_substitute` | `adapter-at-rest-cipher-aes-gcm` (`aes-gcm` over `entropy-port`) | Authenticated custody ciphertext forms (`CR-07`, `IW-05`) |
| `operator-escalation-port` | `IOperatorEscalationPort` surfacing unresolvable lapsed records and compensation incidents, `reconcile`, + `port_substitute` | `adapter-operator-escalation-ipc` | Secret-free incident alert forms; `resumable` finality (`XA-04`, `RO-05`) |
| `hashing-port` | `IHashingPort` over `protocol-products/merkle_commitment`, streaming slices, challenges, `bytes64` digests, and `SHAKE256` XOF | `concrete-hashing-ct-merkle` (`CT-MERKLE-512-4K-V1` `Keccak-f[1600]` `cSHAKE256-512` + `SHAKE256`, `tree_engine`, `bench.rs`); `concrete-hashing-blake3-bao` (classical `Base` ciphertext/sidecar, `bench.rs`) | Commitment-scheme and `Public`/`Keyed`/`Absent` disclosure forms (`CR-02`, `CR-11`) |
| `kdf-port` | `IKdfPort` returning `secret_wrapper` derived keys and dual-PRF combiners | `concrete-kdf-kmac256` (`NIST SP 800-185` canonical default, `bench.rs`); `concrete-kdf-blake3-keyed` (classical `Base`, `bench.rs`) | Domain-customization and output-width forms (`CR-05`, `CR-11`) |
| `cipher-port` | `ICipherPort` encrypting/decrypting piece-group slices | `concrete-cipher-aes-256-ctr` (`AES-256-CTR` `64/64` counter layout, `bench.rs`) | Counter layout and `2^68` addressable-byte bounds (`CR-01`) |
| `signature-port` | `ISignaturePort` (`sign`, `verify`, zero address derivation) | Five thin packages: `concrete-signature-ml-dsa-87` (Cat 5 primary target over `fips204`, `bench.rs`), `concrete-signature-ml-dsa-65`, `concrete-signature-composite-mldsa87-p384` (`RFC 10073` `S40`), `concrete-signature-ed25519`, `concrete-signature-secp256k1` (`Base` chain layer only `X33`) | `uint16` `SignatureSchemeId`, context bounds, inner `entropy-port` where hedged, `0` `secp256k1` rotation/migration authority (`CR-03`, `X33`) |
| `chain-forms-port` | `IChainFormsPort` transforming statements and explicit-nonce intents into chain-canonical products | `concrete-chain-forms-evm` (`bytes20`, EIP-712 explicit-nonce signed intents, `ChainedSchnorr`, `UnchainedLnp22`, & `AlternativeDConjunctive` statement transcripts), owning zero-setting admission refusing extra keys | Identity-width and signed-intent transcript forms (`CR-09`, `LC-13`, `S32`, `X33`) |
| `kem-port` | `IKemPort` (`setup`, `issue`, `reissue`, `encapsulate`, `decapsulate` with zero leaked algebraic types) | `concrete-kem-c12-mp` (`[MP12]` `Module-LWE` `AssetScope` `Alternative B`, zero `pairing` dep, `bench.rs`); `concrete-kem-dual-c12-bls12-381` (`Alternative D` `EntitlementScope` `S32`, `bench.rs`); four `concrete-kem-bb1-{bls12-381,bn254}-{arkworks,halo2curves}` packages (`bench.rs`) | Closed capability choice (`ModuleLweCat5`, `Bls12_381`, `Bn254`, `DualModuleLweBls12_381`) and `IdentityScope` (`CD-08` grant refusal under `EntitlementScope`) |
| `envelope-port` | `IEnvelopePort` (`generate_keys`, `verify_pop`, `wrap`, `unwrap` over `protocol-products`) | `concrete-envelope-mlwe` (`(seed_B, t_B)` + `T1` PoP + stream mask, zero `pairing` dep, `bench.rs`); `concrete-envelope-ml-kem-pairwise` (`Q17g` hedged `ML-KEM-1024` / `MLKEM1024-P384`, zero `pairing` dep, `bench.rs`); `concrete-envelope-dual-mlwe-elgamal-bls12-381` (`Alternative D` `S32`, `bench.rs`); four `concrete-envelope-elgamal-{bls12-381,bn254}-{arkworks,halo2curves}` packages | Envelope algebra, credential-form compatibility, and PoP forms (`CR-04`, `LC-08`, `IW-05`, `S32`) |
| `proof-port` | `IDeliveryProofPort` (`prove_mint`, `prove_transfer`, `verify` over `protocol-products/delivery_statements`) | `concrete-proof-lnp22-ve` (`E77`+`E84` 1-step unchained `E_n`, zero `pairing` dep, `bench.rs`); `concrete-proof-dual-lnp22-schnorr-bls12-381` (`Alternative D` conjunctive `T3` proof `S32`, `bench.rs`); four `concrete-proof-schnorr-{bls12-381,bn254}-{arkworks,halo2curves}` packages (`E_o`-chained, `bench.rs`) | Cross-slot KEM, envelope, chain-forms, and `VerifierForm` agreement (`CR-09`, `CD-01`, `CD-02`, `S32`) |
| `chain-port` | `IChainPort`, 2-of-3 `quorum_view` (`XA-06` via `clock-port`), + tier/reorg `port_substitute` | `adapter-chain-base` (`alloy`, `rpc_transport` `XA-11` TLS 1.3 + `XA-10` backoff, pre-fold `service_declaration`, `archive_decoder`, private EVM Solidity Foundry suite) | Pre-fold service-read chain capabilities, settlement tiers (`INCLUDED`, `SOFT`, `HARD`, `SETTLED`), `$0.00` public-only `Base` guard (`LC-03`), `LI-01` `ContentTermsProduct`, `BS20` `Deployment.locators`, Day-1 `bytes64` `pq_key_commitment` (`X33`) |
| `storage-port` | `IStoragePort` for crash-consistent tables, transactions, and checkpoints + `port_substitute` | `adapter-storage-redb` (`redb` over `filesystem-port`) | Transactional table-schema forms (`XA-03`, `SW-05`) |
| `transport-port` | `ITransportPort` exchanging typed infohash locator products, peer-address products, and Merkle-verified pieces + `port_substitute` | `adapter-transport-rqbit` (private `librqbit` overlay `https://github.com/tsylvester/rqbit` + post-SHA-1 `piece_verifier` via `hashing-port`) | Locator and commitment-scheme forms; zero engine handle leaked (`SW-01`, `SW-06`) |
| `discovery-port` | `IDiscoveryPort`, bogon-filtering `admit_peers`, concurrent non-authoritative `aggregate`, + `port_substitute` | Five independent packages: `adapter-discovery-{local,dht,pex,tracker,seeder-map}` (consuming locator data products alone; `seeder-map` reads `Deployment.locators` `BS20` via `chain-port` with zero Layer-1 `ip:port` or static seeder snapshots `BX09`/`BX12`) | Locator-query and source-tagged candidate peer products (`SW-02`, `BS20`) |
| `seed-host-port` | `ISeedHostPort`, streaming-Merkle custody challenges, `reconcile`, + `port_substitute` | `adapter-seed-host-owned` (`bytes64`-keyed store over `filesystem-port`, `storage-port`, `transport-port`, `hashing-port`, `idempotency-store-port`); `adapter-seed-host-rqbit` (delegated `rqbit` HTTP API audited by random Merkle challenges via `entropy-port` + `hashing-port`) | `obligated`/`voluntary` holding kinds; `compensable`/`resumable` finality (`SW-03`–`SW-07`) |
| `sidecar-stage-port` | `ISidecarStagePort` + nonce-unique `derivation_context` | `concrete-sidecar-stage` (`wrap_unwrap` declaring `bench.rs` + pre-decapsulation `stage` over `kdf-port`, `kem-port`, `hashing-port`, `cipher-port`) | Per-live-set sidecar build/validate forms before decapsulation (`CR-06`, `CR-11`, `EC-01`) |
| `platform-paths-port`, `ipc-port`, `lifecycle-port`, `artifact-verifier-port`, `redirect-port` | Host/OS ports, `XA-02` local-presence IPC, `reconcile` (on `lifecycle-port`, `redirect-port`), + `port_substitute`s | `adapter-platform-paths-{linux,macos,windows}`; `adapter-ipc-{unix-socket,named-pipe}`; `adapter-lifecycle-{systemd,launchd,windows-service,scheduled-task}`; `adapter-artifact-verifier-{sigstore,authenticode,apple-notarization}` (`S30`); `adapter-redirect-npm` | Platform, principal-capability, signed-artifact (`XA-08`), and `compensable` redirect forms (`SI-03`–`SI-08`, `IC-02`–`IC-06`) |
| `cas-port`, `package-host-port`, `ingest-port` | Atomic `bytes64` `CT-MERKLE-512-4K-V1` CAS (`reconcile`), local npm registry/alias/packument host, upstream tarball + `P-256` attestation intake + `port_substitute`s | `adapter-cas-filesystem` (zero symlinks); `adapter-package-host-npm`; `adapter-ingest-npm` | Namespace, `bytes64` `asset_root`, and `LC08` attestation forms (`PR-01`–`PR-09`, `FF-01`) |
| `custody-port`, `wallet-port`, `identity-port` | `root`-confined `holder_seed` & `Q17g` pairing (`reconcile`), signing-only external wallets, `W3C CID v1.0`/`RFC 9964` `AKP` JCS `bytes64` DID anchors + `port_substitute`s | `adapter-custody-keyring`, `concrete-custody-q17g-pairing`; `adapter-wallet-{eip1193,walletconnect}` (`eip155` EIP-712 on `Base`); `concrete-identity-{publisher-authority,escrow}` | Device roles (`root`, `reader`), at-rest encrypted secrets, signing-only wallet isolation (`IW-01`–`IW-07`, `S42`) |
| `payment-port`, `submission-port`, `publisher-proof-port`, `claim-verifier-port` | `CAIP-19` `bytes64` `payment_asset_id` lock/release/refund (`reconcile`), explicit-`IntentNonce` submission (`reconcile`), strength-ordered publisher proofs, `CT-CLAIM-VOUCHER-V1` vouchers + `port_substitute`s | `adapter-payment-{native,contract-asset}`; `adapter-submission-{self-funded,paymaster,relayer}` (`XA-11` TLS 1.3); `adapter-publisher-proof-{provenance,maintainer-oauth}`; `adapter-claim-verifier-attestor` | `compensable` lock / `terminal` settlement / `resumable` confirmation finality and `X33` explicit nonces (`LC-05`, `LC-10`, `LC-13`, `PC-01`–`PC-07`) |
| `{identity,first-finder,delivery,resolution,install,publish,claim}-stage-port` | Bounded application plan-stage transform ports + `reconcile` | `concrete-identity-stage`, `concrete-first-finder-stage`, `concrete-delivery-{mint-transfer,attempt-decrypt}`, `concrete-resolution-stage`, `concrete-install-stage`, `concrete-publish-stage` (`LI-01`), `concrete-claim-stage` | Stage slot forms, inner port selections, and `compensable`/`terminal`/`resumable` finality declarations |

**Orchestrator, settings catalogue, and composition-root packages.**
- `plan-orchestrator` (`error`, `plan_intake`, `declaration_graph`, `fold`, `saga_runner`, `completer`) and `settings-catalogue` (`declaration`, `error`, `admission`, `document_codec`, `catalogue` owning `ST-01`–`ST-08` settings, forbidden-setting refusals, secret-free export/import, store-migration coordination, and consent-trace records) depend strictly on upstream products and family ports.
- Shipped Rust composition roots (`apps/{installer,daemon,desktop,cli,relayer,claim-verifier,seed-host,wasm-demo}`), TypeScript host shells (`shells/{vscode-extension,npm-bootstrap}` holding flat child node folders under `src/` with `.interface.test.ts`, `.interface.ts`, `.mock.ts`, `.guard.test.ts`, `.guard.ts`, `.test.ts`, explicit subpath `exports`, zero `index.ts`/`provides.ts` barrels, and `unknown` runtime guards), and unshipped developer/E2E roots (`apps/{calibration,harness-demo}`, `publish = false`) wire concretes and adapters and configure the direct workspace instrumentation collector ([instrumentation.md](../agents/standards/code/instrumentation.md) — zero `telemetry` adapter family).
- On chain, `adapter-chain-base`'s private EVM Solidity suite binds `IEntitlement`, `IAttestationVerifier` (`RIP-7212` `P-256`), `IIdentityAdapter`, signature adapters per `scheme_id`, delivery verifiers (`Base` pairing precompiles), and `IPaymentAsset` (`native` and `contract_asset`) through an immutable constructor-injected `AdapterRegistry`.

## The local daemon, broken out

`apps/daemon` is a single machine-level Rust composition root on `tokio` owning the content stores, lease-fenced idempotency and saga store, `settings-catalogue` store, direct workspace instrumentation collector, and sole `custody-port` handle, exposing exactly two driving ingress surfaces: npm's registry protocol (`adapter-package-host-npm`) to package managers and authenticated `XA-02` IPC (`adapter-ipc-*`) to control surfaces. Worker-pool sizing, backpressure limits, and concrete IPC wire framing are internal module parameters that do not alter family-port boundaries.

### Internal structure

The diagram shows the running process's call graph: `apps/daemon` runs `plan-orchestrator` (`plan_intake` + member `settings` admissions → pre-fold read-only `adapter-chain-base` `service_declaration` collection → `plan-orchestrator/fold` DAG admission → deepest-inner-first construction), configures the workspace instrumentation collector, and invokes admitted plans through `plan-orchestrator/saga_runner` while `plan-orchestrator/completer` reconciles lapsed leases in the background.

```mermaid
flowchart TB
    subgraph ingress["Driving adapters: untrusted callers narrowed under fold-admitted intake forms"]
        direction LR
        host["adapter-package-host-npm: loopback npm registry protocol"]
        ipc["adapter-ipc-{unix-socket,named-pipe}: authenticated, least-privilege, XA-02 local presence"]
    end

    subgraph orch["Orchestrator & settings intake (port-only dependencies)"]
        direction LR
        fold["plan-orchestrator/{plan_intake,fold}: identifier mapping, cycle check, settings & DAG finality fold"]
        saga["plan-orchestrator/{saga_runner,completer}: flat DAG execution, reverse-topological compensation, lapsed-lease reconcile"]
        cat["settings-catalogue/catalogue: ST-01..ST-08 rules, store-migration plans, consent trace"]
    end

    subgraph workflows["Application plan-stage families (*-stage-port / concrete-*-stage)"]
        direction TB
        resolve["concrete-resolution-stage: SI-20 cache-only bypass vs hedged 64 B CT-MERKLE-512-4K-V1 CAS -> ciphertext -> upstream -> grant wait"]
        sidecar["concrete-sidecar-stage: pre-decapsulation hash-card, compatibility_suite, bounds & bytes64 sidecar-root check; KMAC256 wrap/unwrap"]
        request["Batched grant-request & prefetch plans: sponsored request ($0.00 public-only on Base), Merkle-verified background prefetch & seeding"]
        mintxfer["concrete-delivery-mint-transfer: mint, resale & asset-scope grant delivery (CD-08 entitlement-scope refusal); proof-port verified"]
        attempt["concrete-delivery-attempt-decrypt: AttemptContext, 2-of-3 chain-port/quorum_view within τ_soft, device check within τ_wallet, AES-256-CTR decrypt, HARD zeroize"]
        ff["concrete-first-finder-stage: immediate foreground CAS serve, lease-fenced background KEM/encrypt/decoupled-root race, escrow custody, self-grant"]
        publish["concrete-publish-stage & concrete-claim-stage: KMAC256 hierarchy, $0.00 Base guard, closure ingest, CT-CLAIM-VOUCHER-V1 claim & sidecar addition"]
        idstage["concrete-identity-stage: binding + initial bytes64 pq_key_commitment + W3C CID/AKP DID, PoP envelope keys, Q17g pairing, revoked-device purge"]
    end

    subgraph ports["Driven family ports & adapters"]
        direction TB
        swarmeng["transport-port, discovery-port & seed-host-port: locator/peer data products, streaming Merkle ingress & custody challenges"]
        ledger["chain-port (quorum_view), payment-port (native, contract_asset) & submission-port (explicit IntentNonce)"]
        proc["clock-port, filesystem-port, entropy-port & operator-escalation-port"]
    end

    subgraph stores["Daemon-owned stores & direct instrumentation"]
        direction LR
        cas["Plaintext CAS (adapter-cas-filesystem, CT-MERKLE-512-4K-V1)"]
        cstore["Ciphertext store (adapter-seed-host-owned / rqbit)"]
        idem["Idempotency & saga store (adapter-idempotency-store-redb + adapter-at-rest-cipher-aes-gcm)"]
        config["Settings & table store (adapter-storage-redb)"]
        instr["Direct workspace instrumentation collector (RO-03..RO-08 spans & metrics)"]
    end

    custody["custody-port (adapter-custody-keyring + concrete-custody-q17g-pairing): holder_seed on root only, ML-DSA-87 device/PQ keys, envelope_secrets on readers"]
    secret["Memory-only secret_wrapper / single_use_wrapper region: decrypted credentials, piece-group keys, cipher state; zeroize-on-drop"]

    fold --> saga
    host --> saga
    ipc --> saga
    ipc --> cat
    cat --> fold
    cat --> config
    saga --> idem
    saga --> proc
    saga --> resolve
    saga --> mintxfer
    saga --> attempt
    saga --> ff
    saga --> publish
    saga --> idstage
    resolve --> cas
    resolve --> cstore
    resolve --> sidecar
    resolve --> ff
    resolve --> request
    request --> ledger
    request --> swarmeng
    sidecar --> secret
    mintxfer --> ledger
    mintxfer --> custody
    mintxfer --> secret
    attempt --> sidecar
    attempt --> ledger
    attempt --> secret
    attempt --> cas
    ff --> swarmeng
    ff --> ledger
    ff --> custody
    publish --> ff
    publish --> ledger
    idstage --> custody
    idstage --> ledger
    swarmeng --> cstore
    ingress -.-> instr
    orch -.-> instr
    workflows -.-> instr
```

### Subsystems, what each owns, and what defines it

| Subsystem / package surface | Responsibility | Owns | Defined by |
| --- | --- | --- | --- |
| Driving package host (`package-host-port` / `adapter-package-host-npm`) | Serves npm-compatible metadata and tarball responses; resolves `name@version` to the canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` under the declared namespace identifier on the client's own evidence, assembling packuments from ledger alias records and decrypted tarballs' own `package.json` with zero metadata store; leaves resolution and lockfiles to npm | Loopback registry-protocol listener invoking `plan-orchestrator` | PR-01, PR-02, PR-09 |
| Driving IPC server (`ipc-port` / `adapter-ipc-*`) | Authenticated, least-privilege local API (`unix_socket` / `named_pipe`); package callers receive resolution only, while transfer, key export, settings mutation, and binding changes require interactive `XA-02` local-presence confirmation through a daemon-owned surface no IPC message can satisfy | Local socket/pipe listener and principal-capability intake | XA-02, XA-09, RO-05, IC-08 |
| Pre-fold intake & DAG fold (`plan-orchestrator/{plan_intake,fold}`) | Admits plan configuration, maps member spellings to typed identifiers, rejects declaration cycles, runs every member's `settings` admission, checks pre-fold `adapter-chain-base` `service_declaration` forms, and folds per-stage `acceptance`, single-use single-consumer rules, crash-repetition admission, and `compensable`/`terminal`/`resumable` finality ordering before construction or side effects | Admitted DAG plan and computed product forms | XA-01, IC-05, IC-09, SI-10 |
| Saga runner & completer (`plan-orchestrator/{saga_runner,completer}`) | Executes admitted stages in flat DAG order under monotonic `FencingToken` leases in `idempotency-store-port` and `at-rest-cipher-port`, runs reverse-topological compensations on post-admission refusal, runs finalizers on completion, and reconciles lapsed leases in the background via family `reconcile` entrypoints and `operator-escalation-port` | Run-level saga progress and background completion loop | XA-03, XA-04, RO-05, SI-10 |
| Resolution stage (`resolution-stage-port` / `concrete-resolution-stage`) | Enforces `SI-20` zero-chain-footprint cache-only bypass or tries sources in hedged order — 64-byte `CT-MERKLE-512-4K-V1` CAS, local/swarm ciphertext under a held credential, upstream `ingest-port`, and bounded grant wait only when upstream is unavailable — marking mismatching roots `DEPLOYMENT_DEAD` and computing per-asset/per-project independence | Per-request resolution state and independence health | PR-03, PR-06 to PR-12, SI-13, SI-20 |
| Batched grant-request & prefetch plans | Registers lease-fenced batched sponsored grant requests per install (queued behind key registration or sponsorship recovery; skipping held, absent, dead-root, and notice-emitting priced assets; enforcing `$0.00` public-only `Base` `LC-03`), prefetches and streaming-Merkle-verifies ciphertext/sidecar under bandwidth/metered/battery/quota limits without delaying foreground installs, and picks up offline-fulfilled grants from chain events | Lease-fenced request batches and pinned prefetch holdings | PR-08, PR-10, PR-11, LC-03, LC-12, CD-04 |
| Plaintext CAS (`cas-port` / `adapter-cas-filesystem`) | Verified 64-byte `CT-MERKLE-512-4K-V1` content addressing of tarballs (`storage-port`-indexed, zero symlinks), atomic temp-then-rename commit via `filesystem-port`, `reconcile`, live-project pinning, and eviction warnings without touching obligated ciphertext | Plaintext tarball directory and index | PR-04 to PR-06 |
| Sidecar & manifest gate (`sidecar-stage-port` / `concrete-sidecar-stage`) | Authenticates canonical records, hash-cards, `protocol-products/compatibility_suite` receipt decoders, geometry/bounds, and `bytes64` sidecar roots before any credential exercise, and performs `NIST SP 800-185` `KMAC256` (or classical `BLAKE3`) piece-group key wrap/unwrap | Validated deployment view and per-set sidecar transforms | EC-01, CR-06, CR-11, IC-05, IC-09 |
| Swarm ports (`transport-port`, `discovery-port`, `seed-host-port`) | `adapter-transport-rqbit` verifies every post-SHA-1 piece via `hashing-port`; `discovery-port/aggregate` unions `adapter-discovery-{local,dht,pex,tracker,seeder-map}` over locator/peer data products alone (zero shared engine handle); `adapter-seed-host-{owned,rqbit}` manages `obligated`/`voluntary` `bytes64` holdings and random streaming Merkle custody challenges | Ciphertext store and active swarm sessions | SW-01 to SW-07, EC-02 |
| Ledger, quorum, & settlement ports (`chain-port`, `payment-port`, `submission-port`) | `adapter-chain-base` provides settlement-tier references, `chain-port/quorum_view` 2-of-3 agreement within `τ_soft` via `clock-port`, archive envelope recovery (`archive_decoder`), `payment-port` (`native`, `contract_asset`), and `submission-port` (`self_funded`, `paymaster`, `relayer` under explicit `IntentNonce` `X33`) | RPC endpoint quorum views and lease-fenced submissions | LC-04 to LC-13, XA-06, RO-01, RO-02, CD-04 |
| Identity stage (`identity-stage-port` / `concrete-identity-stage`) | Creates or imports the `20 B` ERC-1271 account-based identity on `Base`; completes one-time `(scheme_id, key_commitment: bytes64)` binding, mandatory initial `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation guard), `bytes64` JCS `DID Document` anchor (`W3C CID v1.0` `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026`), PoP envelope-key registration, `Q17g` hedged `ML-KEM-1024` reader pairing (`at-rest-cipher-port` wrap, `dk_pair` erased), and revoked-device local purge | Calls `custody-port` and `wallet-port`; holds no raw secrets | IW-01 to IW-07, CR-03, EC-04, X33 |
| Delivery mint, transfer, & grant stage (`concrete-delivery-mint-transfer`) | Authors `issue` mint deliveries (`CD-01`), chainable `reissue` resale deliveries (`CD-02`, 1-step unchained `E_n` in `concrete-proof-lnp22-ve` or `E_o`-chained in `concrete-proof-schnorr-*`), and automatic asset-scope holder grants (`CD-05`, refused under `EntitlementScope` per `CD-08`) over `protocol-products` wrappers | Lease-fenced delivery settlements and persistent `custody-port` envelopes | CD-01 to CD-05, CD-08, LC-12, RO-01, RO-02 |
| Attempt, decrypt, & interval-end stage (`concrete-delivery-attempt-decrypt`) | Unwraps envelopes through `protocol-products` receipt decoders into `secret_wrapper` memory, checks 2-of-3 `chain-port/quorum_view` within `τ_soft` and device-key assertions within `τ_wallet`, runs `checkCapsule` + `decapsulate` + `concrete-sidecar-stage` unwrap + `AES-256-CTR` decrypt + `CT-MERKLE-512-4K-V1` root check, stops attempts on transfer out at declared tier, and zeroizes all decrypt-capable memory at `HARD` | Transient `secret_wrapper` / `single_use_wrapper` memory contexts | EC-03 to EC-08, CR-01, CR-04, CR-07, CR-08, XA-06, XA-10 |
| First Finder stage (`first-finder-stage-port` / `concrete-first-finder-stage`) | Commits and serves verified upstream bytes immediately (`FF-02`), then runs a lease-fenced background saga: `kem-port` setup (`[MP12]` `T_0` with `R_Z` erased, or `α` in `single_use_wrapper`), per-group `AES-256-CTR` encryption, universal `CT-MERKLE-512-4K-V1` `asset_root` + per-deployment `commitment_scheme_id` roots, state-locked registration race (loser destroys all secret/ciphertext state), escrow custody, seeding, and self-grant | Lease-fenced bootstrap records and escrow custody | FF-01 to FF-09, CR-05, PC-02 |
| Publish & claim stages (`concrete-publish-stage`, `concrete-claim-stage`) | Derives keys from the `KMAC256` publisher hierarchy, enforces `$0.00` public-only `Base` (`LC-03`) and initial `bytes64` `pq_key_commitment`, ingests dependency closures (`FF-09`), settles First-Finder-independent `CT-CLAIM-VOUCHER-V1` escrow claims (`voucher_nonce` `X33`), and adds claimant sidecars without re-encryption | Publisher issuance state and claimed parameter-set lineage | PC-01 to PC-07, CD-06, LC-03, LC-09, FF-09, X33 |
| Settings catalogue (`settings-catalogue/catalogue`) | Unified `ST-01`–`ST-08` settings definitions, forbidden-setting refusals (`ST-08`, `X33`, `XA-11`), secret-free export/import, lease-fenced store-migration plans, and consent-trace records over `storage-port` | Versioned configuration tables | IC-04, ST-01 to ST-08, SI-17, SI-19 |
| Direct workspace instrumentation & health | Every module emits spans and secret-free `RO-03`–`RO-08` metrics directly through the workspace instrumentation facade (`secret_wrapper` rendering only form descriptors); `apps/daemon` configures the collector (exporting over `XA-11` TLS 1.3 where configured) and exposes active-probe health states identically across all surfaces | Collector configuration and active-probe health index | SI-13, IC-08, RO-03 to RO-08, XA-04, CR-07 |
| Service lifecycle (`lifecycle-port` / `adapter-lifecycle-*`) | Machine single-instance lock and `compensable`/`resumable` OS service persistence (`systemd`, `launchd`, `windows_service`, `scheduled_task`) with `reconcile` surviving reboot | Instance lock and OS service registration | IC-03, SI-06, SI-16 |

### Trust boundaries inside the process

Five boundaries, each with one rule.

- **Ingress is untrusted.** Every package-host and IPC payload is validated against a fold-admitted intake form at the boundary (`ValueRefusal` on mismatch); package callers obtain resolution and serving alone, and sensitive operations require daemon-owned interactive `XA-02` local-presence confirmation.
- **The network is untrusted.** Every swarm chunk is verified against its authenticated `bytes64` streaming Merkle root (`CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`) before storage, delegated seed hosts are audited by random Merkle challenges (`SW-04`), and project endpoints enforce `XA-11` `RFC 10024` TLS 1.3 (`0x11ED` primary / `0x11EC` floor, pinned `ML-DSA-87`).
- **The chain is authenticated by 2-of-3 agreement (`XA-06`).** `chain-port/quorum_view` requires at least two of three configured RPC nodes to agree at a common reference within `τ_soft` via `clock-port` (stale nodes ignored; divergent or over-age views fail closed), while upstream release attestations (`ECDSA P-256`) verify as provenance at both client and contract (`LC08`).
- **Custody and encrypted lease records are the only durable homes for secrets.** `holder_seed`, handshake key, and `ML-DSA-87` PQ anchor keys stay on `root` devices, admitted device keys live per device, `envelope_secrets` live on `root`/`reader` devices (`dk_pair` and hedged coin `m` erased immediately after `Q17g` pairing), persistent secrets live under `custody-port`, and any in-flight `single_use_wrapper` secret held during an unsettled irreversible effect in `idempotency-store-port` is encrypted at rest under `at-rest-cipher-port` and erased on claim or expiry.
- **The decrypt-capable secret region is memory-only.** Decrypted credentials, piece-group keys, cipher state, and keystream live exclusively inside `boundary-wrappers/secret_wrapper` (rendering only form descriptors, zeroizing on drop) and are destroyed on every success, interval-end (`HARD`), cancellation, loss, or error transition.

### Process and concurrency model

One process, one `tokio` runtime, task groups per driving adapter and background completer, and a bounded worker pool for attempts and decryption so large closures never starve IPC or seeding. Pool sizes, backpressure limits, and IPC wire framing are fixed as typed constants in their owning modules rather than production defaults, and workspace lints forbid `unsafe_code`, `clippy::as_conversions`, `unwrap_used`, `expect_used`, and `panic` in production code so tasks terminate exclusively via typed two-arm `Result` returns and structured cancellation. Because the memory-only secret region is process-local, the single-instance lock is load-bearing; after a crash, transient memory secrets vanish while `plan-orchestrator/completer` reconciles lapsed fencing-token leases in `idempotency-store-port` without repeating settled effects.

### Storage ownership

| Store | Owner subsystem / port | Keyed by | What never goes in it |
| --- | --- | --- | --- |
| Plaintext CAS | `cas-port` (`adapter-cas-filesystem`, `storage-port`-indexed) | Canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` | Ciphertext, secrets, symlinks |
| Ciphertext store | `seed-host-port` (`adapter-seed-host-owned` / `rqbit`) | `bytes64` ciphertext root + holding-kind identifier | Plaintext, secrets |
| Idempotency & saga store | `idempotency-store-port` (`adapter-idempotency-store-redb` + `at-rest-cipher-port`) | `StageIdempotencyKey` + monotonic `FencingToken` | Unencrypted secrets, stored errors or error codes (outcome records hold data only), decrypted credentials, piece-group keys |
| Settings & configuration tables | `settings-catalogue` via `storage-port` (`adapter-storage-redb`) | Schema version and typed setting identifiers | Raw secrets (custody references only) |
| Instrumentation spans & metrics | Direct workspace instrumentation collector configured by `apps/daemon` | Request correlation and typed metric identifiers | Any raw secret bytes (`secret_wrapper` renders form descriptors only) or extra PII |
| Custody store | `custody-port` (`adapter-custody-keyring` under OS credential store) | Identity | Decrypted credentials, piece-group keys, un-erased `R_Z` or `dk_pair` |

### What the daemon exposes to later tiers without change

A remote head drives the existing `XA-02` IPC with a capability set excluding value-moving operations over an outbound `XA-11` TLS 1.3 (`0x11ED`/`0x11EC`, pinned `ML-DSA-87`) rendezvous. Anticipated V2 `read-delegate` (CI runner) and `signer` (phone) roles stay outside MVP declared sets until implemented, and the reserved account-link step sits inactive in the installer consent flow.

### What is decided at implementation

Worker-pool sizing and backpressure bounds, internal `redb` table encodings inside `adapter-idempotency-store-redb` and `adapter-storage-redb`, detailed per-principal IPC capability mappings beyond the package-caller restriction, and structured task cancellation/error propagation inside composition roots are fixed inside their owning node folders under the repository's panic-free typing and guard rules without altering any family-port boundary above.

# Data Flows

**Package request.** The [MVP Execution Trace](../research/MVP%20Execution%20Trace.md) defines the state machine executed through `plan-orchestrator`. A 64-byte `CT-MERKLE-512-4K-V1` plaintext CAS hit serves immediately, and cache-only mode (`SI-20`) routes misses straight to `ingest-port` without identity, requests, or prefetch.
Otherwise `chain-port` is consulted: an absent asset serves verified upstream bytes immediately while `concrete-first-finder-stage` bootstraps asynchronously under lease-fenced saga custody (`FF_BUILD` → state-locked race → escrow custody → self-grant), whereas a present asset validates `protocol-products/compatibility_suite` and `bytes64` sidecar roots at `MANIFEST_GATE` (`concrete-sidecar-stage`), acquires and streaming-Merkle-verifies ciphertext and sidecar under its `commitment_scheme_id`, unwraps its `protocol-products` envelope into `secret_wrapper` memory, and per piece group reads a 2-of-3 `chain-port/quorum_view`, runs `checkCapsule` and `decapsulate`, derives the `NIST SP 800-185` `KMAC256` wrapping key, decrypts, verifies the `CT-MERKLE-512-4K-V1` `asset_root`, and commits atomically to CAS.

An unentitled identity completes its one-time `(scheme_id, key_commitment: bytes64)` + mandatory initial `bytes64` `pq_key_commitment` (`Base`) + `W3C CID`/`AKP` DID binding and PoP envelope-key registration, submits a batched sponsored grant request under explicit `IntentNonce` (`X33`), and serves from upstream while available (marking root-mismatched records `DEPLOYMENT_DEAD`); in the background it prefetches and seeds ciphertext/sidecar and loads fulfilled grants from chain history to reach `INDEPENDENT`.

**Credential delivery at a sale.** The flow carrying the atomic settlement invariant across the public-plaintext `Base` launch ledger (`adapter-chain-base` / `concrete-proof-schnorr-*`) and the in-process post-quantum delivery suite (`concrete-proof-lnp22-ve`):

```mermaid
sequenceDiagram
    participant B as Buyer daemon (apps/daemon)
    participant C as Chain counterpart (adapter-chain-base EVM Solidity suite)
    participant S as Seller daemon (apps/daemon)
    B->>C: register recipient envelope keys with PoP once (Schnorr PoP on Base; T1 short-key PoP in MLWE suites)
    B->>C: lock payment via payment-port (compensable lock: entitlement, seller, price, CAIP-19 bytes64 payment_asset_id, expiry)
    S->>S: receipt-decode envelope into secret_wrapper memory, reissue via kem-port without issuance secret (1D coset in c12_mp; group rerand in bb1)
    S->>S: encode & wrap credential_forms to buyer keys via envelope-port, prove_transfer via proof-port (1-step unchained E_n in lnp22_ve; E_o-chained in schnorr_fs)
    S->>C: submit delivery_statements E_n and proof via submission-port under explicit IntentNonce (X33; plus E_o only in chained schnorr_fs)
    C->>C: verify explicit IntentNonce/interval counter (X33) and check proof via AdapterRegistry verifier (Base pairing precompiles)
    C->>C: terminal settlement: advance interval counter, record buyer keys & bytes64 envelope digest, emit E_n, transfer entitlement, release payment
    B->>C: read 2-of-3 chain-port/quorum_view at declared settlement tier within τ_soft
    B->>B: receipt-decode & unwrap E_n, checkCredential, checkCapsule & decapsulate per group, decrypt & verify CT-MERKLE-512-4K-V1 root
    S->>C: observe transfer out at declared tier
    S->>S: stop attempts immediately, zeroize all decrypt-capable secret_wrapper memory state at HARD
```

**First Finder bootstrap.** Foreground: fetch as-is tarball via `ingest-port`, verify `ECDSA P-256` attestation or record absence, commit atomically to `CT-MERKLE-512-4K-V1` CAS, serve (`FF-02`). Background lease-fenced saga (`concrete-first-finder-stage` over `idempotency-store-port` and `at-rest-cipher-port`): allocate deployment identity under state lock, generate random issuance secret (`[MP12]` `T_0` with `R_Z` erased, or `α` in `single_use_wrapper`) and parameter set if none is live, generate per-group keys, capsule coins, and IV via `entropy-port`, encrypt via `cipher-port` (`AES-256-CTR`), compute universal `CT-MERKLE-512-4K-V1` `asset_root` plus per-deployment `commitment_scheme_id` `bytes64` roots and sidecars (`concrete-sidecar-stage`), race state-locked registration (loser destroys all secret/ciphertext state and follows winner), retain issuance secret under `custody-port` as escrow custodian, seed via `seed-host-port`, and self-grant.

**Device roles under one identity.** `holder_seed` stays on `root` devices; every other device generates its own `ML-DSA-87` signer admitted on the identity's `Base` ERC-1271 account (`20 B`). `reader` devices pair via 512-bit QR or `Q17g` commit-then-reveal `ML-KEM-1024` (`0x0042` / `0x0051`, `concrete-custody-q17g-pairing`) under `XA-02` local presence with `FIPS 203` §7.2 `ek` check, hedged coin `m` (`X33`), `at-rest-cipher-port` `AES-256-GCM` wrap of `envelope_secrets` (never `holder_seed`), and immediate `dk_pair` erasure; revocation purges envelopes and `envelope_secrets` at the next state view.

```mermaid
flowchart LR
    seed["holder_seed, on root devices only (secret_wrapper)"]
    control["Control branch: handshake & ML-DSA-87 PQ anchor; binding, rotation, device set"]
    envelope["Envelope branch: envelope_secrets"]
    account["Identity account (Base ERC-1271 + Day-1 bytes64 pq_key_commitment): signer set"]
    root["Root device: holder_seed, both branches, device key"]
    reader["Reader device: ML-DSA-87 device key + envelope_secrets (dk_pair erased)"]
    seed -->|"NIST SP 800-185 KMAC256"| control
    seed -->|"NIST SP 800-185 KMAC256"| envelope
    root --- seed
    control -->|"admits & revokes (scheme_id, bytes64)"| account
    control -->|"Q17g commit-then-reveal + XA-02 SAS"| reader
    envelope -->|"at-rest-cipher-port AES-256-GCM over hedged ML-KEM-1024"| reader
    account -.->|"per-attempt device-signer check"| reader
```

# Interfaces

All exported call, port, acceptance, standalone, and algebraic-capability interfaces obey the repository's signature, typing, and error contracts ([composition.md](../agents/standards/code/composition.md), [types.md](../agents/standards/code/types.md), [errors-and-returns.md](../agents/standards/code/errors-and-returns.md), [families.md](../agents/standards/families.md)): only typed data objects cross boundaries (zero unnamed tuples, zero inline unions, zero returned concretes or callbacks, zero raw field lists outside `protocol-products` wrappers), every Rust trait method takes fixed 3-arity `(&self, params: <Method>Params, payload: <Method>Payload)`, and family calls, ports, acceptance functions, and `plan-orchestrator` return their named output struct or typed error directly with **no per-function return wrapper**.

- **Dynamically dispatchable family port (`<family>-port/port`).** Every family port trait is `dyn`-compatible in Rust (no `Sized` bound on implementers or supertraits, no associated constants, no associated types, no generic methods, `&self` shared-reference receiver, no `async fn`, and no `impl Trait` return) and a pure `interface` in TypeScript:
  - *In-process-only families* (`hashing-port`, `kdf-port`, `cipher-port`, `signature-port`, `chain-forms-port`, `kem-port`, `envelope-port`, `proof-port`, `sidecar-stage-port`): methods take `(&self, params: <Method>Params, payload: <Method>Payload)` and return `Result<<Method>Output, <Family>Error>` synchronously.
  - *Adapter-bearing families* (`entropy-port`, `clock-port`, `filesystem-port`, `idempotency-store-port`, `at-rest-cipher-port`, `operator-escalation-port`, `chain-port`, `storage-port`, `transport-port`, `discovery-port`, `seed-host-port`, host/CAS/custody/wallet/payment/submission/claim ports, and adapter-calling `*-stage-port` packages): methods return a family-named heap-allocated `Send` future `Pin<Box<dyn Future<Output = Result<<Method>Output, <Family>Error>> + Send + '_>>` in Rust (`Promise<<Method>Output | <Family>Error>` in TypeScript).
- **Family call, acceptance, and reconciliation (`<family>-port/{call,acceptance,reconcile}`).**
  - `call`: takes `(&<Family>CallDeps, <Family>CallParams, <Family>CallPayload)` — `deps` holding constructed `Arc<dyn I<Family>Port>` members keyed by `<Family>Identifier`, `params` carrying the selected `<Family>Identifier` and stage plan parameters, and `payload` carrying `StageIdempotencyKey` plus `<Family>InvocationEnvelope` (`Fresh(<Family>Input)` or `ResumeByKey` when single-use inputs are in `idempotency-store-port` custody) — and returns `<Family>Output` or `<Family>Error` directly.
  - `acceptance`: takes `(&<Family>AcceptanceDeps, <Family>AcceptanceParams, <Family>AcceptancePayload)` over a member's declaration, stage plan parameters, and input form descriptors, returning computed output form descriptors or `CompositionRefusal` directly (invoked both by `plan-orchestrator/fold` before construction and by concretes/adapters on receipt before `protocol-products` receipt decoding).
  - `reconcile` (on every irreversible family): reconciles lapsed `FencingToken` records over `idempotency-store-port/call` and the family's service port without re-supplying custodied single-use inputs.
- **Family error, pre-run refusals, and single-use recovery (`<family>-port/error`, `plan-orchestrator/error`).**
  - Each family declares one concrete-independent `<Family>Error` (uniquely owned, `Send + Sync + 'static`, never `Arc`/`Rc`) pairing `<Family>Disposition` (`ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, `AmbiguousInFlightFailure`) with either an opaque member error source (`Box<dyn std::error::Error + Send + Sync + 'static>` recoverable by reference via `Error` downcasting only by code naming that member) or `<Family>RefusalDetail` (`ReceiptFormRefusal`, `UnselectedIdentifier`, `ReplayedFailure` carrying data-only outcome records, `LiveLeaseConflict`, `KeyPayloadMismatch`, `AlreadyClaimedSingleUseOutput`).
  - On `ValueRefusal` or `PreEffectFailure`, `<Family>Error` and `OrchestratorError` carry all unconsumed `single_use_wrapper` inputs by move and expose a consuming by-value extractor (including queued single-use products for unexecuted DAG stages on `OrchestratorError`).
  - `ConfigurationRefusal`, `ServiceDeclarationRefusal`, and `CompositionRefusal` are distinct pre-run error types separate from runtime family errors.
- **Protocol domain operations across `protocol-products` wrappers ([cryptography.md](../research/cryptography.md)).**
  - `chain-port`: `current_reference` / `reference_tier` over `SettlementTierIdentifier`, `evaluate_authorization` / paginated `evaluate_authorization_batch` returning two-arm `Result<AuthorizationEvaluationOutput, ChainError>` (carrying `AuthorizationDecision`: `Authorized`, `PendingSettlement`, or `Denied`), archive `recover_envelope`, and `quorum_view` 2-of-3 aggregation within `τ_soft`.
  - `signature-port` & `chain-forms-port`: `sign` and `verify` over `SignatureSchemeId` and bounded `ctx` (recovery declared as a form property, never a required method); `chain-forms-port` (`concrete-chain-forms-evm`) owns `bytes20` EVM identity derivation, explicit-`IntentNonce` (`X33`) signed-intent transcripts, and `ChainedSchnorr` / `UnchainedLnp22` delivery-statement transcripts with zero dependency on signature concretes.
  - `kem-port`, `envelope-port`, & `proof-port`: `kem-port` transforms `protocol-products/{credential_forms,capsule_and_key_forms}` (`setup`, `issue`, `reissue`, `encapsulate`, `decapsulate`, enforcing `checkCredential` and `checkCapsule` inside receipt-decoded transforms and returning single-use issuance/credential wrappers on refusal); `envelope-port` transforms `credential_forms` and `envelope_and_pop_forms` (`generate_keys` emitting key + PoP products, `verify_pop`, `wrap`, `unwrap`); `proof-port` transforms `delivery_statements` and `single_use_wrapper` witnesses (`prove_mint`, `prove_transfer`, `verify`).
- **Generic algebraic-capability traits & standalone four-slot functions.** `IPairingCapability`, `IHashToScalarCapability`, `ICanonicalWordCodec`, and `lattice-capability` operations sit strictly below `concrete-*` packages (never on `kem-port`/`envelope-port`/`proof-port`) and use fixed 3-arity `(&self, params, payload)` or four-slot `(deps, params, payload)` signatures (`serde_json::Value` in Rust or `unknown` narrowed on line 1 by a runtime type guard in TypeScript for untrusted boundary payloads). Local IPC confers package resolution alone on unprivileged callers (`XA-02`).

# Integration Points

No test names a producer-consumer pair of plan stages, no cross-folder integration entry is carried between folders, and no `Mock` variant is ever added to a production member identifier ([integration.md](../agents/standards/testing/scopes/integration.md), [mocks.md](../agents/standards/testing/mocks.md), [workplan-structure.md](../agents/standards/structure/workplan-structure.md)). Cross-package and process-boundary agreement is proven across six composable verification tiers ([dependency-map.md](dependency-map.md)):

| Verification tier | Owning surface | Proven boundary contract | Where it executes |
| --- | --- | --- | --- |
| Product form conformance | `protocol-products/*` and single-family product folders (`test-support` multi-sample seeded form builders + shrinking malformed-encoding generators with persisted regression replay) | Every closed form-descriptor variant, declared parameter/payload bound, and seeded interior sample passes its receipt-decoder conformance check; every malformed encoding under a valid descriptor fails with a value refusal | Owning product package unit and conformance checks |
| Producer & consumer contracts | Reusable producer-contract and consumer-contract runners exported behind `test-support` by product and `*-port/call` folders | Every `concrete-*` and `adapter-*` emits outputs passing the computed output form's receipt decoder, accepts every declared input form up to its exact bounds, refuses unaccepted variants and out-of-bounds descriptors, and returns unconsumed `single_use_wrapper` inputs by move on pre-effect `ValueRefusal` | Each `concrete-*` and `adapter-*` package test target (wiring real declared inner concretes or inner service `port_substitute`s) |
| Private external-runtime contract counterparts | Private EVM Solidity Foundry suite inside `adapter-chain-base` | Bit-for-bit delivery-proof (`CR-09`, `CD-03` across `Base` pairing precompiles), PoP (`LC-08`), explicit `IntentNonce`/`VoucherNonce` (`LC-13`, `PC-03`, `X33`), `$0.00` public-only `Base` guard (`LC-03`), `LC08` `RIP-7212` `P-256` attestations, Day-1 `bytes64` `pq_key_commitment` + `ML-DSA-87` rotation calldata check (`LC-01`, `X33`), and `AdapterRegistry` parity against `protocol-products` form generators | `adapter-chain-base` (`forge build`, `forge fmt --check`, `forge test`) package test target |
| Process-boundary port contracts & scheduled live verification | Stateful in-memory `port_substitute` and reusable port-contract runner exported behind `test-support` by every OS, store, cipher, escalation, chain, swarm, host, custody, and settlement `*-port` package | Every response, refusal, monotonic `FencingToken` lease rule, single-use custody transition, `XA-11` TLS 1.3 profile, and data-only outcome record matches across the `port_substitute`, deterministic recorded fixtures, and live external test services | Family-port checks (substitute), adapter checks (deterministic fixtures), and scheduled out-of-band `orchestrate` live verification runs (routing live drift to the owner queue without failing folders) |
| Composition-root named plan tests | `apps/{installer,daemon,desktop,cli,relayer,claim-verifier,seed-host}` over `plan-orchestrator`, real in-process concretes, and external-service `port_substitute`s | DAG fold admission and receipt-decoded output conformance on happy path; `OrchestratorError` stage attribution, reverse-topological saga compensation, and single-use input recovery on post-admission refusals; and key-only lapsed-lease resumption without repeating settled effects | Each composition-root package's named plan tests |
| TypeScript shell outer-boundary & isolated full-stack E2E | `shells/{vscode-extension,npm-bootstrap}` boundary integration tests; unshipped `apps/calibration` (`CD-07`, `AS-21`) and `apps/harness-demo` (`AS-01`–`AS-30`, `XA-05`, `XA-07`) | Real TypeScript shell module chains over an outer installer/IPC port substitute; empirical multi-plan gas/CPU/piece-group calibration; and packaged multi-participant clean-machine scenarios outside package checks | Shell package tests and isolated runtime/E2E pipelines ([e2e.md](../agents/standards/testing/scopes/e2e.md)) |

# Dependency Resolution

Resolution is a fail-closed security boundary executed at installation, before every `settings-catalogue` mutation, and at every deployment hash-card gate ([families.md](../agents/standards/families.md), [dependency-injection.md](../agents/standards/code/dependency-injection.md)):

- **Plan intake, cycle check, and per-member settings admission.** `plan-orchestrator/plan_intake` narrows untrusted configuration, maps each member spelling to its family's typed identifier (`ConfigurationRefusal` on unknown text), walks the declaration graph from selected stage members through declared fixed inner selections to refuse any cycle (`CompositionRefusal`), and runs every member's `settings` admission (applying declared bounds/defaults or refusing extra keys on zero-setting concretes as `ConfigurationRefusal`).
- **Static and read-only pre-fold service declarations.** Each `concrete-*` and `adapter-*` package exports its static declaration (accepted input slot forms, plan parameters, cross-slot relations, fixed inner selections, irreversible finality mode `compensable`/`terminal`/`resumable`, and crash-repetition behavior) without construction, while `adapter-chain-base` exports a read-only `service_declaration` reader opening only a capability-read session (`ServiceDeclarationRefusal` on failure, zero mutations).
- **The DAG fold & immutable compatibility statement (`IC-05`, `IC-09`, `SI-10`).** `plan-orchestrator/fold` folds the plan in topological order over declarations and plan parameters alone — running each family's `acceptance` function to compute output forms (matching curve/lattice capability choices across `kem-port`, `envelope-port`, `proof-port`, `chain-forms-port`, and `chain-port`), enforcing single-use single-consumer uniqueness, checking crash-repetition plan admission, and verifying finality ordering — fixing an immutable `protocol-products/compatibility_suite` statement alongside per-deployment `commitment_scheme_id` (`ciphertext_root` & `sidecar_root`) decoupled from the universal 64-byte `CT-MERKLE-512-4K-V1` `Public` `asset_root`.
- **Post-fold deepest-inner-first construction & on-chain `AdapterRegistry`.** Only after fold admission does the composition root construct remaining concretes and adapters deepest-inner-first (wiring each concrete solely with its own declared inner family `call`), and readiness requires an active end-to-end health probe (`SI-13`). On `Base`, immutable constructor-injected `AdapterRegistry` bindings resolve identity, signature, attestation, token-form, delivery-verifier, and payment-asset (`native` and `contract_asset`) counterparts under a custody-protected governance key (`R-14`).

# Conflict Flags

- **Algebraic capabilities versus bounded product-transform families.** Structured-lattice arithmetic (`lattice-capability`), curve and scalar arithmetic (`pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`), and canonical byte codecs (`canonical-codec`) operate over value types rather than transforming input products to output products, so they live in algebraic-capability packages below concretes — never as families ([families.md](../agents/standards/families.md)). Each selectable classical curve/backend instantiation has its own concrete identifier and thin `concrete-*` package stating the curve choice as a closed form property checked by `plan-orchestrator/fold`, while pure-PQ packages (`lattice-capability`, `concrete-kem-c12-mp`, `concrete-envelope-{mlwe,ml-kem-pairwise}`, `concrete-proof-lnp22-ve`) carry zero `pairing-capability` dependency.
- **Family-port packages precede concretes and adapters, and only composition roots import implementations.** Every `*-port` package builds leaf-to-entry (`declaration` → `error` → `dyn`-compatible `port` → `acceptance` → `call` → `reconcile` / `port_substitute`) ahead of its `concrete-*` and `adapter-*` packages, and zero stage, port, or orchestrator packages import any concrete or adapter package ([boundaries.md](../agents/standards/structure/boundaries.md)).
- **Data products alone cross family boundaries.** `transport-port` and `discovery-port` exchange strictly typed infohash locator products and candidate peer-address products (`protocol-products/swarm_locators`) — never a shared `librqbit` engine capability handle ([composition.md](../agents/standards/code/composition.md)). All cross-family credentials, capsules, piece-group keys, statements, envelopes, proofs, intents, and vouchers cross inside `protocol-products` wrappers built via form encoders and read via receipt-decoder conformance checks, wrapped in `boundary-wrappers/{secret_wrapper,single_use_wrapper}` wherever secret or single-use invariants apply.
- **OS and outside sources are injected ports; instrumentation is a direct facade.** OS randomness (`entropy-port`), time (`clock-port`), filesystem I/O (`filesystem-port`), durable idempotency storage (`idempotency-store-port`), at-rest secret custody encryption (`at-rest-cipher-port`), and unresolvable-incident alerts (`operator-escalation-port`) are injected adapter ports with stateful `port_substitute`s; `telemetry` wrapper families do not exist, and every module uses the workspace instrumentation facade directly while composition roots configure the collector ([instrumentation.md](../agents/standards/code/instrumentation.md)).
- **External-runtime contract suites are private to their chain adapters, and empirical calibration sits downstream.** `adapter-chain-base` privately owns and verifies the EVM Solidity Foundry suite from its own test target against `protocol-products` form generators — retiring standalone contract-app crates and upstream vector-generator harnesses while protecting V2+ post-quantum target-chain integration behind `chain-port`. Deterministic CPU/throughput microbenchmarks (`bench.rs`) live on owning algebraic-capability and concrete folders, while live multi-plan gas and piece-group sweeps (`CD-07`, `AS-21`) run in the unshipped terminal composition root `apps/calibration` (`publish = false`).
- **Account-based identity, commitment-free escrow, lease-fenced sagas, Tauri 2 desktop, inactive account-link placeholder, and Day-1 PQ readiness on `Base`.** `Base` `ERC-1271` identity accounts unify `paymaster`, `relayer`, and `self_funded` signed intents (`LC-13`) under explicit `IntentNonce` (`X33`); escrow stores zero maintainer commitment (`PC-02`); irreversible stages enforce fencing-token leases, data-only outcome records, and `compensable`/`terminal`/`resumable` finality ordering; `apps/desktop` targets Tauri 2; the installer's account-link step stays inactive in the MVP; and mandatory initial `bytes64` `pq_key_commitment` anchors (`ML-DSA-87` rotation guard, zero `secp256k1` rotation authority `X33`) on `$0.00` public-plaintext `Base` preserve offline holders for future post-quantum target-chain integration.

# Sequencing

Following the strict three-ring topological order in [dependency-map.md](dependency-map.md) and [product-requirements.md](product-requirements.md), only compile-time/authoring dependencies order packages and flat node folders:

- **Upstream shared-product and algebraic-capability ring:** `boundary-wrappers` (`secret_wrapper`, `single_use_wrapper`, `idempotency_primitives`) and `canonical-codec` (`field_frame`, `evm_abi`) build first, followed by `protocol-products` (11 focused product node folders + `test-support` form generators) and algebraic-capability packages `lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, and `pairing-protocol-capability` (with per-folder `bench.rs` microbenchmarks).
- **Upstream family-port ring (`*-port`):** OS and saga-custody ports (`entropy-port`, `clock-port`, `filesystem-port`, `idempotency-store-port`, `at-rest-cipher-port`, `operator-escalation-port`) build alongside cryptographic and delivery ports (`hashing-port`, `kdf-port`, `signature-port`, `chain-forms-port`, `kem-port`, `envelope-port`, `proof-port`), followed in parallel by ledger/storage/swarm ports (`chain-port` with `quorum_view`, `storage-port`, `transport-port`, `discovery-port`, `seed-host-port`) and cipher/sidecar/host/custody/settlement/application-stage ports (`cipher-port`, `sidecar-stage-port`, host/IPC/CAS/package/ingest/custody/wallet/identity/payment/submission/claim ports, and `{identity,first-finder,delivery,resolution,install,publish,claim}-stage-port`), while external cryptographic and `LI-01`/`LI-02` legal/export reviews begin in parallel.
- **Concrete and adapter implementation ring (`concrete-*`, `adapter-*`):** With zero edges to one another and zero non-composition-root consumers, three implementation tracks build in parallel: OS/saga-custody adapters and thin per-identifier cryptographic/delivery concretes (`bench.rs`); swarm and storage adapters (`adapter-storage-redb`, `adapter-transport-rqbit`, `adapter-discovery-*`, `adapter-seed-host-*`); and chain/host/custody/settlement/stage packages (`adapter-chain-base` with private EVM Solidity suite, `concrete-sidecar-stage` `bench.rs`, host/CAS/custody/payment/submission/claim adapters, and `concrete-*-stage` packages).
- **Orchestrator and composition-root ring:** `plan-orchestrator` (`error`, `plan_intake`, `fold`, `saga_runner`, `completer`) and `settings-catalogue` build over upstream ports alone, followed by `apps/installer` and `apps/daemon` (reaching the demonstrable dogfood outage-install checkpoint), TypeScript `shells/{vscode-extension,npm-bootstrap}`, `apps/{desktop,cli,relayer,claim-verifier,seed-host,wasm-demo}`, and unshipped `apps/{calibration,harness-demo}` (`publish = false`).
- **Runtime sequence (ordering zero source units):** `orchestrate` runs package unit/doctest/contract/plan checks, per-folder `bench.rs` microbenchmarks (`E93`), in-adapter Foundry counterpart tests, and scheduled out-of-band live port verification (`Anvil` / `Base` Sepolia); `apps/calibration` captures live gas and classical/post-quantum timings, tunes piece-group defaults, and emits JSON release evidence (`CD-07`, `AS-21`); and `apps/harness-demo` executes Transaction Flow Proof and clean-machine `AS-01`–`AS-30` acceptance (`XA-05`, `XA-07`).

# Risk Mitigations

Architecture-level mitigations mapped to [risk-register.md](risk-register.md), with every closed-set state carried as a provider-owned identifier:

| Risk | Architectural mitigation |
| --- | --- |
| `R-02` cryptographic cost slowing installs | Per-folder `bench.rs` microbenchmarks (`E93`: `419.5 MiB/s` leaves, `~0.29–0.57 ms` `Lnp22Ve` verifier CPU), downstream `apps/calibration` sweeps, and dogfood runs tune `16 KiB` (classical) and `4 MiB` (PQ) piece-group defaults and `τ_soft`, read strictly from hash-cards |
| `R-03` verifier or composition flaw | Blind re-derivation (`E94`, `< 5.1%`); `protocol-products/delivery_statements` seeded form builders and shrinking malformed-encoding generators exercised identically by `concrete-proof-*` and `adapter-chain-base`'s Solidity counterpart test target; external cryptographic review before priced deployment |
| `R-06` consumption privacy | `SI-20` first-run disclosure and zero-chain-footprint cache-only plan in `concrete-resolution-stage` and `apps/daemon`; own-node reads where available; V2 account mapping kept off chain and deletable (`R-22`) |
| `R-07` daemon as supply-chain surface | Signed artifacts (`artifact-verifier-port`, `XA-08`), `CT-MERKLE-512-4K-V1` verified atomic CAS commits (`PR-04`), `XA-02` local-presence `ipc-port` (`XA-09`), `XA-11` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87`, and boundary validation (`XA-01`) |
| `R-11` First Finder race | State-locked registration on universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` under lease-fenced `idempotency-store-port` custody; loser destroys ciphertext, sidecar, issuance secret, and derivatives |
| `R-12` & `R-26` launch chain & future PQ target-chain seam | 2-of-3 `chain-port/quorum_view` (`XA-06`) and tier abstraction on `Base`; mandatory Day-1 `bytes64` `pq_key_commitment` anchors (`ML-DSA-87` rotation guard) preserve offline holders for deferred V2+ post-quantum target-chain integration behind `chain-port` |
| `R-14` registry governance & scaffolding | Off-read-path services over `XA-11` TLS 1.3; custody-held `AdapterRegistry` governance key with multi-party replacement path; multi-source `discovery-port` and 3-node RPC defaults |
| `R-15` settlement reversal | Reads at declared settlement tier (`INCLUDED` free, `SOFT`+ priced), memory zeroization strictly at `HARD` |
| `R-17` secret leakage | `boundary-wrappers/secret_wrapper` (zeroize-on-drop, keyed digest, form-descriptor-only rendering) + `at-rest-cipher-port` custody encryption; `R_Z` erased at `C12-MP` setup and `dk_pair`/coin `m` erased after `Q17g` pairing; storage and instrumentation scanned (`IW-04`, `RO-03`) |
| `R-25` quantum HNDL & ~256-bit curve watch | Classical `Base` restricted strictly to `$0.00` public plaintext (`LC-03`, `S23`); Cat 5 hybrids paired strictly with `P-384` (`S40`); mandatory initial `bytes64` `pq_key_commitment` anchors stored on every identity, publisher, and claim |
| `R-27` PQ implementation pitfalls (`X31`, `X33`) | Explicit `IntentNonce`/`VoucherNonce`/interval counters only (zero signature-byte nullifiers), hedged `ML-KEM-1024` coin `m`, single-instance `E77`+`E84` QROM FS (zero outer `FS[Π^t]`), and mandatory `ML-DSA-87` rotation signatures on `Base` |
| Consumer coupled to concrete or uncompensated effect | Separate thin `concrete-*`/`adapter-*` packages imported solely by composition roots; `plan-orchestrator/fold` enforces single-use single-consumer custody and `compensable`/`terminal`/`resumable` finality ordering before construction or side effects ([boundaries.md](../agents/standards/structure/boundaries.md), [families.md](../agents/standards/families.md)) |
| `R-19`, `R-20`, `R-28` accepted residuals | Bounded piece-group sizes; `Alternative B` asset scope vs. optional `Alternative D` `tokenId` attribution (`S27`, `S32`); `SW-08` seed-host grants; on-chain `LC08` verification of classical upstream attestations (`S30`) |
| `R-21` deferred rendezvous | Outbound-only `XA-11` TLS 1.3, daemon-pinned `ML-DSA-87` end-to-end channel, `XA-02` local presence for value-moving actions |

# Risk Signals

Authorization fraction of install wall-clock rising; per-group decapsulation times groups per package becoming perceptible; `Base` L1 calldata gas rising against sponsorship budgets; First Finder bootstrap lagging ingest; seeding discontinuity across restart; grant fulfilment slowing with the First Finder offline; rising `PENDING_SETTLEMENT` dwell.

Any sensitive field in instrumentation output; any parity failure over `protocol-products` form generators between Rust concretes and `adapter-chain-base`'s Solidity counterpart; any unresolvable lapsed lease escalated through `operator-escalation-port`; any unprivileged IPC call succeeding beyond a package request or bypassing `XA-02` local presence; any endpoint accepting classical-only ECDHE, `KyberDraft`, or unpinned daemon/relayer keys (`XA-11`); failed-install host state differing from snapshot; quorum disagreements exceeding single-node faults; published ~256-bit ECDLP advances (`Q17a`); or any non-composition-root import of a `concrete-*` or `adapter-*` package. Each signal is carried internally as a typed identifier and rendered as text only at output boundaries.

# Security Measures

- **Confidentiality & post-quantum policy (`P16`, `S23`, `S36`–`S40`, `LC-03`)**: post-quantum `concrete-kem-c12-mp` + `concrete-envelope-mlwe` + `concrete-proof-lnp22-ve` + `cSHAKE256-512`/`KMAC256` `Keccak-f[1600]` + `AES-256-CTR` holds against quantum adversaries under `Module-LWE` (and `Module-SIS` in Regime B) in the QROM; classical pairings fail retroactively (`S23`), so the public-plaintext `Base` launch deployment is strictly restricted to `$0.00` public plaintext (plus the public dogfood package) while confidential paid catalogs defer until a post-quantum target chain is integrated, and Category 5 hybrid floors pair `ML-KEM-1024`/`ML-DSA-87` strictly with `P-384`.
- **Delivery soundness & `X33` non-malleable replay**: QROM soundness holds for both 1-step unchained `concrete-proof-lnp22-ve` (`E77` exact `c_bar = 1, α_slack = 1` + `E84` 512-bit round-chained Fiat–Shamir, zero outer `FS[Π^t]` `X31`) and `E_o`-chained `concrete-proof-schnorr-*` (`S24`); across all intents, settlements, and vouchers, uniqueness keys strictly on explicit signed `IntentNonce`/`VoucherNonce` values and interval counters, never signature bytes (`X33`).
- **Per-attempt authorization & no selective withholding**: 2-of-3 `chain-port/quorum_view` (`XA-06`) within `τ_soft` via `clock-port` and admitted device-key assertion within `τ_wallet` before every piece-group unwrap; zero read-path services and strictly two-party atomic transfers.
- **Secret & single-use lifecycle**: decrypted credentials, piece-group keys, cipher state, and keystream stay in `boundary-wrappers/secret_wrapper` memory only (zeroizing on drop, keyed digest for idempotency fingerprints, form-descriptor-only rendering); single-use material crosses boundaries inside move-only `!Clone` `single_use_wrapper` with pre-effect move recovery and `at-rest-cipher-port` encryption while in `idempotency-store-port` custody; `R_Z` is erased at `C12-MP` setup and `dk_pair`/hedged coin `m` immediately after `Q17g` pairing; persistent envelopes live solely under `custody-port`.
- **Boundary validation, `XA-02` IPC, `XA-08` artifacts, & `XA-11` TLS**: untrusted inputs narrowed at entry; `protocol-products/compatibility_suite` receipt decoders, bounds, and `bytes64` sidecar roots admitted before credential exercise; `XA-02` local presence for privileged daemon actions (`XA-09`); signed artifacts (`Sigstore`, `Authenticode`, Apple notarization) under `XA-08` key custody; and `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87` on project endpoints (`XA-11`).
- **Keys, `CT-CLAIM-VOUCHER-V1` claims, & Day-1 PQ anchors**: envelope keys never wallet keys, admitted only with `T1` short-key PoP or Schnorr PoP (`LC-08`); `W3C CID v1.0` `RFC 9964` `AKP` (`SHA-512` thumbprint, no `priv`) DID anchors; dual-signed `CT-CLAIM-VOUCHER-V1` claims spending `voucher_nonce` (`PC-03`, `PC-07`); and mandatory initial `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation guard, `secp256k1` carrying zero rotation/migration authority `X33`).
- **Blast radius & stated residuals**: a leaked credential exposes one asset, a leaked piece-group key exposes one group of one deployment, and no number of credentials recovers the issuance secret (`[MP12]` `T_0` or `α`); modified-client retention (`R-19`), common piece-group keys, asset-scope attribution under `Alternative B` (`S27`, `X34`; `Alternative D` for classical `tokenId` attribution `S32`), and upstream ecosystem signing (`S30`) are stated without overclaiming.

# Observability Strategy

Instrumentation is the sole direct third-party facade exception ([instrumentation.md](../agents/standards/code/instrumentation.md)): every Rust and TypeScript module emits spans and secret-free metrics (`RO-03`–`RO-08`, keyed by typed metric identifiers) directly through the workspace instrumentation facade — with `boundary-wrappers/secret_wrapper` rendering only form descriptors in `Debug`/`Display` and `toString`/`toJSON`/inspect — and zero `telemetry` wrapper or injected logger/metrics adapter family exists.

Metrics record `CT-MERKLE-512-4K-V1` CAS hit rate and cross-project reuse, install wall-clock and authorization fraction, resolution path and reason, state-read volume/latency, per-group decapsulation and `NIST SP 800-185` `KMAC256` timing, proof generation and verifier gas/CPU (`Base` and in-process `Lnp22Ve`), swarm/ingest bytes, relayer gas, saga/lease outcomes, daemon cold-start (`RO-08`), idle CPU/memory/upload footprint (`RO-07`), and port health.
Composition roots (`apps/*`) select and configure the collector (exporting locally and over `XA-11` `rustls` `RFC 10024` TLS 1.3 where configured), correlate one package request across every stage (`RO-04`), surface unresolvable background-completer incidents through `operator-escalation-port` (`XA-04`), render active-probe health states (`installed`, `configured`, `degraded`, `incompatible`, `ready`) identically across all four control surfaces (`RO-05`, `IC-08`), and scan instrumentation output for sensitive fields as a release gate.

# Scalability Plan

Credential size stays constant across unbounded resales (`R09`), capsule cost is independent of holder count, and issuance has no setup-time ceiling (`NF-SC01`). `CT-MERKLE-512-4K-V1` outboard overhead is a fixed `3.125%` (`1,416 B` per `16 KiB` piece; `5,256 B` audit packet), classical sidecars add `~0.8–1.4%` at `16 KiB` piece groups, and post-quantum `C12-MP` capsules (`45.6–75.8 KiB`) add `~1.5–1.8%` at `4 MiB` piece groups per live set (`E93`).

On-chain storage per entitlement interval on `Base` is constant (`holder`, suite-tagged keys, and one `bytes64` envelope digest stored as two 32-byte EVM words) with archive calldata/events preserving recoverable envelopes (`CD-04`).
Paginated batch views (`LC-06`), multi-homed transports, independent CAS/ciphertext quotas, and `LC-10` global per-window sponsorship budgets and liability caps bound network and relayer load across developer closures.

# Resilience Strategy

Irreversible operations execute through `plan-orchestrator` under monotonic `FencingToken` leases in `idempotency-store-port` (`adapter-idempotency-store-redb`) and `at-rest-cipher-port` (`XA-03`, `SI-06`, `SW-03`), writing data-only settlement outcome records (never stored errors or error codes). `plan-orchestrator/fold` enforces `compensable`/`terminal`/`resumable` finality ordering before execution; `plan-orchestrator/saga_runner` runs reverse-topological compensations over provisionally committed stages on post-admission refusal (preserving pre-install snapshots across onboarding, update, repair, and uninstall `SI-08`, `SI-15`–`SI-18`); and `plan-orchestrator/completer` reconciles lapsed leases in the background via family `reconcile` entrypoints without waiting for retries, escalating unresolvable records through `operator-escalation-port`.
Swarm transfers verify every chunk before storage (`SW-06`), 2-of-3 `chain-port/quorum_view` (`XA-06`) tolerates one stale/offline RPC node while failing closed on divergence or `τ_soft` staleness, and `XA-10` enforces bounded exponential backoff across retries.

No single operator's absence denies reading, transfer, grant, or claim: reads are local; grants under asset-scope suites (escrow and pure-PQ `Alternative B`) come from any online holder including `apps/seed-host` (`SW-08`); claims never need the First Finder (`PC-04`); `HARD`-gated zeroization protects reorganized sellers (`EC-08`); envelopes recover from archive calldata (`CD-04`); and Day-1 `bytes64` `pq_key_commitment` anchors (`ML-DSA-87` rotation guard) preserve offline holders for future post-quantum target-chain cutover without pre-freeze action.

## What each operation needs

The independence claims, made precise per operation. A cell that says nobody or none is the claim; a cell that names a party is the condition under which the operation is available, and the failure column is what the client reports when it is not, a typed availability-state identifier rendered through canonical output spellings. State and service cells carry typed values internally.

| Operation | Parties that must be present | State that must be reachable | Services | When unavailable |
| --- | --- | --- | --- | --- |
| Cached plaintext read | Nobody | Local 64-byte `CT-MERKLE-512-4K-V1` CAS entry | None | Cannot be denied by anything remote |
| Encrypted read by an existing holder | Nobody | Ciphertext and sidecar for the credential's set; persistent credential under `custody-port`; 2-of-3 `chain-port/quorum_view` within `τ_soft` | None; no publisher, key service, or relayer | Fails closed on stale/divergent view, missing set sidecar, or streaming Merkle failure, naming the typed reason |
| New asset-scope grant (escrow & PQ `Alternative B`) | Any one online holder (`SW-08` `apps/seed-host` counts for core closure), even while requester is offline | Open escrow/grantable record; batched request on chain; holder's credential | Relayer sponsorship (`LC-10`) or self-funded gas | Served by upstream while available; during an upstream outage with zero holders online, reports `no-author-reachable` with request pending |
| First-run independence | Nobody beyond holders fulfilling requests in the requester's absence | Plaintext, ciphertext, sidecar, and set-matched credential per lockfile asset | Relayer for the batched request; none thereafter | Pending assets display typed reason (`no-holder`, `quota`, `metered`, `budget`, `policy`); foreground install unaffected |
| Post-claim / explicit issuance | Publisher's automated issuance policy | Live publisher parameter set (`$0.00` public-only on `Base`, `LC-03`) | Relayer for `$0.00` mints only | Refusal is publisher discretion, not an outage |
| Transfer | Seller and buyer | Payment lock (`payment-port`); seller's in-memory credential and `prove_transfer` (`1`-step `E_n` in `lnp22_ve`; `E_o`-chained in `schnorr_fs`) | None; relayer never sponsors paid locks (`RO-02`) | Lapsed lock refunds; reorganized transfer leaves seller reading until `HARD` |
| Claim (`CT-CLAIM-VOUCHER-V1`) | Claimant; upstream metadata at verification | Escrow records; live `(verifier_key_id, scheme_id, bytes64)` key on chain | `apps/claim-verifier` (`attestor`) | Unavailable verifier defers claim without affecting holders; First Finder never needed |
| Sidecar addition after claim | Asset authority holding an escrow-era credential | Deployment's escrow sidecar | None | Authority issues a multi-set successor deployment from plaintext if no holder is reachable |
| Envelope recovery | Nobody | Archive calldata/events at any honest full-history node (`CD-04`) | None | Unreachable archive defers recovery while local `custody-port` copy serves |
| Outage metadata resolution | Nobody | Ledger alias records + decrypted tarballs' `package.json` | None | Every ingested decryptable version resolves (semver ranges included; dist-tags best effort, `PR-09`) |
| Sponsored onboarding | Nobody | Remaining global/per-identity relayer budget (`LC-10`) | `apps/relayer` sponsorship | Queues requests with typed exhaustion state; never produces false authorization |
| Device admission & revocation | `root` device (+ new device via `Q17g` pairing for admission) | Identity account (`Base` ERC-1271) | Relayer or self-funded gas | Unadmitted device holds zero authority; revoked device fails its next view and purges envelopes/`envelope_secrets` |

# Compliance Controls

Ingest eligibility is free public distribution (`$0.00` public npm availability, `R-01`), and the public-plaintext `Base` launch deployment is strictly restricted to already-public plaintext (plus the public open-source project dogfood package), holding confidential paid catalogs until a V2+ post-quantum target chain is integrated (`LC-03`, `S23`). Onboarding discloses first-run disk/bandwidth doubling and public grant-request exposure and offers zero-chain-footprint cache-only mode (`SI-20`), enforcing the permitted consent set via consent trace (`SI-19`).

Escrow records store zero maintainer-derived fields (`PC-02`); direct workspace instrumentation records zero secrets or extra PII (`RO-03`); governance uses V2 signed advisory backlinks with no takedown; desktop and extension webviews meet `IC-10` accessibility baselines; and parallel `LI-01`/`LI-02` legal and export review covers the conformance license, public-ingest residual, priced entitlements, sponsorship, and shipping `AES-256`, lattice (`ML-KEM`, `ML-DSA`, `Module-LWE`), and pairing cryptography across Windows, macOS, and Linux.

# Open Questions

Those with architectural consequence outside the MVP, each carrying a Feedback block.

**Rendezvous operator, when the deferred tier is scoped.** The project seed host and site, or a separate operator. Assumption if blank: decided when the tier is scoped; no MVP member or variant until a real member exists.

Feedback:

# Rationale

**Why nothing sits on the read path.** Putting a service or enclave on the read path imposes liveness, centralization, and trust costs on every read, while omitting rights enforcement loses transactable ownership. Native credentials (`C12-MP` and `Bb1DepthOne`) eliminate the trade-off: settlement verifies delivery once, and every read is local against a quorum state view.

**Why the three-ring package boundary, `dyn`-compatible family ports, and pre-fold DAG fold.** Because ChainTorrent spans classical pairing and post-quantum structured-lattice cryptographic algebras and prepares for future post-quantum target-chain integration, keeping algebraic capabilities (`lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`, `canonical-codec`) below thin per-identifier `concrete-*` packages avoids family-boundary leakage.
Exposing only `dyn`-compatible `*-port` packages and `protocol-products` wrappers to stages and folding every plan in `plan-orchestrator/fold` before deepest-inner-first construction ([boundaries.md](../agents/standards/structure/boundaries.md), [families.md](../agents/standards/families.md)) lets classical per-curve concretes and pure-PQ lattice concretes coexist with zero `pairing-capability` dependency on pure-PQ packages and zero consumer edits when adding implementations.

**Why immutable compatibility statements and decoupled universal `CT-MERKLE-512-4K-V1` commitments.** Reinterpreting existing ciphertext breeds undocumented compatibility bugs, while coupling `asset_root` to deployment geometry splinters deduplication. Fixing an immutable `protocol-products/compatibility_suite` statement per hash-card (`IC-05`, `IC-09`) while keeping `Public` `asset_root` universally `CT-MERKLE-512-4K-V1` decoupled from per-deployment `commitment_scheme_id` preserves universal content identity alongside successor deployments and sidecar additions.

**Why lease-fenced sagas, fail-closed admission, `root`-confined `holder_seed`, and a persistent daemon.** Validating compatibility statements, bounds, and sidecars before credential exercise prevents oracle probing; enforcing fencing-token leases, single-use pre-effect move recovery, and `compensable`/`terminal`/`resumable` finality ordering in `plan-orchestrator` prevents uncompensated partial mutations; keeping `holder_seed` on `root` devices with `Q17g` hedged `ML-KEM-1024` reader pairing and account-based signer revocation bounds device loss; and a single `tokio` daemon keeps seeding and background lease completion alive across editor/terminal exits.

**Why in-package `bench.rs` microbenchmarks, downstream `apps/calibration`, and Day-1 PQ readiness on `Base`.** Placing deterministic `bench.rs` microbenchmarks on owning capability and concrete folders, verifying private Solidity counterparts directly inside `adapter-chain-base`'s test target against `protocol-products` form generators, and running live network sweeps in the unshipped downstream `apps/calibration` composition root keeps application requirements strictly on production packages while calibrating piece-group defaults and chain fees (`CD-07`, `AS-21`).
Because classical pairings fail retroactively under quantum HNDL (`S23`) and post-quantum target-chain work is deferred to V2+, launching `$0.00` public packages on `Base` alongside the complete in-process post-quantum cryptographic suite and mandatory initial `bytes64` `pq_key_commitment` anchors (`ML-DSA-87` rotation guard, `X33`) delivers immediate public utility and non-deniable post-quantum readiness without blocking on custom blockchain VM work.

**Why the deferred web-account tier is bounded now.** Fixing now that web accounts never own entitlements, never put a service on the default read path, keep account-to-identity mappings off chain, and drive local `XA-02` IPC over `XA-11` pinned `ML-DSA-87` channels prevents future convenience features from eroding core invariants.

# Additional Content

**Relationship to ancestor and peer documents.** [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), and [MVP Execution Trace](../research/MVP%20Execution%20Trace.md) fix the normative protocol, ledger, and application rules.
[business-case-revised.md](business-case-revised.md), [feature-spec.md](feature-spec.md), [success-metrics.md](success-metrics.md), [technical-approach.md](technical-approach.md), [technical-feasibility.md](technical-feasibility.md), [non-functional-requirements.md](non-functional-requirements.md), [risk-register.md](risk-register.md), [dependency-map.md](dependency-map.md), and [product-requirements.md](product-requirements.md) establish the features, three-ring package dependency graph, contract verification boundaries, feasibility, guardrails, risks, and gating product decisions synthesized here, predicating nothing on descendant planning or implementation files.

**What is left to implementation-level specification.** Webview UI styling, concrete ERC-4337 bundler endpoint configuration inside `apps/relayer` sponsorship plans, low-level IPC wire framing inside `adapter-ipc-*`, and internal worker-pool constants remain encapsulated inside their owning node folders.
All implementation folders conform to the repository's governance standards: [docs/agents/index.md](../agents/index.md), [workplan-structure.md](../agents/standards/structure/workplan-structure.md), [tdd-ordering.md](../agents/standards/structure/tdd-ordering.md), [boundaries.md](../agents/standards/structure/boundaries.md), [families.md](../agents/standards/families.md), [composition.md](../agents/standards/code/composition.md), [dependency-injection.md](../agents/standards/code/dependency-injection.md), [types.md](../agents/standards/code/types.md), [errors-and-returns.md](../agents/standards/code/errors-and-returns.md), [debugging.md](../agents/process/proof/debugging.md), [instrumentation.md](../agents/standards/code/instrumentation.md), [mocks.md](../agents/standards/testing/mocks.md), [tests.md](../agents/standards/testing/tests.md), [integration.md](../agents/standards/testing/scopes/integration.md), and [e2e.md](../agents/standards/testing/scopes/e2e.md).
