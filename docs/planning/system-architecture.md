<!-- Template: synthesis_system_architecture.md -->
# Architecture Summary
How the ChainTorrent MVP and its reconciled post-quantum transition (`Log 57`) are designed, synthesized from [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), the [MVP Execution Trace](../research/MVP%20Execution%20Trace.md), and the upstream and peer planning documents: the [feature specifications](feature-spec.md), [technical approach](technical-approach.md), [technical feasibility assessment](technical-feasibility.md), [non-functional requirements review](non-functional-requirements.md), [risk register](risk-register.md), and [product requirements](product-requirements.md). Those documents are authoritative; this one arranges them as a system design and predicates nothing on descendant planning or implementation artifacts.

The system is a protocol client and its supporting services. Each deployment produces one canonical ciphertext plus one public header sidecar per live parameter set, seeded to a peer swarm and committed on chain by three 64-byte (`512`-bit) verified-streaming Merkle roots: ciphertext and sidecar under the deployment's publisher-selectable `commitment_scheme_id`, and `Public` plaintext universally under `CT-MERKLE-512-4K-V1` (`4 KiB` leaves over `cSHAKE256-512` on raw bytes alone, Option C1 decoupling).

An entitlement is a single-owner bearer asset bound to the asset rather than to any deployment, across a two-stage chain rollout (`Base → Chain_PQ`): Stage 1 on classical `Base` is restricted strictly to `$0.00` already-public plaintext (plus the already-public open-source project dogfood package, `LC-03`, `S23`) and stores Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87`) anchors, while Stage 2 stands up first-party **`Chain_PQ`** on `theQRL/go-qrl` `QRVM` to import live state at `HARD` `B_freeze` and unlock confidential paid catalogs under post-quantum lattice cryptography (`C12-MP` + `E77`/`E84`). Each ownership interval receives a native credential inside settlement (`Chain_PQ` `0x0A` `ctMlweDeliverVerify` or `Base` pairing precompiles), and every decryption attempt is authorized locally from a fresh quorum state view with zero read-path services.

# Architecture

## Layers and the decentralization boundary

The specification defines decentralization per layer and draws one boundary from it: a centralized service may exist as a convenience, business, gateway, indexer, or application, but no service may become an unavoidable authority over a property the protocol defines as decentralized. Content distribution, entitlement ownership and transfer, transaction ordering, decryption authorization, content governance, and discovery are decentralized in stated senses; content identity is rights-holder asserted. The relayer, claim verifier, and project seed host are permitted by that rule and named as scaffolding.

## Implementation rings

Three dependency rings with dependencies pointing inward, fixed by the Application Requirements. The protocol and domain ring holds pure Rust types and rules and depends on no host, chain SDK, wallet, transport, or storage engine. The application workflow ring holds Rust use cases as durable restartable jobs and depends on capability contracts, never on an adapter's identity. The adapters and host shells ring holds one crate per adapter family for every external system and the thin TypeScript shells for Visual Studio Code and npm. Crate boundaries are ring boundaries, so a violation fails to compile.

## Adapter families as factories

Every external touchpoint and multi-implementation behavior is an adapter family laid out as general responsibility, functional need, and private concrete implementation ([families.md](../agents/families.md)). A family crate holds its factory and family-owned admission functions alongside private concretes: the factory owns the capability-only generic interface, member and value identifiers, `<Family>CollaboratorSet` and `I<Family>Collaborators` visitor bundles where only a subset of concretes require a collaborator ([composition.md](../agents/composition.md)), the capability declaration every concrete fills in, and the factory entrypoint. Each concrete owns its implementation, its declaration constant, its error type, and — only where configuration sets a value it is constructed from — its settings guard and settings admission, keeping third-party vendor libraries strictly inside the concrete that wraps them.

Configured or hash-card text is admitted by its owning family into a member identifier; declaration lookup reads the member's declaration without construction; selection admission runs the concrete's settings guard and settings admission only where settable values exist and refuses supplied settings otherwise (including `chain-forms` concretes); and composition admission compares declared value-identifier requirements and verifies `declaration.collaborators == B::SET` before the factory constructs anything or any side effect occurs, returning `Incompatible` on mismatch with zero `Option` fields, zero placeholder generics, and zero private collaborator construction inside factory branches. Adding a concrete updates only its family's locations and touches no consumer.

A family exists even where the MVP ships one concrete, because the seam is the deliverable.

## Context view

```mermaid
flowchart TB
    subgraph machine["Developer machine"]
        direction TB
        pm["npm / pnpm / yarn / bun"]
        ext["VS Code extension (TS shell)"]
        desk["Desktop app (Tauri 2)"]
        cli["CLI"]
        daemon["Local daemon: admits every selection, collaborator bundle, and compatibility statement before effects; package host, CAS, jobs, authorization, decryption, seed host control (plus SI-20 cache-only mode)"]
        custody["Custody store (OS credential store + Q17g pairing)"]
        cas["Plaintext CAS (CT-MERKLE-512-4K-V1)"]
        cstore["Ciphertext store"]
        pm -->|registry protocol| daemon
        ext -->|authenticated IPC| daemon
        desk -->|authenticated IPC| daemon
        cli -->|authenticated IPC| daemon
        daemon --> custody
        daemon --> cas
        daemon --> cstore
    end

    subgraph swarm["Peer swarm"]
        peers["Other daemons and BitTorrent-compatible clients"]
        seedhost["Project seed host (XA-11 TLS 1.3)"]
    end

    subgraph chain["Two-stage ledger: Base ($0.00 public stage + Day-1 PQ anchors) -> Chain_PQ (theQRL/go-qrl QRVM + B_freeze import)"]
        contracts["Contract suites: registry, Option C1 commitments, parameter sets, PoP envelope keys, entitlements, escrow, CT-CLAIM-VOUCHER-V1 claims, AdapterRegistry verifiers (Base precompiles & Chain_PQ 0x08-0x0B)"]
        rpc["Quorum RPC nodes (2-of-3 agreement)"]
    end

    subgraph services["Project services (off-read-path scaffolding, XA-11 RFC 10024 TLS 1.3 0x11ED/0x11EC + pinned ML-DSA-87)"]
        relayer["Relayer / paymaster"]
        verifier["Claim verifier"]
        site["Site: education tier, WASM demo, download"]
    end

    upstream["npm registry (ingest source, ECDSA P-256 attestation)"]

    daemon <-->|ciphertext and sidecars by root| peers
    daemon <-->|ciphertext and sidecars by root| seedhost
    daemon -->|2-of-3 quorum views, settlements| rpc
    rpc --> contracts
    daemon -->|as-is tarball, release attestation, metadata| upstream
    daemon -->|sponsored binding + PQ anchor, batched grant requests, free mints| relayer
    relayer --> contracts
    daemon -->|CT-CLAIM-VOUCHER-V1 vouchers| verifier
    verifier --> contracts
```

## The cryptographic construction, stated once

**Security floor, symmetric cipher, sponge TCB, and Option C1 Merkle commitments (`P16`, `Q11`, `Q17a`–`Q17c`, `S40`, `S41`, `X32`).** NIST Category 5 is the primary target and Category 3 is the minimum floor; pure post-quantum is the primary target and classical+PQ hybrid is the minimum floor, pairing Category 5 hybrids strictly with **`P-384`** (`0x11ED`, `0x0051`, OID `.49`; `X25519MLKEM768` `0x11EC` confined to the Category 3 TLS floor). Payload encryption uses `AES-256-CTR` (`64`-bit IV ‖ `64`-bit block counter, Category 5).

Digests, XOF, and KDF standardize on raw `64`-byte (`512`-bit) non-scalar byte digests (`2` EVM words / `1` `QRVM` word), `SHAKE256` XOF (`FIPS 202`), and **Option H1 (`cSHAKE256-512` + `KMAC256`, `NIST SP 800-185`)** in a single `Keccak-f[1600]` sponge TCB (`419.5 MiB/s` 1-core leaf hash, `2.96 µs` KDF, `E93`). Streaming commitments use **`CT-MERKLE-512-4K-V1`** (`4 KiB`-leaf 512-bit tree, `3.125%` outboard, `u64le(i)` leaf index, `u64le(total_len)` in `is_root`, `0`-byte root check, `Public`/`Keyed`/`Absent`) under **Option C1 decoupling**: `Public` `asset_root` and local CAS keys are universally `CT-MERKLE-512-4K-V1` over raw bytes alone, while per-deployment `ciphertext_root` and `sidecar_root` `commitment_scheme_id` are publisher-selectable.

**Post-quantum target suite (`c12_mp` + `mlwe_envelope` + `lnp22_ve`, `S35`–`S39`, `S44`, `S45`, `E93`, `E94`).** Over `R_p = Z_p[X]/(X^{256}+1)` (`p ≡ 5 mod 8`), `C12MpKemAdapter` (`Alternative B` asset scope) generates `[MP12]` trapdoor `T_0` as issuance secret (`A = [A_0 | A_1]`, `A_0 = [I_ν | ...]`, public `z_pub = (z_top, 2, m_2)` or Planted-Bézout `(1+fg, f)` tail, `R_Z` erased), stores `e_{rest} = (a_{tail}, b_1, b_2)` (`26.9–32.3 KiB` Cat 3 / `35.0–44.6 KiB` Cat 5) reconstructing `a_head` mod `p`, reissues via 1D integer Gaussian `e' = e + r·z_pub` keeping `(2a - z_top·b_1, m_2·b_1 - 2b_2)` **identically constant across `∞` resales** (`R09`), and verifies `SHAKE256`-derandomized `FO` capsules (`45.6–53.7 KiB` Cat 3 / `61.2–75.8 KiB` Cat 5, `~1.5–1.8%` of `4 MiB` piece groups) in **0 extra sidecar bytes**.

`MlweEnvelopeAdapter` registers `Module-LWE` `(seed_B, t_B)` (`3.8–6.6 KiB`) with mandatory `0x09` `T1` short-key PoP (`75–112 KiB` QROM) and masks `e_{rest}` in `52.5–94.1 KiB`, while `Lnp22VeDeliveryProofAdapter` proves exact (`c_bar = 1, α_slack = 1`) linear validity over `Z` via `E77` `ABDLOP` binary-decomposition norm proofs and `E84` 512-bit round-chained QROM Fiat–Shamir (7-layer NTT or `d_{zkp}=128` radix-`2^{18}` `uint64` split, zero outer `FS[Π^t]` repetition `X31`): **1-step deterministic buyer decryption and zero `E_o` envelope chaining across mint and sale** (`223–350 KiB` Regime B QROM at `~0.29–0.57 ms` `0x0A` 3 GHz CPU; `422–676 KiB` Regime A QROM), independently confirmed within `< 5.1%` (`E94`).

**Classical `Base` public-plaintext launch suite and optional `Alternative D` (`S23`, `S32`, `S43`).** `Bb1DepthOneKemAdapter` (`BLS12-381` primary / `BN254` retained over `arkworks` and `halo2curves`), `PairingElGamalAdapter`, and `E_o`-chained `SchnorrFsDeliveryProofAdapter` rest on SXDH + decisional BDH-3b (preserving QROM delivery soundness `S24` while losing confidentiality retroactively to quantum adversaries `S23`), confining classical `Base` strictly to `$0.00` public plaintext (plus the public dogfood package) while explicit publishers wanting classical `tokenId` attribution on `Chain_PQ` (`S27`, `X34`) may select **`Alternative D`** (`C11a` + `C12-MP` `KMAC256` dual-PRF combiner and shared-hash conjunctive `T3` proof, `S32`).

# Services

Every service the project runs is scaffolding no client depends on.

| Service | Runtime | Responsibility | What it must never become |
| --- | --- | --- | --- |
| Local daemon and package host | Rust (`tokio`), single instance per machine | Registry endpoint, 64-byte `CT-MERKLE-512-4K-V1` CAS orchestration, encrypted acquisition, credential custody, per-attempt quorum authorization, decryption, durable jobs, seed-host control, authenticated `XA-02` IPC | A component another machine depends on |
| Relayer or paymaster | Rust service (`XA-11` `rustls` `RFC 10024` TLS 1.3 `0x11ED`/`0x11EC`, pinned `ML-DSA-87`), ERC-4337 EntryPoint v0.7 on `Base` and native sponsorship (`LC07`) on `Chain_PQ` | Sponsors free mints, batched grant requests/fulfilments, initial `(scheme_id, key_commitment: bytes64)` + `pq_key_commitment` binding, and device admission/revocation under global per-window budgets, max liability caps, and per-identity limits (`LC-10`, `RO-01`) | Anything on the paid path (`RO-02`) or the read path |
| Claim verifier | Rust service (`XA-11` TLS 1.3 `0x11ED`/`0x11EC`) | Authenticates claimants against npm metadata, Sigstore provenance, and GitHub OAuth; emits `CT-CLAIM-VOUCHER-V1` under `ML-DSA-87` (`ctx = "chaintorrent.claim-voucher.v1"`), spending `voucher_nonce` explicitly (`X33`) against revocable `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)` keys and dual-signing on `Base` (`PC-03`, `PC-07`) | A single mandatory authority; it is one concrete behind `IClaimVerifierAdapter` |
| Project seed host and site | Rust daemon instance (`XA-11` TLS 1.3 `0x11ED`/`0x11EC`) plus static site with shared-crate WebAssembly demonstration | Persistent first seeder and credential-holding grantor (`SW-08`) of the core closure; optional relayer and discovery host; education tier and download | A privileged seeder or a host any client must reach |
| Cryptographic validation harness | Rust binary against `Base` Sepolia and `Chain_PQ` `0x09`/`0x0A` verifiers | Benchmarks sizes, timings, and gas/CPU across declared classical and post-quantum (`C12-MP` + `E77`/`E84`) suites to tune piece-group defaults (`16 KiB` classical; `4 MiB` PQ) and emit verifier constants/vectors (`CD-07`) | Throwaway benchmark code; its modules and verifiers ship to production |
| Demonstration harness | Rust | Controlled multi-participant, multi-node, failure-injecting environment reproducing `AS-01`–`AS-30` (`XA-07`) | Optional test tooling; the Completion Boundary makes it load-bearing |

Deferred services, recorded so their boundaries are designed now: an account service owning onboarding state, preferences, a device roster, and optionally an end-to-end encrypted recovery backup of `holder_seed` (never an entitlement); an outbound-only `XA-11` rendezvous relaying sessions pinned under pure `ML-DSA-87` keys; a remote head over `XA-02` IPC; and a hosted instance declared as a separate read-path-dependent mode.

# Components

Grouped by ring. Each row names the Application Requirements capability and the generic interface, collaborator set, and initial concretes it owns.

**Protocol and domain ring.** Pure Rust types and rules with zero host, chain SDK, wallet, transport, or storage dependencies, beginning with the non-formattable, non-serializable secret wrapper (`zeroize` on drop) and 64-byte root/digest types. Every type lives in the module that implements it, guarded at every boundary.

**Application workflow ring.** Rust use cases built as durable, checkpointed, restartable jobs over the `storage` family: installation coordinator, package serving and hedged resolution orchestrator, First Finder bootstrap, grant-request and background prefetch jobs, encrypted acquisition, credential delivery, per-attempt authorization, sidecar key wrapping and decryption, seeding, explicit publishing, escrow claim, transfer, repair, and recovery.

**Adapter ring.** One family crate per external concern; each factory owns its capability-only generic interface, member/value identifiers, `<Family>CollaboratorSet` / `I<Family>Collaborators` visitor bundles where applicable (`composition.md`), and capability declaration, with private concretes beneath it:

| Family | The factory owns | Initial concretes | The declaration |
| --- | --- | --- | --- |
| `encoding` | `IEncoderAdapter`, `IDecoderAdapter`, shared versioned encoding identifier, format-free encoding and canonical-field contracts (carrying credential, key, and envelope field sequences across decoupled families), and family-owned descriptions for upstream types (64-byte root first) | `abi`: Ethereum ABI via `alloy` (`20 B`/`32 B` EVM on `Base`; `64 B`-word `QRVM` ABI on `Chain_PQ`) | Versioned encoding identifier with canonical spellings and wire codes |
| `random` | Byte-filling CSPRNG interface and random-source identifier | `os`: operating-system CSPRNG (consumed by hedged `ML-DSA`, lattice, and pairing concretes) | Random-source identifier |
| `cipher` | `IPayloadCipherAdapter` | `aes_ctr`: `AES-256-CTR` (Category 5), `64`-bit IV ‖ `64`-bit block counter | Counter-layout identifier, `maxAddressableBytes` (`2^68`) |
| `hashing` | Verified-streaming Merkle commitment interface, 64-byte root type, outboard, streaming/slice verification, random storage challenge, raw `bytes64` non-scalar digests, and `SHAKE256` XOF (`FIPS 202`), all over bytes with zero name-hashing operations | `ct_merkle_512_4k` (`CT-MERKLE-512-4K-V1`, `4 KiB` leaves over `Keccak-f[1600]` `cSHAKE256-512`, `3.125%` outboard, universal for `Public` `asset_root` & CAS under Option C1); `blake3_bao` (legacy classical suites) | Commitment-scheme identifier (`Option C1` decoupling) |
| `kdf` | Domain-separated key-derivation and PRF interface, context types, and KDF identifier | `kmac256` (`NIST SP 800-185` Option H1 canonical default); `blake3_keyed` (legacy classical suites) | KDF identifier with canonical spellings and wire codes |
| `pairing` | `IPairingAdapter` (**subset-only collaborator** of pairing-based concretes, never on `kem`/`envelope`/`proof` surfaces), owning source-group/scalar associated types and curve, verifier-form, and target-group encoding identifiers | `bls12_381_arkworks`, `bls12_381_halo2curves`, `bn254_arkworks`, `bn254_halo2curves` (`BLS12-381` primary, `BN254` retained; exact `(p^12 - 1)/r` Miller-loop & CFRG vectors `CR-10`) | Member, curve, second-group arithmetic, verifier-form, and target-group encoding identifiers |
| `hash-to-scalar` | Domain-tagged byte-to-scalar mapping into the scalar field its `params` name (supplied from the requiring concrete's declaration, never an ambient pairing) | `keccak256` (**subset-only collaborator** of `bb1_depth_one` and `schnorr_fs`) | Hash-to-scalar and supported scalar-field identifiers |
| `kem` | Capability-only `ICredentialKemAdapter` (`setup`, `bindIdentity`, `issue`, `reissue`, `checkCredential`, `encapsulate`, `checkCapsule`, `decapsulate`), `credential-form` and `identity-scope` value identifiers, and `KemCollaboratorSet` (`None`, `PairingAndHashToScalar`, `LatticeXof`) | **`c12_mp`** (pure-Rust `[MP12]` `Module-LWE` asset scope `Alternative B`, primary PQ target); `bb1_depth_one` (classical `Base` `$0.00` public plaintext & optional `Alternative D` `KMAC256` combiner) | `credential-form`, `identity-scope` (`asset` vs. `entitlement`), and required `KemCollaboratorSet` |
| `envelope` | Capability-only `IKeyAgreementAdapter` (`generateRecipientKeys`, `admitRecipientKeys`, `wrap`, `unwrap` over canonical field sequences), `envelope-algebra` identifier, and `EnvelopeCollaboratorSet` (`None`, `Pairing`, `Lattice`) | **`mlwe_envelope`** (`Module-LWE` `(seed_B, t_B)` + `0x09` `T1` short-key PoP + `I_ν`-omitted stream mask, primary PQ target); `pairing_elgamal` (`Base` & `Alternative D`); `ml_kem_pairwise` (pure-Rust `FIPS 203` `ML-KEM-1024` / `MLKEM1024-P384` for `Q17g`) | `envelope-algebra`, supported `credential-form` values, and required `EnvelopeCollaboratorSet` |
| `proof` | Capability-only `IDeliveryProofAdapter` (`proveMint`, `proveTransfer`, `verify` over canonical field sequences and secret-typed witness descriptions), `delivery-statement-version` and `verifier-form` identifiers, and `DeliveryProofCollaboratorSet` (`None`, `Pairing`, `Lattice`) | **`lnp22_ve`** (`E77` exact `c_bar = 1, α_slack = 1` + `E84` 512-bit round-chained QROM FS, 1-step unchained `E_n`, primary PQ target); `schnorr_fs` (`E_o`-chained classical proof on `Base` & `Alternative D`) | Admissible `credential-form`, `envelope-algebra`, `verifier-form`, `delivery-statement-version`, and `DeliveryProofCollaboratorSet` |
| `signature` | `ISignatureAdapter` with `SignatureCollaboratorSet` (`None` deterministic, `RandomSource` hedged), owning `scheme_id: uint16` and recovery capability (`X33` explicit-nonce replay mandatory) | **`ml_dsa_87`** (Category 5 primary target) & `ml_dsa_65` (Category 3 floor) over pure-Rust `fips204`; `composite_mldsa_p384` (`RFC 10073` `.49`/`.46` floor); `ed25519`; `secp256k1` (`Base` chain layer only) | `scheme_id: uint16` wire codes, key/signature byte lengths, recovery capability, and `SignatureCollaboratorSet` |
| `chain-forms` | `IChainForms` (`identity`, `entitlement`, `interval`, `chain_id`, and `signed_intent` forms over canonical-field contracts), no-settings selection admission, declaration lookup, composition admission, and factory over a borrowed encoder | `evm` (`20 B` `bytes20` identity + EIP-712 intents on `Base`); **`pq`** (`64 B` `bytes64` native identity + `ML-DSA-87` intents on `Chain_PQ`), neither depending on a signature concrete | Forms identifier and required encoding identifier |
| `chain` | `ISettlementAdapter`, `IEntitlementStateAdapter`, 2-of-3 quorum view (`XA-06`), `AttemptContext`, estimated-fee description, settings-carrying selection admission, forms-binding composition admission, and factory | `base` (`Base` `$0.00` public-plaintext stage with Day-1 `bytes64` `pq_key_commitment` anchors); **`pq`** (`theQRL/go-qrl`-modeled first-party `Chain_PQ` with ~2 s BFT and `B_freeze` snapshot import) | Settlement-tier mapping (`INCLUDED`, `SOFT`, `HARD`, `SETTLED`), required forms identifier, precompiles, batch ceiling |
| `submission` | Signed-intent submission interface and sponsorship-path identifier | `self_funded`, `relayer` (backed by a relayer-owned `bundler` family), and `paymaster`, sharing one `LC-13` contract entry point | Sponsorship-path identifier |
| `identity` | `IIdentityAdapter` and `W3C CID v1.0` / `RFC 9964` `AKP` (`SHA-512` thumbprint, no `priv`) + `ChainTorrentModuleLweEnvelopeKey2026` `bytes64` JCS `DID Document` schema | `publisher_authority`, `escrow` | Proof-class identifiers |
| `publisher-proof` | `IPublisherProofAdapter` | `provenance` (Sigstore + GitHub OAuth), `maintainer_oauth`, resolved in strength order | Proof-class identifier and strength |
| `claim-verifier` | `IClaimVerifierAdapter` and `CT-CLAIM-VOUCHER-V1` types (`ML-DSA-87`, explicit `voucher_nonce` `X33`, dual-signed on `Base`) | `attestor`, registered on chain as `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)` | Verifier-form and signature-scheme identifiers |
| `payment` | `IPaymentAssetAdapter` and payment-asset identifier | `native`, settling in the chain's native asset | Settled payment-asset identifiers |
| `ingest` | `IIngestSourceAdapter` importing the `package-host` namespace identifier | `npm`, as-is tarball with `ECDSA P-256` release attestation (`RIP-7212` / `0x0B`, `LC08`) or recorded absence | Attestation presence and namespace identifier |
| `package-host` | `IPackageHostAdapter`, package namespace identifier, and evidence-checked alias lookup | `npm`, local registry protocol assembling packuments from alias records and decrypted tarballs | Package-host namespace identifier |
| `redirect` | Package-manager detect, redirect, backup, and restore interface and redirect-scope identifier | `npm` (`pnpm`, `yarn`, `bun` outside declared set until implemented) | Redirect-scope members (`user`, `project`, `workspace`, `proxy`, `custom-registry`) |
| `transport` | `ISwarmTransportAdapter`, locator value identifiers, and engine capability | `rqbit`: embedded `librqbit` soft-fork (`https://github.com/tsylvester/rqbit`, Apache-2.0) as sole MVP transport (`MerkleStreamNative` reserved for V2) | Wire-integrity and engine-capability identifiers |
| `discovery` | `IPeerDiscoveryAdapter`, peer types, and concurrent non-authoritative aggregation | `dht`, `pex`, `tracker` (via generic transport engine capability), `local`, `seeder_map` | Discovery-source identifier |
| `storage` | Transactional key-value store interface with tables and checkpoints | `redb`: embedded pure-Rust B-tree store | Durability capability |
| `seed-host` | `ISeedHostAdapter` and holding-kind identifier (`obligated` vs. `voluntary`) | `owned` daemon ciphertext store; `rqbit` HTTP API delegated host verified by random streaming Merkle challenges | Capacity and holding-kind support |
| `cas` | Plaintext CAS interface (commit, serve, pin, quota, eviction, reuse telemetry) | `filesystem`: atomic temp-then-rename tarball store keyed by 64-byte `CT-MERKLE-512-4K-V1` `asset_root` | Layout capability |
| `custody` | `IKeyCustodyAdapter`, versioned capabilities, device-role identifier (`root`, `reader`), `holder_seed` derivation, `Q17g` hedged `ML-KEM-1024` pairing, and checkpointed in-place upgrade | `local_keystore` under OS credential store with version-headed blobs | Signing, envelope keys, issuance secrets, device roles (`root`, `reader`), pairing, recovery, upgrade, user presence, publisher seed |
| `wallet` | Signing-only external wallet interface | `eip1193`, `walletconnect` (`Frame` evaluated first on desktop) | Signature-scheme and typed-intent support |
| `lifecycle` | Service-lifecycle interface and machine single-instance lock | `systemd`, `launchd`, `windows_service`, `scheduled_task` | Platform identifier and elevation |
| `platform-paths` | Application-directory interface and platform identifier | `linux`, `macos`, `windows` | Platform identifier spellings |
| `artifact-verifier` | Signed-artifact verification interface and scheme identifier (`S30`) | `sigstore`, `authenticode`, `apple_notarization` | Artifact-scheme identifier |
| `ipc` | Authenticated IPC transport, framing, principal capability rules, and dispatch server | `unix_socket`, `named_pipe` | Peer-credential or token authentication |
| `telemetry` | Secret-free metric/trace exporter and per-request correlation (`tracing`) | `local_metrics`, `opentelemetry` (over `XA-11` `rustls` TLS 1.3) | Export-target identifier |

The relayer carries its own `bundler` family, and the cryptographic validation harness carries its `generate` (`solidity`, `qrvm`) and `verifier` (`evm`, `qrvm`) families emitting language-neutral ABI-encoded vectors and constants. On chain, both the `Base` EVM suite (Solidity/Foundry) and the `Chain_PQ` `QRVM` suite (`theQRL/go-qrl` / Hyperion) bind `IEntitlement`, `IAttestationVerifier` (`RIP-7212` `P-256` on `Base`; `0x0B` `p256`/`p384` on `Chain_PQ`), `IIdentityAdapter`, signature adapters per `scheme_id` (`0x03` `ML-DSA-87` on `Chain_PQ`), delivery verifiers per `delivery-statement-version` and `verifier-form` (`0x09` `ctMlwePopVerify` + `0x0A` `ctMlweDeliverVerify` on `Chain_PQ`; pairing precompiles on `Base`), and `IPaymentAsset` through an immutable constructor-injected `AdapterRegistry`.

**Host shells.** Visual Studio Code extension and npm bootstrap package as thin TypeScript shells over the Rust installer and IPC; Tauri 2 desktop and Rust CLI as control surfaces.

## The local daemon, broken out

The daemon is a single machine-level Rust instance on `tokio` owning the content stores, job store, configuration registry, and sole custody handle, exposing exactly two ingress surfaces: npm's registry protocol to package managers and authenticated `XA-02` IPC to control surfaces. Worker-pool sizing, backpressure limits, and concrete IPC framing are internal implementation parameters that do not alter subsystem boundaries.

### Internal structure

The diagram shows the running process's call graph: the daemon's composition root admits every selected member, concrete setting, and `<Family>CollaboratorSet` bundle without construction, completes composition admission before any side effect, and routes package-host and IPC requests to workflows while neither ingress module names any workflow.

```mermaid
flowchart TB
    subgraph ingress["Ingress: untrusted callers"]
        direction LR
        host["Package host endpoint: npm registry protocol"]
        ipc["IPC server: authenticated, least-privilege, XA-02 local presence"]
    end

    subgraph workflows["Application workflows: durable, restartable"]
        direction TB
        resolve["Resolution orchestrator: hedged source order (64 B CT-MERKLE-512-4K-V1 CAS, ciphertext under credential, upstream, bounded grant wait)"]
        gate["Deployment gate: hash-card, compatibility statement, bounds, bytes64 sidecar root, capsule check"]
        request["Grant request job: batched sponsored request per install (respecting $0.00 public-only Base rule), chain-event pickup"]
        prefetch["Prefetch job: streaming-Merkle-verified ciphertext & sidecar under seeding/quota limits, pinned & seeded"]
        acquire["Entitlement acquisition: mint, grant, purchase; delivery proof verified"]
        attempt["Attempt engine: AttemptContext, 2-of-3 quorum view within τ_soft, device assertion within τ_wallet"]
        decrypt["Decryption pipeline: decapsulate, Option H1 KMAC256 unwrap, AES-256-CTR, CT-MERKLE-512-4K-V1 verify, CAS commit"]
        ff["First Finder engine: immediate foreground serve, durable background KEM/encrypt/Option C1 race, escrow custody"]
        publish["Publisher engine: Option H1 KMAC256 hierarchy, closure ingestion, automated issuance policy"]
        grant["Grant service: holder reissue under asset-scope suites (escrow & PQ Alternative B) for online/offline requesters"]
        interval["Interval-end watcher: stop at declared tier, zeroize memory secrets at HARD"]
    end

    subgraph engines["Engines"]
        direction TB
        jobs["Job engine: checkpoints, idempotency, restart, cancel"]
        swarmeng["Swarm engine: librqbit transport, discovery aggregator, seed host, streaming Merkle ingress & custody challenges"]
        ledger["Ledger client: Base / Chain_PQ member, settlement tiers, 2-of-3 quorum views, calldata/event reader"]
        cred["Credential engine: canonical-field envelope unwrap, checkCredential, in-memory reissue, zeroize"]
        identity["Identity manager: binding + Day-1 pq_key_commitment + W3C CID/AKP DID, PoP envelope keys, Q17g hedged ML-KEM-1024 pairing"]
        resolver["Composition resolver: declaration lookup, selection admission, collaborator-set & compatibility-statement admission; fail closed"]
    end

    subgraph stores["Stores: owned by the daemon"]
        direction LR
        cas["Plaintext CAS (CT-MERKLE-512-4K-V1)"]
        cstore["Ciphertext store"]
        jobstore["Job store (redb)"]
        config["Configuration registry"]
        metrics["Metrics and traces"]
    end

    custody["Custody adapter (local_keystore): holder_seed on root only, ML-DSA-87 device/PQ keys, envelope_secrets on readers, persistent envelopes"]
    secret["Secret region: decrypted credentials, piece-group keys, cipher state; zeroize-on-drop memory only"]

    host --> resolve
    ipc --> resolve
    ipc --> acquire
    ipc --> identity
    ipc --> jobs
    resolve --> cas
    resolve --> cstore
    resolve --> gate
    resolve --> ff
    resolve --> request
    request --> jobs
    request --> ledger
    request --> prefetch
    prefetch --> swarmeng
    prefetch --> cstore
    prefetch --> cred
    gate --> swarmeng
    gate --> acquire
    acquire --> ledger
    acquire --> identity
    acquire --> cred
    cred --> custody
    cred --> secret
    attempt --> ledger
    attempt --> secret
    attempt --> decrypt
    decrypt --> secret
    decrypt --> cas
    ff --> jobs
    ff --> swarmeng
    ff --> ledger
    ff --> custody
    publish --> ff
    publish --> ledger
    grant --> cred
    grant --> ledger
    interval --> ledger
    interval --> secret
    jobs --> jobstore
    swarmeng --> cstore
    resolver --> config
    ingress -.-> metrics
    workflows -.-> metrics
    engines -.-> metrics
```

### Subsystems, what each owns, and what defines it

| Subsystem | Responsibility | Owns | Defined by |
| --- | --- | --- | --- |
| Package host endpoint | Serves npm-compatible metadata and tarball responses; resolves `name@version` to the canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` under the `package-host` namespace identifier on the client's own evidence, assembling packuments from ledger alias records and decrypted tarballs' own `package.json` with zero metadata store; leaves resolution and lockfiles to npm | The registry-protocol listener | PR-01, PR-02, PR-09 |
| IPC server | Authenticated, least-privilege local API over the `ipc` family's admitted member (`unix_socket` / `named_pipe`); package callers receive resolution only, while transfer, key export, settings mutation, and binding changes require interactive `XA-02` local-presence confirmation through a daemon-owned surface no IPC message can satisfy | Local socket/pipe and dispatch interface; request-class routing lives in the daemon composition root | XA-02, RO-05, IC-08 |
| Resolution orchestrator | Tries sources in order — 64-byte `CT-MERKLE-512-4K-V1` plaintext CAS, local/swarm ciphertext under a held credential, upstream ingest source, and bounded grant wait only when upstream is unavailable — starting each next source after its hedge delay; marks mismatching roots dead (`DEPLOYMENT_DEAD`); hands unheld ledger-known free assets to the grant-request job | Per-request resolution plan | PR-03, PR-06 to PR-08 |
| Grant request job | Opens durable, batched, sponsored grant requests per install, queued behind key registration or sponsorship recovery; skips held, absent, dead-root, and priced assets (which emit notices), routes explicit-publisher requests to issuance policy (enforcing the `$0.00` public-plaintext restriction on `Base`, `LC-03`), and loads offline-fulfilled grants from chain events | Request queue and batch references | PR-10, LC-03, LC-12, CD-04 |
| Prefetch job | Fetches and streaming-Merkle-verifies ciphertext and sidecar (`CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`) in the background under bandwidth, metered, battery, and quota limits, pins and seeds them until the grant lands, and matches the granted parameter set without delaying foreground installs | Pinned prefetch entries in ciphertext store | PR-11, PR-08 |
| Plaintext CAS | Verified 64-byte `CT-MERKLE-512-4K-V1` content addressing (Option C1) of tarballs via the `cas` `filesystem` concrete (`redb`-indexed), atomic temp-then-rename commit, live-project pinning, and eviction warnings without touching ciphertext | Plaintext directory and index | PR-04 to PR-06 |
| Deployment gate | Authenticates the canonical record and hash-card, admits the complete compatibility statement and `<Family>CollaboratorSet` declarations before any side effect, validates geometry/bounds, and authenticates the `bytes64` sidecar root before any credential is exercised | Validated descriptor handed to acquisition | EC-01, CR-06, IC-05, IC-09 |
| Swarm engine | Drives the admitted `transport` (`rqbit` over embedded `librqbit`), `discovery` (`dht`, `pex`, `tracker`, `local`, `seeder_map`), and `seed-host` (`owned` or `rqbit` HTTP API) concretes, verifying every ingress piece against its streaming Merkle root and auditing delegated stores via random Merkle challenges | Ciphertext store via `ISeedHostAdapter` | SW-01 to SW-07, EC-02 |
| Ledger client | Binds the admitted `chain` concrete (`base` over `evm` forms; `pq` over `pq` forms on `Chain_PQ`), settlement-tier views, 2-of-3 quorum `evaluateAuthorization` views (`XA-06`), calldata/event envelope readers, and `submission` (`self_funded`, `relayer`, `paymaster`) | RPC endpoint set and per-node view cache | LC-04, LC-06, LC-13, XA-06, CD-04 |
| Identity manager | Creates or imports the account-based identity (`20 B` ERC-1271 on `Base`; `64 B` native `0x03` `ML-DSA-87` on `Chain_PQ`); completes one-time `(scheme_id, key_commitment: bytes64)` binding, Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation guard), `bytes64` RFC 8785 JCS `DID Document` anchor (`W3C CID v1.0` `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026`), and PoP envelope-key registration (`0x09` / Schnorr); runs `Q17g` commit-then-reveal `ML-KEM-1024` (`0x0042`/`0x0051`) reader pairing with `FIPS 203` §7.2 `ek` check, hedged coin `m` (`X33`), `AES-256-GCM` `envelope_secrets` wrap, and immediate `dk_pair` erasure | Calls `custody` and `wallet` handles; holds no raw secrets | IW-01 to IW-07, CR-03 |
| Entitlement acquisition | Skips held assets and acquires unheld targets off the foreground path via sponsored mint/grant or user-funded `payment` lock (`RO-02`), verifying on-chain delivery proofs (`Chain_PQ` `0x0A` or `Base` precompiles) and persisting envelopes under `custody` | Acquisition queue | EC-03, CD-01 to CD-05, RO-01, RO-02 |
| Credential engine | Unwraps canonical field sequences into the memory-only secret region, runs `checkCredential`, executes `reissue` (`1`-step 1D coset in `c12_mp` or group rerandomization in `bb1_depth_one`), and zeroizes on every terminal transition | Secret-region credential entries | EC-06, CR-04, CR-07, CR-08 |
| Attempt engine | Constructs `AttemptContext` per piece group, requires a 2-of-3 quorum view at the declared tier within `τ_soft` and an admitted device-key assertion within `τ_wallet` (purging envelopes/`envelope_secrets` if revoked), and evaluates `AUTHORIZED`, `PENDING_SETTLEMENT` (`XA-10` backoff), or `DENIED` | Attempt queue and freshness clocks | EC-04, EC-05, LC-06, XA-06, XA-10 |
| Decryption pipeline | Runs `checkCapsule` (0-byte `FO` check in `c12_mp`; pairing check in `bb1_depth_one`) and `decapsulate`, derives the Option H1 `KMAC256` wrapping key (`BLAKE3` legacy), unwraps the piece-group key, decrypts via `AES-256-CTR`, verifies the 64-byte `CT-MERKLE-512-4K-V1` `asset_root`, and commits to CAS | Transient secret-region cipher contexts | EC-07, CR-01, CR-02, CR-11 |
| Interval-end watcher | Stops attempts when a transfer out is observed at the declared tier and zeroizes decrypted credentials, piece-group keys, cipher state, and keystream at `HARD` finality without stranding reorganized sellers | Entitlement event subscription | EC-08, LC-05 |
| First Finder engine | Serves verified upstream bytes immediately (`FF-02`), then runs a durable background job: random issuance secret (`[MP12]` `T_0` with `R_Z` erased, or `α`), per-group `AES-256-CTR` encryption, Option C1 `CT-MERKLE-512-4K-V1` `asset_root` + per-deployment `commitment_scheme_id` roots, state-locked registration race (loser destroys all secret/ciphertext state), escrow custody, seeding, and self-grant | Bootstrap job checkpoints | FF-01 to FF-08, CR-05, PC-02 |
| Publisher engine | Derives keys from the Option H1 `KMAC256` publisher hierarchy, registers Day-1 `pq_key_commitment` on `Base` (enforcing `$0.00` public-plaintext restriction prior to `Chain_PQ`), ingests dependency closures (`FF-09`), and serves automated issuance policy | Publisher configuration and issuance policy | PC-01, LC-03, FF-09 |
| Grant service | Under asset-scope suites (escrow and pure-PQ `Alternative B`, refused under entitlement-scope `C11a`/`Alternative D` per `CD-08`), automatically authors credentials via `reissue` for pending requests from online or offline identities | Grant fulfilment queue | CD-05, CD-08, LC-12 |
| Job engine | Durable, checkpointed, idempotent jobs over `storage` (`redb`) surviving process/host failure with exactly-once effects or safe compensation | Job store | XA-03, FF-03, IC-07 |
| Composition resolver | Runs declaration lookup, selection admission, and composition admission (`declaration.collaborators == B::SET`) across every composed family and deployment compatibility statement before construction or side effects (`IC-05`, `IC-09`, `SI-10`) | Resolved capability graph | IC-05, IC-09, SI-10 |
| Configuration registry | Versioned defaults, overrides, custody references, and capability/endpoint identifiers over `storage` and `encoding`, with secret-free versioned TOML import/export | Configuration store | IC-04, ST-01 to ST-08, SI-17 |
| Health and diagnostics | Active-probe health states (`installed`, `configured`, `degraded`, `incompatible`, `ready`), recovery actions, and per-asset/per-project independence exposed identically across all surfaces | Health state machine and independence index | SI-13, IC-08, RO-05, PR-12, XA-04 |
| Telemetry | Secret-free `RO-03`–`RO-08` metrics and `tracing` request correlation exported via `local_metrics` / `opentelemetry` | Metrics store and trace exporter | RO-03 to RO-08, CR-07 |
| Lifecycle and single instance | Machine single-instance lock and OS service registration (`systemd`, `launchd`, `windows_service`, `scheduled_task`) surviving reboot | Instance lock and service registration | IC-03, SI-06, SI-16 |

### Trust boundaries inside the process

Five boundaries, each with one rule.

- **Ingress is untrusted.** Every package-host and IPC request is narrowed at entry by its owning family; package callers obtain resolution and serving alone, and sensitive operations require daemon-owned interactive `XA-02` local-presence confirmation.
- **The network is untrusted.** Every swarm chunk is verified against its authenticated `bytes64` streaming Merkle root (`CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id`) before storage, delegated seed hosts are audited by random Merkle challenges (`SW-04`), and project endpoints enforce `XA-11` `RFC 10024` TLS 1.3 (`0x11ED` primary / `0x11EC` floor, pinned `ML-DSA-87`).
- **The chain is authenticated by 2-of-3 agreement (`XA-06`).** At least two of three configured RPC nodes must agree at a common reference within `τ_soft` (stale nodes ignored; divergent or over-age views fail closed), while upstream release attestations (`ECDSA P-256`) verify as provenance at both client and contract (`LC08`).
- **Custody is the only durable home for secrets.** `holder_seed`, handshake key, and `ML-DSA-87` PQ anchor keys stay on `root` devices, admitted device keys live per device, `envelope_secrets` live on `root`/`reader` devices (`dk_pair` and hedged coin `m` erased immediately after `Q17g` pairing), and issuance secrets (`[MP12]` `T_0` with `R_Z` erased, or `α`), publisher seeds, and persistent envelopes live solely under `custody`.
- **The secret region is memory-only.** Decrypted credentials, piece-group keys, cipher state, and keystream live exclusively inside non-formattable `zeroize`-on-drop types destroyed on every success, interval-end (`HARD`), cancellation, loss, or error transition.

### Process and concurrency model

One process, one `tokio` runtime, task groups per ingress and engine, and a bounded worker pool for attempts and decryption so large closures never starve IPC or seeding. Pool sizes, backpressure limits, and IPC framing are fixed as typed constants in their owning modules rather than text defaults. Because the secret region is process-local with no multi-process split, the single-instance lock is load-bearing, and any crash loses only transient memory secrets while durable jobs resume from `redb` checkpoints.

### Storage ownership

| Store | Owner subsystem | Keyed by | What never goes in it |
| --- | --- | --- | --- |
| Plaintext CAS | Plaintext CAS (`filesystem` concrete) | Canonical 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (Option C1) | Ciphertext, secrets |
| Ciphertext store | Swarm engine via `ISeedHostAdapter` (`owned` / `rqbit`) | `bytes64` ciphertext root + holding-kind identifier | Plaintext, secrets |
| Job store | Job engine via `storage` (`redb`) | Job identity and checkpoint | Decrypted credentials, piece-group keys |
| Configuration registry | Configuration registry via `storage` | Schema version | Raw secrets (custody references only) |
| Metrics and traces | Telemetry (`local_metrics` / `opentelemetry`) | Request correlation | Any secret-typed value or extra PII |
| Custody store | `custody` (`local_keystore` under OS credential store) | Identity | Decrypted credentials, piece-group keys, un-erased `R_Z` or `dk_pair` |

### What the daemon exposes to later tiers without change

A remote head drives the existing `XA-02` IPC with a capability set excluding value-moving operations over an outbound `XA-11` TLS 1.3 (`0x11ED`/`0x11EC`, pinned `ML-DSA-87`) rendezvous. Anticipated V2 `read-delegate` (CI runner) and `signer` (phone) roles stay outside MVP declared sets until implemented, and the reserved account-link step sits inactive in the installer consent flow.

### What is decided at implementation

Worker-pool sizing and backpressure bounds, per-job checkpoint record layouts, detailed per-principal IPC capability mappings beyond the package-caller restriction, and task-panic supervision policies are fixed inside their owning implementation modules under the repository's typing and guard rules without altering any architectural boundary above.

# Data Flows

**Package request.** The [MVP Execution Trace](../research/MVP%20Execution%20Trace.md) defines the state machine. A 64-byte `CT-MERKLE-512-4K-V1` plaintext CAS hit serves immediately, and cache-only mode (`SI-20`) routes misses straight to upstream without identity, requests, or prefetch. Otherwise the ledger is consulted: an absent asset serves verified upstream bytes immediately while bootstrapping asynchronously (`FF_BUILD` → state-locked race → escrow custody → self-grant), whereas a present asset admits the compatibility statement at `MANIFEST_GATE`, acquires and streaming-Merkle-verifies ciphertext and sidecar under its `commitment_scheme_id`, unwraps its envelope, and per piece group reads a 2-of-3 quorum view, runs `checkCapsule` and `decapsulate`, derives the Option H1 `KMAC256` wrapping key, decrypts, verifies the `CT-MERKLE-512-4K-V1` `asset_root`, and commits to CAS.

An unentitled identity completes its one-time `(scheme_id, key_commitment: bytes64)` + Day-1 `pq_key_commitment` (`Base`) + `W3C CID`/`AKP` DID binding and PoP envelope-key registration, submits a batched sponsored grant request, and serves from upstream while available (marking root-mismatched records `DEPLOYMENT_DEAD`); in the background it prefetches and seeds ciphertext/sidecar and loads fulfilled grants from chain history to reach `INDEPENDENT`.

**Credential delivery at a sale.** The flow carrying the atomic settlement invariant across both post-quantum (`Chain_PQ` `lnp22_ve`) and classical public-plaintext (`Base` `schnorr_fs`) suites:

```mermaid
sequenceDiagram
    participant B as Buyer daemon
    participant C as Contract suite (Chain_PQ QRVM or Base EVM)
    participant S as Seller daemon
    B->>C: register recipient envelope keys with PoP once (0x09 ctMlwePopVerify or Schnorr PoP)
    B->>C: lock payment against exact entitlement, seller, price, payment-asset identifier, expiry
    S->>S: load/unwrap credential in memory, reissue without issuance secret (1D coset in c12_mp; group rerand in bb1_depth_one)
    S->>S: wrap canonical field sequence to buyer keys, proveTransfer (1-step unchained E_n in lnp22_ve; E_o-chained in schnorr_fs)
    S->>C: post envelope E_n and delivery proof (plus E_o only in chained schnorr_fs)
    C->>C: verify explicit nonces/counters (X33) and check proof via AdapterRegistry verifier (0x0A ctMlweDeliverVerify or pairing precompiles)
    C->>C: advance interval counter, record buyer keys & bytes64 envelope digest, emit E_n, transfer entitlement, release payment
    B->>C: read 2-of-3 quorum state view at declared settlement tier
    B->>B: unwrap E_n, checkCredential, checkCapsule & decapsulate per group, decrypt & verify CT-MERKLE-512-4K-V1 root
    S->>C: observe transfer out at declared tier
    S->>S: stop attempts immediately, zeroize all decrypt-capable memory state at HARD
```

**First Finder bootstrap.** Foreground: fetch as-is tarball, verify `ECDSA P-256` attestation or record absence, commit to `CT-MERKLE-512-4K-V1` CAS, serve. Background durable job: allocate deployment identity under state lock, generate random issuance secret (`[MP12]` `T_0` with `R_Z` erased, or `α`) and parameter set if none is live, generate per-group keys, capsule coins, and IV, encrypt via `AES-256-CTR`, compute Option C1 `bytes64` roots and sidecars, race state-locked registration (loser destroys all secret/ciphertext state and follows winner), retain issuance secret under `custody` as escrow custodian, seed, and self-grant.

**Device roles under one identity.** `holder_seed` stays on `root` devices; every other device generates its own `ML-DSA-87` signer admitted on the identity's account (`20 B` ERC-1271 on `Base`; `64 B` native `0x03` `ML-DSA-87` on `Chain_PQ`). `reader` devices pair via 512-bit QR or `Q17g` commit-then-reveal `ML-KEM-1024` (`0x0042` / `0x0051`) under `XA-02` local presence with `FIPS 203` §7.2 `ek` check, hedged coin `m` (`X33`), `AES-256-GCM` wrap of `envelope_secrets` (never `holder_seed`), and immediate `dk_pair` erasure; revocation purges envelopes and `envelope_secrets` at the next state view.

```mermaid
flowchart LR
    seed["holder_seed, on root devices only"]
    control["Control branch: handshake & ML-DSA-87 PQ anchor; binding, rotation, device set"]
    envelope["Envelope branch: envelope_secrets"]
    account["Identity account (Base ERC-1271 / Chain_PQ 64 B 0x03 ML-DSA-87): signer set"]
    root["Root device: holder_seed, both branches, device key"]
    reader["Reader device: ML-DSA-87 device key + envelope_secrets (dk_pair erased)"]
    seed -->|"Option H1 KMAC256"| control
    seed -->|"Option H1 KMAC256"| envelope
    root --- seed
    control -->|"admits & revokes (scheme_id, bytes64)"| account
    control -->|"Q17g commit-then-reveal + XA-02 SAS"| reader
    envelope -->|"AES-256-GCM over hedged ML-KEM-1024"| reader
    account -.->|"per-attempt device-signer check"| reader
```

# Interfaces

The canonical specifications ([cryptography.md](../research/cryptography.md)) fix capability-only signatures across decoupled families; subset-only collaborators arrive strictly through `<Family>CollaboratorSet` and `I<Family>Collaborators` visitor bundles ([composition.md](../agents/composition.md)) with zero pairing or concrete types leaked onto shared surfaces:

```
ISettlementAdapter
    // tier carries the chain family's settlement-tier identifier
    currentReferenceAt(tier) -> ref
    tierOf(ref) -> tier

ISignatureAdapter
    // Collaborator set: None (ed25519, secp256k1) | RandomSource (ml_dsa_87, ml_dsa_65, composite_mldsa_p384)
    sign(secret, context, message) -> signature
    isValidSignature(pubkey, context, message, signature) -> bool
    // recovery is a declared capability, never a required method; address derivation belongs
    // to IChainForms (20 B EVM on Base; 64 B native on Chain_PQ) over scheme_id: uint16

IPairingAdapter   // collaborator of pairing-based concretes only, never on kem/envelope/proof surfaces
    g1, g2
    mul(P, k), add(P, Q)
    pairingProductIsOne([(P_i, Q_i)]) -> bool
    subgroupCheck(P) -> bool

IKeyAgreementAdapter   // Collaborator set: None | Pairing | Lattice
    generateRecipientKeys() -> (recipientPubkey, recipientPrivkey, popProof)
    admitRecipientKeys(recipientPubkey, popProof) -> bool
    wrap(recipientPubkey, canonicalFieldSequence) -> (envelope, wrapCoinsDescription)
    unwrap(recipientPrivkey, envelope) -> canonicalFieldSequence

ICredentialKemAdapter   // Collaborator set: None | PairingAndHashToScalar | LatticeXof
    setup(scope) -> (parameterSet, issuanceSecret)
    bindIdentity(parameterSet, identityBytes) -> identity
    issue(issuanceSecret, parameterSet, identity) -> (credential, reissueWitness)
    reissue(parameterSet, identity, credential) -> (credential, reissueWitness)
    checkCredential(parameterSet, identity, credential) -> bool
    encapsulate(parameterSet) -> (capsule, encapsulatedKey)
    checkCapsule(parameterSet, capsuleContext, capsule) -> bool
    decapsulate(parameterSet, identity, credential, capsule) -> encapsulatedKey

IDeliveryProofAdapter   // Collaborator set: None | Pairing | Lattice
    proveMint(issuanceWitnessDescription, wrapCoinsDescription, statement) -> proof
    proveTransfer(reissueWitnessDescription, wrapCoinsDescription, statement) -> proof
    verify(statement, proof) -> bool

IEntitlementStateAdapter
    evaluateAuthorization(context) -> AUTHORIZED | PENDING_SETTLEMENT | DENIED
    evaluateAuthorizationBatch(contexts) -> paginated results
```

Every implementation module obeys the repository's four-slot function contract (`deps`, `params`, `payload`, and a `Success | Error` return union), three-argument Rust trait methods (`&self`, `Params`, `Payload`), boundary input guards, and strict explicit-nonce/counter replay rules (`X33`). Local IPC confers package resolution alone on unprivileged callers (`XA-02`).

# Integration Points

| Boundary | Producer | Consumer | Integration test crosses |
| --- | --- | --- | --- |
| Factory & collaborator-bundle admission | Each family's declarations and `<Family>CollaboratorSet` | Downstream family admissions and the composition resolver (`IC-05`, `IC-09`, `SI-10`) | Member and `I<Family>Collaborators` bundle admitted only when declarations match, failing closed before construction or side effects |
| Verifier & precompile parity | `lnp22_ve` / `mlwe_envelope` (PQ) and `schnorr_fs` / `pairing` (classical) via harness `generate` (`solidity`, `qrvm`) | `Chain_PQ` `0x08`–`0x0A` (`KMAC256`, `ctMlwePopVerify`, `ctMlweDeliverVerify`) and `Base` Solidity / `EIP-2537` / `EIP-196`/`197` verifiers via harness `verifier` (`evm`, `qrvm`) | Bit-for-bit Rust-to-chain parity on every generated vector and mutated statement (`CR-09`, `CR-10`, `CD-03`) |
| Signed intent & `X33` replay | `chain-forms` (`evm` `bytes20` EIP-712; `pq` `bytes64` native) signed via `signature` (`ml_dsa_87` / `secp256k1` / `ed25519`) | Registry and entitlement contracts via `submission` (`self_funded`, `relayer`, `paymaster`) | Identity-account verification (`ERC-1271` on `Base`; `0x03` `ML-DSA-87` on `Chain_PQ`) and explicit-nonce replay rejection (`LC-13`, `X33`) |
| Day-1 PQ anchor & `B_freeze` migration | `Base` identity, publisher, and `CT-CLAIM-VOUCHER-V1` records carrying `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation guard) | `Chain_PQ` genesis `R_Base(B_freeze)` snapshot importer and `ML-DSA-87` activation | Offline-holder preservation, unsigned rotation refusal, and zero `secp256k1` migration authority (`LC-01`, `S43`, `X33`) |
| Decapsulation & Option H1 sidecar wrap | `kem` (`c12_mp` / `bb1_depth_one`) + workflow sidecar `kdf` (`kmac256` Option H1; `blake3_keyed` legacy) | `cipher` (`aes_ctr`) and `hashing` (`ct_merkle_512_4k` Option C1 / declared `commitment_scheme_id`) | Multi-set sidecar unwrap, `bytes64` sidecar-root authentication, and universal `CT-MERKLE-512-4K-V1` `asset_root` verification |
| Discovery & delegated custody | `transport` (`rqbit` over `librqbit`), `discovery`, and `seed-host` (`owned` / `rqbit` HTTP API) | Swarm engine and ciphertext store | Generic engine-capability discovery plus random streaming Merkle custody challenges (`SW-01`–`SW-05`) |
| Transactional storage | `storage` (`redb`) | Job engine, configuration registry, CAS index, ciphertext index, local metrics | Crash-consistent tables and checkpoints with zero vendor leakage |
| Envelope & PoP in settlement | `envelope` (`mlwe_envelope` / `pairing_elgamal`) and `proof` | Contract suite via `submission` | `0x09`/Schnorr PoP admission, `1.5 MiB` `Chain_PQ` calldata/event `E_n`, and `bytes64` digest storage (`LC-05`, `LC-08`) |
| Upstream attestation on chain | `ingest` (`npm` `ECDSA P-256`) | Bound `IAttestationVerifier` (`Base` `RIP-7212`; `Chain_PQ` `0x0B` `p256`/`p384`) | Forged attestation rejected; declared absence recorded (`FF-01`, `PC-02`, `LC08`) |
| Quorum attempt view & `Q17g` pairing | `chain` 2-of-3 quorum view and `custody` (`local_keystore` + `ml_kem_pairwise`) | Attempt engine and `reader` devices | Freshness/divergence matrix (`XA-06`), hedged `ML-KEM-1024` coin `m`, `dk_pair` erasure, and revoked-device purge (`EC-04`, `IW-05`) |
| Voucher, payment, & `XA-11` TLS | `claim-verifier` (`attestor` `CT-CLAIM-VOUCHER-V1`), `payment` (`native`), and `rustls` `RFC 10024` endpoints | Claim contracts, lock/settlement contracts, and daemon/relayer/seed-host/site clients | Dual-signed `voucher_nonce` claims (`PC-03`, `PC-07`), atomic lock release/refund (`LC-10`), `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87` (`XA-11`), and shared-crate WASM demo |

# Dependency Resolution

Resolution is a security boundary executed at installation and before every configuration change or deployment gate:

- **Declaration & lookup without construction.** Each concrete declares its member identifier, provided value identifiers, required upstream value identifiers, and required `<Family>CollaboratorSet` as static data read via declaration lookup before construction.
- **Selection & collaborator-bundle admission.** Family selection admission validates settings only for concretes that own settable values and refuses supplied settings otherwise; composition admission checks upstream value-identifier compatibility and `declaration.collaborators == B::SET` (`KemCollaboratorSet`, `EnvelopeCollaboratorSet`, `DeliveryProofCollaboratorSet`, `SignatureCollaboratorSet`), routing `pairing` and `hash-to-scalar` solely to pairing-based concretes while pure-PQ concretes take lattice/sponge collaborators alone.
- **Immutable compatibility statement & Option C1 binding (`IC-05`, `IC-09`).** Chaining composition admission across a deployment's hash-card fixes an immutable compatibility statement (`kem`, `envelope`, `proof`, `cipher`, `kdf`, `hashing`, `encoding`, `chain-forms`, compared value identifiers, and any required collaborator identifiers), alongside per-deployment `commitment_scheme_id` (`ciphertext_root` & `sidecar_root`) decoupled from the universal 64-byte `CT-MERKLE-512-4K-V1` `Public` `asset_root`.
- **Fail closed & on-chain `AdapterRegistry`.** Any incompatible member, value identifier, or collaborator set fails closed with `Incompatible` before construction or side effects, and readiness requires an active end-to-end probe (`SI-13`). On `Base` and `Chain_PQ`, immutable constructor-injected `AdapterRegistry` bindings resolve identity, signature, attestation, token-form, delivery-verifier, and payment-asset adapters under a custody-protected governance key (`R-14`).

# Conflict Flags

- **Delivery verifiers originate in the cryptographic validation harness and ship to production.** The Rust reference verifiers and the harness `generate` (`solidity`, `qrvm`) and `verifier` (`evm`, `qrvm`) families emit language-neutral ABI-encoded vector files (`0x`-prefixed hex records, one per line) and constants consumed directly by the `Base` Solidity/Foundry suite (`BLS12-381` primary, `BN254` retained) and `Chain_PQ` `0x09`/`0x0A` verifiers; the daemon itself never calls a verifier directly because settlement contracts invoke the bound verifier inside mint, grant, and transfer.
- **Every family's admission surfaces precede its factory, and collaborator bundles route per concrete (`Gate A`).** Concrete settings admissions (where settable values exist), declaration lookup, selection admission, and composition admission (`declaration.collaborators == B::SET`) precede factory construction and every consumer; the validation harness routes collaborator bundles per cell from `declaration.collaborators` across classical pairing and post-quantum lattice suites rather than invoking `pairing` unconditionally, and treats generated vectors, deployed verifier addresses, and measured defaults strictly as runtime inputs that never invert code dependency order.
- **`chain-forms` precedes `proof`, and `chain` precedes verifier clients.** Transcript descriptions in `proof` are generic over `IChainForms` (`evm` encoding fixed right-padded `bytes20` identities and EIP-712 intents on `Base`; `pq` encoding native `64 B` `bytes64` identities and `ML-DSA-87` intents on `Chain_PQ`), depending on `signature`'s exported `scheme_id: uint16` and zero signature concretes; `chain` (`base` and `pq`) binds the admitted forms and precedes the harness verifier clients.
- **Transport-engine sharing, parallel core tracks, and composition-root ordering.** Library-backed `discovery` members (`dht`, `pex`, `tracker`) reach `librqbit` solely through a generic engine capability on `transport`; `hashing`, `signature`, and swarm/storage families run in parallel from `encoding` closure onward; `custody` and `identity` follow `submission` early in the daemon stage so the installer can consume them; the resolution orchestrator and grant service follow their producers; and the daemon and installer composition roots follow every module they wire, preceding the demonstrable dogfood checkpoint.
- **Account-based identity, commitment-free escrow, Tauri 2 desktop, inactive account-link placeholder, and `Base → Chain_PQ` `B_freeze` migration.** Identity accounts (`ERC-1271` on `Base`; `64 B` `0x03` `ML-DSA-87` on `Chain_PQ`) unify `paymaster`, `relayer`, and `self_funded` signed intents (`LC-13`); escrow stores zero maintainer commitment (`PC-02`); the desktop app targets Tauri 2; the installer's account-link step is intentionally inactive in the MVP; and cross-chain migration is specified end to end via Day-1 `bytes64` `pq_key_commitment` anchors (`ML-DSA-87` rotation guard) on `$0.00` public-plaintext `Base` and `HARD`-finalized `B_freeze` snapshot import to first-party `Chain_PQ` (`Q18`, `S43`, `X33`).

# Sequencing

Following the producer-first order in [technical-approach.md](technical-approach.md) and [product-requirements.md](product-requirements.md), every providing family's value identifiers, concrete settings admissions, declaration lookup, selection admission, and composition admission precede its factory and consumers:
- **Foundation:** workspace lints, non-formattable `zeroize` secret wrapper, `random` (`os`), and CI checks.
- **Cryptographic validation harness & core producers:** domain identifiers; `hashing` (`ct_merkle_512_4k` Option C1 + `64 B` digests + `SHAKE256`, plus `blake3_bao`) and 64-byte root type; `encoding` (`abi` over `alloy` + canonical-field contract); `kdf` (`kmac256` Option H1 + `blake3_keyed`); and `cipher` (`aes_ctr`).
- **Asymmetric families, chain bindings, & parallel swarm:** capability-only `kem` (`c12_mp`, `bb1_depth_one`), `envelope` (`mlwe_envelope`, `pairing_elgamal`, `ml_kem_pairwise`), `proof` (`lnp22_ve`, `schnorr_fs`), and `signature` (`ml_dsa_87`, `ml_dsa_65`, `composite_mldsa_p384`, `ed25519`, `secp256k1`) with `<Family>CollaboratorSet` visitor bundles (`pairing` and `hash-to-scalar` ahead of pairing concretes only); `chain-forms` (`evm`, `pq`) ahead of `proof`; `chain` (`base`, `pq`) ahead of harness `generate`/`verifier` families and benchmark runs; and `signature`, `transport`, `discovery`, `storage`, and `seed-host` running in parallel from `encoding` closure onward, alongside external cryptographic and `LI-01`/`LI-02` legal/export reviews.
- **Two-stage contracts, relayer, and daemon workflows:** registry and settlement contract suites (`Base` EVM with Day-1 `pq_key_commitment` anchors; `Chain_PQ` `theQRL/go-qrl` `QRVM` with `CSHAKE256_512`, `0x08`–`0x0B`, ~2 s BFT, native sponsorship, and `B_freeze` import), 2-of-3 quorum views, `submission`, and relayer; telemetry, durable jobs, configuration, settings, composition resolver, health, IPC, custody (`Q17g`), and identity; plaintext CAS, package host, First Finder bootstrap, credential delivery, `payment` (`native`), per-attempt authorization, and resolution orchestrator.
- **Onboarding, publishing, claims, dogfood checkpoint, and release:** installation coordinator, explicit publishing, `CT-CLAIM-VOUCHER-V1` claim verifier, and daemon composition; the demonstrable dogfood checkpoint (upstream-outage swarm install on an offline-fulfilled grant); VS Code extension, `npx chaintorrent`, Tauri 2 desktop, CLI, project seed host/site (`XA-11`), demonstration harness, observability reconciliation, `B_freeze` migration rehearsal, Transaction Flow Proof, and clean-machine acceptance (`AS-01`–`AS-30`).

# Risk Mitigations

Architecture-level mitigations mapped to [risk-register.md](risk-register.md), with every closed-set state carried as a provider-owned identifier:

| Risk | Architectural mitigation |
| --- | --- |
| `R-02` cryptographic cost slowing installs | `E93` sponge/CPU baselines (`419.5 MiB/s` leaves, `~0.29–0.57 ms` `0x0A` CPU); harness and dogfood runs tune `16 KiB` (classical) and `4 MiB` (PQ) piece-group defaults and `τ_soft` |
| `R-03` verifier or composition flaw | Blind re-derivation (`E94`, `< 5.1%`); generated constants and ABI-encoded vectors from Rust across `Base` Solidity and `Chain_PQ` `0x09`/`0x0A`; external cryptographic review before priced deployment |
| `R-06` consumption privacy | `SI-20` first-run disclosure and zero-chain-footprint cache-only mode; own-node reads where available; V2 account mapping kept off chain and deletable (`R-22`) |
| `R-07` daemon as supply-chain surface | Signed artifacts (`XA-08`), `CT-MERKLE-512-4K-V1` verified serving, `XA-02` local-presence IPC, `XA-09` threat model, `XA-11` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87`, and boundary fuzzing (`XA-01`) |
| `R-11` First Finder race | State-locked registration on universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` (Option C1); loser destroys ciphertext, sidecar, issuance secret, and derivatives |
| `R-12` & `R-26` launch chain & `Chain_PQ` migration | 2-of-3 quorum views (`XA-06`) and tier abstraction on `Base`; first-party `Chain_PQ` on open-source `theQRL/go-qrl` `QRVM` (`1.5 MiB` `txMaxSize`, ~2 s BFT, sponsorship) with `HARD` `B_freeze` snapshot import preserving offline holders (`S43`) |
| `R-14` registry governance & scaffolding | Off-read-path services over `XA-11` TLS 1.3; custody-held `AdapterRegistry` governance key with multi-party replacement path; multi-source discovery and 3-node RPC defaults |
| `R-15` settlement reversal | Reads at declared settlement tier (`INCLUDED` free, `SOFT`+ priced), memory zeroization strictly at `HARD` |
| `R-17` secret leakage | Non-formattable `zeroize`-on-drop secret wrapper; `R_Z` erased at `C12-MP` setup and `dk_pair`/coin `m` erased after `Q17g` pairing; storage and telemetry scanned (`IW-04`, `RO-03`) |
| `R-25` quantum HNDL & ~256-bit curve watch | Stage 1 `Base` restricted strictly to `$0.00` public plaintext (`LC-03`, `S23`); Cat 5 hybrids paired strictly with `P-384` (`S40`); Day-1 `bytes64` `pq_key_commitment` anchors ready for scheduled or emergency `B_freeze` cutover |
| `R-27` PQ implementation pitfalls (`X31`, `X33`) | Explicit nonces/counters only (zero signature-byte nullifiers), hedged `ML-KEM-1024` coin `m`, single-instance `E77`+`E84` QROM FS (zero outer `FS[Π^t]`), and mandatory `ML-DSA-87` rotation signatures on `Base` |
| Consumer coupled to concrete | Private concretes behind factory crates and `<Family>CollaboratorSet` / `I<Family>Collaborators` visitor bundles (`composition.md`, `families.md`) |
| `R-19`, `R-20`, `R-28` accepted residuals | Bounded piece-group sizes; `Alternative B` asset scope vs. optional `Alternative D` `tokenId` attribution (`S27`, `S32`); `SW-08` seed-host grants; on-chain `LC08` verification of classical upstream attestations (`S30`) |
| `R-21` deferred rendezvous | Outbound-only `XA-11` TLS 1.3, daemon-pinned `ML-DSA-87` end-to-end channel, `XA-02` local presence for value-moving actions |

# Risk Signals

Authorization fraction of install wall-clock rising; per-group decapsulation times groups per package becoming perceptible; `Base` L1 calldata gas or `Chain_PQ` `T3` fees rising against sponsorship budgets (`Q15`); First Finder bootstrap lagging ingest; seeding discontinuity across restart; grant fulfilment slowing with the First Finder offline; rising `PENDING_SETTLEMENT` dwell.

Any sensitive field in telemetry; any Rust-vs-verifier divergence (`Base` or `Chain_PQ` `0x09`/`0x0A`); any unprivileged IPC call succeeding beyond a package request or bypassing `XA-02` local presence; any endpoint accepting classical-only ECDHE, `KyberDraft`, or unpinned daemon/relayer keys (`XA-11`); failed-install host state differing from snapshot; quorum disagreements exceeding single-node faults; published ~256-bit ECDLP advances (`Q17a`); or a consumer bypassing a family's declaration/collaborator admission surface. Each signal is carried internally as a typed identifier and rendered as text only at output boundaries.

# Security Measures

- **Confidentiality & post-quantum policy (`P16`, `S23`, `S36`–`S40`, `LC-03`)**: post-quantum `c12_mp` + `mlwe_envelope` + `lnp22_ve` + Option H1 `Keccak-f[1600]` + `AES-256-CTR` holds against quantum adversaries under `Module-LWE` (and `Module-SIS` in Regime B) in the QROM; classical pairings fail retroactively (`S23`), so Stage 1 `Base` is strictly restricted to `$0.00` public plaintext (plus the public dogfood package) until `Chain_PQ`, and Category 5 hybrid floors pair `ML-KEM-1024`/`ML-DSA-87` strictly with `P-384`.
- **Delivery soundness & `X33` non-malleable replay**: QROM soundness holds for both 1-step unchained `lnp22_ve` (`E77` exact `c_bar = 1, α_slack = 1` + `E84` 512-bit round-chained Fiat–Shamir, zero outer `FS[Π^t]` `X31`) and `E_o`-chained `schnorr_fs` (`S24`); across all intents, settlements, and vouchers, uniqueness keys strictly on explicit signed nonces and interval counters, never signature bytes (`X33`).
- **Per-attempt authorization & no selective withholding**: 2-of-3 quorum view (`XA-06`) within `τ_soft` and admitted device-key assertion within `τ_wallet` before every piece-group unwrap; zero read-path services and strictly two-party atomic transfers.
- **Secret lifecycle**: decrypted credentials, piece-group keys, cipher state, and keystream stay in non-formattable `zeroize`-on-drop memory only; `R_Z` is erased at `C12-MP` setup and `dk_pair`/hedged coin `m` immediately after `Q17g` pairing; persistent envelopes live solely under `custody`.
- **Boundary validation, `XA-02` IPC, `XA-08` artifacts, & `XA-11` TLS**: untrusted inputs narrowed at entry; compatibility statements, bounds, and `bytes64` sidecar roots admitted before credential exercise; `XA-02` local presence for privileged daemon actions (`XA-09`); signed artifacts (`Sigstore`, `Authenticode`, Apple notarization) under `XA-08` key custody; and `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87` on project endpoints (`XA-11`).
- **Keys, `CT-CLAIM-VOUCHER-V1` claims, & `Base → Chain_PQ` migration**: envelope keys never wallet keys, admitted only with `0x09` `ctMlwePopVerify` or Schnorr PoP (`LC-08`); `W3C CID v1.0` `RFC 9964` `AKP` (`SHA-512` thumbprint, no `priv`) DID anchors; dual-signed `CT-CLAIM-VOUCHER-V1` claims spending `voucher_nonce` (`PC-03`, `PC-07`); and Day-1 `bytes64` `pq_key_commitment` (`ML-DSA-87` rotation guard) enabling `HARD` `B_freeze` snapshot import to `Chain_PQ` (`secp256k1` carrying zero migration authority `X33`).
- **Blast radius & stated residuals**: a leaked credential exposes one asset, a leaked piece-group key exposes one group of one deployment, and no number of credentials recovers the issuance secret (`[MP12]` `T_0` or `α`); modified-client retention (`R-19`), common piece-group keys, asset-scope attribution under `Alternative B` (`S27`, `X34`; `Alternative D` for classical `tokenId` attribution `S32`), and upstream ecosystem signing (`S30`) are stated without overclaiming.

# Observability Strategy

Secret-free metrics keyed by typed metric identifiers (`RO-03`–`RO-08`): `CT-MERKLE-512-4K-V1` CAS hit rate and cross-project reuse, install wall-clock and authorization fraction, resolution path and reason, state-read volume/latency, per-group decapsulation and Option H1 `KMAC256` timing, proof generation and verifier gas/CPU (`Base` and `Chain_PQ` `0x09`/`0x0A`), swarm/ingest bytes, relayer gas, job outcomes, daemon cold-start (`RO-08`), idle CPU/memory/upload footprint (`RO-07`), and adapter health.

Structured `tracing` spans correlate one package request across package host, CAS, swarm, chain, custody, decryption, and background First Finder jobs (`RO-04`). Active-probe health states (`installed`, `configured`, `degraded`, `incompatible`, `ready`) and recovery actions render identically as canonical spellings across CLI, Tauri 2 desktop, VS Code extension, and IPC (`RO-05`, `IC-08`), exported through `local_metrics` and `opentelemetry` with telemetry scanned for sensitive fields as a release gate.

# Scalability Plan

Credential size stays constant across unbounded resales (`R09`), capsule cost is independent of holder count, and issuance has no setup-time ceiling (`NF-SC01`). `CT-MERKLE-512-4K-V1` outboard overhead is a fixed `3.125%` (`1,416 B` per `16 KiB` piece; `5,256 B` audit packet), classical sidecars add `~0.8–1.4%` at `16 KiB` piece groups, and post-quantum `C12-MP` capsules (`45.6–75.8 KiB`) add `~1.5–1.8%` at `4 MiB` piece groups per live set (`E93`).

On-chain storage per entitlement interval is constant (`holder`, suite-tagged keys, one `bytes64` envelope digest — `2` EVM words / `1` `QRVM` word), while `Chain_PQ` sets `txMaxSize = 1.5 MiB` and `MaxCodeSize = 65,536 B` (`LC02`, `LC03`) to carry `223–676 KiB` QROM `T3` settlements in calldata/events (`~2 s` BFT finality `LC05`). Paginated batch views (`LC-06`), multi-homed transports, independent CAS/ciphertext quotas, and `LC-10` global sponsorship budgets bound network and relayer load (`Chain_PQ` free-path dollar fee ceilings remain held pending live `Chain_PQ` fee parameters under `Q15`).

# Resilience Strategy

Long-running workflows execute as durable, checkpointed, idempotent jobs (`redb`) surviving process/reboot failures (`XA-03`, `SI-06`, `SW-03`), and installation, update, repair, and uninstall roll back cleanly to pre-snapshot state (`SI-08`, `SI-15`–`SI-18`). Swarm transfers verify every chunk before storage (`SW-06`), 2-of-3 quorum views (`XA-06`) tolerate one stale/offline RPC node while failing closed on divergence or `τ_soft` staleness, and `XA-10` enforces bounded exponential backoff across retries.

No single operator's absence denies reading, transfer, grant, claim, or `Base → Chain_PQ` migration: reads are local; grants under asset-scope suites (escrow and pure-PQ `Alternative B`) come from any online holder including the `SW-08` project seed host; claims never need the First Finder (`PC-04`); `HARD`-gated zeroization protects reorganized sellers (`EC-08`); envelopes recover from archive calldata (`CD-04`); and `B_freeze` snapshot import preserves offline holders without pre-freeze action (`S43`).

## What each operation needs

The independence claims, made precise per operation. A cell that says nobody or none is the claim; a cell that names a party is the condition under which the operation is available, and the failure column is what the client reports when it is not, a typed availability-state identifier rendered through canonical output spellings. State and service cells carry typed values internally.

| Operation | Parties that must be present | State that must be reachable | Services | When unavailable |
| --- | --- | --- | --- | --- |
| Cached plaintext read | Nobody | Local 64-byte `CT-MERKLE-512-4K-V1` CAS entry | None | Cannot be denied by anything remote |
| Encrypted read by an existing holder | Nobody | Ciphertext and sidecar for the credential's set; persistent credential under `custody`; 2-of-3 quorum view within `τ_soft` | None; no publisher, key service, or relayer | Fails closed on stale/divergent view, missing set sidecar, or streaming Merkle failure, naming the typed reason |
| New asset-scope grant (escrow & PQ `Alternative B`) | Any one online holder (`SW-08` seed host counts for core closure), even while requester is offline | Open escrow/grantable record; batched request on chain; holder's credential | Relayer sponsorship (`LC-10`) or self-funded gas | Served by upstream while available; during an upstream outage with zero holders online, reports `no-author-reachable` with request pending |
| First-run independence | Nobody beyond holders fulfilling requests in the requester's absence | Plaintext, ciphertext, sidecar, and set-matched credential per lockfile asset | Relayer for the batched request; none thereafter | Pending assets display typed reason (`no-holder`, `quota`, `metered`, `budget`, `policy`); foreground install unaffected |
| Post-claim / explicit issuance | Publisher's automated issuance policy | Live publisher parameter set (`$0.00` public-only on `Base`; confidential paid unlocked on `Chain_PQ`) | Relayer for `$0.00` mints only | Refusal is publisher discretion, not an outage |
| Transfer | Seller and buyer | Payment lock; seller's in-memory credential and `proveTransfer` (`1`-step `E_n` in `lnp22_ve`; `E_o`-chained in `schnorr_fs`) | None; relayer never sponsors paid locks (`RO-02`) | Lapsed lock refunds; reorganized transfer leaves seller reading until `HARD` |
| Claim (`CT-CLAIM-VOUCHER-V1`) | Claimant; upstream metadata at verification | Escrow records; live `(verifier_key_id, scheme_id, bytes64)` key on chain | Claim verifier (`attestor`) | Unavailable verifier defers claim without affecting holders; First Finder never needed |
| Sidecar addition after claim | Asset authority holding an escrow-era credential | Deployment's escrow sidecar | None | Authority issues a multi-set successor deployment from plaintext if no holder is reachable |
| Envelope recovery | Nobody | Archive calldata/events at any honest full-history node (`LC06`) | None | Unreachable archive defers recovery while local `custody` copy serves |
| Outage metadata resolution | Nobody | Ledger alias records + decrypted tarballs' `package.json` | None | Every ingested decryptable version resolves (semver ranges included; dist-tags best effort, `PR-09`) |
| Sponsored onboarding | Nobody | Remaining global/per-identity relayer budget (`LC-10`) | Relayer / native `Chain_PQ` sponsorship | Queues requests with typed exhaustion state; never produces false authorization |
| Device admission & revocation | `root` device (+ new device via `Q17g` pairing for admission) | Identity account (`Base` ERC-1271 / `Chain_PQ` `64 B` `0x03` `ML-DSA-87`) | Relayer or self-funded gas | Unadmitted device holds zero authority; revoked device fails its next view and purges envelopes/`envelope_secrets` |
| `Base → Chain_PQ` `B_freeze` migration | Nobody before `B_freeze`; holder reveals `pk_mldsa87` when first transacting on `Chain_PQ` | Canonical `HARD` `R_Base(B_freeze)` imported at `Chain_PQ` genesis + Day-1 `bytes64` `pq_key_commitment` | None | Offline holders lose nothing across cutover; `secp256k1` carries zero authority on `Chain_PQ` (`S43`, `X33`) |

# Compliance Controls

Ingest eligibility is free public distribution (`$0.00` public npm availability, `R-01`), and Stage 1 `Base` is strictly restricted to already-public plaintext (plus the public open-source project dogfood package), holding confidential paid catalogs until `Chain_PQ` (`LC-03`, `S23`). Onboarding discloses first-run disk/bandwidth doubling and public grant-request exposure and offers zero-chain-footprint cache-only mode (`SI-20`), enforcing the permitted consent set via consent trace (`SI-19`).

Escrow records store zero maintainer-derived fields (`PC-02`); telemetry records zero secrets or extra PII (`RO-03`); governance uses V2 signed advisory backlinks with no takedown; desktop and extension webviews meet `IC-10` accessibility baselines; and parallel `LI-01`/`LI-02` legal and export review covers the conformance license, public-ingest residual, priced entitlements, sponsorship, and shipping `AES-256`, lattice (`ML-KEM`, `ML-DSA`, `Module-LWE`), and pairing cryptography across Windows, macOS, and Linux.

# Open Questions

Those with architectural consequence outside the MVP, each carrying a Feedback block.

**Rendezvous operator, when the deferred tier is scoped.** The project seed host and site, or a separate operator. Assumption if blank: decided when the tier is scoped; no MVP member or variant until a real member exists.

Feedback:

# Rationale

**Why nothing sits on the read path.** Putting a service or enclave on the read path imposes liveness, centralization, and trust costs on every read, while omitting rights enforcement loses transactable ownership. Native credentials (`C12-MP` and `Bb1DepthOne`) eliminate the trade-off: settlement verifies delivery once (`0x0A` or pairing precompiles), and every read is local against a quorum state view.

**Why rings, capability-only factories, and `<Family>CollaboratorSet` visitor bundles.** Because ChainTorrent transitions across chains (`Base → Chain_PQ`) and cryptographic algebras (pairings → structured lattices), isolating concretes behind capability-only factory crates and injecting subset-only collaborators via `I<Family>Collaborators` visitor bundles (`composition.md`, `families.md`) lets classical and pure-PQ concretes coexist with zero `Option` fields, zero placeholder generics, and zero consumer surgery.

**Why immutable compatibility statements and Option C1 Merkle decoupling.** Reinterpreting existing ciphertext breeds undocumented compatibility bugs, while coupling `asset_root` to deployment geometry splinters deduplication. Fixing an immutable compatibility statement per hash-card (`IC-05`, `IC-09`) while keeping `Public` `asset_root` universally `CT-MERKLE-512-4K-V1` (Option C1) preserves universal content identity alongside successor deployments and sidecar additions.

**Why fail-closed admission, `root`-confined `holder_seed`, and a persistent daemon.** Validating compatibility statements, bounds, and sidecars before credential exercise prevents oracle probing; keeping `holder_seed` on `root` devices with `Q17g` hedged `ML-KEM-1024` reader pairing and account-based signer revocation bounds device loss; and a single `tokio` daemon keeps seeding and durable jobs alive across editor/terminal exits.

**Why the validation harness early and why two chain stages (`Base → Chain_PQ`).** Harness benchmarks calibrate piece-group defaults and build throughput while shipping production verifier code. Because classical pairings fail retroactively under quantum HNDL (`S23`) and no third-party mainnet satisfies `LC01`–`LC09` (`X27`), launching `$0.00` public packages on `Base` with Day-1 `bytes64` `pq_key_commitment` anchors (`ML-DSA-87` rotation guard) and migrating via `HARD` `B_freeze` snapshot to first-party `Chain_PQ` (`theQRL/go-qrl` `QRVM` + `0x08`–`0x0B` + ~2 s BFT + sponsorship) delivers immediate public utility and non-deniable post-quantum durability.

**Why the deferred web-account tier is bounded now.** Fixing now that web accounts never own entitlements, never put a service on the default read path, keep account-to-identity mappings off chain, and drive local `XA-02` IPC over `XA-11` pinned `ML-DSA-87` channels prevents future convenience features from eroding core invariants.

# Additional Content

**Relationship to ancestor and peer documents.** [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), and [MVP Execution Trace](../research/MVP%20Execution%20Trace.md) fix the normative protocol and application rules; [feature-spec.md](feature-spec.md), [technical-approach.md](technical-approach.md), [technical-feasibility.md](technical-feasibility.md), [non-functional-requirements.md](non-functional-requirements.md), [risk-register.md](risk-register.md), [success-metrics.md](success-metrics.md), and [product-requirements.md](product-requirements.md) establish the features, family inventory, feasibility, guardrails, risks, and gating product decisions synthesized here. This document predicates nothing on descendant planning or implementation files.

**What is left to implementation-level specification.** Webview UI styling, concrete bundler provider selection behind the relayer's `bundler` family, low-level IPC wire framing, and internal worker-pool constants remain encapsulated inside their owning modules under the repository's governance standards ([docs/agents](../agents/)).
