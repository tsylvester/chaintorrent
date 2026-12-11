<!-- Template: parenthesis_milestone_schema.md -->
# Index

The milestones for the ChainTorrent MVP and its reconciled post-quantum transition (`Log 57`), spanning the empty repository to clean-machine release and `Base → Chain_PQ` continuity. Milestones are addressed strictly by their dependency role and never by ordinal; each names what precedes it and what it unblocks, so insertion and reordering leave every other milestone's text valid.

- Executive Summary
- Pipeline Context
- Selection Criteria
- Shared Infrastructure
- Milestones, grouped by delivery role: foundation; cryptographic validation harness; protocol core and contract suites; local daemon and package serving; onboarding shells and services; acceptance and release
- Iteration Semantics
- Features Context
- Feasibility Insights
- Non-Functional Alignment
- Architecture Summary, Services, Components, Dependency Resolution, Component Details, Integration Requirements
- Migration Context

Sources: [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), [MVP Execution Trace](../research/MVP%20Execution%20Trace.md), [docs/agents](../agents/), [revised business case](business-case-revised.md), [feature spec](feature-spec.md), [technical approach](technical-approach.md), [technical feasibility](technical-feasibility.md), [non-functional requirements](non-functional-requirements.md), [risk register](risk-register.md), [success metrics](success-metrics.md), [product requirements](product-requirements.md), [system architecture](system-architecture.md), [tech stack](tech-stack.md), [technical requirements](technical-requirements.md), and [dependency map](dependency-map.md).

# Executive Summary

The milestones, grouped by delivery role, carry the system from an empty repository to a verified release across a two-stage chain rollout (`Base → Chain_PQ`). The **foundation** grouping establishes the Cargo workspace and lint table, the non-formattable `zeroize` secret wrapper, the OS randomness family, and clean ephemeral CI across Windows, macOS, and Linux.

The **cryptographic validation harness** grouping builds the 64-byte domain identifier modules, `adapters/hashing` (`ct_merkle_512_4k` Option C1 universal `CT-MERKLE-512-4K-V1` `asset_root` + raw `bytes64` digests + `SHAKE256`, alongside legacy `blake3_bao`), `adapters/encoding` (`canonical_field_reader` and `abi` over `alloy` EVM + `64 B`-word `QRVM` ABI), `adapters/kdf` (`kmac256` Option H1 + legacy `blake3_keyed`), subset-only `adapters/{pairing,hash-to-scalar}` collaborators (`Gate A`), and capability-only `adapters/{kem,envelope,chain-forms,proof}` (`c12_mp`, `mlwe_envelope`, `ml_kem_pairwise`, `pq`, `lnp22_ve` alongside classical `Base` concretes).
It then builds `adapters/chain` (`base` and `pq` authoring language-neutral `Registry` and `IEntitlement` ABIs ahead of verifier clients), `apps/harness-crypto` (`benchmark`, `delivery/{mint,transfer}`, `generate/{solidity/*,qrvm}`, `verifier/{evm,qrvm}`, `measure`, `report`, `config`, `run/collaborator_consumer` routing collaborator bundles per cell via `declaration.collaborators`, `output`, and `main`), and the foundational `contracts/evm` verifier/binding/registry contracts, measuring sizes, timings, and verifier gas/CPU (`16 KiB` classical; `4 MiB` PQ piece-group defaults) to calibrate project velocity.

The **protocol core and contract suites** grouping builds `adapters/signature` (`ml_dsa_87` Category 5 primary target, `ml_dsa_65`, `composite_mldsa_p384`, `ed25519`, `secp256k1` under `SignatureCollaboratorSet`, `scheme_id: uint16`) and the swarm/storage families (`transport` over the `librqbit` soft-fork, `discovery`, `storage/redb`, `seed-host`) at source-unit resolution in parallel with the harness.
Coarser milestone-level spans then cover the remaining `Domain model` (`suite/`, `hash_card/`), `Payload cipher and sidecar layer` (`cipher/aes_ctr`), the public-plaintext `Base` `contracts/evm` suite (`$0.00` public-only guard `LC-03`, Day-1 `bytes64` `pqKeyCommitment` anchors, `AdapterRegistry`), the parallel first-party **`Chain_PQ`** substrate and `contracts/pq` suite (`theQRL/go-qrl` `QRVM` with `CSHAKE256_512`, `0x03` `ML-DSA-87`, `0x08`–`0x0B`, `1.5 MiB` `txMaxSize`, ~2 s BFT, native sponsorship, `importFrozenSnapshot` `B_freeze`), and the `chain/quorum_view`, `submission`, and `discovery/seeder_map` increments.

The **local daemon and package serving** grouping builds durable jobs/configuration (`XA-02` IPC), identity/custody (`W3C CID`/`AKP` DID, `Q17g` pairing), 64-byte `CT-MERKLE-512-4K-V1` plaintext CAS and npm package host, First Finder ingest, credential delivery and 2-of-3 quorum authorization, hedged resolution (`SI-20` cache-only mode), daemon/installer composition (`IC-05`, `IC-09`), and the demonstrable dogfood milestone (`AS-29`).
The **onboarding shells and services** grouping builds the `XA-11` relayer, 3-OS installation coordinator, CLI and `Tauri 2` desktop, VS Code and `npx chaintorrent` shells, explicit publisher path (`LC-03`), `XA-11` `CT-CLAIM-VOUCHER-V1` claim verifier (`X33`), `SW-08` seed host/site + `apps/wasm-demo`, observability reconciliation (`RO-03`–`RO-08`), and `apps/harness-demo`.
The **acceptance and release** grouping closes external cryptographic and `LI-01`/`LI-02` legal/export prerequisites, executes the public-dogfood Transaction Flow Proof on `Base`, rehearses `Chain_PQ` `B_freeze` snapshot migration, passes `AS-01`–`AS-30` on clean machines, records the dogfood baseline, and releases.

Each milestone states its purpose, scope, entry conditions, exit proof by requirement and scenario identifier, deliverables, owner role, and what it unblocks. Resolution follows [dependency-map.md](dependency-map.md)'s decay: the foundation, cryptographic harness, `signature`, and swarm/storage milestones (through `Swarm transport and seed host`) carry source-unit detail; all later milestones carry milestone-level scope and post-quantum requirements without premature per-file expansion until refined in place after harness calibration.

# Pipeline Context

This document segments the system defined by [product-requirements.md](product-requirements.md), [system-architecture.md](system-architecture.md), [tech-stack.md](tech-stack.md), and [technical-requirements.md](technical-requirements.md), and ordered by [dependency-map.md](dependency-map.md), into provable milestones with explicit entry conditions, boundary-crossing exit proofs, and stop criteria, predicating nothing on downstream planning or implementation artifacts.

Two repository rules ([docs/agents](../agents/)) govern every milestone:
- **Relational addressing.** Milestones and groupings are addressed strictly by dependency role, never by ordinal number.
- **Producer-first source-unit discipline.** Each source unit corresponds to one source file, contract, or library in [technical-requirements.md](technical-requirements.md)'s file tree, built test-first in immutable producer-to-consumer order, with integration verification and version-control closure sitting at the end of each completed producer-to-consumer chain.

# Selection Criteria

A milestone is drawn where all of the following hold:

- **It ends at a provable boundary.** Its exit cites requirement rows and acceptance scenarios proven across the real process, adapter, storage, network, custody, or chain boundary the requirement names — never isolated unit mocks alone.
- **Its dependencies are complete before it starts.** Entry conditions name the upstream milestones whose code surfaces must exist before work inside the milestone begins.
- **Its entry conditions are compile-time/authoring dependencies.** A milestone depends on another only when a file it authors imports a type, trait, function, ABI description, or workspace/CI configuration authored there; runtime outputs (generated vector directories, deployed `Base` Sepolia or `Chain_PQ` devnet records, measured defaults) follow [dependency-map.md](dependency-map.md)'s Runtime sequence and order zero milestones.
- **It is the smallest span yielding a consumable boundary.** A span producing nothing consumable merges into its consumer; one producing two independent boundaries splits.
- **It closes cleanly at chain completion.** Milestones that author source files close with the boundary-crossing integration test over their completed chain; execution-only milestones (`Harness measurement and report`, the demonstrable dogfood milestone, and the acceptance/release gates) close on their measured or observed exit evidence.
- **Stop criteria sit where first evaluable.** Velocity/funding calibration at `Harness measurement and report`, review/legal closure before `Transaction flow proof`, and guardrail enforcement at `Acceptance run` each carry explicit stop conditions.
- **One owner role.** Owner roles match [product-requirements.md](product-requirements.md) and [success-metrics.md](success-metrics.md).
- **Encapsulated capability-only families and visitor bundles (`Gate A`).** At source-unit resolution, a family's first unit creates its crate and authors the capability-only generic interface, member/value identifiers, `<Family>CollaboratorSet` / `I<Family>Collaborators` visitor traits where only a subset of concretes require a collaborator ([composition.md](../agents/composition.md)), declaration type, and mock; concrete `settings` admissions precede settable concretes (no-settings concretes refuse supplied settings); `lookup_<family>_declaration`, `admit_<family>_selection`, and `admit_<family>_composition` (`declaration.collaborators == B::SET`) precede `<family>/factory`; and consumers depend solely on public admission/factory surfaces ([families.md](../agents/families.md)). At coarser milestone resolution, the same boundary holds at family-cluster level without inventing source-unit detail prematurely.

# Shared Infrastructure

Built once in foundational or early producer milestones and consumed downstream:

| Infrastructure | Provides | Built in |
| --- | --- | --- |
| Cargo workspace with rings as crates | `crates/domain`, `crates/workflows`, `adapters/*` (factory + admissions public, concretes private), and `apps/*` created at their first module; lint table forbidding `unsafe_code` and denying `unwrap_used`, `expect_used`, `panic`, and `as_conversions` in production code | Workspace and discipline bootstrap |
| Ephemeral 3-OS CI (Windows, macOS, Linux) | `.github/workflows/rust.yml` (`cargo check`, `cargo clippy`, `cargo fmt --check`, tests, `cargo-audit`, `cargo-deny`); dedicated workflows authored once at first need for Solidity/Foundry (`contracts/evm/ParameterSets`), `Chain_PQ` `QRVM` (`contracts/pq`), TypeScript (`eslint`/`tsc --noEmit`), `cargo-fuzz`, and clean-machine E2E | Workspace bootstrap for Rust; first needing milestone for each additional workflow |
| Non-formattable `Secret` wrapper | `domain/secret` wrapping sensitive bytes with explicit accessor only, compile-time exclusion of `Debug`/`Display`/`Serialize`, and `zeroize`-on-drop (`CR-07`) | Workspace and discipline bootstrap |
| Randomness family (`adapters/random`) | `random/os` (`rand_core`/`getrandom`), `lookup_random_declaration`, no-settings `admit_random_selection`, and `random/factory` (`CR-05`, consumed by hedged `ML-DSA`, lattice, `Q17g` pairing, and pairing concretes) | Workspace and discipline bootstrap |
| Hashing & sponge family (`adapters/hashing`) | `hashing/ct_merkle_512_4k` (`CT-MERKLE-512-4K-V1` `4 KiB` leaves over `Keccak-f[1600]` `cSHAKE256-512`, `3.125%` outboard, universal Option C1 `Public` `asset_root` & CAS key, raw `bytes64` digests, `SHAKE256` XOF) + legacy `blake3_bao`, admissions, and `hashing/factory` | Core cryptographic primitives, sponge commitments, and pairing collaborators |
| Encoding family (`adapters/encoding`) | `encoding/canonical_field_reader`, `encoding/abi` (`alloy` 32-byte EVM ABI with `bytes20` + `64 B`-word `QRVM` ABI), canonical-field contract carrying cross-family credential/envelope/key sequences, admissions, and `encoding/factory` | Core cryptographic primitives, sponge commitments, and pairing collaborators |
| KDF family (`adapters/kdf`) | `kdf/kmac256` (`NIST SP 800-185` Option H1 canonical default) + legacy `kdf/blake3_keyed`, admissions, and `kdf/factory` | Core cryptographic primitives, sponge commitments, and pairing collaborators |
| Storage engine family (`adapters/storage`) | `storage/redb` 4.3.0 transactional embedded B-tree tables and checkpoints, admissions, and `storage/factory` | Swarm transport and seed host |
| Telemetry family (`adapters/telemetry`) | `telemetry/{local_metrics,tracing,opentelemetry}` (`XA-11` TLS 1.3), per-request correlation IDs, secret-free `RO-03`–`RO-08` schema, admissions, and `telemetry/factory` | Durable jobs and configuration |
| Two-stage local & test chains | Stage `Base`: `Anvil` + `Base` Sepolia (`contracts/evm/deployments/base-sepolia.toml`). Stage `Chain_PQ`: local/devnet `theQRL/go-qrl` `QRVM` (`CSHAKE256_512`, `0x03`, `0x08`–`0x0B`, `1.5 MiB` `txMaxSize`, ~2 s BFT, `chain-pq-devnet.toml`) + `B_freeze` rehearsal | Delivery proof and on-chain verifier (`Base`); First-party `Chain_PQ` milestone (`Chain_PQ`) |
| Generated verifier constants & hex-line vectors | Committed `0x`-prefixed ABI-encoded vector files (one record per line) and constants under `contracts/evm/generated/` (`generate/solidity`) and `contracts/pq/generated/` (`generate/qrvm`), keeping Foundry and `QRVM` CI hermetic | Delivery proof and on-chain verifier (`solidity`); First-party `Chain_PQ` (`qrvm` consumption) |
| Validation harness config & collaborator router | `harness-crypto/config` (`harness.toml` + `--config`/`--set` overlays), `run/collaborator_consumer` routing `pairing`/`hash-to-scalar` vs. `hashing`/`kdf` bundles per cell by `declaration.collaborators`, `output`, and `main` | Delivery proof and on-chain verifier |
| Code signing (`XA-08`, `S30`) & `XA-11` TLS 1.3 | Apple Developer ID + notarization, Microsoft Authenticode, and Sigstore `cosign` enrolled during harness work; `rustls` (`aws-lc-rs`) `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned pure `ML-DSA-87` on service channels | Bootstrap (enrollment) & Installation coordinator / Services |
| Demonstration harness & release-evidence format | `apps/harness-demo` (`AS-01`–`AS-30` multi-participant fault/incompatibility/`X33` runner) and owner-typed `RO-03` + `harness-crypto/report` JSON evidence | Demonstration harness; Harness measurement and report |

# Milestones

Within each grouping, milestones are listed in dependency order; where two are independent, the text states so.

## Foundation grouping

### Workspace and discipline bootstrap

**Purpose.** Turn the empty repository into a lint-enforced workspace building cleanly across Windows, macOS, and Linux.

**Scope.** Source units `workspace/cargo`, `domain/secret`, `random/os`, `random/lookup_random_declaration`, `random/admit_random_selection`, `random/factory`, and `workspace/ci` ([foundation-and-core-primitives.md](./dependency-map/foundation-and-core-primitives.md)):
- Virtual `Cargo.toml` (`crates/*`, `adapters/*`, `apps/*`, workspace lint table, and `[patch.crates-io]` `librqbit` overlay on `https://github.com/tsylvester/rqbit` branch `chaintorrent-overlay`), `rust-toolchain.toml`, `deny.toml`, and `.gitignore`, each authored once and complete.
- `domain/secret` creating `crates/domain` (`zeroize`-on-drop, non-formattable, non-serializable); `random/os` (`rand_core`/`getrandom`) creating `adapters/random`, followed by `lookup_random_declaration`, no-settings `admit_random_selection`, and `random/factory` with the family integration test.
- `.github/workflows/rust.yml` on ephemeral Windows, macOS, and Linux runners; Apple, Microsoft Authenticode, and Sigstore signing enrollment (`XA-08`) initiated in parallel.

**Entry.** None.

**Exit.** Workspace and crates pass `cargo fmt --check`, `cargo check`, `cargo clippy`, tests, `cargo-deny`, and `cargo-audit` on Windows, macOS, and Linux; `domain/secret` implements neither `Debug`/`Display` nor `Serialize`; `adapters/random` exposes only admissions and `factory` (`CR-05` pairwise-distinct draws and entropy checks; `CR-07`; `XA-07`; `NF-M07`).

**Deliverables.** Workspace manifests, `.github/workflows/rust.yml`, `crates/domain` (`secret`), `adapters/random`, and filed code-signing enrollments.

**Owner.** Project lead with the platform implementer.

**Unblocks.** Everything downstream.

## Cryptographic validation harness grouping

Mapped at source-unit resolution in [dependency-map.md](dependency-map.md). Independent starting points are the 64-byte domain identifier units, `hashing/ct_merkle_512_4k`, and subset-only `pairing/bn254_arkworks`; `encoding` follows `hashing`, `kdf` follows `encoding`, and `hash-to-scalar` (`params`-named scalar field, zero `pairing` dependency) follows `encoding`. Capability-only `kem`, `envelope`, `chain-forms`, and `proof` build over canonical field sequences and `<Family>CollaboratorSet` visitor bundles, while external cryptographic and `LI-01`/`LI-02` legal/export reviews begin in parallel when this grouping starts.

### Core cryptographic primitives, sponge commitments, and pairing collaborators

**Purpose.** Establish the `Keccak-f[1600]` Option H1 sponge/KDF, Option C1 64-byte `CT-MERKLE-512-4K-V1` commitments, canonical EVM/`QRVM` ABI encoding, and subset-only `pairing` / `hash-to-scalar` collaborators behind factory admission surfaces.

**Scope.** Source units across [foundation-and-core-primitives.md](./dependency-map/foundation-and-core-primitives.md), [cryptographic-delivery-families.md](./dependency-map/cryptographic-delivery-families.md), and `harness-crypto/benchmark`:
- *Domain identifiers:* `domain/{deployment_identity,suite_identifier,parameter_set_identifier,group_index,piece_geometry}` (`bytes64` digests and fallible `try_new` constructors).
- *Hashing & sponge (`adapters/hashing`):* `hashing/ct_merkle_512_4k` (`CT-MERKLE-512-4K-V1` `4 KiB` leaves over `cSHAKE256-512`, `3.125%` outboard, `u64le(i)`, `u64le(total_len)` in `is_root`, `0`-byte root check, `Public`/`Keyed`/`Absent`, raw `bytes64` non-scalar digests, `SHAKE256` XOF, universal Option C1 `Public` `asset_root` & CAS key, zero name-hashing `PR-02`, zero `encoding` dependency) + legacy `hashing/blake3_bao`, `lookup_hashing_declaration`, `admit_hashing_selection`, `admit_hashing_composition`, and `hashing/factory`.
- *Encoding (`adapters/encoding`):* `encoding/canonical_field_reader` (`bytes64`, `bytes32`, `bytes20`, `uint16`, `uint32`, `uint64`, `uint256`, `string`, `bytes` field kinds & canonical-field contract), `encoding/abi` (`alloy` EVM ABI with `FixedBytes20` as `bytes20` + `64 B`-word `QRVM` ABI), `lookup_encoding_declaration`, `admit_encoding_selection`, and `encoding/factory`.
- *KDF (`adapters/kdf`):* `kdf/kmac256` (`NIST SP 800-185` Option H1 canonical default over `sha3`/`tiny-keccak`) + legacy `kdf/blake3_keyed`, `lookup_kdf_declaration`, `admit_kdf_selection`, and `kdf/factory`.
- *Subset-only collaborators (`Gate A`):* `pairing/{bn254_arkworks,bn254_halo2curves,bls12_381_arkworks,bls12_381_halo2curves}` (`arkworks` 0.6.0 & `halo2curves` 0.10.0 exact `(p^12 - 1)/r` Miller-loop & CFRG vectors), `lookup_pairing_declaration`, `admit_pairing_selection`, `admit_pairing_composition`, and `pairing/factory`; `hash-to-scalar/keccak256` (mapping domain-tagged bytes into `params`-named scalar fields, zero `pairing` dependency), `lookup_hash_to_scalar_declaration`, `admit_hash_to_scalar_selection`, and `hash-to-scalar/factory`; plus `harness-crypto/benchmark` timing sponge/KDF and curve primitives (`E93`).

**Entry.** Workspace and discipline bootstrap.

**Exit.** `CR-02` corruption of roots, paths, `u64le(i)` leaf indices, `0`-byte inputs, and final-chunk lengths rejected across `ct_merkle_512_4k` and `blake3_bao` under Option C1; `encoding/abi` round-tripping 64-byte roots and canonical field kinds across EVM and `64 B` `QRVM` layouts while rejecting malformed inputs; `CR-11` NIST CAVP / known-answer vectors passing for `cSHAKE256-512`, `KMAC256`, `SHAKE256`, `blake3_keyed`, and `hash-to-scalar/keccak256`; `CR-10` subgroup rejection, exact `(p^12 - 1)/r` target-group byte equality across `arkworks` and `halo2curves`, and `Incompatible` refusal on mismatched encodings; `harness-crypto/benchmark` recording sponge and pairing baselines.

**Deliverables.** `domain` identifier modules; `adapters/{hashing,encoding,kdf,pairing,hash-to-scalar}`; `apps/harness-crypto` (`benchmark`).

**Owner.** Cryptography implementer.

**Unblocks.** Credential KEM; Envelope; Delivery proof and on-chain verifier; Signature services; Swarm transport and seed host.

### Credential KEM

**Purpose.** Capability-only per-interval decryption credentials (`C12-MP` post-quantum primary target and `BB1` classical `Base` / `Alternative D`), plus the Option H1 `KMAC256` sidecar wrap that lets every live parameter set open one ciphertext.

**Scope.** Source units across `adapters/kem` ([cryptographic-delivery-families.md](./dependency-map/cryptographic-delivery-families.md)) and `crates/workflows/src/sidecar` ([workflows-and-composition.md](./dependency-map/workflows-and-composition.md)):
- `kem/c12_mp`: pure-Rust `[MP12]` `Module-LWE` primary PQ concrete (`Alternative B` asset scope, `R_p = Z_p[X]/(X^{256}+1)`, `p ≡ 5 mod 8`, `KemCollaboratorSet::LatticeXof`) with `[MP12]` trapdoor `T_0` **`issuance secret`** (`R_Z` erased on setup), `e_{rest}` reconstructing `a_head` mod `p` (`26.9–44.6 KiB`), 1D integer Gaussian `reissue` keeping invariants constant across `∞` resales (`R09`), `SHAKE256` `FO` capsules (`45.6–75.8 KiB`), and 0-byte `checkCapsule`; creates `adapters/kem` and authors capability-only `ICredentialKemAdapter`, `KemCollaboratorSet` / `IKemCollaborators` (`None`, `PairingAndHashToScalar`, `LatticeXof`), `credential-form` and `identity-scope` value identifiers, declaration type, and mock (zero pairing types on the surface).
- `kem/bb1_depth_one`: classical depth-one Boneh–Boyen concrete (`KemCollaboratorSet::PairingAndHashToScalar`) for public-plaintext `Base` (`C11a` entitlement scope / `C11c` escrow asset scope) and optional explicit-publisher `Alternative D` (`C11a` + `C12-MP` `KMAC256` dual-PRF combiner on `Chain_PQ`, `S32`), followed by `kem/lookup_kem_declaration`, no-settings `kem/admit_kem_selection`, `kem/admit_kem_composition` (`declaration.collaborators == B::SET`), and `kem/factory`.
- `workflows/sidecar/{derivation_context,wrap,unwrap}` creating `crates/workflows`: `DerivationContext` over 64-byte `hashing` root and `bytes64` identifiers, Option H1 `KMAC256` (`blake3_keyed` legacy) wrapping-key derivation, and XOR piece-group key wrap/unwrap.

**Entry.** Core cryptographic primitives, sponge commitments, and pairing collaborators.

**Exit.** `CR-08` and `CR-11` across `c12_mp` and `bb1_depth_one`: cross-holder `K` agreement, two independent parameter sets unwrapping one piece-group key via `sidecar/unwrap`, `∞`-hop `reissue` invariant preservation (`R09`), 0-byte `FO` and pairing malformed-capsule rejection, trivial-identity refusal, and `CD-08` scope/collaborator mismatch refused as `Incompatible` before construction.

**Deliverables.** `adapters/kem` (`c12_mp`, `bb1_depth_one`, admissions, `factory`); `crates/workflows` (`sidecar/{derivation_context,wrap,unwrap}`).

**Owner.** Cryptography implementer.

**Unblocks.** Delivery proof and on-chain verifier; Payload cipher and sidecar layer.

### Envelope

**Purpose.** Capability-only recipient key registration with proofs of possession, credential-envelope wrapping over canonical field sequences, and hedged `Q17g` pairwise key establishment.

**Scope.** Source units in `adapters/envelope` ([cryptographic-delivery-families.md](./dependency-map/cryptographic-delivery-families.md)), decoupled from `adapters/kem` (`Gate A`):
- `envelope/possession_statement`: canonical-field description of recipient PoP statements (`0x09` `T1` short-key PoP & Schnorr PoP); creates `adapters/envelope`.
- `envelope/mlwe_envelope`: primary PQ `Module-LWE` concrete (`EnvelopeCollaboratorSet::Lattice`) with `(seed_B, t_B)` public keys (`3.8–6.6 KiB`), mandatory `0x09` `T1` short-key PoP (`75–112 KiB` QROM), and 1-step deterministic `I_ν`-omitted stream mask (`52.5–94.1 KiB`) over canonical field sequences; authors capability-only `IKeyAgreementAdapter`, `EnvelopeCollaboratorSet` / `IEnvelopeCollaborators` (`None`, `Pairing`, `Lattice`), `envelope-algebra` identifier, declaration, and mock.
- `envelope/pairing_elgamal` (`EnvelopeCollaboratorSet::Pairing` for classical `Base` & `Alternative D`: dual source-group secrets, Schnorr PoP, identity-element rejection) and `envelope/ml_kem_pairwise` (`Q17g` `FIPS 203` `ML-KEM-1024` `0x0042` / `MLKEM1024-P384` `0x0051` floor over `ml-kem` + `p384`, §7.2 `ek` validation, hedged coin `m` `X33`, immediate `dk_pair` zeroization `IW-05`), followed by `lookup_envelope_declaration`, no-settings `admit_envelope_selection`, `admit_envelope_composition`, and `envelope/factory`.

**Entry.** Core cryptographic primitives, sponge commitments, and pairing collaborators (independent of `adapters/kem`).

**Exit.** `CR-04`, `LC-08` algebra checks, and `IW-05`/`X33` `Q17g` transport checks: exact canonical-field round trips, unproven/degenerate/`ek`-invalid keys rejected, hedged coin `m` enforced and `dk_pair` zeroized, and wrong collaborator sets refused as `Incompatible`.

**Deliverables.** `adapters/envelope` (`possession_statement`, `mlwe_envelope`, `pairing_elgamal`, `ml_kem_pairwise`, admissions, `factory`).

**Owner.** Cryptography implementer.

**Unblocks.** Delivery proof and on-chain verifier; Identity and custody.

### Delivery proof and on-chain verifier

**Purpose.** Capability-only Rust delivery proofs (`lnp22_ve` `E77`+`E84` 1-step QROM VE and `schnorr_fs`), two-stage `chain-forms` and `chain` client families, `apps/harness-crypto` generators/verifiers/runner, and foundational `contracts/evm` parity contracts.

**Scope.** Source units and `QRVM` harness clusters across [cryptographic-delivery-families.md](./dependency-map/cryptographic-delivery-families.md), [chain-client-family.md](./dependency-map/chain-client-family.md), [harness-generators-and-verifiers.md](./dependency-map/harness-generators-and-verifiers.md), [harness-config-and-runner.md](./dependency-map/harness-config-and-runner.md), and [contract-suites.md](./dependency-map/contract-suites.md):
- *Chain forms (`adapters/chain-forms`):* `chain-forms/evm` (`20 B` right-padded `bytes20` identity + EIP-712 signed intents on `Base`) and `chain-forms/pq` (`64 B` `bytes64` native identity + `ML-DSA-87` intents on `Chain_PQ`, both importing `signature`'s `scheme_id: uint16` with zero signature-concrete dependencies), `lookup_chain_forms_declaration`, no-settings `admit_chain_forms_selection`, `admit_chain_forms_composition`, and `chain-forms/factory`.
- *Delivery proof (`adapters/proof`):* capability-only `proof/{mint_statement,transfer_statement}` generic over `IChainForms` (`bytes64` asset/parameter-set digests, `uint16` purpose codes, zero `pairing` dependency); `proof/lnp22_ve` (`DeliveryProofCollaboratorSet::Lattice`: `E77` exact `c_bar = 1, α_slack = 1` + `E84` 512-bit round-chained QROM FS, 1-step unchained `E_n` across mint/sale/grant/replacement, `223–350 KiB` Regime B / `422–676 KiB` Regime A, zero outer `FS[Π^t]` `X31`); `proof/schnorr_fs/challenge` and `proof/schnorr_fs` (`DeliveryProofCollaboratorSet::Pairing`: `E_o`-chained dual-form `Base` prover/verifier); `lookup_proof_declaration`, no-settings `admit_proof_selection`, `admit_proof_composition`, and `proof/factory`.
- *Chain client (`adapters/chain`):* `domain/handshake_key_commitment` (`bytes64` + `uint16` `schemeId`); `chain/base/settings` and `chain/base` (`alloy` 2.5.0 public-plaintext `Base` client authoring `contracts/evm/abi/{Registry,IEntitlement}.json`, Day-1 `bytes64` `pq_key_commitment` + `ML-DSA-87` rotation check); `chain/pq/settings` and `chain/pq` (`theQRL/go-qrl` `QRVM` client authoring `contracts/pq/abi/{Registry,IEntitlement}.json`, ~2 s BFT tiers, zero `pairing` dependency); `lookup_chain_declaration`, `admit_chain_selection`, `admit_chain_composition`, and `chain/factory`.
- *Harness drivers, generators, & verifiers (`apps/harness-crypto`):* capability-only `delivery/{mint,transfer}` (`issuance secret`, 1-step `E_n` & `E_o`-chained); `generate/solidity/{render,constants,group_vectors,rejection_vectors,mapping_vectors,possession_vectors,challenge_vectors,proof_vectors,settings}`, `generate/solidity`, `generate/qrvm` (committed `contracts/pq/generated/` lattice/sponge/`0x08`–`0x0A` vectors), admissions, and `generate/factory`; `verifier/evm` (`contracts/evm/abi/IDeliveryVerifier.json`) and `verifier/qrvm` (`contracts/pq/abi/IDeliveryVerifier.json` over `0x09`/`0x0A`), admissions, `verifier/factory`, `measure`, and `report`.
- *Harness config & collaborator-routing runner (`apps/harness-crypto`):* `config/{layers,admit_selections,admit_statements,admit_generate,admit_output}`, `config` (`harness.toml`), `run/{admit_contexts,generate_consumer,verifier_consumer,delivery_proof_consumer,key_agreement_consumer,kem_consumer,chain_consumer,chain_forms_consumer,encoding_consumer,collaborator_consumer}` (routing collaborator bundles per cell strictly by `declaration.collaborators`), `run`, `output`, and `main`.
- *Foundational `Base` EVM contracts (`contracts/evm`):* `ParameterSets` (`foundry.toml` with `ffi = false`, `via_ir = true`, restricted `fs_permissions`, plus `.github/workflows/contracts.yml`), `PairingLib` (`BLS12-381` `EIP-2537` primary, `BN254` `EIP-196`/`197` retained), `DeliveryVerifier`, `IdentityAccount` (`ERC-1271` + explicit `IntentNonce` `X33`), `Binding` (`(schemeId: uint16, handshakeKeyCommitment: bytes64)` + Day-1 `bytes64` `pqKeyCommitment` with `ML-DSA-87` rotation calldata guard), `Registry` (`$0.00` public-plaintext `Base` guard `LC-03`, Option C1 `bytes64` roots, `evaluateAuthorization`), and `contracts/evm/deploy` (`base-sepolia.toml`).

**Entry.** Credential KEM; Envelope; Signature services (plus Post-quantum signature concretes for `uint16` `ML-DSA-87` scheme declarations).

**Exit.** `CR-09` and `CD-03` bit-for-bit acceptance and mutated-field/round-chain/replay rejection across `lnp22_ve` and `schnorr_fs`; `IC-05` refusal of mismatched `<Family>CollaboratorSet`, forms, encoding, or statement versions before file emission or RPC side effects; `run/collaborator_consumer` routing `pairing`/`hash-to-scalar` strictly to classical cells and sponge/KDF bundles to PQ cells; `LC-13` and `X33` intent/nonce checks, Day-1 `pqKeyCommitment` binding, and `evaluateAuthorization` batch parity passing in Foundry; committed `generated/` directories and `Base` Sepolia verifier deployment records emitted.

**Deliverables.** `adapters/{chain-forms,proof,chain}`, `domain/handshake_key_commitment`, complete `apps/harness-crypto`, foundational `contracts/evm/{ParameterSets,PairingLib,DeliveryVerifier,IdentityAccount,Binding,Registry,deploy}`, committed `generated/` vectors, and `base-sepolia.toml`.

**Owner.** Cryptography implementer with the contract implementer.

**Unblocks.** Harness measurement and report; Domain model; Registry and entitlement contracts; First-party `Chain_PQ` milestone; Chain and submission families.

### Harness measurement and report

**Purpose.** Record empirical classical and post-quantum sizes, timings, and verifier gas/CPU, confirm piece-group defaults, and calibrate engineering throughput.

**Scope.** Execution-only milestone running `harness-crypto/main --config` over live `Base` Sepolia (`Q08` remainder / `Q06` second pass) and local/devnet `Chain_PQ` `0x09`/`0x0A` endpoints (`E93`), outside `cargo test`, emitting typed JSON release-evidence reports (`harness-crypto/report`) and calibrating source-unit build velocity before refining downstream milestones.

**Entry.** Delivery proof and on-chain verifier (with `Chain_PQ` `0x09`/`0x0A` live fee figures recorded once the `Chain_PQ` devnet opens; `Q15` free-path dollar fee ceiling stays held until live `Chain_PQ` fee parameters exist).

**Exit.** `CD-07` and `AS-21`: capsule, envelope, PoP, and proof byte sizes, per-group decapsulation and proof timings, and verifier gas/CPU recorded across declared classical (`16 KiB` piece-group default) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve`, `4 MiB` piece-group default) suites, alongside source-unit velocity calibration.

**Stop criterion.** Calibrated throughput sets staffing and sequencing for the remaining protocol-core, 3-OS packaging, and `Chain_PQ` tracks; any unresolvable soundness discrepancy halts downstream work.

**Deliverables.** JSON release-evidence measurement report, confirmed piece-group defaults, and calibrated velocity baseline.

**Owner.** Cryptography implementer; project lead for default adjustments and staffing/scope decisions.

**Unblocks.** Downstream refinement of post-swarm milestones and external cryptographic review inputs.

## Protocol core and contract suites grouping

`Signature services`, `Post-quantum signature concretes`, and `Swarm transport and seed host` are mapped at source-unit resolution and run in parallel with the validation harness from `encoding/factory` and `hashing/factory` onward; all milestones beyond `Swarm transport and seed host` stay at milestone-level detail until refined in place after harness calibration.

### Signature services

**Purpose.** Deterministic classical per-layer signatures behind `ISignatureAdapter` and `SignatureCollaboratorSet`.

**Scope.** Classical source units in `adapters/signature` ([foundation-and-core-primitives.md](./dependency-map/foundation-and-core-primitives.md)):
- `signature/ed25519` (`ed25519-dalek` under `SignatureCollaboratorSet::None` for classical `Base` public-plaintext handshake/content layers) and `signature/secp256k1` (`alloy`/`k256` under `SignatureCollaboratorSet::None`, declaring recovery support for the classical `Base` chain layer alone with `0` `Chain_PQ` migration or `pq_key_commitment` rotation authority `X33`), behind `ISignatureAdapter`, `SignatureCollaboratorSet` / `ISignatureCollaborators`, `scheme_id: uint16` exported via `provides`, `lookup_signature_declaration`, no-settings `admit_signature_selection`, `admit_signature_composition` (`declaration.collaborators == B::SET`), and `signature/factory`.

**Entry.** Core cryptographic primitives, sponge commitments, and pairing collaborators (`encoding/factory` and `random/factory`).

**Exit.** `CR-03`: valid signatures verified; cross-domain, cross-layer, truncated-context, wrong-scheme, wrong-collaborator-set, and replay substitutions (`X33`) rejected.

**Deliverables.** `adapters/signature` deterministic concretes (`ed25519`, `secp256k1`), `uint16` `scheme_id`, admissions, and `signature/factory`.

**Owner.** Cryptography implementer.

**Unblocks.** Post-quantum signature concretes; Delivery proof and on-chain verifier; Identity and custody.

### Post-quantum signature concretes

**Purpose.** NIST Category 5 primary (`ML-DSA-87`), Category 3 floor (`ML-DSA-65`), and `P-384`-paired Category 5 hybrid floor (`RFC 10073`) signers across handshake, content, voucher, Day-1 `pq_key_commitment`, and `Chain_PQ` account layers.

**Scope.** Lattice and composite source units in `adapters/signature` ([foundation-and-core-primitives.md](./dependency-map/foundation-and-core-primitives.md)) under `SignatureCollaboratorSet::RandomSource`:
- `signature/ml_dsa_87` (Category 5 primary target, `2,592 B` pk / `4,627 B` sig over pure-Rust `fips204` 0.5.0, `ctx ≤ 255 B`), `signature/ml_dsa_65` (Category 3 floor over `fips204`), and `signature/composite_mldsa_p384` (`RFC 10073` `.49`/`.46` `P-384`-only Cat 5 hybrid floor over `fips204` + `p384` + `sha2`, zero component-key reuse `S40`), plus their branches in `lookup_signature_declaration`, `admit_signature_selection`, `admit_signature_composition`, and `signature/factory`.

**Entry.** Signature services. Independent of `Swarm transport and seed host`.

**Exit.** `CR-03` and `S40`/`S42` against NIST ACVP and Wycheproof vectors: hedged signing via `random/factory`, `ctx` domain separation (`ctx = ""` inside `RFC 9964` JOSE; `ctx = "chaintorrent.claim-voucher.v1"` for vouchers), component-key isolation, and `Incompatible` refusal when `SignatureCollaboratorSet::None` is supplied for a hedged member.

**Deliverables.** `signature/{ml_dsa_87,ml_dsa_65,composite_mldsa_p384}` and full `adapters/signature` admission/factory coverage.

**Owner.** Cryptography implementer.

**Unblocks.** Delivery proof and on-chain verifier (`domain/handshake_key_commitment` & `chain-forms/pq`); Identity and custody; Claim verifier and escrow claim; First-party `Chain_PQ` milestone.

### Swarm transport and seed host

**Purpose.** Transfer, discover, store, and streaming-Merkle-verify opaque ciphertext and sidecar objects across sessions with zero chain or KEM dependency.

**Scope.** Source units across `adapters/{transport,discovery,storage,seed-host}` ([swarm-and-storage-adapters.md](./dependency-map/swarm-and-storage-adapters.md)):
- *Transport (`adapters/transport`):* `transport/rqbit/settings`, `transport/rqbit` over the `librqbit` 9.0.1 soft-fork (`chaintorrent-overlay`: `bytes64` root-to-infohash translation, separate ciphertext/sidecar torrents, post-SHA-1 streaming Merkle piece verification under `CT-MERKLE-512-4K-V1` or declared `commitment_scheme_id` via `hashing/factory`, seeder-map peer injection, generic engine capability; `MerkleStreamNative` reserved for V2), `lookup_transport_declaration`, `admit_transport_selection`, and `transport/factory`.
- *Discovery (`adapters/discovery`):* `discovery/admit_peers`, `discovery/locator_of`, `discovery/{local,dht,pex,tracker}` (with each source's `settings` admission; `dht`/`pex`/`tracker` reaching `librqbit` strictly via `transport/factory`'s generic engine capability), `discovery/aggregate`, `lookup_discovery_declaration`, `admit_discovery_selection`, `admit_discovery_composition`, and `discovery/factory`.
- *Storage (`adapters/storage`):* `storage/redb` (`redb` 4.3.0 tables, transactions, checkpoints), `lookup_storage_declaration`, no-settings `admit_storage_selection`, and `storage/factory`.
- *Seed host (`adapters/seed-host`):* `seed-host/owned/settings`, `seed-host/owned` (`bytes64`-root-keyed ciphertext store, `obligated`/`voluntary` holdings, `3.125%` Merkle outboards, `storage`-backed index, archive view), `seed-host/rqbit/settings`, `seed-host/rqbit` (external `rqbit` HTTP API verified by random streaming Merkle challenges via `hashing/factory`), `lookup_seed_host_declaration`, `admit_seed_host_selection`, and `seed-host/factory`.

**Entry.** Core cryptographic primitives, sponge commitments, and pairing collaborators (`hashing/factory` and `encoding/factory`). Independent of contract milestones (`discovery/seeder_map` joins later in `Chain and submission families`).

**Exit.** `SW-01`–`SW-07` and `EC-02`: identical `bytes64` roots across owned and delegated clients; SHA-1-passing corrupt pieces rejected by `CT-MERKLE-512-4K-V1` / `commitment_scheme_id` Merkle verification before storage; deterministic safe discovery aggregation; reboot/restart seeding continuity; random Merkle challenges catching false delegated reports (`SW-04`); separate plaintext/ciphertext quotas; visible archive.

**Deliverables.** `adapters/{transport,discovery,storage,seed-host}`, the `librqbit` overlay branch, and upstream hook PRs.

**Owner.** Daemon implementer.

**Unblocks.** Durable jobs and configuration; Chain and submission families (`discovery/seeder_map`); First Finder engine; Resolution orchestrator; Project seed host and site.

### Domain model

**Purpose.** Establish the remaining pure-Rust protocol domain types (`suite/`, `hash_card/`, `attempt/`) and their canonical field descriptions at milestone level.

**Scope.** Remaining `crates/domain` modules (holding zero asset identity and zero adapter closed-set duplicates) and `encoding/<type>` descriptions: immutable deployment **compatibility statements** (`IC-05`, `IC-09` over composed family/value/collaborator identifiers), Option C1 hash-card descriptors (decoupling universal 64-byte `CT-MERKLE-512-4K-V1` `Public` `asset_root` from publisher-selectable `commitment_scheme_id`), manifest bounds, and entitlement/claim state rules.

**Entry.** Core cryptographic primitives; Credential KEM; Envelope; Delivery proof and on-chain verifier.

**Exit.** All domain types constructed exclusively via fallible invariant-enforcing constructors and round-tripped through `encoding/factory`.

**Deliverables.** Completed `crates/domain` modules and `encoding/<type>` canonical descriptions.

**Owner.** Owner of each domain type's first consuming milestone.

**Unblocks.** Payload cipher and sidecar layer; Registry and entitlement contracts; First-party `Chain_PQ` milestone; Durable jobs and configuration.

### Payload cipher and sidecar layer

**Purpose.** Complete `AES-256-CTR` payload encryption, multi-parameter-set sidecar construction, fail-closed hash-card/sidecar validation ordering, and the browser sample deployment.

**Scope.** Milestone-level span covering `adapters/cipher` (`cipher/aes_ctr` `AES-256-CTR` Category 5, `64`-bit IV ‖ `64`-bit block counter `(IV << 64) | block_index`, `2^68` `maxAddressableBytes`, admissions, `cipher/factory`), `workflows/sidecar/{build,validate}` (per-live-set capsules + Option H1 `KMAC256`-wrapped piece-group keys committed by `bytes64` Option C1 `sidecar.root`, compatibility-statement and manifest-bounds validation ahead of any credential exercise), and `sample_deployment` (`CT-MERKLE-512-4K-V1` + `16 KiB` classical / `4 MiB` PQ piece-group defaults for `apps/wasm-demo`).

**Entry.** Domain model; Core cryptographic primitives (`hashing/factory`); Credential KEM (`sidecar/{derivation_context,wrap,unwrap}`).

**Exit.** `CR-01` counter/extent vectors and overflow rejection; `CR-06` fuzzing with chain and custody spies proving compatibility-statement and bounds validation precede any credential use; multi-set sidecar decryption under both `c12_mp` and `bb1_depth_one`; deterministic `sample_deployment` bundle generated.

**Deliverables.** `adapters/cipher`, `workflows/sidecar/{build,validate}`, and `sample_deployment`.

**Owner.** Cryptography implementer.

**Unblocks.** First Finder engine; Credential delivery and per-attempt authorization; Project seed host, site, and WebAssembly demonstration.

### Registry and entitlement contracts

**Purpose.** Complete the public-plaintext `Base` EVM contract suite (`contracts/evm`) with Day-1 post-quantum migration anchors and explicit-nonce replay guards.

**Scope.** Milestone-level completion of `contracts/evm` beyond the harness-mapped contract units ([contract-suites.md](./dependency-map/contract-suites.md)):
- Universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` registry records (`bytes64`), Option C1 per-deployment `commitmentSchemeId`, `$0.00` public-plaintext-only enforcement on `Base` (`LC-03`, admitting only `$0.00` public packages plus the nominal public dogfood package), append-only `AliasRecord`, sidecar-per-live-set coverage and `addSidecar`, and `RIP-7212` `P-256` (`0x100`) attestation verification (`LC08`).
- `Erc721Entitlement` (disabled direct transfers/approvals `LC-11`, verifier-gated mint/grant/deliver, `bytes64` envelope digests), `EnvelopeKeys` (Schnorr PoP + identity-element rejection `LC-08`), `Locks` (`IPaymentAsset` routing), `Escrow` (zero maintainer commitment `PC-02`), `Claims` (dual-signed `CT-CLAIM-VOUCHER-V1` + explicit `VoucherNonce` `X33`, `PC-03`), `VerifierKeys` (`(verifierKeyId, schemeId: uint16, keyCommitment: bytes64, status, validityWindow)` `PC-07`), Day-1 `bytes64` `pqKeyCommitment` (`ML-DSA-87` rotation calldata signature guard), explicit `IntentNonce` (`X33`), and `Base` Sepolia deployment scripts.

**Entry.** Delivery proof and on-chain verifier; Domain model.

**Exit.** `LC-01`–`LC-03` and `LC-05`–`LC-13` proven in Foundry (`Slither`, fuzz, invariant, and negative `R-27` `X33` replay/rotation suites), including unbound `paymentAsset` rejection, disabled direct `ERC-721` transfers, unsigned `pqKeyCommitment` rotation refusal, and `AS-13` proof-set parity on `Base` Sepolia.

**Deliverables.** Complete `contracts/evm` suite deployed on `Base` Sepolia, deployment records, and Foundry/static-analysis CI coverage.

**Owner.** Contract implementer.

**Unblocks.** Adapter registry and factory, on chain; Chain and submission families; First Finder engine; Credential delivery; Claim verifier and escrow claim.

### Adapter registry and factory, on chain

**Purpose.** Isolate on-chain adapter bindings behind an immutable constructor-injecting `AdapterRegistry` so governance keys can rotate without touching entitlements (`R-14`).

**Scope.** Milestone-level `AdapterRegistry` and factory in `contracts/evm` immutably binding identity adapters, `uint16` signature verifiers, `IAttestationVerifier` per ingest source, `IEntitlement`, `IDeliveryVerifier` per statement version and verifier form, and `IPaymentAsset` per payment asset, plus `Anvil` and `Base` Sepolia deployment scripts.

**Entry.** Registry and entitlement contracts.

**Exit.** `LC-01` and `R-14`: rebinding refused once bound; governance key rotated under issuance-grade custody with zero entitlement state change; bound adapters exercised through `AdapterRegistry` in Foundry tests.

**Deliverables.** `AdapterRegistry` and factory deployed on `Base` Sepolia.

**Owner.** Contract implementer.

**Unblocks.** Acceptance and release; First-party `Chain_PQ` milestone (`B_freeze` parity).

### First-party Chain_PQ substrate, QRVM contract suite, and B_freeze snapshot importer

**Purpose.** Stand up first-party post-quantum **`Chain_PQ`** (`theQRL/go-qrl` `QRVM`) and `contracts/pq` to import frozen `Base` state non-deniably and unlock confidential paid catalogs under `C12-MP` + `E77`/`E84` (`S43`, `LC01`–`LC09`).

**Scope.** Milestone-level post-quantum chain and contract span ([contract-suites.md](./dependency-map/contract-suites.md)):
- Extending open-source `theQRL/go-qrl` `QRVM` (`64 B` native account addresses `LC04`, `512`-bit words, genesis `0x03` `ML-DSA-87`-only tx/precompile verification at `125k` gas `LC01`) with a 64-byte `CSHAKE256_512` opcode, `0x08` `KMAC256`, `0x09` `ctMlwePopVerify`, `0x0A` `ctMlweDeliverVerify`, `0x0B` `p256`/`p384` attestations (`LC08`), `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT finality (`LC05`), and native transaction sponsorship (`LC07`), verified against `contracts/pq/generated/` vectors.
- Authoring `contracts/pq` (`QRVM`/Hyperion `64 B` `0x03` `ML-DSA-87` `IdentityAccount`, Option C1 `Registry`, `0x09` `EnvelopeKeys`, 1-step unchained `0x0A` delivery-gated `Entitlement`, `Locks` admitting confidential paid catalogs, `Escrow`, `CT-CLAIM-VOUCHER-V1` `Claims` + `VoucherNonce` `X33`, `AdapterRegistry`), `importFrozenSnapshot` importing `HARD`-finalized `R_Base(B_freeze)` records (`0` `secp256k1` migration authority `X33`, offline holders preserved), and `contracts/pq/deploy` (`chain-pq-devnet.toml`).

**Entry.** Delivery proof and on-chain verifier (`chain/pq`, `generate/qrvm`, `verifier/qrvm`); Post-quantum signature concretes; Domain model; Adapter registry and factory, on chain.

**Exit.** `LC01`–`LC09`, `LC-01`–`LC-13`, `CD-03`, and `S43`/`X33`: bit-for-bit differential parity between Rust and `Chain_PQ` `0x08`–`0x0B` precompiles, 1-step unchained `lnp22_ve` (`E_n` + `π`) settlement inside `1.5 MiB` `txMaxSize` (~2 s BFT), native `LC07` sponsorship, and lossless `R_Base(B_freeze)` import with unsigned/`secp256k1` hijack attempts rejected.

**Deliverables.** `Chain_PQ` `go-qrl` `QRVM` node/VM extensions, `contracts/pq` suite and `importFrozenSnapshot`, differential CI workflow, and `chain-pq-devnet.toml`.

**Owner.** Chain and contract implementers.

**Unblocks.** Chain and submission families (`Chain_PQ` parity); Relayer or paymaster; `Chain_PQ B_freeze migration rehearsal`.

### Chain and submission families

**Purpose.** Complete 2-of-3 quorum consensus state reads (`XA-06`), self-funded signed-intent submission, and on-chain seeder-map discovery across `Base` and `Chain_PQ`.

**Scope.** Milestone-level increments completing `chain/quorum_view` (2-of-3 RPC agreement within `τ_soft` over `XA-11` TLS 1.3 endpoints across `chain/base` and `chain/pq`), initial `adapters/submission` (`submission/self_funded` + family admissions over explicit `IntentNonce` signed intents `LC-13`, `X33`), and `discovery/seeder_map` beneath `discovery/factory`.

**Entry.** Delivery proof and on-chain verifier (`chain/factory`); Registry and entitlement contracts; Signature services; Swarm transport and seed host (`discovery/factory`).

**Exit.** `LC-01`, `LC-04`, `LC-06` batch parity, `XA-06` quorum decision table (stale/offline tolerance, divergence and `> τ_soft` fail-closed), `CD-04` archive calldata envelope recovery, and `SW-02` seeder-map aggregation.

**Deliverables.** `chain/quorum_view`, `adapters/submission` (`self_funded` + admissions), and `discovery/seeder_map`.

**Owner.** Chain adapter implementer.

**Unblocks.** Relayer or paymaster; Identity and custody; Credential delivery and per-attempt authorization.

## Local daemon and package serving grouping

Maintained at milestone-level detail here and refined into source-unit rows in [dependency-map.md](dependency-map.md) once the protocol-core span closes. `Identity and custody` runs early so `Installation coordinator and platform adapters` consumes it, and `Daemon composition` closes the grouping once every composed family and workflow exists.

### Durable jobs and configuration

**Purpose.** Provide the durable substrate every daemon workflow runs on: secret-free telemetry, checkpointed jobs, versioned configuration, platform paths, `XA-02` authenticated IPC, and the single-instance lock.

**Scope.** Milestone-level span covering `adapters/telemetry` (`local_metrics`, `tracing`, `opentelemetry` over `XA-11` TLS 1.3), `workflows/jobs` and `workflows/config` over `storage/factory` and `encoding/factory`, `adapters/platform-paths` (`linux`, `macos`, `windows`), `adapters/ipc` (`unix_socket`, `named_pipe`, `ipc/server` enforcing control-principal rules, `XA-09` supply-chain controls, and interactive `XA-02` daemon-owned local-presence nonce confirmation), and `lifecycle/lock`.

**Entry.** Workspace and discipline bootstrap; Domain model; Swarm transport and seed host (`storage/factory`). Independent of contract milestones.

**Exit.** `XA-03` crash-consistent job recovery; `IC-04` secret-free versioned configuration; `XA-02` and `XA-09` unprivileged package-caller isolation and interactive local-presence confirmation; `XA-10` bounded backoff; `RO-04` request correlation.

**Deliverables.** `adapters/{telemetry,platform-paths,ipc}`, `lifecycle/lock`, `workflows/{jobs,config}`.

**Owner.** Daemon implementer.

**Unblocks.** Every daemon workflow; Installation coordinator and platform adapters.

### Identity and custody

**Purpose.** Manage the account-based identity, `root`-confined `holder_seed`, Day-1 post-quantum anchors, `W3C CID`/`AKP` DID bindings, and hedged `Q17g` reader pairing.

**Scope.** Milestone-level span covering `adapters/custody` (`root`-only Option H1 `KMAC256` `holder_seed` branches, `ML-DSA-87` device keys, `local_keystore` over `keyring` 4.2.0 holding `issuance secrets` with `R_Z` erased and persistent envelopes — never decrypted credentials, `Q17g` commit-then-reveal `ML-KEM-1024` `0x0042`/`0x0051` + `aes-gcm` `envelope_secrets` wrap with hedged coin `m` `X33` and immediate `dk_pair` erasure, and checkpointed `upgrade`), `adapters/wallet` (`eip1193`, `walletconnect` signing intents only), `adapters/identity` (`publisher_authority`, `escrow`, `W3C CID v1.0` `RFC 9964` `AKP` `SHA-512` thumbprint + `ChainTorrentModuleLweEnvelopeKey2026` JCS `bytes64` DID anchor `S42`), and `workflows/identity` (`(scheme_id: uint16, key_commitment: bytes64)` binding, Day-1 `bytes64` `pq_key_commitment` + `ML-DSA-87` rotation, `0x09`/Schnorr PoP key registration, device admission/revocation, and custody recovery UX).

**Entry.** Durable jobs and configuration; Signature services and Post-quantum signature concretes; Envelope (`ml_kem_pairwise`); Chain and submission families; Relayer or paymaster (`submission/factory`).

**Exit.** `IW-01`–`IW-07`, `S42`, and `X33`: one stable identity, `(scheme_id, key_commitment: bytes64)`, Day-1 `pq_key_commitment`, valid `RFC 9964` `AKP` JCS DID anchor, and one PoP envelope-key registration across restart/reinstall; `Q17g` reader pairing (`ek` check, hedged coin `m`, `dk_pair` erased, `holder_seed` never leaving `root`); revoked-device denial and local purge (`EC-04`); checkpointed custody upgrade; signing-only external wallets.

**Deliverables.** `adapters/{custody,wallet,identity}` and `workflows/identity`.

**Owner.** Daemon implementer with the cryptography implementer.

**Unblocks.** Credential delivery and per-attempt authorization; Installation coordinator; Explicit publisher path.

### Plaintext CAS and package host

**Purpose.** Serve verified tarballs and ledger-assembled packuments locally over npm's registry protocol with universal 64-byte `CT-MERKLE-512-4K-V1` content addressing.

**Scope.** Milestone-level span covering `adapters/cas` (`cas/filesystem` keyed universally by 64-byte `CT-MERKLE-512-4K-V1` `asset_root` under Option C1, atomic temp-then-rename commit, quota/pinning/eviction, `storage`-backed index), `adapters/package-host` (`package-host/npm` loopback server with portable canonical tarball URLs, evidence-checked `name@version` alias lookup, and packument assembly from ledger aliases + decrypted `package.json` with zero metadata store), and `ST-02` store-root migration jobs.

**Entry.** Durable jobs and configuration; Core cryptographic primitives (`hashing/factory` and `encoding/factory`).

**Exit.** `PR-02` evidence-checked alias selection failing closed without evidence; `PR-04` atomic CAS commit under interruption/corruption; `PR-05` separate CAS/ciphertext lifecycles; `PR-09` outage range resolution and portable lockfiles; `ST-02` checkpointed root migration.

**Deliverables.** `adapters/{cas,package-host}` and store-migration jobs.

**Owner.** Daemon implementer.

**Unblocks.** First Finder engine; Resolution orchestrator.

### First Finder engine

**Purpose.** Bootstrap unlisted public `$0.00` npm packages into the encrypted swarm asynchronously without delaying foreground installs.

**Scope.** Milestone-level span covering `adapters/ingest` (`ingest/npm` as-is tarball fetch with `ECDSA P-256` release attestation validation `LC08` or recorded absence) and `workflows/first_finder`: immediate foreground CAS commit and serve (`FF-02`), durable background KEM setup, random **`issuance secret`** (`[MP12]` `T_0` with `R_Z` erased, or `α`), per-group `AES-256-CTR` encryption, Option C1 universal `CT-MERKLE-512-4K-V1` `asset_root` + `commitment_scheme_id` roots, state-locked registration race (loser destroys all secret/ciphertext state), escrow custody of the **`issuance secret`**, persistent seeding, and self-grant of the first entitlement.

**Entry.** Plaintext CAS and package host; Swarm transport and seed host; Registry and entitlement contracts; Chain and submission families; Relayer or paymaster; Identity and custody; Payload cipher and sidecar layer; Credential KEM, Envelope, and Delivery proof.

**Exit.** `FF-01`–`FF-07` and `AS-09`, `AS-10`, `AS-12`: non-blocking foreground serve while background dependencies stall; forged attestations refused and absent ones recorded; checkpointed restart completion; race winner/loser cleanup; **`issuance secret`** retained under `custody`; single self-grant recorded.

**Deliverables.** `adapters/ingest` and `workflows/first_finder`.

**Owner.** Daemon implementer.

**Unblocks.** Credential delivery and per-attempt authorization; Resolution orchestrator; Explicit publisher path.

### Credential delivery and per-attempt authorization

**Purpose.** Close the zero-service read path with verified settlement delivery, 2-of-3 quorum per-attempt authorization, and `HARD`-gated memory zeroization.

**Scope.** Milestone-level span covering `adapters/payment` (`payment/native` + admissions and `payment/factory`), `workflows/gate` (`IC-05`/`IC-09` compatibility-statement & bounds check), `workflows/request` (batched sponsored grant requests + archive pickup), `workflows/prefetch`, `workflows/acquire` (1-step unchained `lnp22_ve` `E_n` on `Chain_PQ`; `E_o`-chained `schnorr_fs` on `Base`), `workflows/grant` (`CD-08` asset-scope `c12_mp`/escrow holder-assisted grants vs. entitlement-scope `C11a`/`Alternative D` refusal), credential engine, `workflows/attempt` (2-of-3 `quorum_view` within `τ_soft`, admitted device assertion within `τ_wallet`, revoked-device purge), `workflows/decrypt` (`checkCapsule`, Option H1 `KMAC256` unwrap, `AES-256-CTR`, 64-byte `CT-MERKLE-512-4K-V1` `asset_root` check), and `workflows/interval_end` (`HARD` memory-secret zeroization).

**Entry.** Identity and custody; Chain and submission families; Credential KEM, Envelope, and Delivery proof; Payload cipher and sidecar layer; Registry contracts; First Finder engine; Relayer or paymaster.

**Exit.** `EC-01`–`EC-08`, `CD-01`, `CD-02`, `CD-04`, `CD-05`, `CD-08`, `PR-10`, `PR-11`, and `AS-07`, `AS-08`, `AS-13`, `AS-14`, `AS-19`, `AS-26`, `AS-29`: multi-hop resales (`R09`), offline-requester grant pickup, asset-scope vs. entitlement-scope enforcement (`CD-08`), zero persisted decrypt-capable secrets, `HARD` destruction, and revoked-device purge.

**Deliverables.** `adapters/payment` and `workflows/{gate,request,prefetch,acquire,grant,attempt,decrypt,interval_end}`.

**Owner.** Daemon implementer with the cryptography implementer.

**Unblocks.** Resolution orchestrator; Claim verifier and escrow claim; Transaction flow proof.

### Resolution orchestrator

**Purpose.** Serve every package request within the source deadline — never slower than upstream by more than the hedge delay — across default and `SI-20` cache-only modes.

**Scope.** Milestone-level span covering `workflows/resolve` (`SI-20` zero-chain-footprint cache-only mode, or hedged 64-byte `CT-MERKLE-512-4K-V1` CAS → held-credential ciphertext → seed-host/swarm → upstream ingest → bounded grant wait, `DEPLOYMENT_DEAD` root-mismatch handling) and `workflows/health` (active probes `SI-13` and per-asset/per-project independence status).

**Entry.** Plaintext CAS and package host; Swarm transport and seed host; First Finder engine; Credential delivery and per-attempt authorization.

**Exit.** `PR-01`, `PR-03`, `PR-06` (`AS-06`), `PR-08`, `PR-09`, `PR-12`, `SI-13`, and `SI-20` (`AS-30` cache-only reuse with zero chain, swarm, or relayer traffic).

**Deliverables.** `workflows/{resolve,health}`.

**Owner.** Daemon implementer.

**Unblocks.** Daemon composition.

### Daemon composition

**Purpose.** Wire the fail-closed daemon and installer composition roots, unified settings catalogue, and per-platform binary packages once every composed family exists.

**Scope.** Milestone-level span covering `workflows/compose` (completing selection, `<Family>CollaboratorSet`, and compatibility-statement admission `IC-05`/`IC-09` before any side effect), `workflows/settings` (`ST-01`–`ST-08` catalogue across `Base` and `Chain_PQ` profiles, `SI-20` cache-only mode, `XA-02` presence-required marks, and `ST-08`/`X33`/`XA-11` forbidden settings), `apps/daemon`, `apps/installer`, and `cargo-dist` 0.32.0 platform packages.

**Entry.** Resolution orchestrator; Identity and custody; Installation coordinator and platform adapters; Explicit publisher path; Claim verifier and escrow claim.

**Exit.** `IC-05`, `IC-09`, `SI-10`, `ST-01`–`ST-04`, `ST-08`, `RO-04`, `RO-07`, `RO-08`, and `AS-03`–`AS-05`, `AS-18`, `AS-30` across Windows, macOS, and Linux.

**Deliverables.** `workflows/{compose,settings}`, `apps/{daemon,installer}`, and signed `cargo-dist` packages.

**Owner.** Daemon implementer with the platform implementer.

**Unblocks.** Demonstrable dogfood milestone; CLI and desktop application; Observability reconciliation; Demonstration harness; Transaction flow proof.

### Demonstrable milestone: an install resolves against the swarm

**Purpose.** Observe the north star (`CT-MERKLE-512-4K-V1` CAS reuse), first-run independence, and install wall-clock on a real dogfood closure with upstream offline.

**Scope.** Execution-only milestone: a second clean identity on a second machine profile installs a First-Finder-ingested closure at registry speed (registering batched requests and prefetching ciphertext), goes offline while the first identity fulfils the grant, and then installs offline over the swarm with the registry unreachable (`AS-29`).

**Entry.** Daemon composition; Swarm transport and seed host.

**Exit.** `FF-08` and `AS-11`, `AS-24`, `AS-29`: north-star reuse, closure independence fraction, whole-command wall-clock, and authorization fraction recorded against baseline (`RO-06`).

**Deliverables.** Dogfood swarm-independence measurement record.

**Owner.** Project lead.

**Unblocks.** Empirical parameter tuning ahead of acceptance.

## Onboarding shells and services grouping

Maintained at milestone-level detail here ahead of post-harness source-unit refinement. `Relayer or paymaster` precedes `Identity and custody`, `First Finder engine`, and `Credential delivery`; `Installation coordinator`, `Explicit publisher path`, and `Claim verifier` precede `Daemon composition`; and `CLI and desktop`, `Visual Studio Code extension and npm bootstrap`, `Project seed host and site`, `Observability reconciliation`, and `Demonstration harness` follow.

### Installation coordinator and platform adapters

**Purpose.** Produce an identical, reboot-persistent working environment on clean Windows, macOS, and Linux machines from either onboarding entry point after only permitted consent.

**Scope.** Milestone-level span covering `workflows/install`, `adapters/lifecycle` (`systemd`, `launchd`, `windows_service`, `scheduled_task`), `adapters/artifact-verifier` (`sigstore`, `authenticode`, `apple_notarization` under `XA-08` key custody, `S30`), and `adapters/redirect` (`redirect/npm` across `user`, `project`, `workspace`, `proxy`, and `custom-registry` scopes), including `SI-20` cache-only mode, first-run public-ledger and disk/bandwidth disclosures, backup/rollback, idempotent reinstall, repair, signed reversible update, state-preserving uninstall, and the inactive reserved account-link step.

**Entry.** Durable jobs and configuration; Identity and custody; code-signing identities enrolled at bootstrap.

**Exit.** `SI-03`–`SI-20`, `IC-01`–`IC-03`, `IC-06`, `IC-07`, `ST-07`, and `XA-08` across Windows, macOS, and Linux, with pre-effect family admission and clean `SI-19` consent traces.

**Deliverables.** `workflows/install` and `adapters/{lifecycle,artifact-verifier,redirect}`.

**Owner.** Platform implementer.

**Unblocks.** Daemon composition; Visual Studio Code extension and npm bootstrap package.

### Relayer or paymaster

**Purpose.** Sponsor `$0.00` free-path onboarding, bindings, batched grant requests, and fulfilling grants under bounded budgets over `XA-11` post-quantum TLS 1.3 without touching paid paths.

**Scope.** Milestone-level span completing `adapters/submission` (`paymaster`, `relayer` over `XA-11` `rustls` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned pure `ML-DSA-87`, admissions, `submission/factory` depending on zero `apps/relayer` modules) and `apps/relayer` (`relayer/bundler` family on `Base` ERC-4337 plus native `Chain_PQ` `LC07` sponsorship), enforcing `LC-10` global per-window expenditure budgets and maximum sponsored liability ahead of per-identity closure limits, refusing nonzero purchases (`RO-02`), and holding `Chain_PQ` free-path dollar fee ceilings on live `Chain_PQ` fee parameters (`Q15`).

**Entry.** Chain and submission families; Registry and entitlement contracts (plus First-party `Chain_PQ` milestone for `LC07` sponsorship).

**Exit.** `LC-10`, `LC-13`, `RO-01`, `RO-02`, `XA-11`, and `AS-27`: sponsored binding + Day-1 `pq_key_commitment`, device ops, batched requests, and free mints; flood spending capped at configured global budget with truthful exhaustion queueing; paid locks refused; classical-only ECDHE/`KyberDraft` rejected.

**Deliverables.** Completed `adapters/submission`, `apps/relayer` + `relayer/bundler`, and relayer runbook.

**Owner.** Relayer operator.

**Unblocks.** Identity and custody; First Finder engine; Credential delivery and per-attempt authorization; Transaction flow proof.

### CLI and desktop application

**Purpose.** Deliver the project-owned CLI and `Tauri 2` desktop control surfaces over authenticated `XA-02` IPC.

**Scope.** Milestone-level span covering `apps/cli` (`clap`) and `apps/desktop` (`Tauri 2` + plain TypeScript webview) exposing consent, `ST-01`–`ST-08` settings, `Q17g` pairing, device admission/revocation, custody upgrade/recovery, jobs, visible seeding archive, diagnostics, repair, and uninstall, meeting `IC-10` platform accessibility baselines.

**Entry.** Installation coordinator and platform adapters; Daemon composition (`workflows/settings`).

**Exit.** `IC-08`, `IC-10`, `RO-05`, `PR-12`, `ST-05`, `SW-07`, and `SI-16` parity across surfaces and operating systems.

**Deliverables.** `apps/cli` and `apps/desktop` packages.

**Owner.** Platform implementer.

**Unblocks.** Clean-machine acceptance scenarios.

### Visual Studio Code extension and npm bootstrap package

**Purpose.** Ship the two primary developer onboarding entry points as thin host shells with zero protocol logic.

**Scope.** Milestone-level span covering `shells/vscode-extension` (TypeScript over `XA-02` IPC, meeting `IC-10` accessibility baselines) and `shells/npm-bootstrap` (`postinstall`-free `npx chaintorrent` invoking the signed Rust installer).

**Entry.** Installation coordinator and platform adapters.

**Exit.** `SI-01` (`AS-01`), `SI-02` (`AS-02`), `IC-01`, and `IC-10`: both entry points converging on identical post-installation state.

**Deliverables.** Published VS Code extension and npm bootstrap package on test channels.

**Owner.** Platform implementer.

**Unblocks.** Acceptance run.

### Explicit publisher path and issuance policy

**Purpose.** Enable rights-holder-authenticated swarm-native publication and automated issuance policy, enforcing `$0.00` public-plaintext-only rules on `Base` prior to `Chain_PQ`.

**Scope.** Milestone-level span covering `adapters/publisher-proof` (`provenance` Sigstore + GitHub OAuth, `maintainer_oauth`, admissions, `publisher-proof/factory`) and `workflows/publish`: Option H1 `KMAC256` publisher secret hierarchy under `custody`, Day-1 `bytes64` `pq_key_commitment` registration and `$0.00` public-plaintext-only enforcement on `Base` (`LC-03`, admitting only `$0.00` public packages plus the nominal public dogfood package while holding confidential paid catalogs for `Chain_PQ`), dependency-closure ingestion (`FF-09`), and automated issuance policy.

**Entry.** First Finder engine; Identity and custody; Registry and entitlement contracts.

**Exit.** `PC-01`–`PC-03`, `LC-03`, `FF-09`, and `AS-22`, `AS-23`: ChainTorrent's public package and dependency closure published swarm-natively, confidential paid registration refused on `Base`, and automated issuance policy serving mints unattended.

**Deliverables.** `adapters/publisher-proof`, `workflows/publish`, and dogfood package publication.

**Owner.** Daemon implementer.

**Unblocks.** Daemon composition; Transaction flow proof; Project seed host and site; Claim verifier and escrow claim.

### Claim verifier and escrow claim

**Purpose.** Transfer full protocol authority over escrowed assets to verified maintainers via `CT-CLAIM-VOUCHER-V1` without the First Finder and without on-chain maintainer commitments.

**Scope.** Milestone-level span covering `apps/claim-verifier` (`XA-11` `rustls` TLS 1.3 `0x11ED`/`0x11EC`, `fips204` `ML-DSA-87` `ctx = "chaintorrent.claim-voucher.v1"`, explicit `voucher_nonce` `X33`, dual-signed classical + `ML-DSA-87` with `claimant_pq_commitment` on `Base`), `adapters/claim-verifier` (`claim-verifier/attestor` + admissions and `factory`), and `workflows/claim` (First-Finder-absent claim-set verification against `(verifier_key_id, scheme_id, key_commitment: bytes64, status, validity_window)`, claimant parameter set, sidecar addition, optional encrypted **`issuance secret`** handover, and voluntary migration).

**Entry.** Explicit publisher path; Post-quantum signature concretes; Registry and entitlement contracts; Credential delivery and per-attempt authorization.

**Exit.** `PC-03`–`PC-07`, `CD-06`, `XA-11`, `X33`, `AS-16`, and `AS-27`: First-Finder-absent multi-version claim, sidecar addition, successor deployment under both live sets, revoked-key and signature-malleated replay rejection (`X33`), and archived `ML-DSA-87` voucher + `claimant_pq_commitment` on `Base`.

**Deliverables.** `apps/claim-verifier`, `adapters/claim-verifier`, and `workflows/claim`.

**Owner.** Claim verifier operator with the contract implementer.

**Unblocks.** Daemon composition; Acceptance run.

### Project seed host, site, and WebAssembly demonstration

**Purpose.** Provide day-one persistent seeding and credential-holding grants (`SW-08`) for the core closure plus a zero-account browser read-path demonstration.

**Scope.** Milestone-level span configuring the packaged daemon (`XA-11` TLS 1.3) as a persistent `SW-08` seed host holding an entitlement and credential for every seeded core-closure asset, deploying the static education `site`, and building `apps/wasm-demo` (`wasm-bindgen` over shared `domain`, `hashing` `ct_merkle_512_4k` + `blake3_bao`, `kem` `c12_mp` + `bb1_depth_one`, and `cipher` `aes_ctr` crates against `sample_deployment`, with zero `pairing` crate dependency at the app boundary).

**Entry.** Explicit publisher path; Swarm transport and seed host; Payload cipher and sidecar layer (`sample_deployment`).

**Exit.** `FF-09`, `SW-08`, and `XA-11`: new identity obtaining core-closure grants from the seed host with all other holders offline; resolution succeeding with the seed host unreachable; `apps/wasm-demo` executing real resolution order, `CT-MERKLE-512-4K-V1` verification, and sample `c12_mp`/`bb1_depth_one` decapsulation offline in the browser.

**Deliverables.** Project seed-host deployment, static `site`, and `apps/wasm-demo` bundle.

**Owner.** Project lead with the daemon implementer.

**Unblocks.** Acceptance run and adopting-developer education.

### Observability reconciliation

**Purpose.** Reconcile secret-free `RO-03`–`RO-08` metrics, request-correlated traces, footprint/cold-start measurements, and automated secret scanning across every subsystem.

**Scope.** Milestone-level completion of `RO-03`–`RO-08` across all services and workflows, `RO-04` concurrent-install correlation, `RO-06` injected-delay attempt and wall-clock verification, `RO-07`/`RO-08` idle footprint and reboot cold-start capture, `XA-04` secret-free failure messages, and automated telemetry secret scanning (`AS-20`).

**Entry.** Daemon composition and all service milestones.

**Exit.** `RO-03`–`RO-08`, `XA-04`, and `AS-20` passing with zero secret hits in logs, traces, metrics, or crash artifacts.

**Deliverables.** Reconciled metrics pipeline and automated secret-scanner gate.

**Owner.** Observability implementer.

**Unblocks.** Acceptance run.

### Demonstration harness

**Purpose.** Provide the reproducible multi-participant, multi-chain, fault-injecting environment required by the Completion Boundary (`XA-07`).

**Scope.** Milestone-level `apps/harness-demo` spawning packaged daemons and services across `Anvil` / `Base` Sepolia and `Chain_PQ` devnet, driving process/network/disk/reorg faults, deliberate `<Family>CollaboratorSet` and compatibility-statement `Incompatible` fixtures (`IC-05`, `IC-09`, `AS-17`), and negative `R-27` (`X31`/`X33`) replay/rotation attempts on clean CI runners.

**Entry.** Daemon composition; Registry and `Chain_PQ` contract milestones.

**Exit.** `XA-07` and `XA-03`: every requirement proof class mapped to an automated facility and scenarios `AS-01`–`AS-30` runnable unattended on clean runners.

**Deliverables.** `apps/harness-demo` and CI scenario definitions.

**Owner.** Test infrastructure implementer.

**Unblocks.** Acceptance run.

## Acceptance and release grouping

### External review and legal prerequisites closed

**Purpose.** Close the independent cryptographic, licensing, regulatory, and export-compliance prerequisites started alongside the validation harness.

**Scope.** External cryptographic audit findings across classical (`Base`) and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84`) suites tracked to typed dispositions; conformance license text adopted and content-terms populated (`LI-01`); legal review of transferable entitlements and sponsorship plus `AES-256`/lattice/pairing export-compliance confirmation across Windows, macOS, and Linux (`LI-02`); Apple, Authenticode, and Sigstore signing keys active under `XA-08` custody.

**Entry.** Harness measurement and report (for benchmark and verifier inputs).

**Exit.** `LI-01`, `LI-02`, and `XA-08` recorded with all external audit findings dispositioned in release evidence.

**Deliverables.** Signed release-evidence disposition records.

**Owner.** Project lead.

**Unblocks.** Transaction flow proof; `Chain_PQ B_freeze migration rehearsal`; Dogfood baseline and release.

### Transaction flow proof on the Base mainnet pilot

**Purpose.** Prove nonzero primary issuance and secondary resale settlement strictly over the already-public open-source project dogfood package (`LC-03`, `S23`) without exposing confidential content on classical pairings.

**Scope.** `contracts/evm` deployed to `Base` mainnet; ChainTorrent's already-public open-source package published with Day-1 `bytes64` `pqKeyCommitment` and priced trivially above gas under automated issuance policy (`LC-03`); a buyer funded in `Base`'s native payment asset acquires and resells (`RO-02`), asserting buyer decryption at the declared tier and seller `HARD` memory zeroization (`AS-15`), while confidential third-party paid catalogs remain strictly gated on `Chain_PQ`.

**Entry.** Explicit publisher path; Credential delivery; Relayer or paymaster; Daemon composition; Registry and `AdapterRegistry` contracts; External review and legal prerequisites closed.

**Exit.** `LC-03` First Finder pricing and confidential `Base` pricing refused; `LC-05`, `CD-02`, `RO-02`, and `AS-15` verified end to end on `Base` mainnet.

**Stop criterion.** No priced deployment proceeds before external cryptographic review and `LI-01`/`LI-02` legal/export closure.

**Deliverables.** `Base` mainnet deployment and settlement evidence records.

**Owner.** Project lead with the contract implementer and relayer operator.

**Unblocks.** Acceptance run.

### Chain_PQ B_freeze migration rehearsal

**Purpose.** Prove lossless, non-deniable `HARD` `R_Base(B_freeze)` snapshot migration onto first-party `Chain_PQ` (`theQRL/go-qrl` `QRVM`) and readiness for confidential paid catalogs (`S43`, `LC09`).

**Scope.** End-to-end rehearsal freezing a populated `Base` state at `HARD` `B_freeze`, running `importFrozenSnapshot` at `Chain_PQ` genesis, proving offline holders retain entitlements with zero pre-freeze action and activate exclusively via `ML-DSA-87` preimages (`0` `secp256k1` authority `X33`), executing 1-step `0x0A` `lnp22_ve` (`E_n` + `π`) transfers and `C12-MP` swarm decryption without re-encrypting `C12-MP` objects, and verifying the `Q17a`/`R-25` emergency cutover runbook.

**Entry.** First-party `Chain_PQ` milestone; Daemon composition; External review and legal prerequisites closed.

**Exit.** `LC09`, `S43`, and `X33`: imported assets, escrow records, entitlements, and `pqKeyCommitment` owners verified bit-for-bit on `Chain_PQ`; unsigned/`secp256k1` migration attempts rejected; confidential paid-catalog path verified on `Chain_PQ`.

**Deliverables.** `B_freeze` migration rehearsal evidence and emergency cutover runbook.

**Owner.** Project lead with the chain and contract implementers.

**Unblocks.** Acceptance run; `Chain_PQ` mainnet activation for confidential catalogs.

### Acceptance run

**Purpose.** Prove the full Completion Boundary on clean Windows, macOS, and Linux machines with zero test-only bypasses.

**Scope.** Execution of all thirty acceptance scenarios (`AS-01`–`AS-30`, including `SI-20` cache-only `AS-30` and `XA-11` `0x11ED`/`0x11EC` TLS + pinned `ML-DSA-87` probes) through packaged applications on clean ephemeral Windows, macOS, and Linux machines (`XA-05`), driven by `apps/harness-demo`, with `RO-03`–`RO-08` metrics reconciled and telemetry scanned for secrets (`AS-20`).

**Entry.** Every milestone above.

**Exit.** All `AS-01`–`AS-30` scenarios pass, every guardrail holds, and full requirement-to-proof reconciliation (`SI`, `IC`, `ST`, `PR`, `EC`, `FF`, `SW`, `LC`, `IW`, `CR`, `CD`, `PC`, `LI`, `RO`, `XA`) is complete.

**Stop criterion.** Any guardrail breach blocks release and cannot be waived by adjusting a target.

**Deliverables.** Clean-machine acceptance and requirement-to-proof reconciliation record.

**Owner.** Project lead.

**Unblocks.** Dogfood baseline and release.

### Dogfood baseline and release

**Purpose.** Publish signed cross-platform artifacts, record the production dogfood baseline, and open the adopting-developer release.

**Scope.** Recording the production dogfood baseline (north-star `CT-MERKLE-512-4K-V1` CAS reuse, install wall-clock, authorization fraction, state-read latency, `16 KiB` classical and `4 MiB` PQ piece-group defaults, `IC-09` compatibility statement, and `XA-09` threat-model statement; `Q15` `Chain_PQ` free-path dollar fee ceiling evaluated against live `Chain_PQ` fee parameters), publishing signed binaries, VS Code extension, `npx chaintorrent` package, and `site` + `apps/wasm-demo`.

**Entry.** Acceptance run; External review and legal prerequisites closed; Transaction flow proof; `Chain_PQ B_freeze migration rehearsal`.

**Exit.** Complete release evidence meeting [MVP Application Requirements](../research/MVP%20Application%20Requirements.md)'s Completion Boundary across all supported platforms.

**Deliverables.** Signed public release and complete release-evidence archive.

**Owner.** Project lead.

**Unblocks.** Adopting developer population and `Chain_PQ` confidential-catalog rollout.

# Iteration Semantics

**Resolution decays deliberately and refines in place.** Source-unit detail is specified here only through `Swarm transport and seed host` (covering `Foundation`, `Cryptographic validation harness`, `Signature services`, `Post-quantum signature concretes`, and `Swarm transport and seed host`). All later milestones stay at milestone-level detail here; once `Harness measurement and report` calibrates throughput, downstream milestones are refined into source-unit rows in [dependency-map.md](dependency-map.md) (obeying [`./dependency-map/README.md`](./dependency-map/README.md)'s `< 450`-line / `< 40`-vertex split rules) by the downstream planning pass.

**Encapsulated family authoring (`Gate A`).** When a milestone at source-unit resolution introduces or extends an adapter family, its first unit authors the capability-only generic interface, member/value identifiers, `<Family>CollaboratorSet` / `I<Family>Collaborators` visitor bundles ([composition.md](../agents/composition.md)), declaration type, and mock; concrete `settings` admissions precede settable concretes; family declaration lookup, selection admission, and composition admission (`declaration.collaborators == B::SET`) precede `<family>/factory`; and consumers depend solely on public admission/factory surfaces ([families.md](../agents/families.md)).

**Compile-time dependencies alone order milestones.** Generated vector directories, deployed `Base` Sepolia or `Chain_PQ` devnet contract records, and measured piece-group defaults are runtime inputs ([dependency-map.md](dependency-map.md) `# Runtime sequence`) and never invert producer-before-consumer code order.

**Boundary-crossing closure and full restatement.** Each code-authoring milestone closes on the integration proof across its completed producer-to-consumer chain; discoveries revise [dependency-map.md](dependency-map.md) and affected milestone scopes in place as complete, dispositioned restatements rather than deltas ([scope.md](../agents/scope.md)).

**Stop criteria and dependency-driven parallelism.** Stop criteria halt progression at `Harness measurement and report`, `External review and legal prerequisites closed` / `Transaction flow proof`, and `Acceptance run`; independent milestones execute in parallel strictly along acyclic dependency edges.

# Features Context

Every feature in [feature-spec.md](feature-spec.md) maps cleanly onto the milestones above:
- *Cryptographic services & validation harness (`CR-01`–`CR-11`, `CD-07`):* `Cryptographic validation harness` grouping, `Signature services`, `Post-quantum signature concretes`, and `Payload cipher and sidecar layer`.
- *Adapter composition (`SI-10`, `IC-05`, `IC-09`, `CD-08`) & settings (`ST-01`–`ST-08`):* `Durable jobs and configuration`, `Daemon composition`, and `CLI and desktop application`.
- *Entitlement ledger & two-stage settlement (`LC-01`–`LC-13`):* `Delivery proof and on-chain verifier`, `Registry and entitlement contracts`, `Adapter registry and factory`, `First-party Chain_PQ`, and `Chain and submission families`.
- *Swarm, discovery, & seed hosting (`SW-01`–`SW-08`):* `Swarm transport and seed host` and `Project seed host, site, and WebAssembly demonstration`.
- *Package serving, CAS, encrypted consumption, First Finder, credential delivery, & identity/custody:* `Plaintext CAS and package host`, `First Finder engine`, `Credential delivery and per-attempt authorization`, `Identity and custody`, and `Resolution orchestrator`.
- *Self-installing onboarding, relaying, publishing/claims, observability, demo harness, & transaction proof:* their named milestones in `Onboarding shells and services` and `Acceptance and release` (with V2 deferred items consuming zero MVP milestones).

# Feasibility Insights

From [technical-feasibility.md](technical-feasibility.md): classical and post-quantum (`C12-MP` + `MlweEnvelope` + `Lnp22Ve` `E77`+`E84`, Option H1 `Keccak-f[1600]`, `CT-MERKLE-512-4K-V1`) suites are proved, Core-SVP BKZ sized (`E93`), and confirmed within `< 5.1%` (`E94`), while decoupling the `$0.00` public-plaintext `Base` stage from the parallel first-party `Chain_PQ` (`theQRL/go-qrl` `QRVM`) track eliminates external chain blockers (`X27`). `Harness measurement and report` calibrates engineering velocity before expanding post-swarm milestones, Rust-generated constants/vectors enforce bit-for-bit verifier parity across Solidity and `Chain_PQ` `0x08`–`0x0B`, and external cryptographic plus `LI-01`/`LI-02` legal/export reviews start alongside the harness.

# Non-Functional Alignment

Security (`NF-S01`–`NF-S21`), performance (`NF-P01`–`NF-P11`), reliability (`NF-R01`–`NF-R12`), scalability (`NF-SC01`–`NF-SC09`), maintainability (`NF-M01`–`NF-M12`), compliance (`NF-C01`–`NF-C10`), and usability (`NF-U01`–`NF-U08`) from [non-functional-requirements.md](non-functional-requirements.md) are proven inside their owning milestones.
Added non-functional controls land as follows: `XA-08` artifact-key custody (`Workspace bootstrap` & `Installation coordinator`), `XA-09` supply-chain controls (`Durable jobs and configuration`), `XA-10` bounded backoff (`Chain`, `Swarm`, & `Durable jobs`), `XA-11` `RFC 10024` `0x11ED`/`0x11EC` TLS 1.3 + pinned `ML-DSA-87` (`Relayer`, `Claim verifier`, `Seed host`, & `Acceptance run`), `IC-09` compatibility statements (`Daemon composition` & `Release`), `IC-10` accessibility (`CLI/desktop` & `VS Code extension`), `RO-07`/`RO-08` footprint and cold-start (`Daemon composition` & `Observability`), `SI-20` disclosures and cache-only mode (`Installation coordinator` & `Resolution orchestrator`), and `LI-01`/`LI-02` (`External review and legal prerequisites`).

# Architecture Summary

One canonical ciphertext plus one sidecar per live parameter set per deployment, universal Option C1 64-byte `CT-MERKLE-512-4K-V1` `asset_root` identity, two-stage `Base` (`$0.00` public plaintext + Day-1 `bytes64` `pqKeyCommitment`) → `Chain_PQ` (`theQRL/go-qrl` `QRVM` + `B_freeze` import unlocking confidential paid catalogs) bearer entitlements, settlement-verified native credential delivery, local 2-of-3 quorum per-attempt authorization, and a hedged loopback npm package host ending in first-run independence with zero read-path services ([system-architecture.md](system-architecture.md)).

# Services

Local daemon/package host, `XA-11` relayer/paymaster, `XA-11` `CT-CLAIM-VOUCHER-V1` claim verifier, `SW-08` project seed host and static site (`apps/wasm-demo`), `apps/harness-crypto`, and `apps/harness-demo`, each assigned to its milestone above and bounded off the read path ([system-architecture.md](system-architecture.md)).

# Components

Three inward-pointing rings (`crates/domain`, `crates/workflows`, capability-only `adapters/*` with `<Family>CollaboratorSet` visitor bundles, `contracts/{evm,pq}`, `apps/*`, `shells/*`, `site`) mapped from [technical-requirements.md](technical-requirements.md) and [dependency-map.md](dependency-map.md) onto the milestones above.

# Dependency Resolution

Declaration lookup without construction, settings admission only where settable values exist, `<Family>CollaboratorSet` and compatibility-statement composition admission (`declaration.collaborators == B::SET`, `IC-05`, `IC-09`, `SI-10`) failing closed before construction or side effects, active readiness probes (`SI-13`), and immutable constructor-injected `AdapterRegistry` bindings on `Base` and `Chain_PQ`, proven across the harness, `Daemon composition`, contract suites, and `AS-17`.

# Component Details

Subsystem ownership, trust boundaries, `tokio` concurrency, storage layouts, process/contract APIs, `bytes64` / `uint16` schemas, and the workspace file tree live in [system-architecture.md](system-architecture.md) and [technical-requirements.md](technical-requirements.md); this document adds only their milestone boundaries and entry/exit proofs.

# Integration Requirements

Every cross-boundary integration contract in [dependency-map.md](dependency-map.md) (`## Integration Points`) is crossed by the exit proof of the milestone that first joins producer and consumer:
- *Cryptographic, chain, & swarm foundations:* factory and `<Family>CollaboratorSet` admission in the harness and `Daemon composition`; Rust-to-`Base` (`verifier/evm`) and Rust-to-`Chain_PQ` `0x08`–`0x0B` (`verifier/qrvm`) parity in `Delivery proof` and `First-party Chain_PQ`; Option H1 `KMAC256` sidecar wrap and Option C1 `CT-MERKLE-512-4K-V1` commitments in `Credential KEM` and `Payload cipher`; and generic transport discovery, `redb` checkpoints, and random Merkle custody challenges in `Swarm transport and seed host`.
- *Ledger, daemon, shells, & services:* `0x09`/Schnorr PoP envelopes, `LC-13`/`X33` explicit-nonce intents, and `LC-10`/`XA-11` sponsorship in `Registry`, `First-party Chain_PQ`, and `Relayer`; Day-1 `pqKeyCommitment` and `importFrozenSnapshot` in `Chain_PQ B_freeze migration rehearsal`; `ECDSA P-256` attestations (`LC08`) in `First Finder engine`; 2-of-3 `quorum_view` (`XA-06`), `Q17g` pairing, `W3C CID`/`AKP` DID, and revoked-device purge in `Chain`, `Identity and custody`, and `Credential delivery`; hedged `SI-20` resolution and alias lookup in `Plaintext CAS` and `Resolution orchestrator`; `XA-02` IPC and `XA-08` artifact checks in `Durable jobs`, `Installation coordinator`, and shells; `CT-CLAIM-VOUCHER-V1` (`X33`) in `Claim verifier`; `IPaymentAsset` locks in `Registry` and `Transaction flow proof`; and shared-crate WASM verification in `Project seed host, site, and WebAssembly demonstration`.

# Migration Context

Five governed migration paths span the MVP lifecycle and the `Base → Chain_PQ` transition:
- **Store roots and settings (`ST-02`, `IC-04`, `SI-17`).** Repointing any store root runs as a checkpointed, reversible migration job refusing coinciding roots; configuration schemas and signed application updates migrate atomically with rollback.
- **Custody and storage upgrades (`IW-02`).** Version-headed custody blobs migrate in place via `custody/upgrade`, retiring the prior blob only after re-derived public keys match on-chain `(scheme_id, key_commitment: bytes64)`, `pq_key_commitment`, and envelope-key registrations; `storage` member migrations preserve checkpoints across tables.
- **Parameter sets and compatibility statements (`LC-09`, `IC-09`).** Cryptographic suites advance via sidecar addition or successor deployments covering every live parameter set, preserving universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` identity and retiring a set only when zero live entitlements remain under it.
- **`librqbit` soft-fork overlay.** Rebased onto tagged upstream releases on `chaintorrent-overlay` until upstream hooks merge or a calendar-bounded hard-fork trigger fires ([product-requirements.md](product-requirements.md)).
- **Non-deniable `Base → Chain_PQ` ledger migration (`Q18`, `S43`, `LC09`, `X33`).** Every public-plaintext `Base` identity, publisher, and `CT-CLAIM-VOUCHER-V1` record stores a Day-1 `bytes64` `pqKeyCommitment` (`ML-DSA-87`, requiring a self-signed `ML-DSA-87` calldata signature on any rotation). At scheduled cutover — or immediately upon any confirmed ~256-bit ECDLP break (`Q17a`, `R-25`) — `Base` freezes at `HARD`-finalized block `B_freeze` and `Chain_PQ` genesis runs `importFrozenSnapshot` over `R_Base(B_freeze)`, preserving offline holders with zero pre-freeze action, activating accounts solely via `ML-DSA-87` preimages (`0` `secp256k1` migration authority), keeping `C12-MP` swarm ciphertexts/sidecars untouched, and unlocking confidential paid catalogs on `Chain_PQ`.
