<!-- Template: antithesis_feasibility_assessment.md -->
# Summary

An assessment of whether ChainTorrent's MVP and reconciled post-quantum transition, as specified in [post-quantum-transition.md](../research/post-quantum-transition.md), [cryptography-critical-path.md](../research/cryptography-critical-path.md), [cryptography.md](../research/cryptography.md), [MVP Scope](../research/MVP%20Scope.md), and [MVP Application Requirements](../research/MVP%20Application%20Requirements.md), and as planned in the [feature spec](feature-spec.md), [technical approach](technical-approach.md), and [dependency map](dependency-map.md), can be built. It draws on the [risk register](risk-register.md), the [non-functional requirements review](non-functional-requirements.md), and the [business case critique](business-case-critique.md) rather than repeating them.

**Verdict.** Both the classical public-plaintext launch stage and the post-quantum target suite are technically feasible (`Log 57`). Every cryptographic component — classical (`kem/bb1_depth_one`, `envelope/pairing_elgamal`, `proof/schnorr_fs`) and post-quantum (`kem/c12_mp` `[MP12]` `Module-LWE` asset scope `Alternative B`, `envelope/mlwe_envelope`, `proof/lnp22_ve` `E77`+`E84` exact 1-step QROM verifiable encryption, Option H1 `cSHAKE256-512` + `KMAC256`, `CT-MERKLE-512-4K-V1` Option C1 decoupling, `ML-DSA-87`, and `Q17d`–`Q17h`) — is proved from primary sources, Core-SVP BKZ sized (`E93`), and independently confirmed within `< 5.1%` by a blind second-agent re-derivation (`E94`).

Because primary source audits (`E89`–`E92`) confirm no live third-party mainnet satisfies all nine post-quantum chain requirements (`LC01`–`LC09`, `X27`), chain feasibility splits cleanly into two stages: launching on classical `Base` strictly for `$0.00` already-public plaintext (with Day-1 `bytes64` `pq_key_commitment` anchors) and building first-party **`Chain_PQ`** on the open-source `theQRL/go-qrl` `QRVM` substrate (`CSHAKE256_512`, `0x08`–`0x0B`, `1.5 MiB` `txMaxSize`, ~2 s BFT, native sponsorship, `B_freeze` snapshot migration). Technical feasibility is high; delivery feasibility remains undetermined until `apps/harness-crypto` calibrates throughput.

The findings that shape the rest: the cryptographic validation harness is the cheapest, most self-contained, and most informative early unit of work, and it is shipped code rather than a throwaway because its capability-only KEM, envelope, proof, and verifier implementations feed production directly. Platform packaging across three operating systems and `Chain_PQ`'s client/VM additions (`0x08`–`0x0B` precompiles, ~2 s BFT finality, sponsorship) are the two primary delivery-breadth drivers. And publishing, claims, and the transaction flow proof depend on external cryptographic review and legal/export work (`LI-01`, `LI-02`), which must start in parallel with the harness.

# Constraint Checklist

## Team

**Known.** No document names a team, a headcount, or an allocation. The repository's agent process rules (`docs/agents/`) govern an agent-assisted workflow with the user as the highest authority, implying a small human team directing agent implementers rather than a large engineering organization.

**Required skills, by the components that need them.** Applied structured-lattice and pairing cryptography in Rust — `[MP12]` gadget trapdoors, discrete Gaussians, 7-layer NTT / radix-`2^{18}` `E77` `ABDLOP` norm proofs, `E84` QROM Fiat–Shamir, `Keccak-f[1600]` (`cSHAKE256`/`KMAC256`), and precompile-exact `BLS12-381`/`BN254` arithmetic. Smart-contract and blockchain-VM engineering — Solidity (`contracts/evm` on `Base`) plus Go/Rust VM precompile (`0x08`–`0x0B`), BFT consensus, and sponsorship engineering on `theQRL/go-qrl` `QRVM` (`Chain_PQ`), keeping verifiers bit-for-bit with the Rust reference. Rust systems engineering for durable jobs, IPC, storage, networking, and BitTorrent-compatible transport. Cross-platform packaging and service lifecycle on Windows, macOS, and Linux, Tauri and thin TypeScript shells, and end-to-end demonstration-harness infrastructure. Outside engineering: external cryptographic review and legal counsel (`LI-01`, `LI-02`).

**Assessment.** Combining lattice/pairing cryptography, VM precompile engineering, and cross-platform packaging in one person is rare, and the decoupled ring architecture lets the cryptographic harness, `Chain_PQ` VM work, and platform onboarding run as parallel tracks once the domain interfaces exist. Feasibility with respect to team is undetermined until staffed against that skill list.

## Timeline

**Known.** No document states a date, a duration, or a deadline. The dependency map states the producer-first order and the foundation and harness starting points.

**What can be said without dates.** The foundation and harness groupings, with the hashing, signature, and swarm groupings beside them, are mapped at ticket resolution, and the harness's throughput — nodes closed per unit of time under the repository's TDD and lint discipline — is the calibration unit. On the public-plaintext `Base` launch path, the critical path runs harness, then registry contracts, then First Finder ingest, then package host, then credential delivery, then explicit publishing, transaction flow proof, and escrow claim; the `Chain_PQ` and post-quantum suite track (`kem/c12_mp`, `envelope/mlwe_envelope`, `proof/lnp22_ve`, `chain-forms/pq`, `chain/pq`, `contracts/pq`, `B_freeze` migration) gates confidential paid catalogs (and stands ready for immediate cutover on any `Q17a` ~256-bit ECDLP break) without blocking `$0.00` public-package distribution on `Base`.

**Assessment.** Timeline feasibility is undetermined until the harness grouping calibrates throughput; re-mapping subsequent groupings from measured throughput produces the first evidence-based estimate.

## Cost

**Known.** No engineering budget figure appears in any document. Spend categories are engineering, external cryptographic review, operating subsidy for the relayer, infrastructure for the seed host, site, `Base` Sepolia, and `Chain_PQ` nodes, and legal.

**What the sources do bound.** Reproducible host and `QRVM` microbenchmarks (`E93`, `E89`) establish concrete post-quantum compute bounds: `cSHAKE256-512` hashes `4 KiB` leaves at `419.5 MiB/s` on 1 core, `KMAC256` runs in `2.96 µs` (`2,208` `QRVM` gas), `QRVM` `0x03` `ML-DSA-87` verification costs `125,000` flat gas, and native `0x0A` `ctMlweDeliverVerify` takes `0.58–1.14M` 64-bit `mulmod`s (`~0.29–0.57 ms` 3 GHz scalar CPU) on `223–350 KiB` Regime B (`422–676 KiB` Regime A) QROM `T3` settlements. On `Base`, `apps/harness-crypto` measures L2 execution and L1 calldata gas for classical public-plaintext settlements, while dollar-denominated sponsored free-path `T3` fee ceilings on `Chain_PQ` remain held pending live `Chain_PQ` deployment fee parameters (`Q15`).

**Assessment.** Engineering cost awaits throughput calibration; classical operating cost is measured on `Base` Sepolia at the harness and first dogfood run, `Chain_PQ` compute is already sub-millisecond in native precompiles (`E93`), and external cryptographic review should be quoted during the harness grouping.

## Integration

**External systems and standards the build integrates with, and the feasibility of each.**

| System / standard | Integration | Feasibility | Note |
| --- | --- | --- | --- |
| npm registry | Read-only ingest of immutable tarballs and `ECDSA P-256` attestations (`S30` external signing residual); serving npm's registry protocol locally | High | Documented public protocols; `P-256` verified on chain via `Base` `RIP-7212` and `Chain_PQ` `0x0B` (`LC08`) |
| npm, pnpm, yarn, bun as clients | Registry redirect through configuration | High | Standard configuration surfaces across user, project, workspace, and proxy scopes |
| Visual Studio Code extension host | Thin TypeScript shell | High | Conventional |
| Classical `Base` (`Base Sepolia` test chain) | `contracts/evm` strictly for `$0.00` public plaintext + public dogfood package; `BLS12-381` EIP-2537 primary, `BN254` EIP-196/197 retained; `RIP-7212` `P-256`; Day-1 `bytes64` `pq_key_commitment` anchors | High | Live L2 precompiles; zero `ML-DSA` EVM gas needed on `Base` (`2` storage words per `bytes64` anchor) |
| `theQRL/go-qrl` (`QRVM`) substrate for `Chain_PQ` | Open-source 64-byte-address, 512-bit-word VM with genesis `0x03` `ML-DSA-87` (`125k` gas) and `0x06` `SHAKE256`, extended with `CSHAKE256_512`, `0x08`–`0x0B`, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT, and sponsorship | Medium | Source-audited (`E89`); avoids turnkey-chain blockers (`X27`) while requiring custom precompile, consensus, and sponsorship engineering |
| Wallets, account abstraction, and `DID Document` standards | EIP-1193, WalletConnect, EIP-712 / ERC-1271 (`Base`), native `0x03` `ML-DSA-87` accounts (`Chain_PQ`), `W3C CID v1.0` / `RFC 9964` `AKP` (`SHA-512` thumbprint, no `priv`) | High | Finalized IETF/W3C and Ethereum standards |
| Endpoint TLS 1.3 (`XA-11`, `Q17h`) | `RFC 10024` `SecP384r1MLKEM1024` (`0x11ED`) primary / `X25519MLKEM768` (`0x11EC`) Category 3 floor, `TLS_AES_256_GCM_SHA384`, pinned `ML-DSA-87` daemon/relayer keys | High | Standardized hybrid TLS 1.3 groups (`RFC 10024`) |
| OS service managers, credential stores, firewall controls | Signed installation and daemon lifecycle on Windows, macOS, and Linux | Medium | Conventional per platform; cross-platform matrix breadth is the cost |
| BitTorrent ecosystem | Embedded BitTorrent library behind `ISwarmTransportAdapter` (SHA-1 piece hashes beside verified-streaming Merkle tree) and delegated `ISeedHostAdapter` concretes verified by random Merkle challenges | Medium | External client HTTP/RPC APIs vary per client concrete |
| Symmetric, sponge, PQ, and pairing primitives | `AES-256-CTR`, `FIPS 202` `SHAKE256`, `SP 800-185` `cSHAKE256-512`/`KMAC256`, `FIPS 203` `ML-KEM-1024`, `FIPS 204` `ML-DSA-87`/`65`, `[MP12]`/`E77` lattice arithmetic, `Ed25519`, `secp256k1`, `BLS12-381`, `BN254` | High | Single `Keccak-f[1600]` sponge TCB across hashes, KDF, and lattice schemes; deterministic NTT/Gaussian/encoding vectors enforce bit-for-bit verifier parity |

**Assessment.** No integration requires an external party's permission or an undocumented proprietary protocol; `Chain_PQ` builds on open-source `go-qrl` rather than waiting on third-party mainnets whose source audits failed `LC01`–`LC09` (`X27`).

## Compliance

**Known.** The [non-functional requirements review](non-functional-requirements.md) identifies four release-path items: the ingest eligibility restatement (`$0.00` public distribution), the source-available conformance license (`LI-01`), legal review of priced transferable entitlements and sponsorship, and export/distribution review for shipping a client containing `AES-256`, lattice (`ML-KEM`, `ML-DSA`, `Module-LWE`), and pairing cryptography across supported platforms (`LI-02`).

**Assessment.** Standard publicly published cryptographic algorithms in open/source-available software have well-trodden export exemptions, and restricting classical `Base` to already-public `$0.00` plaintext eliminates confidential-content liability during launch; legal and export documentation must start in parallel with the harness so lead times do not block Transaction Flow Proof.

# Findings

| Finding | Basis | Consequence |
| --- | --- | --- |
| **Both the classical and post-quantum cryptographic suites are proved, Core-SVP BKZ sized, and independently reconciled.** Classical `C11` + `SchnorrFs` (`Q09`) and post-quantum `C12-MP` (`[MP12]` `Module-LWE` asset scope `Alternative B`, `26.9–44.6 KiB` sk, `45.6–75.8 KiB` cap) + `E77`+`E81`+`E84` exact (`c_bar = 1, α_slack = 1`) 1-step QROM VE (`223–350 KiB` Regime B at `~0.29–0.57 ms` `0x0A` CPU; `422–676 KiB` Regime A, zero `E_o` chaining) + Option H1 (`cSHAKE256-512` + `KMAC256`) + `CT-MERKLE-512-4K-V1` (Option C1) agree within `< 5.1%` across two blind passes (`E93`, `E94`). | Critical path (`Log 57`); `S35`–`S45`, `E93`, `E94` | Zero primitives of unknown existence; implementation risk is exact ring/NTT/Gaussian arithmetic, domain separation, and canonical encodings, verified by deterministic vectors |
| **Linear coalition bounds settle entitlement attribution cleanly (`S27`, `S32`, `X34`).** Linear PQ common-capsule KEMs (including `Wave`-IBE, while `QFESTA` breaks `R09` resale) lose `tokenId` attribution at `k = 2` colluding holders (`k = 0` if `B_1 = G`). | Derivations (`Log 57`); `S27`, `S32`, `S45`, `X28`, `X34` | Pure-PQ `Alternative B` (`C12-MP` asset scope) is the primary target suite, with `Alternative D` (`C11a` + `C12-MP` `KMAC256` combiner) available as an optional explicit-publisher hybrid floor |
| **No surveyed third-party blockchain satisfies `LC01`–`LC09` turnkey (`X27`).** Source audits (`E89`–`E92`) show `qorechain-core` has empty mainnet precompiles and open classical windows, `go-algorand` lacks `ML-DSA-87` and caps tx groups at `16–32 KB`, `EIP-8051` is `ML-DSA-44` with `20 B` addresses, and `go-qrl` (`QRVM`) has `64 B` addresses and `0x03` `ML-DSA-87` (`125k` gas) without fast finality, sponsorship, or an `E77` verifier. | Post-quantum transition (`Q18`, `S43`, `S45`, `X27`) | Restrict classical `Base` strictly to `$0.00` public plaintext (with Day-1 `bytes64` `pq_key_commitment` anchors) and build first-party `Chain_PQ` on `go-qrl` `QRVM` with `B_freeze` snapshot migration |
| **Capability-only surfaces and visitor bundles decouple classical and PQ concretes.** `<Family>CollaboratorSet` and `I<Family>Collaborators` (`docs/agents/standards/code/composition.md`) keep `pairing` off `kem`, `envelope`, `proof`, and `signature` surfaces with zero `Option` fields or placeholder generics. | `cryptography.md`; `composition.md`, Collaborators follow ownership | Adding or swapping classical and PQ concretes touches only each family's private module and factory branch, never consumers |
| **Host/CPU costs are benchmarked (`E93`), while live chain fees are measured per network (`CD-07`, `Q15`).** Classical sidecars are `~1%` at `16 KiB` piece groups and `C12-MP` capsules are `~1.5–1.8%` at `4 MiB` piece groups; `0x0A` `E77` verification is `~0.29–0.57 ms` on 1 core, while `Base` gas and `Chain_PQ` free-path fee ceilings await live deployment data. | `E93`; `CD-07`; `Q15` | Piece-group defaults (`16 KiB` classical; `4 MiB` PQ) are hash-card fields tuned from harness data; `Chain_PQ` free-path dollar fee ceilings stay held until live `Chain_PQ` fee parameters exist |
| **The harness is shipped code.** Its KEM, envelope, proof, and verifier modules are consumed directly by production workflows and contracts. | Technical approach; `CD-07` | Must be authored to production standards; its throughput calibrates the remaining build |
| **Platform packaging and `Chain_PQ` VM engineering are the two delivery-breadth drivers.** Windows/macOS/Linux service/custody/installer matrices and `Chain_PQ`'s `0x08`–`0x0B` + ~2 s BFT + sponsorship additions are wide engineering surfaces. | `SI-01`–`SI-20`; `Q18` | Staff onboarding packaging and `Chain_PQ` VM engineering as parallel tracks alongside protocol workflows |
| **The completion boundary forbids shortcuts.** No mocked adapter, off-chain-only verifier, or manually prepared machine counts as completion. | Application Requirements, Completion Boundary | The demonstration harness and clean-machine CI are critical-path deliverables |
| **Transfer and migration boundaries fail silently if under-tested.** Atomic `T3` settlement, `HARD` destruction, `X33` explicit-nonce replay, and `Base` `pq_key_commitment` rotation guards are subtle invariants. | `cryptography.md`; `LC-05`, `LC-13`, `X33` | Exercise Transaction Flow Proof, `X33` replay/rotation refusals, and `B_freeze` snapshot import end to end |
| **The MVP validates the mechanism, not streaming load.** Install-once packages cross the attempt boundary once per archive. | MVP Scope, What the MVP Does and Does Not Exercise | Record per-group decapsulation and state-read latency as baselines for future streaming media |

# Architecture

The architecture is assessed as stated in the [technical approach](technical-approach.md): three dependency rings pointing inward, every external touchpoint a capability-only adapter family whose factory crate owns the generic interface, identifiers, `<Family>CollaboratorSet` / `I<Family>Collaborators` visitor bundles, and declarations with private concretes beneath it, canonical field sequences carrying data across decoupled cryptographic families, an immutable compatibility statement in each hash-card, Option C1 decoupling of universal 64-byte `CT-MERKLE-512-4K-V1` `asset_root` from per-deployment `commitment_scheme_id`, and no service on the read path.

**Feasibility.** High. Hexagonal rings, consumer-invoking factories, and capability visitor bundles (`composition.md`) use standard Rust trait monomorphization with zero `unsafe`, `Box<dyn Any>`, or `Option` fields. Upfront interface discipline pays off immediately: classical pairing concretes (`Base`) and pure-PQ lattice concretes (`Chain_PQ`) sit behind identical family surfaces with zero consumer changes.

**Bit-for-bit verifier parity is a permanent discipline.** Both the Solidity verifier on `Base` (`contracts/evm`) and the native `0x09`/`0x0A` precompile verifiers on `Chain_PQ` (`contracts/pq`) must agree bit for bit with the Rust reference implementations on every canonical field encoding, domain tag, and Fiat–Shamir hash chain, motivating automated constant and test-vector generation from the Rust harness.

# Components

Assessed per deployable application and chain target. Feasibility reflects whether conventional implementations exist and where breadth concentrates.

| Component | Feasibility | What is unusual |
| --- | --- | --- |
| Cryptographic validation harness (`apps/harness-crypto`) | High | Benchmark and vector driver across classical (`Base` Sepolia) and post-quantum (`C12-MP` + `E77`/`E84`) suites |
| `Base` contract suite (`contracts/evm`) | High | Pairing-precompile delivery verification (`BLS12-381`/`BN254`), sidecar coverage, `$0.00` public-plaintext enforcement, `RIP-7212` `P-256`, and Day-1 `bytes64` `pq_key_commitment` anchors with `ML-DSA-87` rotation guards |
| First-party `Chain_PQ` & `contracts/pq` | Medium | Extends open-source `theQRL/go-qrl` `QRVM` (`64 B` addresses, `512`-bit words, `0x03` `ML-DSA-87`) with `CSHAKE256_512` opcode, `0x08`–`0x0B` precompiles, `1.5 MiB` `txMaxSize`, `65,536 B` `MaxCodeSize`, ~2 s BFT finality, native sponsorship, and `B_freeze` snapshot import |
| Local daemon and package host | High | Single-instance Rust service with authenticated local-presence IPC (`XA-02`), durable jobs, universal `CT-MERKLE-512-4K-V1` CAS, and npm-protocol serving |
| First Finder bootstrap | High | Non-blocking foreground serve with durable asynchronous encryption, Option C1 Merkle roots, and state-locked registration race |
| Swarm transport and seed host | Medium | Embedded BitTorrent library behind `ISwarmTransportAdapter` with streaming Merkle verification after SHA-1 piece checks, plus delegated `ISeedHostAdapter` concretes audited by random Merkle challenges |
| Credential delivery and per-attempt authorization | High | Quorum state read plus local `kem`/`kdf`/`cipher` decryption (`1`-step unchained `Lnp22Ve` on `Chain_PQ`; chained `SchnorrFs` on `Base`) and `HARD`-tier memory zeroization |
| Identity, wallet, and custody | Medium | Local keystore with version-headed in-place upgrades, `W3C CID v1.0` / `RFC 9964` `AKP` DID anchors, and `Q17g` commit-then-reveal `ML-KEM-1024` (`0x0042`/`0x0051`) reader pairing with hedged coin `m` (`X33`) |
| Installation coordinator and shells | Medium | Signed installation (`XA-08`), service lifecycle, reversible redirect, repair, update, and uninstall across Windows, macOS, and Linux |
| Relayer / paymaster & claim verifier | High | Rust services over `XA-11` TLS 1.3 (`0x11ED`/`0x11EC`, pinned `ML-DSA-87`), sponsoring free batches and emitting dual-signed `CT-CLAIM-VOUCHER-V1` vouchers (`voucher_nonce` `X33`) |
| Demonstration harness | Medium | Controlled multi-participant, multi-node, failure-injecting end-to-end harness required by the Completion Boundary |
| Project seed host and site | High | Persistent first seeder/holder (`XA-11` TLS 1.3) plus static site and shared-crate WebAssembly browser demonstration |

**Assessment.** No component is infeasible; the Medium ratings (`Chain_PQ`, swarm delegation, custody/pairing, cross-platform installation, and the demonstration harness) reflect engineering breadth rather than unproven science.

# Data

Assessed against the technical approach's Data section: on-chain records, swarm objects, local stores, memory-only material, and the secret inventory.

**On-chain state is compact; post-quantum calldata requires `Chain_PQ`'s `1.5 MiB` transaction limit.** Storage per asset and per entitlement interval is small (`64 B` roots and `bytes64` digests occupy `2` words on 32-byte EVM and `1` native word on 64-byte `QRVM`). While classical `Base` settlements are `< 1 KiB`, post-quantum `E77`+`E84` `T3` settlements (`223–350 KiB` Regime B; `422–676 KiB` Regime A) exceed standard `128 KiB` EVM mempool caps — confirming why classical `Base` serves `$0.00` public plaintext with `bytes64` `pq_key_commitment` anchors (`0` EVM `ML-DSA` gas) while `Chain_PQ` sets `txMaxSize = 1.5 MiB` (`S44`, `S45`).

**Swarm objects scale cleanly under Option C1 and `4 MiB` PQ piece groups.** `CT-MERKLE-512-4K-V1` (`4 KiB` leaves over `cSHAKE256-512`) carries a fixed `3.125%` outboard (`1,416 B` `16 KiB`-piece proof; `5,256 B` storage-audit packet), and `C12-MP` capsules (`45.6–75.8 KiB`) add `~1.5–1.8%` sidecar overhead at `4 MiB` piece groups (`P02`).

**Local stores and chain-history availability are conventional.** Separating the `CT-MERKLE-512-4K-V1` plaintext CAS from the ciphertext store and keeping decrypted credentials/piece-group keys strictly memory-only (`IW-04`) are straightforward invariants enforced by test inspection; archive RPC nodes supply calldata envelope recovery (`LC06`).

**The secret inventory is complete across both suites.** Every secret — issuance secret (`T_0` with `R_Z` erased in `c12_mp`; `α` in `bb1_depth_one`), reissue/wrap/capsule coins, `holder_seed`, `ML-DSA-87` device/anchor keys, recipient envelope secrets (`s_B` or `x, y`), ephemeral `Q17g` `dk_pair` and hedged coin `m`, and publisher seed phrase — has a named holder and explicit zeroization/erasure point.

# Deployment

**Target platforms.** Windows, macOS, and Linux, with signed native artifacts (`XA-08`), persistent daemon services, and zero developer toolchain assumed beyond npm.

**Two-stage chain deployment and migration (`Base → Chain_PQ`).** Stage 1 deploys `contracts/evm` to `Base` (`Base Sepolia` for harness validation) strictly for `$0.00` already-public plaintext (plus the public dogfood package) with Day-1 `bytes64` `pq_key_commitment` anchors. Stage 2 stands up first-party `Chain_PQ` (`go-qrl` `QRVM` + `CSHAKE256_512` + `0x08`–`0x0B` + ~2 s BFT + sponsorship) and migrates live records via a `HARD`-finalized `B_freeze` snapshot so offline holders lose nothing and activate solely via `ML-DSA-87` preimages (`X33`).

**Services, updates, and uninstall.** Relayer, claim verifier, and seed host run off the read path over `XA-11` TLS 1.3 (`0x11ED`/`0x11EC`, pinned `ML-DSA-87`); signed, atomic, reversible updates and clean uninstall are proven per platform with checkpoint failure injection.

**Assessment.** Platform deployment and `Chain_PQ` network engineering are the two largest non-cryptographic workstreams and can proceed in parallel with application workflow implementation.

# Sequencing

The [dependency map](dependency-map.md) orders work by producer role at decaying resolution:

- **The order is dependency-correct.** Every edge runs from producer to consumer, with `<Family>CollaboratorSet` visitor bundles placing `pairing` and `hash-to-scalar` strictly ahead of pairing-based concretes rather than capability-only interfaces.
- **The harness early is the right call.** It validates classical and post-quantum vector parity, tunes piece-group defaults, ships production cryptographic modules, and calibrates build throughput.
- **Hashing, signatures, and swarm run in parallel from encoding closure onward.** They depend on neither contract deployment nor KEM concretes.
- **Public-plaintext `Base` launch and `Chain_PQ` engineering decouple cleanly.** Day-1 `bytes64` `pq_key_commitment` anchors let public-package onboarding ship on `Base` without HNDL exposure (`S23`) while `Chain_PQ` (`QRVM` + `0x08`–`0x0B` + ~2 s BFT + sponsorship) is stood up for `B_freeze` migration and confidential paid catalogs.
- **External cryptographic and legal/export reviews (`LI-01`, `LI-02`) start alongside the harness** so neither blocks Transaction Flow Proof or release.

# Risk Mitigation

Feasibility-specific mitigations, cross-referenced to [risk-register.md](risk-register.md):

| Feasibility risk | Mitigation |
| --- | --- |
| Throughput unknown (`R-04`) | Calibrate against `apps/harness-crypto` node velocity before stating schedule estimates |
| Platform breadth (`R-04`) & `Chain_PQ` VM breadth | Staff cross-platform packaging and `Chain_PQ` (`go-qrl` `QRVM` + `0x08`–`0x0B` + BFT + sponsorship) as dedicated parallel tracks |
| Retroactive quantum HNDL (`S23`) & ~256-bit curve watch (`Q17a`, `S40`) | Restrict classical `Base` strictly to `$0.00` public plaintext; pair Cat 5 hybrids strictly with `P-384`; store Day-1 `pq_key_commitment` anchors (`ML-DSA-87` rotation guard) for scheduled or emergency `B_freeze` cutover to `Chain_PQ` |
| Rust and on-chain/native verifiers drift (`R-03`) | Generate contract/precompile constants and wire-coded test vectors from the Rust reference across both `contracts/evm` and `Chain_PQ` `0x09`/`0x0A`, enforcing bit-for-bit CI parity |
| Replay malleability, `ML-KEM` coin leak, or `secp256k1` migration hijack (`X33`) | Key replay strictly on explicit nonces/counters; hedge `Q17g` `ML-KEM-1024` coin `m`; require `ML-DSA-87` preimages and rotation signatures for `Chain_PQ` migration |
| Custody & multi-device pairing (`R-09`) | Version-headed `custody/local_keystore` under OS credential stores with checkpointed upgrades and `Q17g` commit-then-reveal `ML-KEM-1024` reader pairing |
| Chain fee uncertainty (`R-12`, `Q15`) | Measure classical gas on `Base` Sepolia and hold `Chain_PQ` free-path dollar fee ceilings until live `Chain_PQ` deployment fee parameters exist (`0x0A` CPU is already `~0.29–0.57 ms`, `E93`) |
| Cryptographic review (`R-03`) & legal/export review (`R-10`, `LI-02`) | Start both in parallel with the harness; gate nonzero dogfood and confidential catalogs accordingly |
| Demonstration harness underestimated | Ticket and build the demonstration harness as a first-class deliverable |

# Decisions

**Supported platform matrix.** Windows, macOS, and Linux.

**Two-stage launch and target chain.** Classical `Base` strictly for `$0.00` public plaintext (with Day-1 `bytes64` `pq_key_commitment` anchors) migrating via `HARD` `B_freeze` snapshot to first-party `Chain_PQ` (`theQRL/go-qrl` `QRVM` + `CSHAKE256_512` + `0x08`–`0x0B` + `1.5 MiB` `txMaxSize` + ~2 s BFT + sponsorship).

**Team composition.** A small team directing agent implementers, covering lattice/pairing cryptography, `QRVM`/Solidity verifier engineering, and cross-platform packaging.

**Throughput calibration.** Measured on `apps/harness-crypto` before stating schedule dates.

**External cryptographic and export review timing.** Started during the harness grouping (`LI-01`, `LI-02`).

**Verifier constants and vectors.** Generated from the Rust reference for both `contracts/evm` and `Chain_PQ` `0x09`/`0x0A`.

**Demonstration harness.** Planned and ticketed as a first-class component.

# Additional Content

**What this assessment does not do.** It does not invent dates, headcount, or dollar budgets without empirical throughput and live `Chain_PQ` fee parameters (`Q15`), and it does not assess deferred V2 capabilities (`per-entitlement variance`, `seeder compensation`, `website account / remote head`) beyond verifying that MVP boundaries preserve them.

**Relationship to the other planning documents.** The business case states why; the critique tests the economics; the feature spec and technical approach state what and how; the dependency map orders the producers; the risk register and non-functional requirements bound what can fail and what must hold; and this assessment establishes that both the public-plaintext `Base` launch and the post-quantum `Chain_PQ` transition are buildable from proved mathematics and open-source components.

**A note on what the research settles.** Both major feasibility questions — whether distinct per-interval native credentials exist without a read-path provisioning network, and whether that entire architecture survives a quantum adversary with unbounded resales (`R09`) in the QROM — are closed, Core-SVP BKZ sized (`E93`), and independently confirmed by a blind second-agent re-derivation (`E94`). What remains is disciplined engineering execution.
