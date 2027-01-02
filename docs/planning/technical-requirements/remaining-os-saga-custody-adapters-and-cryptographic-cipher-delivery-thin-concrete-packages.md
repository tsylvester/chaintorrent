# Technical Requirements Entry: Remaining OS/Saga-Custody Adapters and Cryptographic/Cipher/Delivery Thin Concrete Packages

Parent document: [../technical-requirements.md](../technical-requirements.md) · Entry registry: [./README.md](./README.md) · Milestone entry: [../milestones/remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md](../milestones/remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md)

Refines the remaining Ring 3a OS/saga-custody process-boundary adapters (`4` `L1-CT` `torrent-core` adapters `adapter-{clock,filesystem}-os`, `adapter-idempotency-store-redb`, and `adapter-at-rest-cipher-aes-gcm`, plus `1` `L2` `host-platform` adapter `adapter-operator-escalation-ipc`) and all `34` `L1-CT` `torrent-core` thin per-identifier classical, hybrid, and post-quantum hashing, KDF, payload-cipher, signature (remaining `7` of `8` schemes), chain-forms (`evm` and `pq`), credential-KEM (remaining `6` of `7` instantiations), recipient/`Q17g`-pairwise envelope (all `9` instantiations), and delivery-proof (all `7` instantiations) concrete packages of `# Proposed File Tree` from [../technical-requirements.md](../technical-requirements.md) to flat `<package>/<folder>` source-unit resolution (`39` packages: `38` `L1-CT` + `1` `L2`; `156` flat child node folders).

**Sources:**
- Owner concept, decoupling brief, & concluded research: [../concept.md](../concept.md), [../../owner-queue/chaintorrent-action-brief.md](../../owner-queue/chaintorrent-action-brief.md), [../../research/hash-card-conclusion.md](../../research/hash-card-conclusion.md), [../../research/cryptography.md](../../research/cryptography.md), [../../research/post-quantum-transition.md](../../research/post-quantum-transition.md), [../../research/PQ Rederivation Summary Conclusion.md](<../../research/PQ Rederivation Summary Conclusion.md>), [../../research/license_model.md](../../research/license_model.md), [../../research/MVP Scope.md](<../../research/MVP Scope.md>), [../../research/MVP Application Requirements.md](<../../research/MVP Application Requirements.md>), and [../../research/MVP Execution Trace.md](<../../research/MVP Execution Trace.md>).
- Upstream planning documents: [../system-architecture.md](../system-architecture.md), [../tech-stack.md](../tech-stack.md), [../technical-requirements.md](../technical-requirements.md), and [../dependency-map.md](../dependency-map.md).
- Entry-milestone committed module documentation across `L0` `chain-foundation` (`ct-boundary-wrappers`, `ct-canonical-frame` `BS33` zero `alloy-*`, `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-lattice-verify`, `ct-core-types` with `claimant_key_commitment_64B`, `ct-chain-boundary` **Handoff 1**, and native-host-only `[dev-dependencies]` `ct-test-support` passing `--exclude ct-test-support` on `wasm32`):
  paired with `L1-CT` `torrent-core` (`ct-canonical-codec-evm` Stage-1 `Base` only, `chaintorrent-products` with outside-in 20-slot `BS33` `DeploymentHashCardProduct` zero `alloy-*` replacing the `Retired 2027-01-01` 24-slot `EvmAbiCodec` layout, `ct-lattice-prover` importing `L0` `ct-lattice-verify`, `pairing-capability` on published `chaintorrent-halo2curves`, `hash-to-scalar-capability`, `pairing-protocol-capability`, `{entropy,clock,filesystem,idempotency-store,at-rest-cipher,operator-escalation}-port`, `{hashing,kdf,signature,chain-forms,kem,envelope,proof}-port`, `{cipher,sidecar-stage}-port`, `adapter-entropy-os`, and `concrete-{hashing-ct-merkle,kdf-kmac256,signature-ml-dsa-87,kem-c12-mp-cat5}`; transitional monorepo `boundary-wrappers`, `canonical-codec`, `protocol-products`, `lattice-capability`, and `telemetry-capture` `Retired 2027-01-01` in Phase 2a).

**Common package and folder invariants ([families.md](../../agents/standards/families.md), [boundaries.md](../../agents/standards/structure/boundaries.md), [workplan-structure.md](../../agents/standards/structure/workplan-structure.md), [configuration-intake.md](../../agents/standards/families/configuration-intake.md), [contract-tests.md](../../agents/standards/testing/scopes/integration/contract-tests.md)):**
- Every package holds `4` flat child node folders directly beneath `src/lib.rs` (`settings` → `declaration` → `error` → `adapter` or `concrete`; `pub mod`, zero nested node folders, zero `provides.rs` barrel, zero package-root `pub use`), each owning `interface.rs`, `mock.rs` (behind `#[cfg(any(test, feature = "test-support"))]`), `test.rs`, and `mod.rs` (`//!` executable spec with `Requirements:` tags, cross-references, declarative rationale, and function branch contracts on function-holding folders).
- Every package carries zero production edges to sibling concrete or adapter packages ([canary-and-halts.md](../../agents/standards/families/canary-and-halts.md)) and is imported in production code solely by composition roots ([placement.md](../../agents/standards/structure/boundaries/placement.md)); concrete/adapter `[dev-dependencies]` test and benchmark targets wire real declared inner in-process concretes (`concrete-hashing-*`, `concrete-kdf-*`, `concrete-chain-forms-*`, `concrete-kem-*`, `concrete-envelope-*`) or `test-support` `port_substitute`s on inner process-boundary ports (`{entropy,clock,filesystem,idempotency-store,at-rest-cipher}-port`).
- Every `settings` folder narrows untrusted `serde_json::Value` configuration documents on entry, applies declared operational bounds/defaults on process-boundary adapters (or enforces strict zero-setting admission refusing extra keys on pure in-process cryptographic and `chain-forms` concretes) as a distinct pre-fold configuration refusal, and declares a coverage-guided fuzz target `fuzz/fuzz_targets/settings.rs` (`fuzz/Cargo.toml`) seeded from its `test-support` malformed-settings generator with shrinking and persisted unit-test regression replay ([fuzz.md](../../agents/standards/testing/scopes/fuzz.md)).
- Every `declaration` folder binds admitted settings and least-authority holder scopes ([least-authority.md](../../agents/standards/code/dependency-injection/least-authority.md)) to its family port's static member declaration and fixed inner family selections without leaking concrete I/O, vendor, or algebraic-capability types onto the public surface.
- Every `error` folder exports a uniquely owned, secret-free `Send + Sync + 'static` member error (`0` `Arc`/`Rc`) preserving inner family errors unchanged, supporting typed reference downcasting from the family error, and preserving unconsumed `single_use_wrapper` inputs by move on pre-effect `ValueRefusal` and `PreEffectFailure` (`XA-04@v4`).
- Every `adapter` and `concrete` folder checks pre-decode receipt acceptance via `<family>_port::acceptance`, decodes inputs exclusively via `decode_receipt`, and passes its family port's `test-support` producer and consumer contract runners (plus deterministic and `#[ignore]` out-of-band live port-contract verification on the `5` process-boundary adapters, and external `harness = false` `criterion` `src/concrete/bench.rs` targets without `mod bench;` on the `28` benchmarked cryptographic/cipher/delivery concretes `E93`).
- **Adapter-only reporting, zero durations ([instrumentation.md](../../agents/standards/code/instrumentation.md)):** every `adapter` folder runs each port operation it performs and each call it makes into the application inside a secret-free direct `tracing` span with a structured outcome event (plus setting-named deadline, retry, bound, and lease events).
  No adapter measures, stores, or reports any duration or timer (zero `Instant::now()`, `.elapsed()`, `duration_micros`, `duration_millis`, or telemetry-only `MonotonicSample`; the collector timestamps span starts and events, and durations are calculated by readers).
  Adapter tests in `#[cfg(test)]` capture and assert required instrumentation exclusively through `L0` `ct-test-support` (`telemetry-capture/capture` housed in native-host-only `[dev-dependencies]` `ct-test-support` with `features = ["test-support"]`, excluded from `L0` `wasm32` via `--exclude ct-test-support`, zero local `tracing::Subscriber`, `set_global_default`/`set_default`/`with_default`/`rebuild_interest_cache`, or capture harness per [telemetry-capture.md](../../agents/standards/testing/tests/telemetry-capture.md)).
- **Concretes report nothing:** cryptographic, cipher, KDF, hashing, signature, chain-forms, KEM, envelope, and delivery-proof `concrete` packages emit zero `tracing` spans or events and carry zero `tracing` or `ct-test-support` (`telemetry-capture`) dependencies or test assertions.

## Remaining OS & Saga-Custody Process-Boundary Adapters (`process-and-custody-adapters` — `4` `L1-CT` `torrent-core` + `1` `L2` `host-platform`)

Refines `L1-CT` `torrent-core` `adapter-clock-os`, `adapter-filesystem-os`, `adapter-idempotency-store-redb`, and `adapter-at-rest-cipher-aes-gcm` (`4` `L1-CT` OS/saga adapters) together with `L2` `host-platform` `adapter-operator-escalation-ipc` (`1` `L2` daemon IPC escalation adapter implementing neutralized `L1-CT` `operator-escalation-port`; `5` adapter packages total, `20` flat node folders; zero `bench.rs`).

Split `IClockPort` contract on `adapter-clock-os` (`XA-06@v3`, `XA-10@v3`): reading the time returns directly with no deadline, while waiting before a retry is a separate method that returns a future and has a deadline.
In `adapter-clock-os`, `TimerUnavailable` is removed and `CallDeadlineExceeded` is removed from time reads (along with their tests); a read may still be refused for a clock the caller is not permitted to read or a time outside the valid range.

```
packages/
  [L1-CT] adapter-clock-os/           Cargo.toml, src/lib.rs, fuzz/Cargo.toml (L1-CT torrent-core OS direct wall-clock & monotonic reads with no deadline [XA-06@v3], & separate cancel-safe future retry-backoff wait with deadline [XA-10@v3] IClockPort adapter)
    src/settings/                     holder-scoped ClockAuthorityScope & operational retry-wait deadline admission (+ fuzz/fuzz_targets/settings.rs) [XA-06@v3, XA-10@v3]
    src/declaration/                  static ClockDeclaration (ClockIdentifier::OsClock) & monotonic authority-scope narrowing [XA-06@v3, XA-10@v3]
    src/error/                        thread-safe OsClockError confining unpermitted-clock/out-of-range read refusals & retry-wait deadline failures (0 TimerUnavailable; 0 CallDeadlineExceeded on reads) [XA-06@v3, XA-10@v3]
    src/adapter/                      IClockPort direct time reads (no deadline) & async retry-wait future with deadline; 0 measured durations; producer/consumer & port-contract runners [XA-06@v3, XA-10@v3]
  [L1-CT] adapter-filesystem-os/      Cargo.toml, src/lib.rs, fuzz/Cargo.toml (L1-CT torrent-core holder-scoped principal-permissioned directories & same-volume atomic temp-then-rename neutralized IFilesystemPort adapter; 0 idempotency-store-port inner selection)
    src/settings/                     holder-scoped FilesystemHolderScope root, deadline, & max-I/O admission (+ fuzz/fuzz_targets/settings.rs) [SI-05@v2, PR-04@v2]
    src/declaration/                  static FilesystemDeclaration (FilesystemIdentifier::Os) across 9 XDG base host scopes + ExtensionPrivateStore + canonicalized ConsentedExternalPathGrant/ProvisionalBackupSwap (PackageManagerConfigScope & ProjectConfigReadWrite Retired 2027-01-01) & compensable/resumable finality [SI-05@v2, PR-04@v2]
    src/error/                        thread-safe OsFilesystemError preserving unconsumed single-use/secret wrappers (L0 ct-boundary-wrappers) & confining OS I/O/permission errors [SI-05@v2, PR-04@v2]
    src/adapter/                      IFilesystemPort (zero-symlink principal-permissioned directories, canonicalized ConsentedExternalPathGrant ProvisionalBackupSwap, {holder_root}/tmp/ .tmp/.bak atomic rename, Fresh/ResumeByKey; 0 measured durations) + contract runners [SI-05@v2, PR-04@v2]
  [L1-CT] adapter-idempotency-store-redb/ Cargo.toml, src/lib.rs, fuzz/Cargo.toml (L1-CT torrent-core redb 4.3.0 monotonic FencingToken lease, encrypted single-use custody, & @vN BS33 data-only outcome IIdempotencyStorePort adapter)
    src/settings/                     holder-scoped IdempotencyNamespace, lease/retention bounds, & call-deadline admission (+ fuzz/fuzz_targets/settings.rs) [XA-03@v2]
    src/declaration/                  static IdempotencyStoreDeclaration (IdempotencyStoreIdentifier::Redb) with fixed inner clock-port, filesystem-port, & at-rest-cipher-port selections [XA-03@v2, CR-07@v3]
    src/error/                        thread-safe RedbIdempotencyStoreError preserving inner ClockError, FilesystemError, & AtRestCipherError and unconsumed L0 ct-boundary-wrappers single-use custody slots [XA-03@v2, CR-07@v3]
    src/adapter/                      IIdempotencyStorePort over private redb stage_leases_and_outcomes & saga_runs tables (L0 ct-canonical-frame @vN BS33 outcomes, 0 stored errors, 0 measured durations) + contract runners [XA-03@v2, CR-07@v3]
  [L1-CT] adapter-at-rest-cipher-aes-gcm/ Cargo.toml, src/lib.rs, fuzz/Cargo.toml (L1-CT torrent-core RustCrypto aes-gcm authenticated secret/single-use custody & deterministic erasure IAtRestCipherPort adapter)
    src/settings/                     holder-scoped DeviceCustodyRole, AtRestCustodyPurpose, & call-deadline admission (+ fuzz/fuzz_targets/settings.rs) [CR-07@v3, IW-05@v3]
    src/declaration/                  static AtRestCipherDeclaration (AtRestCipherIdentifier::Aes256Gcm) refusing MemoryOnly secrets & declaring inner entropy-port and clock-port selections [CR-07@v3, IW-05@v3]
    src/error/                        thread-safe Aes256GcmAtRestError preserving inner EntropyError/ClockError & unconsumed AtRestRecoverableInput wrappers [CR-07@v3, IW-05@v3]
    src/adapter/                      IAtRestCipherPort Seal/Open/Erase over private aes-gcm + zeroize key-slot erasure & Reader role confinement (0 measured durations) + contract runners [CR-07@v3, IW-05@v3]
  [L2] adapter-operator-escalation-ipc/ Cargo.toml, src/lib.rs, fuzz/Cargo.toml (L2 host-platform key-deduplicated resumable unresolvable-lease & compensation-failure neutralized IOperatorEscalationPort adapter; package redirect/toolchain variants Retired 2027-01-01)
    src/settings/                     escalation sink endpoint, pre-parse frame bounds, & call-deadline admission (+ fuzz/fuzz_targets/settings.rs) [XA-04@v4, RO-05@v2]
    src/declaration/                  static OperatorEscalationMemberDeclaration (OperatorEscalationIdentifier::Ipc, Resumable) declaring inner L1-CT idempotency-store-port & clock-port selections [XA-03@v2, XA-04@v4, RO-05@v2]
    src/error/                        secret-free IpcOperatorEscalationError preserving inner IdempotencyStoreError & ClockError with closed neutral DegradedDependencyKind/OperatorRecoveryAction [XA-04@v4, RO-05@v2]
    src/adapter/                      IOperatorEscalationPort escalate_incident & reconcile_incident over L0 ct-canonical-frame BS33 framing, injected idempotency-store-port/call, & clock-port/call (0 measured durations) + contract runners [XA-03@v2, XA-04@v4, RO-05@v2]
```

## Classical Hashing, Classical KDF, and Payload-Cipher Thin Concretes (`cryptographic-and-process-concretes`)

Refines `concrete-hashing-blake3-bao`, `concrete-kdf-blake3-keyed`, and `concrete-cipher-aes-256-ctr` (`3` thin concrete packages, `12` flat node folders; each `concrete` folder declares external `src/concrete/bench.rs`).

```
packages/
  concrete-hashing-blake3-bao/        Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BLAKE3 1.8.7 / Bao 0.13.1 1 KiB-leaf IHashingPort concrete for classical Base ciphertext/sidecar suites)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-02@v2]
    src/declaration/                  static HashingMemberDeclaration (HashingIdentifier::Blake3Bao, Classical128; Option C1 refuses PlaintextPublic & ClaimSet) [CR-02@v2, CR-11]
    src/error/                        thread-safe Blake3BaoError confining blake3/bao failures & preserving unconsumed SingleUseWrapper inputs [CR-02@v2]
    src/concrete/                     synchronous IHashingPort over private blake3 + bao + contract runners (+ src/concrete/bench.rs) [CR-02@v2, CR-11, E93]
  concrete-kdf-blake3-keyed/          Cargo.toml, src/lib.rs, fuzz/Cargo.toml (classical Base BLAKE3 keyed-derivation IKdfPort concrete; refuses DualPrfCombine & PQ profiles)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-05@v2]
    src/declaration/                  static KdfMemberDeclaration (KdfIdentifier::Blake3Keyed, DomainSeparatedDerivation only, classical Base profiles) [CR-05@v2, CR-11]
    src/error/                        thread-safe Blake3KeyedKdfError confining framing/derivation failures & recovering KdfUnconsumedInputs [CR-05@v2]
    src/concrete/                     synchronous IKdfPort over private blake3::derive_key/keyed_hash & L0 ct-canonical-frame (BS33, zero alloy-*) + contract runners (+ src/concrete/bench.rs) [CR-05@v2, CR-11, E93]
  concrete-cipher-aes-256-ctr/        Cargo.toml, src/lib.rs, fuzz/Cargo.toml (RustCrypto aes/ctr AES-256-CTR 64-bit IV || 64-bit checked-overflow block-counter ICipherPort concrete)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-01]
    src/declaration/                  static CipherMemberDeclaration (CipherIdentifier::Aes256Ctr, 64/64 disjoint counter blocks refusing 96/32, 2^68 byte extent) [CR-01]
    src/error/                        thread-safe Aes256CtrError over counter-window overflow/alignment refusals & single-use key/IV move recovery [CR-01, CR-07@v3]
    src/concrete/                     synchronous ICipherPort over private aes + ctr + zeroize keystream buffers + contract runners (+ src/concrete/bench.rs) [CR-01, CR-07@v3, E93]
```

## Remaining Signature and Chain-Forms Thin Concretes (`signature-and-chain-forms-concretes`)

Refines the remaining `7` of `8` `ISignaturePort` concretes (`3` hedged concretes taking `entropy-port` in narrow `deps` with `src/concrete/bench.rs`, and `4` deterministic classical concretes holding **zero** `entropy-port` in `deps` and zero `bench.rs`) and both zero-setting `IChainFormsPort` concretes (`9` thin concrete packages, `36` flat node folders).

Normative `CT-KEY-COMMIT-V1` key-commitment verification (`CR-03@v2`, `LC-13`, `S42`, owned once in `L0` `ct-crypto-merkle`): every `L1-CT` `concrete-signature-*` package verifies `SigningKeyView::public_key_commitment` (against the derived public key) and `VerifyingKeyView::key_commitment` (against `VerifyingKeyView::public_key_bytes`) via `L0` `ct-crypto-merkle` (`concrete-signature-ml-dsa-65` and `concrete-signature-composite-mldsa{87,65}-p384` additionally wrapping `L0` `ct-crypto-mldsa` `FIPS 204` `ML-DSA-87`/`65`) or lockfile-pinned `tiny-keccak` (`features = ["cshake"]`, zero vendor type leakage, preserving `SignatureCollaboratorSet::None` on deterministic concretes with zero `hashing-port` collaborator).
Each `bytes64` (`512`-bit / `64`-byte non-zero) commitment is computed via `NIST SP 800-185` `cSHAKE256(X, L = 512, N = b"", S = b"CT-KEY-COMMIT-V1")` (`tiny_keccak::CShake::v256(b"", KEY_COMMITMENT_DOMAIN_TAG)`) over `X = SignatureSchemeId::frame_commitment_preimage(public_key_bytes)` (`b"CT-KEY-COMMIT-V1" ‖ u16be(scheme_id) ‖ u32be(|pk|) ‖ pk`), where empty `N = b""` respects NIST SP 800-185 and non-empty `S = b"CT-KEY-COMMIT-V1"` enforces `bytepad` + `0x04` `cSHAKE` domain padding rather than collapsing to `SHAKE256` (`0x1F`), so every `L0` verifier and `L1-CT` `concrete-signature-*` concrete computes bit-for-bit identical `bytes64` commitments.

```
packages/
  concrete-signature-ml-dsa-65/       Cargo.toml, src/lib.rs, fuzz/Cargo.toml (L1-CT wrapper over L0 ct-crypto-mldsa pure-Rust fips204 0.5.2 Category 3 ML-DSA-65 hedged ISignaturePort concrete; ctx <= 255 B)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-03@v2]
    src/declaration/                  static MlDsa65Declaration (SignatureIdentifier::MlDsa65, RandomSource, fixed 32 B inner entropy-port selection) [CR-03@v2, LC-13]
    src/error/                        MlDsa65Error preserving inner EntropyError & unconsumed SingleUseSigningMaterial [CR-03@v2]
    src/concrete/                     Send-future ISignaturePort over L0 ct-crypto-mldsa + L0 ct-crypto-merkle CT-KEY-COMMIT-V1 + ACVP/Wycheproof vectors + contract runners (+ src/concrete/bench.rs) [CR-03@v2, LC-13, E93]
  concrete-signature-composite-mldsa87-p384/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (RFC 10073 OID .49 Category 5 MLDSA87-ECDSA-P384-SHA512 hedged ISignaturePort concrete)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-03@v2, S40]
    src/declaration/                  static CompositeMlDsa87P384Declaration (CompositeExclusiveNoComponentReuse S40, fixed inner entropy-port selection) [CR-03@v2, LC-13, S40]
    src/error/                        CompositeMlDsa87P384Error preserving inner EntropyError & component-isolation refusals [CR-03@v2, S40]
    src/concrete/                     Send-future ISignaturePort over L0 ct-crypto-mldsa + private p384 + sha2 (SHA-512) + L0 ct-crypto-merkle CT-KEY-COMMIT-V1 + contract runners (+ src/concrete/bench.rs) [CR-03@v2, LC-13, S40, E93]
  concrete-signature-composite-mldsa65-p384/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (RFC 10073 OID .46 Category 3 MLDSA65-ECDSA-P384-SHA512 hedged ISignaturePort concrete)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-03@v2, S40]
    src/declaration/                  static CompositeMlDsa65P384Declaration (CompositeExclusiveNoComponentReuse S40, fixed inner entropy-port selection) [CR-03@v2, LC-13, S40]
    src/error/                        CompositeMlDsa65P384Error preserving inner EntropyError & component-isolation refusals [CR-03@v2, S40]
    src/concrete/                     Send-future ISignaturePort over L0 ct-crypto-mldsa + private p384 + sha2 (SHA-512) + L0 ct-crypto-merkle CT-KEY-COMMIT-V1 + contract runners (+ src/concrete/bench.rs) [CR-03@v2, LC-13, S40, E93]
  concrete-signature-ed25519/         Cargo.toml, src/lib.rs, fuzz/Cargo.toml (deterministic RFC 8032 Ed25519 ISignaturePort concrete; 0 entropy-port in deps)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-03@v2]
    src/declaration/                  static Ed25519Declaration (SignatureIdentifier::Ed25519, SignatureCollaboratorSet::None, 0 rotation authority) [CR-03@v2, IW-07, LC-13]
    src/error/                        Ed25519Error confining ed25519-dalek failures & preserving SingleUseSigningMaterial [CR-03@v2]
    src/concrete/                     Send-future ISignaturePort over private ed25519-dalek + tiny-keccak (cshake) CT-KEY-COMMIT-V1 + Wycheproof vectors + contract runners [CR-03@v2, IW-07, LC-13]
  concrete-signature-secp256k1/       Cargo.toml, src/lib.rs, fuzz/Cargo.toml (deterministic RFC 6979 secp256k1 ISignaturePort concrete; Stage-1 Base layer only, 0 rotation/migration authority X33, 0 entropy-port)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-03@v2, X33]
    src/declaration/                  static Secp256k1Declaration (SignatureCollaboratorSet::None, Base layer only, 0 recovery, 0 rotation/migration authority X33) [CR-03@v2, IW-07, LC-13, X33]
    src/error/                        Secp256k1Error confining k256/alloy-signer failures & preserving SingleUseSigningMaterial [CR-03@v2, X33]
    src/concrete/                     Send-future ISignaturePort over private k256/alloy-signer + tiny-keccak (cshake) CT-KEY-COMMIT-V1 + Wycheproof vectors + contract runners [CR-03@v2, IW-07, LC-13, X33]
  concrete-signature-p256/            Cargo.toml, src/lib.rs, fuzz/Cargo.toml (deterministic RFC 6979 ECDSA P-256 ISignaturePort concrete; LC08 attestations & Base/voucher layers, 0 entropy-port)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-03@v2, LC08]
    src/declaration/                  static P256Declaration (SignatureIdentifier::P256, SignatureCollaboratorSet::None, LC08 upstream attestation scoping) [CR-03@v2, IW-07, LC-13, LC08]
    src/error/                        P256Error confining RustCrypto p256 failures & preserving SingleUseSigningMaterial [CR-03@v2, LC08]
    src/concrete/                     Send-future ISignaturePort over private p256 + tiny-keccak (cshake) CT-KEY-COMMIT-V1 + Wycheproof vectors + contract runners [CR-03@v2, IW-07, LC-13, LC08]
  concrete-signature-p384/            Cargo.toml, src/lib.rs, fuzz/Cargo.toml (deterministic RFC 6979 ECDSA P-384 ISignaturePort concrete; LC08 attestations & Base/voucher layers, 0 entropy-port)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-03@v2, LC08]
    src/declaration/                  static P384Declaration (SignatureIdentifier::P384, SignatureCollaboratorSet::None, LC08 upstream attestation scoping) [CR-03@v2, IW-07, LC-13, LC08]
    src/error/                        P384Error confining RustCrypto p384 failures & preserving SingleUseSigningMaterial [CR-03@v2, LC08]
    src/concrete/                     Send-future ISignaturePort over private p384 + tiny-keccak (cshake) CT-KEY-COMMIT-V1 + Wycheproof vectors + contract runners [CR-03@v2, IW-07, LC-13, LC08]
  concrete-chain-forms-evm/           Cargo.toml, src/lib.rs, fuzz/Cargo.toml (L1-CT Stage-1 Base bytes20 principal, 256-bit EVM ABI transcript, & EIP-712 explicit-IntentNonce IChainFormsPort concrete separating L0 ct-core-types HashCardProduct/ClaimVoucherProduct from L1-CT 20-slot BS33 chaintorrent-products::DeploymentHashCardProduct zero alloy-*)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-09, LC-13]
    src/declaration/                  static EvmChainFormsDeclaration (ChainFormsIdentifier::Evm, EvmWords256, eip155:<chain_id>, 0 signature-concrete dep) [CR-09, LC-13, BS33, S32, X33]
    src/error/                        EvmChainFormsError preserving unconsumed single-use allocation/voucher/intent wrappers [CR-09, LC-13, BS33, X33]
    src/concrete/                     synchronous IChainFormsPort (5 cohesive ops) over L0 ct-core-types (15-slot HashCardProduct, 11-slot ClaimVoucherProduct w/ claimant_key_commitment_64B), L1-CT chaintorrent-products (20-slot BS33 DeploymentHashCardProduct zero alloy-*, binding (card_id_64B, target_member_index)), & L1-CT ct-canonical-codec-evm (private alloy-primitives/alloy-sol-types) + contract runners [CR-09, LC-13, BS33, S32, X33]
  concrete-chain-forms-pq/            Cargo.toml, src/lib.rs, fuzz/Cargo.toml (L1-CT Stage-2 TorrentChain / Chain_PQ bytes64 native principal LC04, 512-bit QRVM transcript BS33, & chainpq:<chain_id> ML-DSA-87 intent BS32 IChainFormsPort concrete over L0 ct-chain-boundary Handoff 1, zero L1-TC or alloy-* dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-09, LC-13, LC04]
    src/declaration/                  static PqChainFormsDeclaration (ChainFormsIdentifier::Pq, PqWords512, chainpq:<chain_id> ML-DSA-87-only authority BS32/X33) [CR-09, LC-13, LC04, BS32, BS33, S32, X33]
    src/error/                        PqChainFormsError preserving unconsumed single-use allocation/voucher/intent wrappers [CR-09, LC-13, LC04, BS32, BS33, X33]
    src/concrete/                     synchronous IChainFormsPort (5 cohesive ops) over L0 ct-canonical-frame (BS33, zero alloy-*), L0 ct-chain-boundary (Handoff 1), L0 ct-core-types (claimant_key_commitment_64B), & L1-CT chaintorrent-products (20-slot BS33 DeploymentHashCardProduct zero alloy-*) + contract runners [CR-09, LC-13, LC04, BS32, BS33, S32, X33]
```

## Credential-KEM Thin Concretes (`kem-concretes`)

Refines `concrete-kem-c12-mp-cat3`, `concrete-kem-dual-c12-bls12-381`, and `concrete-kem-bb1-{bls12-381-arkworks,bls12-381-halo2curves,bn254-arkworks,bn254-halo2curves}` (`6` `L1-CT` thin concrete packages, `24` flat node folders; each `concrete` declares external `src/concrete/bench.rs`; pure-PQ `c12-mp-cat3` carries **zero** `pairing-capability` dep and classical `bb1-*` carries **zero** `ct-lattice-prover` or `ct-lattice-verify` dep).

```
packages/
  concrete-kem-c12-mp-cat3/           Cargo.toml, src/lib.rs, fuzz/Cargo.toml (Category 3 [MP12] Module-LWE IdentityScope::Asset IKemPort concrete over L1-CT ct-lattice-prover/c12_mp_kem importing L0 ct-lattice-verify; 0 pairing dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-08]
    src/declaration/                  static C12MpCat3Declaration (KemIdentifier::C12MpCat3, AssetOnly, O(1) capsule R01, unbounded reissue R09, inner entropy/hashing/kdf) [CR-08, CD-08, R01, R09]
    src/error/                        C12MpCat3Error preserving inner EntropyError, HashingError, & KdfError and single-use move recovery [CR-08, CD-08]
    src/concrete/                     Send-future IKemPort (T_0 R_Z-erased setup, e_{rest} a_head, 1D coset reissue, 0 B FO check) + contract runners (+ src/concrete/bench.rs) [CR-08, CD-08, EC-06, R01, R09, E93]
  concrete-kem-dual-c12-bls12-381/    Cargo.toml, src/lib.rs, fuzz/Cargo.toml (Alternative D C11a + C12-MP KMAC256 dual-PRF IdentityScope::Entitlement IKemPort concrete; S32)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-08, S32]
    src/declaration/                  static DualC12Bls12_381Declaration (EntitlementOnly CD-08 grant refusal, DualCombiner CShake256Wide, inner entropy/hashing/kdf) [CR-08, CD-08, R01, R09, S32]
    src/error/                        DualC12Bls12_381Error preserving inner EntropyError, HashingError, & KdfError and single-use move recovery [CR-08, CD-08, S32]
    src/concrete/                     Send-future IKemPort over L1-CT ct-lattice-prover/c12_mp_kem + bb1_kem + bls12_381_arkworks + cshake256_scalar + kdf-port + contract runners (+ src/concrete/bench.rs) [CR-08, CD-08, EC-06, R01, R09, S32, E93]
  concrete-kem-bb1-bls12-381-arkworks/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BLS12-381 arkworks Boneh-Boyen AssetAndEntitlement IKemPort concrete; 0 ct-lattice-prover dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-08]
    src/declaration/                  static Bb1Bls12_381ArkworksDeclaration (AssetAndEntitlement, ClassicalPairing Keccak256/Bls12_381CfrgEip2537, inner entropy/hashing/kdf) [CR-08, CD-08, EC-06, R01, R09]
    src/error/                        Bb1Bls12_381ArkworksError preserving inner EntropyError, HashingError, & KdfError and single-use move recovery [CR-08, CD-08]
    src/concrete/                     Send-future IKemPort over pairing-protocol-capability/bb1_kem + bls12_381_arkworks + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-08, CD-08, EC-06, R01, R09, E93]
  concrete-kem-bb1-bls12-381-halo2curves/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BLS12-381 published chaintorrent-halo2curves Boneh-Boyen AssetAndEntitlement IKemPort concrete; 0 ct-lattice-prover dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-08]
    src/declaration/                  static Bb1Bls12_381Halo2curvesDeclaration (AssetAndEntitlement, ClassicalPairing Keccak256/Bls12_381CfrgEip2537, inner entropy/hashing/kdf) [CR-08, CD-08, EC-06, R01, R09]
    src/error/                        Bb1Bls12_381Halo2curvesError preserving inner EntropyError, HashingError, & KdfError and single-use move recovery [CR-08, CD-08]
    src/concrete/                     Send-future IKemPort over pairing-protocol-capability/bb1_kem + bls12_381_halo2curves + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-08, CD-08, EC-06, R01, R09, E93]
  concrete-kem-bb1-bn254-arkworks/    Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BN254 arkworks Boneh-Boyen AssetAndEntitlement IKemPort concrete; 0 ct-lattice-prover dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-08]
    src/declaration/                  static Bb1Bn254ArkworksDeclaration (AssetAndEntitlement, ClassicalPairing Keccak256/Bn254Eip197, inner entropy/hashing/kdf) [CR-08, CD-08, EC-06, R01, R09]
    src/error/                        Bb1Bn254ArkworksError preserving inner EntropyError, HashingError, & KdfError and single-use move recovery [CR-08, CD-08]
    src/concrete/                     Send-future IKemPort over pairing-protocol-capability/bb1_kem + bn254_arkworks + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-08, CD-08, EC-06, R01, R09, E93]
  concrete-kem-bb1-bn254-halo2curves/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BN254 published chaintorrent-halo2curves Boneh-Boyen AssetAndEntitlement IKemPort concrete; 0 ct-lattice-prover dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-08]
    src/declaration/                  static Bb1Bn254Halo2curvesDeclaration (AssetAndEntitlement, ClassicalPairing Keccak256/Bn254Eip197, inner entropy/hashing/kdf) [CR-08, CD-08, EC-06, R01, R09]
    src/error/                        Bb1Bn254Halo2curvesError preserving inner EntropyError, HashingError, & KdfError and single-use move recovery [CR-08, CD-08]
    src/concrete/                     Send-future IKemPort over pairing-protocol-capability/bb1_kem + bn254_halo2curves + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-08, CD-08, EC-06, R01, R09, E93]
```

## Recipient, `Alternative D`, and `Q17g` Pairwise Envelope Thin Concretes (`envelope-concretes`)

Refines all `9` `L1-CT` `IEnvelopePort` thin concrete packages (`36` flat node folders; each `concrete` declares external `src/concrete/bench.rs`; pure-PQ `mlwe-{cat5,cat3}` and `Q17g` `ml-kem-{1024,1024-p384}` carry **zero** `pairing-capability` dep; `ml-kem-{1024,1024-p384}` carries **zero** `ct-lattice-prover`, **zero** `ct-lattice-verify`, and **zero** `hashing-port` dep; `dual-mlwe-elgamal-bls12-381` consumes `kdf-port`; classical `elgamal-*` carries **zero** `ct-lattice-prover` and **zero** `kdf-port` dep).

```
packages/
  concrete-envelope-mlwe-cat5/        Cargo.toml, src/lib.rs, fuzz/Cargo.toml (Category 5 Module-LWE recipient (seed_B, t_B), 0x09 T1 PoP, & stream-mask IEnvelopePort concrete; 0 pairing dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-04]
    src/declaration/                  static MlweCat5EnvelopeDeclaration (EnvelopeIdentifier::MlweCat5, RecipientDelivery, inner entropy/hashing/kdf) [CR-04, LC-08]
    src/error/                        MlweCat5EnvelopeError preserving inner EntropyError/HashingError/KdfError & unconsumed WrapCoinsProduct [CR-04, CR-07@v3]
    src/concrete/                     Send-future IEnvelopePort over L1-CT ct-lattice-prover/mlwe_envelope_pop (importing L0 ct-lattice-verify 0x09 T1 PoP verifier) + contract runners (+ src/concrete/bench.rs) [CR-04, CR-07@v3, LC-08, E93]
  concrete-envelope-mlwe-cat3/        Cargo.toml, src/lib.rs, fuzz/Cargo.toml (Category 3 Module-LWE recipient (seed_B, t_B), 0x09 T1 PoP, & stream-mask IEnvelopePort concrete; 0 pairing dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-04]
    src/declaration/                  static MlweCat3EnvelopeDeclaration (EnvelopeIdentifier::MlweCat3, RecipientDelivery, inner entropy/hashing/kdf) [CR-04, LC-08]
    src/error/                        MlweCat3EnvelopeError preserving inner EntropyError/HashingError/KdfError & unconsumed WrapCoinsProduct [CR-04, CR-07@v3]
    src/concrete/                     Send-future IEnvelopePort over L1-CT ct-lattice-prover/mlwe_envelope_pop (importing L0 ct-lattice-verify 0x09 T1 PoP verifier) + contract runners (+ src/concrete/bench.rs) [CR-04, CR-07@v3, LC-08, E93]
  concrete-envelope-ml-kem-1024/      Cargo.toml, src/lib.rs, fuzz/Cargo.toml (Q17g 0x0042 FIPS 203 ML-KEM-1024 pairwise reader-pairing IEnvelopePort concrete; 0 ct-lattice-prover/pairing/hashing dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-04, IW-05@v3]
    src/declaration/                  static MlKem1024EnvelopeDeclaration (PairwiseDevicePairing 0x0042, holder_seed forbidden, MemoryOnly dk_pair, inner entropy/kdf) [CR-04, IW-05@v3, X33]
    src/error/                        MlKem1024EnvelopeError preserving inner EntropyError/KdfError & unconsumed WrapCoinsProduct [CR-04, CR-07@v3, IW-05@v3]
    src/concrete/                     Send-future IEnvelopePort over private ml-kem (FIPS 203 §7.2 ek check, hedged coin m X33, dk_pair/m zeroize) + contract runners (+ src/concrete/bench.rs) [CR-04, CR-07@v3, IW-05@v3, X33, E93]
  concrete-envelope-ml-kem-1024-p384/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (Q17g 0x0051 MLKEM1024-P384 hybrid pairwise reader-pairing IEnvelopePort concrete; 0 ct-lattice-prover/pairing/hashing dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-04, IW-05@v3]
    src/declaration/                  static MlKem1024P384EnvelopeDeclaration (PairwiseDevicePairing 0x0051, holder_seed forbidden, MemoryOnly dk_pair, inner entropy/kdf) [CR-04, IW-05@v3, X33]
    src/error/                        MlKem1024P384EnvelopeError preserving inner EntropyError/KdfError & unconsumed WrapCoinsProduct [CR-04, CR-07@v3, IW-05@v3]
    src/concrete/                     Send-future IEnvelopePort over private ml-kem + p384 (FIPS 203 §7.2 ek, KMAC256 Q17gHybridKem, dk_pair/m zeroize) + contract runners (+ src/concrete/bench.rs) [CR-04, CR-07@v3, IW-05@v3, X33, E93]
  concrete-envelope-dual-mlwe-elgamal-bls12-381/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (Alternative D DualModuleLweBls12_381 recipient & dual-PoP IEnvelopePort concrete consuming kdf-port; S32)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-04, S32]
    src/declaration/                  static DualMlweElgamalDeclaration (RecipientDelivery, AlternativeDDualEntitlement, inner entropy/hashing/kdf) [CR-04, LC-08, S32]
    src/error/                        DualMlweElgamalError preserving inner EntropyError/HashingError/KdfError & unconsumed WrapCoinsProduct [CR-04, CR-07@v3, S32]
    src/concrete/                     Send-future IEnvelopePort over L1-CT ct-lattice-prover/mlwe_envelope_pop (importing L0 ct-lattice-verify) + elgamal_envelope + bls12_381_arkworks + cshake256_scalar + kdf-port + contract runners (+ src/concrete/bench.rs) [CR-04, CR-07@v3, LC-08, S32, E93]
  concrete-envelope-elgamal-bls12-381-arkworks/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BLS12-381 arkworks ElGamal & Schnorr-PoP IEnvelopePort concrete; 0 ct-lattice-prover & 0 kdf-port dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-04]
    src/declaration/                  static ElgamalBls12_381ArkworksDeclaration (RecipientDelivery, Keccak256/Bls12_381CfrgEip2537, inner entropy/hashing only) [CR-04, LC-08]
    src/error/                        ElgamalBls12_381ArkworksError preserving inner EntropyError/HashingError & unconsumed WrapCoinsProduct [CR-04, CR-07@v3]
    src/concrete/                     Send-future IEnvelopePort over pairing-protocol-capability/elgamal_envelope + bls12_381_arkworks + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-04, CR-07@v3, LC-08, E93]
  concrete-envelope-elgamal-bls12-381-halo2curves/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BLS12-381 published chaintorrent-halo2curves ElGamal & Schnorr-PoP IEnvelopePort concrete; 0 ct-lattice-prover & 0 kdf-port dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-04]
    src/declaration/                  static ElgamalBls12_381Halo2curvesDeclaration (RecipientDelivery, Keccak256/Bls12_381CfrgEip2537, inner entropy/hashing only) [CR-04, LC-08]
    src/error/                        ElgamalBls12_381Halo2curvesError preserving inner EntropyError/HashingError & unconsumed WrapCoinsProduct [CR-04, CR-07@v3]
    src/concrete/                     Send-future IEnvelopePort over pairing-protocol-capability/elgamal_envelope + bls12_381_halo2curves + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-04, CR-07@v3, LC-08, E93]
  concrete-envelope-elgamal-bn254-arkworks/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BN254 arkworks ElGamal & Schnorr-PoP IEnvelopePort concrete; 0 ct-lattice-prover & 0 kdf-port dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-04]
    src/declaration/                  static ElgamalBn254ArkworksDeclaration (RecipientDelivery, Keccak256/Bn254Eip197, inner entropy/hashing only) [CR-04, LC-08]
    src/error/                        ElgamalBn254ArkworksError preserving inner EntropyError/HashingError & unconsumed WrapCoinsProduct [CR-04, CR-07@v3]
    src/concrete/                     Send-future IEnvelopePort over pairing-protocol-capability/elgamal_envelope + bn254_arkworks + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-04, CR-07@v3, LC-08, E93]
  concrete-envelope-elgamal-bn254-halo2curves/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BN254 published chaintorrent-halo2curves ElGamal & Schnorr-PoP IEnvelopePort concrete; 0 ct-lattice-prover & 0 kdf-port dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-04]
    src/declaration/                  static ElgamalBn254Halo2curvesDeclaration (RecipientDelivery, Keccak256/Bn254Eip197, inner entropy/hashing only) [CR-04, LC-08]
    src/error/                        ElgamalBn254Halo2curvesError preserving inner EntropyError/HashingError & unconsumed WrapCoinsProduct [CR-04, CR-07@v3]
    src/concrete/                     Send-future IEnvelopePort over pairing-protocol-capability/elgamal_envelope + bn254_halo2curves + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-04, CR-07@v3, LC-08, E93]
```

## Verifiable-Delivery Proof Thin Concretes (`delivery-proof-concretes`)

Refines all `7` `L1-CT` `IDeliveryProofPort` thin concrete packages (`28` flat node folders; each `concrete` declares external `src/concrete/bench.rs`; pure-PQ `lnp22-ve-{cat5,cat3}` carries **zero** `pairing-capability`, `hash-to-scalar-capability`, or `pairing-protocol-capability` dep, and classical `schnorr-*` carries **zero** `ct-lattice-prover` or `ct-lattice-verify` dep).

```
packages/
  concrete-proof-lnp22-ve-cat5/       Cargo.toml, src/lib.rs, fuzz/Cargo.toml (Category 5 E77 exact c_bar = 1 + E84 4-round 512-bit QROM FS 1-step unchained E_n IDeliveryProofPort concrete; 0 outer FS[Pi^t] X31, 0 pairing dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-09]
    src/declaration/                  static Lnp22VeCat5Declaration (OneStepUnchainedEn, c_bar = 1 X29, 0 outer repetitions X31, inner entropy/hashing/chain-forms/kem/envelope) [CR-09, CD-01 to CD-03, CD-08, X29, X31]
    src/error/                        Lnp22VeCat5Error preserving inner collaborator errors & unconsumed ReissueWitnessProduct/WrapCoinsProduct [CR-09, CD-01, CD-02, X29, X31]
    src/concrete/                     Send-future IDeliveryProofPort over L1-CT ct-lattice-prover/lnp22_ve_prover (importing L0 ct-lattice-verify 0x0A Lnp22Ve verifier) + contract runners (+ src/concrete/bench.rs) [CR-09, CD-01 to CD-03, CD-08, X29, X31, E93]
  concrete-proof-lnp22-ve-cat3/       Cargo.toml, src/lib.rs, fuzz/Cargo.toml (Category 3 E77 exact c_bar = 1 + E84 4-round 512-bit QROM FS 1-step unchained E_n IDeliveryProofPort concrete; 0 outer FS[Pi^t] X31, 0 pairing dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-09]
    src/declaration/                  static Lnp22VeCat3Declaration (OneStepUnchainedEn, c_bar = 1 X29, 0 outer repetitions X31, inner entropy/hashing/chain-forms/kem/envelope) [CR-09, CD-01 to CD-03, CD-08, X29, X31]
    src/error/                        Lnp22VeCat3Error preserving inner collaborator errors & unconsumed ReissueWitnessProduct/WrapCoinsProduct [CR-09, CD-01, CD-02, X29, X31]
    src/concrete/                     Send-future IDeliveryProofPort over L1-CT ct-lattice-prover/lnp22_ve_prover (importing L0 ct-lattice-verify 0x0A Lnp22Ve verifier) + contract runners (+ src/concrete/bench.rs) [CR-09, CD-01 to CD-03, CD-08, X29, X31, E93]
  concrete-proof-dual-lnp22-schnorr-bls12-381/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (Alternative D conjunctive shared-T3-digest IDeliveryProofPort concrete; S32)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-09, S32]
    src/declaration/                  static DualLnp22SchnorrDeclaration (ConjunctiveHybridSharedT3Context, EntitlementOnly CD-08 grant refusal, inner entropy/hashing/chain-forms/kem/envelope) [CR-09, CD-01 to CD-03, CD-08, S32, X29, X31]
    src/error/                        DualLnp22SchnorrError preserving inner collaborator errors & unconsumed ReissueWitnessProduct/WrapCoinsProduct [CR-09, CD-01, CD-02, S32, X29, X31]
    src/concrete/                     Send-future IDeliveryProofPort over L1-CT ct-lattice-prover/lnp22_ve_prover + L0 ct-lattice-verify + schnorr_{prover,verifier} + bls12_381_arkworks + cshake256_scalar + contract runners (+ src/concrete/bench.rs) [CR-09, CD-01 to CD-03, CD-08, S32, X29, X31, E93]
  concrete-proof-schnorr-bls12-381-arkworks/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BLS12-381 arkworks E_o-chained Schnorr G2DirectMsm IDeliveryProofPort concrete; 0 ct-lattice-prover dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-09]
    src/declaration/                  static SchnorrBls12_381ArkworksDeclaration (PreviousEnvelopeEoChainedTransfer, Keccak256/Bls12_381CfrgEip2537, inner entropy/hashing/chain-forms/kem/envelope) [CR-09, CD-01 to CD-03, CD-08]
    src/error/                        SchnorrBls12_381ArkworksError preserving inner collaborator errors & unconsumed ReissueWitnessProduct/WrapCoinsProduct [CR-09, CD-01, CD-02]
    src/concrete/                     Send-future IDeliveryProofPort over schnorr_{prover,verifier} + bls12_381_arkworks + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-09, CD-01 to CD-03, CD-08, E93]
  concrete-proof-schnorr-bls12-381-halo2curves/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BLS12-381 published chaintorrent-halo2curves E_o-chained Schnorr G2DirectMsm IDeliveryProofPort concrete; 0 ct-lattice-prover dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-09]
    src/declaration/                  static SchnorrBls12_381Halo2curvesDeclaration (PreviousEnvelopeEoChainedTransfer, Keccak256/Bls12_381CfrgEip2537, inner entropy/hashing/chain-forms/kem/envelope) [CR-09, CD-01 to CD-03, CD-08]
    src/error/                        SchnorrBls12_381Halo2curvesError preserving inner collaborator errors & unconsumed ReissueWitnessProduct/WrapCoinsProduct [CR-09, CD-01, CD-02]
    src/concrete/                     Send-future IDeliveryProofPort over schnorr_{prover,verifier} + bls12_381_halo2curves + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-09, CD-01 to CD-03, CD-08, E93]
  concrete-proof-schnorr-bn254-arkworks/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BN254 arkworks E_o-chained Schnorr G1 + hash-weighted pairing IDeliveryProofPort concrete; 0 ct-lattice-prover dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-09]
    src/declaration/                  static SchnorrBn254ArkworksDeclaration (PreviousEnvelopeEoChainedTransfer, Keccak256/Bn254Eip197, inner entropy/hashing/chain-forms/kem/envelope) [CR-09, CD-01 to CD-03, CD-08]
    src/error/                        SchnorrBn254ArkworksError preserving inner collaborator errors & unconsumed ReissueWitnessProduct/WrapCoinsProduct [CR-09, CD-01, CD-02]
    src/concrete/                     Send-future IDeliveryProofPort over schnorr_{prover,verifier} + bn254_arkworks + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-09, CD-01 to CD-03, CD-08, E93]
  concrete-proof-schnorr-bn254-halo2curves/   Cargo.toml, src/lib.rs, fuzz/Cargo.toml (BN254 published chaintorrent-halo2curves E_o-chained Schnorr G1 + hash-weighted pairing IDeliveryProofPort concrete; 0 ct-lattice-prover dep)
    src/settings/                     zero-setting admission refusing extra configuration keys (+ fuzz/fuzz_targets/settings.rs) [CR-09]
    src/declaration/                  static SchnorrBn254Halo2curvesDeclaration (PreviousEnvelopeEoChainedTransfer, Keccak256/Bn254Eip197, inner entropy/hashing/chain-forms/kem/envelope) [CR-09, CD-01 to CD-03, CD-08]
    src/error/                        SchnorrBn254Halo2curvesError preserving inner collaborator errors & unconsumed ReissueWitnessProduct/WrapCoinsProduct [CR-09, CD-01, CD-02]
    src/concrete/                     Send-future IDeliveryProofPort over schnorr_{prover,verifier} + bn254_halo2curves + keccak256_scalar + contract runners (+ src/concrete/bench.rs) [CR-09, CD-01 to CD-03, CD-08, E93]
```

## Milestone Exit Requirement Traceability

Every requirement identifier named in the milestone Exit criteria of [../milestones/remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md](../milestones/remaining-os-saga-custody-adapters-and-cryptographic-cipher-delivery-thin-concrete-packages.md) is assigned exclusively to its owning Ring 3a adapter or concrete node folders above (zero harness assignments):
- **OS host, saga custody, & escalation adapters:** `XA-06@v3` & `XA-10@v3` (`adapter-clock-os`), `SI-05@v2` & `PR-04@v2` (`adapter-filesystem-os`), `XA-03@v2` (`adapter-idempotency-store-redb`, `adapter-operator-escalation-ipc`), `CR-07@v3` (`adapter-at-rest-cipher-aes-gcm`, `adapter-idempotency-store-redb`, `concrete-cipher-aes-256-ctr`, `concrete-envelope-*`), `IW-05@v3` (`adapter-at-rest-cipher-aes-gcm`, `concrete-envelope-ml-kem-{1024,1024-p384}`), `XA-04@v4` & `RO-05@v2` (`adapter-operator-escalation-ipc`).
- **Hashing, KDF, payload cipher, signatures, & chain-forms:** `CR-01` (`concrete-cipher-aes-256-ctr`), `CR-02@v2` (`concrete-hashing-blake3-bao`), `CR-03@v2` (`concrete-signature-{ml-dsa-65,composite-mldsa87-p384,composite-mldsa65-p384,ed25519,secp256k1,p256,p384}`), `CR-05@v2` (`concrete-kdf-blake3-keyed`), `CR-11` (`concrete-hashing-blake3-bao`, `concrete-kdf-blake3-keyed`), `S40` (`concrete-signature-composite-mldsa{87,65}-p384`), `IW-07` (`concrete-signature-{ed25519,secp256k1,p256,p384}`), `LC08` (`concrete-signature-{p256,p384}`), `LC-13` (`concrete-signature-*`, `concrete-chain-forms-{evm,pq}`), `LC04` & `BS32` (`concrete-chain-forms-pq`), `BS33` (`concrete-chain-forms-{evm,pq}`), `X33` (`concrete-signature-secp256k1`, `concrete-chain-forms-{evm,pq}`, `concrete-envelope-ml-kem-{1024,1024-p384}`).
- **Credential KEM, recipient/`Q17g` envelopes, delivery proofs, & microbenchmarks:** `CR-08`, `CD-08`, `EC-06`, `R01`, & `R09` (`concrete-kem-{c12-mp-cat3,dual-c12-bls12-381,bb1-*}`, plus `CD-08` on `concrete-proof-*`), `CR-04` & `LC-08` (`concrete-envelope-*`, `LC-08` on recipient `mlwe-*`/`dual-*`/`elgamal-*`), `CR-09` (`concrete-chain-forms-{evm,pq}`, `concrete-proof-*`), `CD-01`–`CD-03` (`concrete-proof-*`), `S32` (`concrete-chain-forms-{evm,pq}`, `concrete-kem-dual-c12-bls12-381`, `concrete-envelope-dual-mlwe-elgamal-bls12-381`, `concrete-proof-dual-lnp22-schnorr-bls12-381`), `X29` & `X31` (`concrete-proof-{lnp22-ve-cat5,lnp22-ve-cat3,dual-lnp22-schnorr-bls12-381}`), `E93` (`src/concrete/bench.rs` across the `28` benchmarked concrete packages).

### Requirement Version Changes

- **`XA-06@v3`, `XA-10@v3`:** split `IClockPort` / `adapter-clock-os` so time reads return directly with no deadline (removing `TimerUnavailable` and `CallDeadlineExceeded` on reads) while retry-backoff waiting is a separate future-returning method with a deadline, and enforced adapter-only `tracing` spans/events with zero measured durations.
- **`CR-07@v3`, `IW-05@v3`:** enforced adapter-only `tracing` spans/events with zero measured durations on `L1-CT` `adapter-at-rest-cipher-aes-gcm` and `adapter-idempotency-store-redb`, and removed all telemetry (`tracing` / `ct-test-support` `telemetry-capture`) from `concrete-cipher-aes-256-ctr` and `concrete-envelope-*`.
- **`SI-05@v2`, `PR-04@v2`, `XA-03@v2`, `XA-04@v4`, `RO-05@v2`:** enforced adapter-only `tracing` spans/events with zero measured durations (verified via `L0` `ct-test-support` `telemetry-capture/capture` in `#[cfg(test)]`, `--exclude ct-test-support` on `wasm32`) across `L1-CT` `adapter-filesystem-os` and `adapter-idempotency-store-redb` and `L2` `host-platform` `adapter-operator-escalation-ipc`.
- **`CR-02@v2`, `CR-03@v2`, `CR-05@v2`:** removed all telemetry (`tracing` / `ct-test-support` `telemetry-capture`) from hashing, signature, and KDF concrete packages while preserving `L0` `ct-crypto-merkle` `CT-KEY-COMMIT-V1` `cSHAKE256-512` (`N = b""`, `S = b"CT-KEY-COMMIT-V1"`), `L0` `ct-crypto-mldsa` `ML-DSA-87`/`65` wrapping, and private `tiny-keccak` `cshake` admission across `concrete-signature-*`.

