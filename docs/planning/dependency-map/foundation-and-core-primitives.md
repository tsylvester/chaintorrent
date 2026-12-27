# Dependency Subgroup: Foundation Wrappers, Protocol Products & Algebraic Capabilities

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Root shared-product wrappers (`boundary-wrappers` privately consuming `zeroize` + `tiny-keccak`), fixed canonical-format field and EVM ABI codecs (`canonical-codec` privately wrapping pure-data `alloy-primitives` + `alloy-sol-types` with zero plan-selected implementations and zero leaked vendor types, excluded from workflow orchestrators, `+ fuzz/fuzz_targets/*.rs`), and multi-family protocol boundary products (`protocol-products` defining closed bounded form descriptors, additive-versioned private encodings, encoders, receipt decoders, `proptest` `test-support` generators, and `fuzz/fuzz_targets/<folder>.rs`).
Also owns the single shared workspace test-support telemetry-capture package (`telemetry-capture`, zero workspace package dependencies, exported behind `feature = "test-support"`, built directly on pinned `tracing` `0.1.45`, consumed solely by adapter packages via `[dev-dependencies]` or optional `test-support` with zero non-adapter or production consumers, recording spans/events with collector timestamps and zero durations).
Also owns the concrete-only plan-selectable pure-Rust algebraic-capability packages (`lattice-capability`, `pairing-capability`, `hash-to-scalar-capability` with both `cshake256_scalar` and `keccak256_scalar`, and `pairing-protocol-capability`, declaring deterministic `criterion` `bench.rs` microbenchmarks), mapped at flat `<package>/<folder>` **source-unit** resolution with zero process-boundary dependencies and zero upstream subgroup imports.

---

## Inbound Peer Connections

None (root subgroup).

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `boundary-wrappers/secret_wrapper` | Shared-product: `zeroize`-on-drop secret wrapper, `tiny-keccak` `KMAC256` keyed digest for idempotency fingerprinting without raw-byte exposure, form-descriptor-only `Debug`/`Display`, `test-support` `subtle` constant-time equality | nothing | CR-07, IW-04 secret-wrapper lifecycle, rendering safety, and digest fingerprinting |
| `boundary-wrappers/single_use_wrapper` | Shared-product: move-only `!Clone` single-use wrapper, borrow-only receipt decode, single `commit` consumption on durable store custody or non-irreversible output emission, `test-support` `subtle` constant-time equality | `boundary-wrappers/secret_wrapper` | CR-07, CD-08, FF-04 single-use move-only boundary custody and pre-effect recovery |
| `boundary-wrappers/idempotency_primitives` | Shared-product: `StageIdempotencyKey` carrying issue time, monotonic `FencingToken`, `InputFingerprint`, and additive-versioned data-only settlement outcome-record envelope primitives | `boundary-wrappers/secret_wrapper` | XA-03 idempotency key, lease token, and data-only outcome primitives |
| `canonical-codec/field_frame` | Fixed canonical-format: `FieldFrame` and `ICanonicalWordCodec` (`&self, params, payload`) deterministic field-count/kind framing, 512-bit big-endian vs. little-endian boundary checks (`BS33`), lowest-index form refusals (`proptest` generators + `fuzz/fuzz_targets/field_frame.rs`) | nothing | XA-01, CR-03, CR-04, CR-09, BS33 canonical field-frame bounds and lowest-index kind refusal |
| `canonical-codec/evm_abi` | Fixed canonical-format: `EvmAbiCodec` (`ICanonicalWordCodec`) 32-byte word EVM canonical ABI codec privately wrapping pure-data `alloy-primitives` + `alloy-sol-types` (`FixedBytes<20>` as `bytes20`, two-word `bytes64`, zero leaked vendor types, excluded from orchestrators; `+ fuzz/fuzz_targets/evm_abi.rs`) | `canonical-codec/field_frame` | XA-01, CR-09, LC-13 EVM 32-byte word canonical ABI round trips and malformed-byte rejection |
| `telemetry-capture/capture` | See [telemetry-capture/capture ownership](#telemetry-capturecapture-ownership) below | nothing | RO-04, RO-05, XA-07 shared thread-routed global `tracing::Subscriber`, drop/panic-safe arming guard, `rebuild_interest_cache()`, and unarmed-first-callsite regression proof |
| `protocol-products/deployment_identity` | Shared-product: registry-assigned non-reusable `bytes64` `DeploymentId` (`FF-04`), `CompatibilitySuiteId`, `ParameterSetDigest`, `PrincipalId` (`bytes20` EVM / `bytes64` `Chain_PQ` `LC04`), `EntitlementId`, `IntervalIndex`, `SettlementTierIdentifier` (`Included`, `Soft`, `Hard`, `Settled`), `CAIP-19` `bytes64` `PaymentAssetId`, and `ContentTermsProduct` (`LI-01`) wrappers, encoders, receipt decoders, `proptest` generators, and `fuzz/fuzz_targets/deployment_identity.rs` | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `canonical-codec/field_frame`, `canonical-codec/evm_abi` | IC-05, IC-09, FF-04, LC-04, LC-10, LI-01, XA-01 typed deployment, principal, tier, payment-asset, and content-terms forms |
| `protocol-products/piece_geometry` | Shared-product: `GroupIndex`, piece size, piece-group size, and checked-overflow addressable extent alignment product wrappers, encoders, receipt decoders, `proptest` generators, and `fuzz/fuzz_targets/piece_geometry.rs` | `canonical-codec/field_frame`, `canonical-codec/evm_abi` | CR-01, CR-06, XA-01 deterministic checked-overflow piece and piece-group geometry alignment |
| `protocol-products/merkle_commitment` | See [protocol-products/merkle_commitment ownership](#protocol-productsmerkle_commitment-ownership) below | `boundary-wrappers/secret_wrapper`, `canonical-codec/field_frame`, `canonical-codec/evm_abi` | CR-02, EC-02, SW-04, XA-01 64-byte Merkle root, outboard, slice, and challenge product forms |
| `protocol-products/key_commitment` | Shared-product: `uint16` `SignatureSchemeId`, `bytes64` `HandshakeKeyCommitment`, mandatory `ML-DSA-87` `PqKeyCommitment`, `bytes64` RFC 8785 JCS `DidDocumentAnchor` (`W3C CID v1.0` `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026`), and `0-RTT`-rejecting `TlsProfileDescriptor` (`XA-11` `0x11ED`/`0x11EC` + pinned `ML-DSA-87`) wrappers, encoders, receipt decoders, `test-support` generators, and `fuzz/fuzz_targets/key_commitment.rs` | `boundary-wrappers/secret_wrapper`, `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `protocol-products/deployment_identity` | IW-03, S42, X33, XA-01, XA-11 scheme-tagged `bytes64` key-commitment, DID anchor, and TLS profile forms |
| `protocol-products/swarm_locators` | Shared-product: magnet-sufficient `SwarmLocatorProduct` (`BS20` BitTorrent BTIH/magnet and reserved Merkle-stream `bytes64`-root locator) and source-tagged `CandidatePeerProduct` wrappers, encoders, receipt decoders, `test-support` generators, and `fuzz/fuzz_targets/swarm_locators.rs` | `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `protocol-products/deployment_identity`, `protocol-products/merkle_commitment` | SW-01, SW-02, BS20, XA-01 transport-independent swarm locator and candidate peer-address product forms |
| `protocol-products/credential_forms` | See [protocol-products/credential_forms ownership](#protocol-productscredential_forms-ownership) below | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `protocol-products/deployment_identity` | CR-07, CR-08, CD-08, XA-01 parameter-set, issuance-secret, credential, and reissue-witness forms |
| `protocol-products/capsule_and_key_forms` | Shared-product: `O(1)` supply-independent `CapsuleProduct` (`R01`), secret/single-use `EncapsulatedKeyProduct`, `PieceGroupKeyProduct`, and `SidecarEntryProduct` across `C12-MP` (`cat5`/`cat3`), `BonehBoyen`, and `Alternative D`, encoders, borrow-decoding receipt decoders, `test-support` generators, and `fuzz/fuzz_targets/capsule_and_key_forms.rs` | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `protocol-products/deployment_identity`, `protocol-products/piece_geometry`, `protocol-products/credential_forms` | CR-06, CR-07, CR-08, R01, XA-01 `O(1)` capsule, piece-group key, and sidecar-entry product forms |
| `protocol-products/envelope_and_pop_forms` | Shared-product: `EnvelopeAlgebraIdentifier` (`Module-LWE` `cat5`/`cat3`, `Q17g` `ML-KEM-1024`/`MLKEM1024-P384` `0x0042`/`0x0051`, `Alternative D`, `ElGamal`), `EnvelopePublicKeyProduct`, secret `EnvelopeSecretKeyProduct`, `PopStatementProduct` (`0x09` `T1` PoP, Schnorr PoP, & dual PoP), `EnvelopeProduct`, and single-use `WrapCoinsProduct`, encoders, receipt decoders, `test-support` generators, and `fuzz/fuzz_targets/envelope_and_pop_forms.rs` | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `protocol-products/deployment_identity`, `protocol-products/key_commitment`, `protocol-products/credential_forms` | CR-04, LC-08, IW-05, S32, XA-01 recipient envelope key, PoP, and wrapped-credential product forms |
| `protocol-products/delivery_statements` | See [protocol-products/delivery_statements ownership](#protocol-productsdelivery_statements-ownership) below | `boundary-wrappers/secret_wrapper`, `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `protocol-products/deployment_identity`, `protocol-products/merkle_commitment`, `protocol-products/key_commitment`, `protocol-products/credential_forms`, `protocol-products/envelope_and_pop_forms` | CR-09, CD-01, CD-02, S32, XA-01 mint, resale, grant, and replacement delivery statement and proof forms |
| `protocol-products/intent_and_voucher_forms` | Shared-product: `SignedIntentProduct` (`Base` EIP-712 & `Chain_PQ` `CAIP-2` `chainpq:<chain_id>` 512-bit `ML-DSA-87` `BS32` with explicit `IntentNonce` `X33`) and `ClaimVoucherProduct` (`CT-CLAIM-VOUCHER-V1` `ML-DSA-87` + classical `Base` dual-signed vouchers spending explicit `VoucherNonce` `X33`), encoders, receipt decoders, `test-support` generators, and `fuzz/fuzz_targets/intent_and_voucher_forms.rs` | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `protocol-products/deployment_identity`, `protocol-products/merkle_commitment`, `protocol-products/key_commitment` | LC-13, PC-03, BS32, X33, XA-01 explicit-nonce signed intent and claim-voucher product forms |
| `protocol-products/compatibility_suite` | Shared-product: immutable compatibility-statement and deployment hash-card product wrappers, closed form descriptors, encoders, receipt decoders, `test-support` generators, and `fuzz/fuzz_targets/compatibility_suite.rs` | `canonical-codec/field_frame`, `canonical-codec/evm_abi`, `protocol-products/deployment_identity`, `protocol-products/piece_geometry`, `protocol-products/merkle_commitment`, `protocol-products/key_commitment`, `protocol-products/swarm_locators`, `protocol-products/credential_forms`, `protocol-products/envelope_and_pop_forms`, `protocol-products/delivery_statements` | IC-05, IC-09, CR-06, LI-01, XA-01 compatibility-statement and hash-card form conformance |
| `lattice-capability/ntt_ring` | Algebraic-capability: `ILatticeRingCapability` over `R_p = Z_p[X]/(X^{256}+1)` (`p, q_2 ≡ 5 mod 8` & `d_{zkp}=128` radix-`2^{18}` `uint64` split), 7-layer incomplete negacyclic NTT/INTT, norms, and polynomial packing (zero `pairing` dep); declares `criterion` `bench.rs` | `boundary-wrappers/secret_wrapper`, `canonical-codec/field_frame` | CR-08, CR-09, E93 structured-lattice ring/NTT arithmetic and microbenchmark |
| `lattice-capability/discrete_gaussian` | Algebraic-capability: deterministic `tiny-keccak` `SHAKE256`-seeded constant-time discrete Gaussian, 1D integer coset (`D_{Z, σ, c}`), `CBD_2`, and ternary samplers (`subtle`); declares `criterion` `bench.rs` | `boundary-wrappers/secret_wrapper`, `lattice-capability/ntt_ring` | CR-07, CR-08, E93, E94 constant-time Gaussian/coset samplers and microbenchmark |
| `lattice-capability/mp12_trapdoor` | Algebraic-capability: `[MP12]` (`E78`) `GenTrap` (`R_Z` zeroized), `SampleG`/`SampleD` perturbation sampling, and Planted-Bézout `(1+fg, f)` hint-column capability; declares `criterion` `bench.rs` | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `lattice-capability/ntt_ring`, `lattice-capability/discrete_gaussian` | CR-07, CR-08, E93, E94 `[MP12]` gadget-trapdoor capability and microbenchmark |
| `lattice-capability/c12_mp_kem` | Algebraic-capability: reusable `[MP12]` `C12-MP` KEM operations (`setup`, `issue` with `e_{rest}` & `I_ν` `a_head` reconstruction, 1D coset `reissue` preserving `Φ_1`/`Φ_2` across `∞` hops `R09`, `check_credential`, `SHAKE256` `G_FO` `encapsulate`, 0-byte `FO` `decapsulate` + `KMAC256`) | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `protocol-products/credential_forms`, `protocol-products/capsule_and_key_forms`, `lattice-capability/ntt_ring`, `lattice-capability/discrete_gaussian`, `lattice-capability/mp12_trapdoor` | CR-08, CD-08, E93, E94 shared pure-Rust `C12-MP` KEM capability |
| `lattice-capability/abdlop_commitment` | Algebraic-capability: `E77` (`LNP22`) `ABDLOP` module commitment, binary-decomposition exact (`c_bar = 1, α_slack = 1`) norm gadget, and `E84` 512-bit `cSHAKE256-512` round-chained QROM Fiat–Shamir engine (zero outer `FS[Π^t]` `X31`) | `boundary-wrappers/secret_wrapper`, `canonical-codec/field_frame`, `lattice-capability/ntt_ring`, `lattice-capability/discrete_gaussian` | CR-09, CR-11, X29, X31 `ABDLOP` exact norm gadget and `E84` QROM Fiat–Shamir chain |
| `lattice-capability/mlwe_envelope_pop` | Algebraic-capability: `Module-LWE` `(seed_B, t_B)` keygen, `T1` short-key PoP prover/verifier, and `E81` `I_ν`-omitted stream mask/unmask; declares `criterion` `bench.rs` | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `protocol-products/credential_forms`, `protocol-products/envelope_and_pop_forms`, `lattice-capability/ntt_ring`, `lattice-capability/discrete_gaussian`, `lattice-capability/abdlop_commitment` | CR-04, LC-08 `Module-LWE` recipient envelope, `T1` short-key PoP capability, and microbenchmark |
| `lattice-capability/lnp22_ve_prover` | Algebraic-capability: `E77`+`E84` 1-step unchained `E_n` exact (`c_bar = 1, α_slack = 1`) linear verifiable-encryption prover and 4-round QROM Fiat–Shamir transcript builder (`Regime B` & `Regime A`, zero outer `FS[Π^t]` `X31`); declares `criterion` `bench.rs` | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `protocol-products/deployment_identity`, `protocol-products/key_commitment`, `protocol-products/credential_forms`, `protocol-products/envelope_and_pop_forms`, `protocol-products/delivery_statements`, `lattice-capability/ntt_ring`, `lattice-capability/discrete_gaussian`, `lattice-capability/mp12_trapdoor`, `lattice-capability/c12_mp_kem`, `lattice-capability/abdlop_commitment`, `lattice-capability/mlwe_envelope_pop` | CR-09, CD-01, CD-02, X29, X31 1-step unchained `LNP22` delivery VE prover and microbenchmark |
| `lattice-capability/lnp22_ve_verifier` | Algebraic-capability: `E77`+`E84` 1-step unchained `E_n` exact linear verifiable-encryption reference verifier (`Regime B` & `Regime A`) | `protocol-products/envelope_and_pop_forms`, `protocol-products/delivery_statements`, `lattice-capability/ntt_ring`, `lattice-capability/abdlop_commitment`, `lattice-capability/lnp22_ve_prover` | CR-09, CD-03, X29, X31 1-step unchained `LNP22` delivery VE reference verifier |
| `pairing-capability/pairing_trait` | Algebraic-capability: `IPairingCapability` generic trait (`&self, params, payload` method signatures), curve/verifier-form/target-encoding identifiers, subgroup-checked bounds, and `test-support` generic element builders + pairing conformance runner | `boundary-wrappers/secret_wrapper`, `canonical-codec/evm_abi` | CR-10 algebraic pairing capability surface below pairing concretes |
| `pairing-capability/bn254_arkworks` | Algebraic-capability: BN254 `IPairingCapability` implementation on `ark-bn254`/`ark-ec`/`ark-ff` (`subtle`, `num-bigint` in `dev-dependencies`) with `EIP-196`/`197` encodings and exact `(p^12 - 1)/r` Miller-loop proof; declares `criterion` `bench.rs` | `boundary-wrappers/secret_wrapper`, `canonical-codec/evm_abi`, `pairing-capability/pairing_trait` | CR-10, E93 BN254 `arkworks` exact pairing proof and curve microbenchmarks |
| `pairing-capability/bn254_halo2curves` | Algebraic-capability: BN254 `IPairingCapability` implementation on `halo2curves` with exact `(p^12 - 1)/r` target-group parity; declares `criterion` `bench.rs` | `boundary-wrappers/secret_wrapper`, `canonical-codec/evm_abi`, `pairing-capability/pairing_trait` | CR-10, E93 BN254 `halo2curves` exact pairing parity and curve microbenchmarks |
| `pairing-capability/bls12_381_arkworks` | Algebraic-capability: BLS12-381 `IPairingCapability` implementation on `ark-bls12-381` with `EIP-2537` encodings, exact `(p^12 - 1)/r` exponentiation, and CFRG vectors; declares `criterion` `bench.rs` | `boundary-wrappers/secret_wrapper`, `canonical-codec/evm_abi`, `pairing-capability/pairing_trait` | CR-10, E93 BLS12-381 `arkworks` CFRG proof and curve microbenchmarks |
| `pairing-capability/bls12_381_halo2curves` | Algebraic-capability: BLS12-381 `IPairingCapability` implementation on `halo2curves` with `EIP-2537` and CFRG vector parity; declares `criterion` `bench.rs` | `boundary-wrappers/secret_wrapper`, `canonical-codec/evm_abi`, `pairing-capability/pairing_trait` | CR-10, E93 BLS12-381 `halo2curves` CFRG parity and curve microbenchmarks |
| `hash-to-scalar-capability/scalar_hash_trait` | Algebraic-capability: `IHashToScalarCapability` generic trait mapping domain-tagged bytes into a `params`-named scalar field modulus with zero `pairing` dependency, plus `test-support` builders and conformance runner | `canonical-codec/field_frame` | CR-08, CR-10 `params`-scoped scalar-field mapping trait |
| `hash-to-scalar-capability/cshake256_scalar` | Algebraic-capability: `cSHAKE256-512` domain-tagged wide-reduction scalar-field mapping over `IHashToScalarCapability` for `Chain_PQ` `Alternative D` (`S32`) via `tiny-keccak` (`cshake`) and `crypto-bigint`; declares `criterion` `bench.rs` | `canonical-codec/field_frame`, `hash-to-scalar-capability/scalar_hash_trait` | CR-08, CR-10, CR-11, S32, E93 `cSHAKE256` wide-reduction scalar-field mapping and microbenchmark |
| `hash-to-scalar-capability/keccak256_scalar` | Algebraic-capability: `keccak256` domain-tagged scalar-field mapping implementation over `IHashToScalarCapability` via `tiny-keccak` (`keccak`) and `crypto-bigint` constant-time `U256` modular reduction; declares `criterion` `bench.rs` | `canonical-codec/field_frame`, `hash-to-scalar-capability/scalar_hash_trait` | CR-08, CR-10, CR-11, E93 `keccak256` scalar-field mapping and microbenchmark |
| `pairing-protocol-capability/bb1_kem` | Algebraic-capability: generic depth-one Boneh–Boyen credential KEM arithmetic generic over `IPairingCapability` and `IHashToScalarCapability` | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `protocol-products/credential_forms`, `protocol-products/capsule_and_key_forms`, `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait` | CR-08, CD-08 generic classical Boneh–Boyen KEM operations |
| `pairing-protocol-capability/elgamal_envelope` | Algebraic-capability: generic dual-secret pairing ElGamal recipient envelope and Schnorr proof-of-possession arithmetic generic over `IPairingCapability` and `IHashToScalarCapability` | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `protocol-products/credential_forms`, `protocol-products/envelope_and_pop_forms`, `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait` | CR-04, LC-08 generic classical pairing ElGamal and Schnorr PoP operations |
| `pairing-protocol-capability/schnorr_prover` | Algebraic-capability: generic `E_o`-chained Schnorr Fiat–Shamir mint/transfer prover (`G2`-direct and `BN254` `G2`-first-message forms) and transcript builder generic over `IPairingCapability` and `IHashToScalarCapability` | `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `protocol-products/deployment_identity`, `protocol-products/merkle_commitment`, `protocol-products/key_commitment`, `protocol-products/credential_forms`, `protocol-products/envelope_and_pop_forms`, `protocol-products/delivery_statements`, `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait`, `pairing-protocol-capability/bb1_kem`, `pairing-protocol-capability/elgamal_envelope` | CR-09, CD-01, CD-02 generic classical Schnorr delivery-proof prover |
| `pairing-protocol-capability/schnorr_verifier` | Algebraic-capability: generic dual-form (`G2`-direct MSM and `BN254` hash-weighted pairing-product) Schnorr delivery-proof reference verifier generic over `IPairingCapability` and `IHashToScalarCapability` | `protocol-products/envelope_and_pop_forms`, `protocol-products/delivery_statements`, `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait`, `pairing-protocol-capability/schnorr_prover` | CR-09, CD-03 generic classical Schnorr dual-form reference verifier |

#### telemetry-capture/capture ownership

- Sole workspace test-support package owning the recording `tracing::Subscriber`, its `OnceLock` + `set_global_default` installation (panicking with the `Err` message on failure), `register_callsite -> Interest::sometimes()`, `max_level_hint -> None`, `enabled -> is_current_thread_armed()`, thread-local arming guard disarming on drop and panic unwind with caller target filter and bounded record limit failing the test on overflow, `tracing::callsite::rebuild_interest_cache()` at every arm, consumer-agnostic recorded span/event data types with collector timestamps (zero durations), and deterministic unarmed-first-callsite regression proof ([telemetry-capture.md](../../agents/standards/testing/tests/telemetry-capture.md), [placement.md](../../agents/standards/structure/boundaries/placement.md)).
- Zero workspace package dependencies; built directly on lockfile-pinned `tracing` (`0.1.45`, minimal `std` feature, zero new third-party capture crate under [third-party-capabilities.md](../../agents/standards/families/third-party-capabilities.md)); exports items strictly behind `feature = "test-support"`, consumed solely by adapter packages via `[dev-dependencies]` (or optional `test-support`), with zero non-adapter or production consumers.

#### protocol-products/merkle_commitment ownership

- Defines `CommitmentSchemeId`, `PlaintextRootDisclosureMode` (`Public`/`Keyed`/`Absent`), closed bounded form descriptors (Option C1 universal `CT-MERKLE-512-4K-V1` `4 KiB`-leaf sponge tree and classical `BLAKE3`/`Bao` `1 KiB`-leaf ciphertext/sidecar tree), additive-versioned private canonical encodings, form encoders, and receipt-decoder conformance checks refusing all-zero roots (`XA-01`).
- Exports `proptest`-backed multi-sample seeded form builders and shrinking malformed-encoding generators behind `test-support` plus `fuzz/fuzz_targets/merkle_commitment.rs` with persisted regression replay ([fuzz.md](../../agents/standards/testing/scopes/fuzz.md)).

#### protocol-products/credential_forms ownership

- Defines `IdentityScope` (`Asset`, `Entitlement`), `AlgebraicCapabilityChoice` (`ModuleLweCat5`, `ModuleLweCat3`, `Bls12_381`, `Bn254`, `DualModuleLweBls12_381`), `CredentialForm`, and closed bounded form descriptors (`C12-MP` asset-scope `Module-LWE`, `BonehBoyen` classical curve-parameterized entitlement/escrow-asset scope, and `Alternative D` dual-KEM combiner) for parameter-set public material, single-use issuance secrets, secret credentials, and single-use reissue witnesses wrapped in `boundary-wrappers/{secret_wrapper,single_use_wrapper}`.
- Exports form encoders, borrow-decoding receipt decoders, `proptest`-backed `test-support` multi-sample seeded form builders + shrinking malformed-encoding generators, and `fuzz/fuzz_targets/credential_forms.rs` with persisted regression replay.

#### protocol-products/delivery_statements ownership

- Defines `VerifierForm`, `DeliveryStatementVersion`, `DeliveryPurpose` (`1..=4`), and closed bounded form descriptors for `E_o`-chained `SchnorrFs`, 1-step unchained `E_n` `Lnp22Ve`, and `Alternative D` conjunctive (`AlternativeDConjunctive` `S32`) delivery statements and proofs over `canonical-codec/{field_frame,evm_abi}`.
- Owns additive-versioned private canonical encodings, form encoders, receipt-decoder conformance checks (`XA-01`), `proptest`-backed `test-support` multi-sample seeded form builders + shrinking malformed-encoding generators, and `fuzz/fuzz_targets/delivery_statements.rs` so raw field lists never cross family boundaries.

---

## Dependencies

```mermaid
flowchart TB
    subgraph bw_pkg["boundary-wrappers (shared-product)"]
        direction TB
        bw_sec["boundary-wrappers/secret_wrapper"]
        bw_su["boundary-wrappers/single_use_wrapper"]
        bw_idem["boundary-wrappers/idempotency_primitives"]
        bw_sec --> bw_su
        bw_sec --> bw_idem
    end

    subgraph codec_pkg["canonical-codec (fixed canonical-format)"]
        direction TB
        cc_frame["canonical-codec/field_frame"]
        cc_evm["canonical-codec/evm_abi"]
        cc_frame --> cc_evm
    end

    subgraph tc_pkg["telemetry-capture (test-support)"]
        direction TB
        tc_cap["telemetry-capture/capture"]
    end

    subgraph prod_pkg["protocol-products (shared-product)"]
        direction TB
        pp_dep["protocol-products/deployment_identity"]
        pp_geom["protocol-products/piece_geometry"]
        pp_merk["protocol-products/merkle_commitment"]
        pp_keyc["protocol-products/key_commitment"]
        pp_loc["protocol-products/swarm_locators"]
        pp_cred["protocol-products/credential_forms"]
        pp_capk["protocol-products/capsule_and_key_forms"]
        pp_envp["protocol-products/envelope_and_pop_forms"]
        pp_deliv["protocol-products/delivery_statements"]
        pp_intv["protocol-products/intent_and_voucher_forms"]
        pp_suite["protocol-products/compatibility_suite"]
        pp_dep --> pp_keyc
        pp_dep --> pp_loc
        pp_merk --> pp_loc
        pp_dep --> pp_cred
        pp_cred --> pp_capk
        pp_geom --> pp_capk
        pp_cred --> pp_envp
        pp_keyc --> pp_envp
        pp_envp --> pp_deliv
        pp_merk --> pp_deliv
        pp_keyc --> pp_intv
        pp_merk --> pp_intv
        pp_loc --> pp_suite
        pp_geom --> pp_suite
        pp_keyc --> pp_suite
        pp_deliv --> pp_suite
    end

    subgraph lat_pkg["lattice-capability (pure-PQ algebraic-capability)"]
        direction TB
        lc_ntt["lattice-capability/ntt_ring"]
        lc_dg["lattice-capability/discrete_gaussian"]
        lc_mp["lattice-capability/mp12_trapdoor"]
        lc_c12["lattice-capability/c12_mp_kem"]
        lc_abd["lattice-capability/abdlop_commitment"]
        lc_env["lattice-capability/mlwe_envelope_pop"]
        lc_vep["lattice-capability/lnp22_ve_prover"]
        lc_vev["lattice-capability/lnp22_ve_verifier"]
        lc_ntt --> lc_dg --> lc_mp --> lc_c12
        lc_dg --> lc_abd --> lc_env
        lc_c12 --> lc_vep --> lc_vev
        lc_env --> lc_vep
    end

    subgraph alg_pkg["pairing & scalar algebraic-capability packages"]
        direction TB
        pc_trait["pairing-capability/pairing_trait"]
        pc_bn_ark["pairing-capability/bn254_arkworks"]
        pc_bn_h2c["pairing-capability/bn254_halo2curves"]
        pc_bls_ark["pairing-capability/bls12_381_arkworks"]
        pc_bls_h2c["pairing-capability/bls12_381_halo2curves"]
        h2s_trait["hash-to-scalar-capability/scalar_hash_trait"]
        h2s_cshake["hash-to-scalar-capability/cshake256_scalar"]
        h2s_kec["hash-to-scalar-capability/keccak256_scalar"]
        ppc_bb1["pairing-protocol-capability/bb1_kem"]
        ppc_elg["pairing-protocol-capability/elgamal_envelope"]
        ppc_sp["pairing-protocol-capability/schnorr_prover"]
        ppc_sv["pairing-protocol-capability/schnorr_verifier"]
        pc_trait --> pc_bn_ark
        pc_trait --> pc_bn_h2c
        pc_trait --> pc_bls_ark
        pc_trait --> pc_bls_h2c
        h2s_trait --> h2s_cshake
        h2s_trait --> h2s_kec
        pc_trait --> ppc_bb1
        h2s_trait --> ppc_bb1
        pc_trait --> ppc_elg
        h2s_trait --> ppc_elg
        ppc_bb1 --> ppc_sp --> ppc_sv
        ppc_elg --> ppc_sp
    end

    bw_sec --> pp_dep
    bw_su --> pp_dep
    bw_su --> pp_cred
    cc_evm --> pp_dep
    cc_evm --> pp_geom
    cc_evm --> pp_merk
    bw_sec --> lc_ntt
    cc_frame --> lc_ntt
    pp_capk --> lc_c12
    pp_envp --> lc_env
    pp_deliv --> lc_vep
    bw_sec --> pc_trait
    cc_evm --> pc_trait
    cc_frame --> h2s_trait
    pp_capk --> ppc_bb1
    pp_envp --> ppc_elg
    pp_deliv --> ppc_sp

    subgraph downstream["Downstream Peer Consumers"]
        d_proc["process-and-custody-ports.md"]
        d_crypto["cryptographic-delivery-families.md"]
        d_ledg["ledger-and-swarm-ports.md"]
        d_hostp["host-and-stage-ports.md + 6 split host/CAS/custody/settlement/stage port peers"]
        d_cconc["cryptographic-and-process-concretes.md + 5 split OS-adapter & crypto/delivery concrete peers"]
        d_swad["swarm-and-storage-adapters.md"]
        d_hcad["host-custody-and-submission-adapters.md"]
        d_wf["workflows-and-composition.md"]
        d_shells["shells-services-and-release.md"]
    end

    bw_idem --> d_proc
    pp_suite --> d_proc
    bw_su --> d_crypto
    pp_suite --> d_crypto
    bw_idem --> d_ledg
    pp_suite --> d_ledg
    bw_idem --> d_hostp
    pp_suite --> d_hostp
    bw_idem --> d_cconc
    cc_evm --> d_cconc
    pp_suite --> d_cconc
    lc_vev --> d_cconc
    pc_bls_ark --> d_cconc
    h2s_cshake --> d_cconc
    h2s_kec --> d_cconc
    ppc_sv --> d_cconc
    bw_idem --> d_swad
    cc_evm --> d_swad
    pp_suite --> d_swad
    bw_idem --> d_hcad
    cc_evm --> d_hcad
    pp_suite --> d_hcad
    lc_vev --> d_hcad
    pc_bls_ark --> d_hcad
    h2s_cshake --> d_hcad
    bw_idem --> d_wf
    pp_suite --> d_wf
    bw_idem --> d_shells
    pp_suite --> d_shells
    tc_cap -.->|test-support| d_cconc
    tc_cap -.->|test-support| d_swad
    tc_cap -.->|test-support| d_hcad
```

---

## Outbound Peer Connections

### Export: boundary-wrappers
- **Producers:** `boundary-wrappers/secret_wrapper`, `boundary-wrappers/single_use_wrapper`, `boundary-wrappers/idempotency_primitives`
- **Downstream consumers:**
  - [process-and-custody-ports.md — Import: boundary-wrappers](./process-and-custody-ports.md#import-boundary-wrappers)
  - [cryptographic-delivery-families.md — Import: boundary-wrappers](./cryptographic-delivery-families.md#import-boundary-wrappers)
  - [ledger-and-swarm-ports.md — Import: boundary-wrappers](./ledger-and-swarm-ports.md#import-boundary-wrappers)
  - [host-and-stage-ports.md — Import: boundary-wrappers](./host-and-stage-ports.md#import-boundary-wrappers)
  - [host-service-and-redirect-ports.md — Import: boundary-wrappers](./host-service-and-redirect-ports.md#import-boundary-wrappers)
  - [cas-package-and-ingest-ports.md — Import: boundary-wrappers](./cas-package-and-ingest-ports.md#import-boundary-wrappers)
  - [custody-and-identity-ports.md — Import: boundary-wrappers](./custody-and-identity-ports.md#import-boundary-wrappers)
  - [settlement-and-claim-ports.md — Import: boundary-wrappers](./settlement-and-claim-ports.md#import-boundary-wrappers)
  - [consumption-and-delivery-stage-ports.md — Import: boundary-wrappers](./consumption-and-delivery-stage-ports.md#import-boundary-wrappers)
  - [resolution-install-and-publish-stage-ports.md — Import: boundary-wrappers](./resolution-install-and-publish-stage-ports.md#import-boundary-wrappers)
  - [cryptographic-and-process-concretes.md — Import: boundary-wrappers](./cryptographic-and-process-concretes.md#import-boundary-wrappers)
  - [process-and-custody-adapters.md — Import: boundary-wrappers](./process-and-custody-adapters.md#import-boundary-wrappers)
  - [signature-and-chain-forms-concretes.md — Import: boundary-wrappers](./signature-and-chain-forms-concretes.md#import-boundary-wrappers)
  - [kem-concretes.md — Import: boundary-wrappers](./kem-concretes.md#import-boundary-wrappers)
  - [envelope-concretes.md — Import: boundary-wrappers](./envelope-concretes.md#import-boundary-wrappers)
  - [delivery-proof-concretes.md — Import: boundary-wrappers](./delivery-proof-concretes.md#import-boundary-wrappers)
  - [swarm-and-storage-adapters.md — Import: boundary-wrappers](./swarm-and-storage-adapters.md#import-boundary-wrappers)
  - [platform-boundary-adapters.md — Import: boundary-wrappers](./platform-boundary-adapters.md#import-boundary-wrappers)
  - [host-lifecycle-keystore-and-firewall-adapters.md — Import: boundary-wrappers](./host-lifecycle-keystore-and-firewall-adapters.md#import-boundary-wrappers)
  - [cas-package-ingest-and-redirect-adapters.md — Import: boundary-wrappers](./cas-package-ingest-and-redirect-adapters.md#import-boundary-wrappers)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: boundary-wrappers](./core-custody-identity-and-sponsored-submission-adapters.md#import-boundary-wrappers)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: boundary-wrappers](./onboarding-identity-and-resolution-stage-concretes.md#import-boundary-wrappers)
  - [host-custody-and-submission-adapters.md — Import: boundary-wrappers](./host-custody-and-submission-adapters.md#import-boundary-wrappers)
  - [workflows-and-composition.md — Import: boundary-wrappers](./workflows-and-composition.md#import-boundary-wrappers)
  - [shells-services-and-release.md — Import: boundary-wrappers](./shells-services-and-release.md#import-boundary-wrappers)

### Export: canonical-codec
- **Producers:** `canonical-codec/field_frame`, `canonical-codec/evm_abi`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: canonical-codec](./cryptographic-and-process-concretes.md#import-canonical-codec)
  - [signature-and-chain-forms-concretes.md — Import: canonical-codec](./signature-and-chain-forms-concretes.md#import-canonical-codec)
  - [swarm-and-storage-adapters.md — Import: canonical-codec](./swarm-and-storage-adapters.md#import-canonical-codec)
  - [platform-boundary-adapters.md — Import: canonical-codec](./platform-boundary-adapters.md#import-canonical-codec)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: canonical-codec](./core-custody-identity-and-sponsored-submission-adapters.md#import-canonical-codec)
  - [host-custody-and-submission-adapters.md — Import: canonical-codec](./host-custody-and-submission-adapters.md#import-canonical-codec)

### Export: telemetry-capture
- **Producers:** `telemetry-capture/capture` (strictly behind `feature = "test-support"`, consumed solely by adapter packages via `[dev-dependencies]` or optional `test-support`; zero non-adapter or production consumers; records spans/events with collector timestamps and zero durations)
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: telemetry-capture](./cryptographic-and-process-concretes.md#import-telemetry-capture)
  - [process-and-custody-adapters.md — Import: telemetry-capture](./process-and-custody-adapters.md#import-telemetry-capture)
  - [swarm-and-storage-adapters.md — Import: telemetry-capture](./swarm-and-storage-adapters.md#import-telemetry-capture)
  - [platform-boundary-adapters.md — Import: telemetry-capture](./platform-boundary-adapters.md#import-telemetry-capture)
  - [host-lifecycle-keystore-and-firewall-adapters.md — Import: telemetry-capture](./host-lifecycle-keystore-and-firewall-adapters.md#import-telemetry-capture)
  - [cas-package-ingest-and-redirect-adapters.md — Import: telemetry-capture](./cas-package-ingest-and-redirect-adapters.md#import-telemetry-capture)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: telemetry-capture](./core-custody-identity-and-sponsored-submission-adapters.md#import-telemetry-capture)
  - [host-custody-and-submission-adapters.md — Import: telemetry-capture](./host-custody-and-submission-adapters.md#import-telemetry-capture)

### Export: protocol-products
- **Producers:** `protocol-products/deployment_identity`, `protocol-products/piece_geometry`, `protocol-products/merkle_commitment`, `protocol-products/key_commitment`, `protocol-products/swarm_locators`, `protocol-products/credential_forms`, `protocol-products/capsule_and_key_forms`, `protocol-products/envelope_and_pop_forms`, `protocol-products/delivery_statements`, `protocol-products/intent_and_voucher_forms`, `protocol-products/compatibility_suite`
- **Downstream consumers:**
  - [process-and-custody-ports.md — Import: protocol-products](./process-and-custody-ports.md#import-protocol-products)
  - [cryptographic-delivery-families.md — Import: protocol-products](./cryptographic-delivery-families.md#import-protocol-products)
  - [ledger-and-swarm-ports.md — Import: protocol-products](./ledger-and-swarm-ports.md#import-protocol-products)
  - [host-and-stage-ports.md — Import: protocol-products](./host-and-stage-ports.md#import-protocol-products)
  - [host-service-and-redirect-ports.md — Import: protocol-products](./host-service-and-redirect-ports.md#import-protocol-products)
  - [cas-package-and-ingest-ports.md — Import: protocol-products](./cas-package-and-ingest-ports.md#import-protocol-products)
  - [custody-and-identity-ports.md — Import: protocol-products](./custody-and-identity-ports.md#import-protocol-products)
  - [settlement-and-claim-ports.md — Import: protocol-products](./settlement-and-claim-ports.md#import-protocol-products)
  - [consumption-and-delivery-stage-ports.md — Import: protocol-products](./consumption-and-delivery-stage-ports.md#import-protocol-products)
  - [resolution-install-and-publish-stage-ports.md — Import: protocol-products](./resolution-install-and-publish-stage-ports.md#import-protocol-products)
  - [cryptographic-and-process-concretes.md — Import: protocol-products](./cryptographic-and-process-concretes.md#import-protocol-products)
  - [process-and-custody-adapters.md — Import: protocol-products](./process-and-custody-adapters.md#import-protocol-products)
  - [signature-and-chain-forms-concretes.md — Import: protocol-products](./signature-and-chain-forms-concretes.md#import-protocol-products)
  - [kem-concretes.md — Import: protocol-products](./kem-concretes.md#import-protocol-products)
  - [envelope-concretes.md — Import: protocol-products](./envelope-concretes.md#import-protocol-products)
  - [delivery-proof-concretes.md — Import: protocol-products](./delivery-proof-concretes.md#import-protocol-products)
  - [swarm-and-storage-adapters.md — Import: protocol-products](./swarm-and-storage-adapters.md#import-protocol-products)
  - [platform-boundary-adapters.md — Import: protocol-products](./platform-boundary-adapters.md#import-protocol-products)
  - [host-lifecycle-keystore-and-firewall-adapters.md — Import: protocol-products](./host-lifecycle-keystore-and-firewall-adapters.md#import-protocol-products)
  - [cas-package-ingest-and-redirect-adapters.md — Import: protocol-products](./cas-package-ingest-and-redirect-adapters.md#import-protocol-products)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: protocol-products](./core-custody-identity-and-sponsored-submission-adapters.md#import-protocol-products)
  - [onboarding-identity-and-resolution-stage-concretes.md — Import: protocol-products](./onboarding-identity-and-resolution-stage-concretes.md#import-protocol-products)
  - [host-custody-and-submission-adapters.md — Import: protocol-products](./host-custody-and-submission-adapters.md#import-protocol-products)
  - [workflows-and-composition.md — Import: protocol-products](./workflows-and-composition.md#import-protocol-products)
  - [shells-services-and-release.md — Import: protocol-products](./shells-services-and-release.md#import-protocol-products)

### Export: lattice-capability
- **Producers:** `lattice-capability/ntt_ring`, `lattice-capability/discrete_gaussian`, `lattice-capability/mp12_trapdoor`, `lattice-capability/c12_mp_kem`, `lattice-capability/abdlop_commitment`, `lattice-capability/mlwe_envelope_pop`, `lattice-capability/lnp22_ve_prover`, `lattice-capability/lnp22_ve_verifier`
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: lattice-capability](./cryptographic-and-process-concretes.md#import-lattice-capability)
  - [kem-concretes.md — Import: lattice-capability](./kem-concretes.md#import-lattice-capability)
  - [envelope-concretes.md — Import: lattice-capability](./envelope-concretes.md#import-lattice-capability)
  - [delivery-proof-concretes.md — Import: lattice-capability](./delivery-proof-concretes.md#import-lattice-capability)
  - [host-custody-and-submission-adapters.md — Import: lattice-capability](./host-custody-and-submission-adapters.md#import-lattice-capability)

### Export: pairing-capability
- **Producers:** `pairing-capability/pairing_trait`, `pairing-capability/bn254_arkworks`, `pairing-capability/bn254_halo2curves`, `pairing-capability/bls12_381_arkworks`, `pairing-capability/bls12_381_halo2curves`
- **Downstream consumers:**
  - [kem-concretes.md — Import: pairing-capability](./kem-concretes.md#import-pairing-capability)
  - [envelope-concretes.md — Import: pairing-capability](./envelope-concretes.md#import-pairing-capability)
  - [delivery-proof-concretes.md — Import: pairing-capability](./delivery-proof-concretes.md#import-pairing-capability)
  - [host-custody-and-submission-adapters.md — Import: pairing-capability](./host-custody-and-submission-adapters.md#import-pairing-capability)

### Export: hash-to-scalar-capability
- **Producers:** `hash-to-scalar-capability/scalar_hash_trait`, `hash-to-scalar-capability/cshake256_scalar`, `hash-to-scalar-capability/keccak256_scalar`
- **Downstream consumers:**
  - [kem-concretes.md — Import: hash-to-scalar-capability](./kem-concretes.md#import-hash-to-scalar-capability)
  - [envelope-concretes.md — Import: hash-to-scalar-capability](./envelope-concretes.md#import-hash-to-scalar-capability)
  - [delivery-proof-concretes.md — Import: hash-to-scalar-capability](./delivery-proof-concretes.md#import-hash-to-scalar-capability)
  - [host-custody-and-submission-adapters.md — Import: hash-to-scalar-capability](./host-custody-and-submission-adapters.md#import-hash-to-scalar-capability)

### Export: pairing-protocol-capability
- **Producers:** `pairing-protocol-capability/bb1_kem`, `pairing-protocol-capability/elgamal_envelope`, `pairing-protocol-capability/schnorr_prover`, `pairing-protocol-capability/schnorr_verifier`
- **Downstream consumers:**
  - [kem-concretes.md — Import: pairing-protocol-capability](./kem-concretes.md#import-pairing-protocol-capability)
  - [envelope-concretes.md — Import: pairing-protocol-capability](./envelope-concretes.md#import-pairing-protocol-capability)
  - [delivery-proof-concretes.md — Import: pairing-protocol-capability](./delivery-proof-concretes.md#import-pairing-protocol-capability)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup are mapped at `<package>/<folder>` source-unit resolution; any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the strictly one-way product → concrete-only algebraic-capability seam into `shared-products-and-canonical-codecs.md` (`boundary-wrappers`, `canonical-codec`, `telemetry-capture`, `protocol-products`) upstream of `algebraic-capabilities.md` (`lattice-capability`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`).
