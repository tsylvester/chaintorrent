# Dependency Subgroup: Foundation Wrappers, Protocol Products & Algebraic Capabilities

Parent hub: [../dependency-map.md](../dependency-map.md) · Protocol rules: [./README.md](./README.md)

**Role & granularity.** Ring 1 root foundation, shared-product, fixed canonical-format, `[dev-dependencies]`-only test-support, and concrete-only algebraic-capability packages partitioned across **`L0` `chain-foundation` (`Rank 0`, `7+1` crates)** and **`L1-CT` `torrent-core` (`Rank 1`)**, mapped at flat `<package>/<folder>` **source-unit** resolution (with Step 2a `L0` verification/type/boundary splits declared ahead of `frame`/`plan`) with zero process-boundary dependencies and zero upstream subgroup imports:
- **`L0` `chain-foundation` (`7` `#![forbid(unsafe_code)]` pure-Rust production crates + `1` native-host-only `[dev-dependencies]` crate `ct-test-support`; `0 KB` lookup tables, zero IEEE-754 floats, zero `alloy-*`/`tokio`/`std::net`/`std::fs`/`librqbit`, passing `cargo check --workspace --exclude ct-test-support --target wasm32-unknown-unknown --no-default-features --locked`):**
  - `ct-boundary-wrappers` (evolved from `boundary-wrappers`; `secret_wrapper`, `!Clone` `single_use_wrapper`, and `idempotency_primitives` over private `zeroize = "1.9"` + `tiny-keccak`) and `ct-canonical-frame` (split from `canonical-codec/field_frame`; positional `BS33` `FieldFrame`, `<= 2 MiB` ceiling, lowest-index refusal, zero `alloy-*`, `+ fuzz/fuzz_targets/field_frame.rs`).
  - `ct-crypto-merkle` (`O(log N)` streaming `CT-MERKLE-512-4K-V1` + `0`-byte root check + `CT-KEY-COMMIT-V1` + `cSHAKE256-512`/`SHAKE256`/`KMAC256`/`SHA-512`), `ct-crypto-mldsa` (pure-Rust `FIPS 204` `ML-DSA-87`/`65` signing, verification, and deterministic weak-key rejection), and `ct-lattice-verify` (split from `lattice-capability`; deterministic `0x09` `T1` + `0x0A` `Lnp22Ve` verifier subset).
  - `ct-core-types` (15-slot `@v1` `HashCard` `b"CTHC"`/`b"CTHS"` `<= 64 KiB`, 9-slot `@v1` `MetaRefV1` `b"CTMR"`/`b"CTMS"` `<= 80 KiB`, and 11-slot object-hash-bound `@v1` `ClaimVoucher` `b"CTCV"`/`b"CTCS"` `<= 16 KiB` with `claimant_key_commitment_64B`, `1..=64` sorted `subject_hashes_64B`, `voucher_nonce`, & plain `VerifierKeys`) and `ct-chain-boundary` (**Handoff 1** to external `L1-TC` `TorrentChain` / `chain-core`: `5 × 64 B = 320 B` `HashCard` / `3 × 64 B = 192 B` `MetaRefV1` `CT-JMT-512` state + Dim 2 `archive_bytes` + `< 4 KiB` `CtJmtStateProofPacket`, `IChainCommitmentVerifier`, `IChainIntentCodec`).
  - Native-host-only `[dev-dependencies]` `ct-test-support` (`--exclude ct-test-support` on `wasm32`, housing evolved `telemetry-capture/capture` on `tracing` `0.1.45` + `tracing-core >= 0.1.38` restricted strictly to adapter packages, `proptest` form generators, and `fuzz_hash_card_and_metaref` / `fuzz_claim_voucher`).
- **`L1-CT` `torrent-core` (`Rank 1`):**
  - Fixed Stage-1 `Base`-only `ct-canonical-codec-evm` (split from `canonical-codec/evm_abi`, privately wrapping pure-data `alloy-primitives` + `alloy-sol-types` with zero plan-selected implementations and zero leaked vendor types, strictly **excluded** from `L0`, `chaintorrent-products`, and Ring 2b workflow engines/settings, `+ fuzz/fuzz_targets/evm_abi.rs`).
  - Shared-product `chaintorrent-products` (split from `protocol-products`, zero `alloy-*`, adopting **Owner Ruling A1**: outside-in 20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct` `b"CTED"`/`b"CTES"` `@v1` binding `(card_id_64B, target_member_index)` and replacing the `Retired 2027-01-01` 24-slot `EvmAbiCodec`-coupled layout in place alongside swarm, geometry, Merkle, key-commitment, credential, capsule, envelope, delivery, intent, and `Project` DAG forms).
  - Concrete-only plan-selectable algebraic capabilities: `ct-lattice-prover` (split from `lattice-capability`, importing `L0` `ct-lattice-verify` directly so ring/NTT constants never diverge, `bench.rs`), `pairing-capability` (`arkworks` & Phase 3a published `chaintorrent-halo2curves`, `bench.rs`; optional `L0` `ct-pairing-verify` reserved behind `PCN-LATER-PAIRING-PRECOMPILES`), `hash-to-scalar-capability` (`cshake256_scalar` & `keccak256_scalar`, `bench.rs`), and `pairing-protocol-capability` (`0` `bench.rs`).

---

## Inbound Peer Connections

None (root subgroup).

---

## Components

| Source unit | Package role & owns | Depends on | Proves |
| --- | --- | --- | --- |
| `ct-boundary-wrappers/secret_wrapper` | `[L0]` Shared-product (evolved from `boundary-wrappers/secret_wrapper`): `zeroize`-on-drop `SecretWrapper` (`zeroize = "1.9"`), `tiny-keccak` `KMAC256` keyed digest without raw-byte exposure, form-descriptor-only `Debug`/`Display`, `test-support` `subtle` constant-time equality (`wasm32`-clean) | nothing | CR-07, IW-04 secret-wrapper lifecycle, rendering safety, and digest fingerprinting |
| `ct-boundary-wrappers/single_use_wrapper` | `[L0]` Shared-product (evolved from `boundary-wrappers/single_use_wrapper`): move-only `!Clone` `SingleUseWrapper`, borrow-only receipt decode, single `commit` consumption on durable custody or output emission, `test-support` constant-time equality (`wasm32`-clean) | `ct-boundary-wrappers/secret_wrapper` | CR-07, CD-08, FF-04 single-use move-only boundary custody and pre-effect recovery |
| `ct-boundary-wrappers/idempotency_primitives` | `[L0]` Shared-product (evolved from `boundary-wrappers/idempotency_primitives`): `StageIdempotencyKey` carrying issue time, monotonic `FencingToken`, `InputFingerprint`, and additive-versioned data-only settlement outcome-record primitives (`wasm32`-clean) | `ct-boundary-wrappers/secret_wrapper` | XA-03 idempotency key, lease token, and data-only outcome primitives |
| `ct-canonical-frame/field_frame` | `[L0]` Fixed canonical-format (split from `canonical-codec/field_frame`, zero `alloy-*`): positional `BS33` `FieldFrame` (`4`-B magic + `1`-B `@v1` + `u16be` `FIELD_COUNT`, `<= 2 MiB` ceiling, `0 KB` tables, zero floats, ascending duplicate-free sets, zero trailing bytes, lowest-index refusal, 512-bit BE/LE checks; `+ fuzz/fuzz_targets/field_frame.rs`) | nothing | XA-01, CR-03, CR-04, CR-09, BS33 canonical `BS33` field-frame bounds and lowest-index refusal |
| `ct-crypto-merkle` | `[L0]` Verification kernel (`wasm32`-clean, zero `alloy-*`): `CT-MERKLE-512-4K-V1` `O(log N)` bounded-stack verified-streaming Merkle commitment (`4 KiB` leaves, `3.125%` outboard, `u64le(i)`, `u64le(total_len)`, canonical `0`-byte empty-leaf root check), `CT-KEY-COMMIT-V1` derivation, and `cSHAKE256-512`/`SHAKE256`/`KMAC256`/`SHA-512` | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-frame/field_frame` | CR-02, CR-05, CR-11, EC-02, SW-04, S42 `O(log N)` streaming `CT-MERKLE-512-4K-V1` and `CT-KEY-COMMIT-V1` |
| `ct-crypto-mldsa` | `[L0]` Verification & signing kernel (`wasm32`-clean, zero `alloy-*`): pure-Rust `FIPS 204` `ML-DSA-87` and `ML-DSA-65` context-bound (`ctx <= 255 B`) signing and verification with deterministic weak-key rejection and `CT-KEY-COMMIT-V1` public-key commitment check | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-frame/field_frame`, `ct-crypto-merkle` | CR-03, S42, X33 pure-Rust `FIPS 204` `ML-DSA-87`/`65` signing, verification, and weak-key rejection |
| `ct-lattice-verify/ntt_ring` | `[L0]` Algebraic verification kernel (split from `lattice-capability/ntt_ring`, zero `pairing`/`alloy-*` dep): `ILatticeRingCapability` over `R_p = Z_p[X]/(X^{256}+1)` (`p, q_2 ≡ 5 mod 8` & `d_{zkp}=128` radix-`2^{18}` `uint64` split), 7-layer incomplete negacyclic NTT/INTT, norms, and packing; declares `criterion` `bench.rs` | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-frame/field_frame` | CR-08, CR-09, E93 structured-lattice ring/NTT arithmetic and microbenchmark |
| `ct-lattice-verify/abdlop_commitment` | `[L0]` Algebraic verification kernel (split from `lattice-capability/abdlop_commitment`, `wasm32`-clean): `E77` (`LNP22`) `ABDLOP` module commitment verification, binary-decomposition exact (`c_bar = 1, α_slack = 1`) norm gadget check, and `E84` 512-bit `cSHAKE256-512` round-chained QROM Fiat–Shamir replay (`0` outer `FS[Π^t]` `X31`) | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-frame/field_frame`, `ct-crypto-merkle`, `ct-lattice-verify/ntt_ring` | CR-09, CR-11, X29, X31 `ABDLOP` exact norm gadget and `E84` QROM Fiat–Shamir verification |
| `ct-lattice-verify/mlwe_envelope_pop` | `[L0]` Algebraic verification kernel (split from `lattice-capability/mlwe_envelope_pop` verifier, `wasm32`-clean): deterministic `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession verifier over `(seed_B, t_B)` | `ct-canonical-frame/field_frame`, `ct-crypto-merkle`, `ct-lattice-verify/ntt_ring`, `ct-lattice-verify/abdlop_commitment` | CR-04, LC-08, X29, X31 deterministic `0x09` `Module-LWE` `T1` short-key PoP verification |
| `ct-lattice-verify/lnp22_ve_verifier` | `[L0]` Algebraic verification kernel (split from `lattice-capability/lnp22_ve_verifier`, `wasm32`-clean, zero `L1-CT` edge): deterministic `0x0A` `ctMlweDeliverVerify` `E77`+`E84` 1-step unchained `E_n` exact (`c_bar = 1, α_slack = 1`) linear verifiable-encryption verifier (`Regime B` & `Regime A`) | `ct-canonical-frame/field_frame`, `ct-crypto-merkle`, `ct-lattice-verify/ntt_ring`, `ct-lattice-verify/abdlop_commitment`, `ct-lattice-verify/mlwe_envelope_pop` | CR-09, CD-03, X29, X31 deterministic `0x0A` 1-step unchained `LNP22` delivery VE verifier |
| `ct-core-types` | See [ct-core-types and ct-chain-boundary ownership](#ct-core-types-and-ct-chain-boundary-ownership) below | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-canonical-frame/field_frame`, `ct-crypto-merkle`, `ct-crypto-mldsa` | XA-01, CR-02, CR-03, PC-03, LI-01, BS33, X33 universal `L0` 15-slot `HashCard`, 9-slot `MetaRefV1`, and 11-slot `ClaimVoucher` |
| `ct-chain-boundary` | See [ct-core-types and ct-chain-boundary ownership](#ct-core-types-and-ct-chain-boundary-ownership) below | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-frame/field_frame`, `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-lattice-verify/mlwe_envelope_pop`, `ct-lattice-verify/lnp22_ve_verifier`, `ct-core-types` | XA-01, LC-01, LC-06, CD-04, BS23, BS33 `L0` **Handoff 1** `320 B`/`192 B` `CT-JMT-512` state, Dim 2 `archive_bytes`, and `< 4 KiB` proof boundary |
| `ct-test-support/capture` | See [ct-test-support/capture ownership](#ct-test-supportcapture-ownership) below | nothing (`[dev-dependencies]` / `test-support` only; `--exclude ct-test-support` on `wasm32`) | RO-04, RO-05, XA-01, XA-07 global `tracing::Subscriber`, arming guard, `proptest` generators, and `fuzz_hash_card_and_metaref` / `fuzz_claim_voucher` |
| `ct-canonical-codec-evm/evm_abi` | `[L1-CT]` Fixed canonical-format (split from `canonical-codec/evm_abi`, Stage-1 `Base` only): `EvmAbiCodec` (`ICanonicalWordCodec`) 32-byte word EVM ABI codec privately wrapping pure-data `alloy-primitives` + `alloy-sol-types` (`bytes20`, two-word `bytes64`, zero leaked vendor types; excluded from `L0`, `chaintorrent-products`, & orchestrators; `+ fuzz/fuzz_targets/evm_abi.rs`) | `ct-canonical-frame/field_frame` | XA-01, CR-09, LC-13 Stage-1 EVM 32-byte word canonical ABI round trips and malformed-byte rejection |
| `chaintorrent-products/deployment_identity` | `[L1-CT]` Shared-product (split from `protocol-products/deployment_identity`, zero `alloy-*`): registry-assigned non-reusable `bytes64` `DeploymentId` (`FF-04`), `CompatibilitySuiteId`, `ParameterSetDigest`, `PrincipalId` (`bytes20` EVM / `bytes64` `Chain_PQ` `LC04`), `EntitlementId`, `IntervalIndex`, `SettlementTierIdentifier`, `CAIP-19` `bytes64` `PaymentAssetId`, and `ContentTermsProduct` (`LI-01`) (`+ fuzz/fuzz_targets/deployment_identity.rs`) | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-canonical-frame/field_frame` | IC-05, IC-09, FF-04, LC-04, LC-10, LI-01, XA-01, BS33 typed deployment, principal, tier, payment-asset, and content-terms forms |
| `chaintorrent-products/piece_geometry` | `[L1-CT]` Shared-product (split from `protocol-products/piece_geometry`, zero `alloy-*`): `GroupIndex`, piece size, piece-group size, and `u64` checked-overflow addressable extent alignment `BS33` product wrappers, encoders, receipt decoders, `proptest` generators, and `fuzz/fuzz_targets/piece_geometry.rs` | `ct-canonical-frame/field_frame` | CR-01, CR-06, XA-01, BS33 deterministic checked-overflow piece and piece-group geometry alignment |
| `chaintorrent-products/merkle_commitment` | See [chaintorrent-products/merkle_commitment ownership](#chaintorrent-productsmerkle_commitment-ownership) below | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-frame/field_frame`, `ct-crypto-merkle` | CR-02, EC-02, SW-04, XA-01, BS33 64-byte Merkle root, streaming outboard/slice (`<= 1 MiB` / `<= 2 MiB`), and challenge product forms |
| `chaintorrent-products/key_commitment` | `[L1-CT]` Shared-product (split from `protocol-products/key_commitment`, zero `alloy-*`): `uint16` `SignatureSchemeId`, `bytes64` `HandshakeKeyCommitment` (`CT-KEY-COMMIT-V1`), mandatory `ML-DSA-87` `PqKeyCommitment`, `bytes64` RFC 8785 JCS `DidDocumentAnchor` (`W3C CID v1.0` `RFC 9964` `AKP` + `ChainTorrentModuleLweEnvelopeKey2026`), and `0-RTT`-rejecting `TlsProfileDescriptor` (`XA-11` `0x11ED`/`0x11EC`) (`+ fuzz/fuzz_targets/key_commitment.rs`) | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-frame/field_frame`, `ct-crypto-merkle`, `chaintorrent-products/deployment_identity` | IW-03, S42, X33, XA-01, XA-11, BS33 scheme-tagged `bytes64` key-commitment, DID anchor, and TLS profile forms |
| `chaintorrent-products/swarm_locators` | `[L1-CT]` Shared-product (split from `protocol-products/swarm_locators`, zero `alloy-*`): magnet-sufficient `SwarmLocatorProduct` (`BS20` BitTorrent BTIH/magnet and Merkle-stream `bytes64`-root locator) and source-tagged `CandidatePeerProduct` `BS33` wrappers, encoders, receipt decoders, `test-support` generators, and `fuzz/fuzz_targets/swarm_locators.rs` | `ct-canonical-frame/field_frame`, `chaintorrent-products/deployment_identity`, `chaintorrent-products/merkle_commitment` | SW-01, SW-02, BS20, XA-01, BS33 transport-independent swarm locator and candidate peer-address product forms |
| `chaintorrent-products/credential_forms` | See [chaintorrent-products/credential_forms ownership](#chaintorrent-productscredential_forms-ownership) below | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-canonical-frame/field_frame`, `chaintorrent-products/deployment_identity` | CR-07, CR-08, CD-08, XA-01, BS33 parameter-set, issuance-secret, credential, and reissue-witness forms |
| `chaintorrent-products/capsule_and_key_forms` | `[L1-CT]` Shared-product (split from `protocol-products/capsule_and_key_forms`, zero `alloy-*`): `O(1)` supply-independent `CapsuleProduct` (`R01`), secret/single-use `EncapsulatedKeyProduct`, `PieceGroupKeyProduct`, and `SidecarEntryProduct` across `C12-MP` (`cat5`/`cat3`), `BonehBoyen`, and `Alternative D`, `BS33` encoders, borrow-decoding receipt decoders, `test-support` generators, and `fuzz/fuzz_targets/capsule_and_key_forms.rs` | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-canonical-frame/field_frame`, `chaintorrent-products/deployment_identity`, `chaintorrent-products/piece_geometry`, `chaintorrent-products/credential_forms` | CR-06, CR-07, CR-08, R01, XA-01, BS33 `O(1)` capsule, piece-group key, and sidecar-entry product forms |
| `chaintorrent-products/envelope_and_pop_forms` | `[L1-CT]` Shared-product (split from `protocol-products/envelope_and_pop_forms`, zero `alloy-*`): `EnvelopeAlgebraIdentifier` (`Module-LWE` `cat5`/`cat3`, `Q17g` `ML-KEM-1024`/`MLKEM1024-P384` `0x0042`/`0x0051`, `Alternative D`, `ElGamal`), `EnvelopePublicKeyProduct`, secret `EnvelopeSecretKeyProduct`, `PopStatementProduct` (`0x09` `T1` PoP, Schnorr PoP, & dual PoP), `EnvelopeProduct`, and single-use `WrapCoinsProduct` (`+ fuzz/fuzz_targets/envelope_and_pop_forms.rs`) | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-canonical-frame/field_frame`, `chaintorrent-products/deployment_identity`, `chaintorrent-products/key_commitment`, `chaintorrent-products/credential_forms` | CR-04, LC-08, IW-05, S32, XA-01, BS33 recipient envelope key, PoP, and wrapped-credential product forms |
| `chaintorrent-products/delivery_statements` | See [chaintorrent-products/delivery_statements ownership](#chaintorrent-productsdelivery_statements-ownership) below | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-frame/field_frame`, `chaintorrent-products/deployment_identity`, `chaintorrent-products/merkle_commitment`, `chaintorrent-products/key_commitment`, `chaintorrent-products/credential_forms`, `chaintorrent-products/envelope_and_pop_forms` | CR-09, CD-01, CD-02, S32, XA-01, BS33 mint, resale, grant, and replacement delivery statement and proof forms |
| `chaintorrent-products/intent_and_voucher_forms` | `[L1-CT]` Shared-product (split from `protocol-products/intent_and_voucher_forms`, zero `alloy-*`): `BS33` `SignedIntentProduct` (`Base` `eip155:<chain_id>` EIP-712 & `TorrentChain` `CAIP-2` `chainpq:<chain_id>` 512-bit `ML-DSA-87` `BS32` with explicit `IntentNonce` `X33`) and `L0` `ct-core-types::ClaimVoucherProduct` intake (`claimant_key_commitment_64B`, `VoucherNonce` `X33`, plain `VerifierKeys`; `ClaimProofClassIdentifier` `Retired 2027-01-01`; `+ fuzz/fuzz_targets/intent_and_voucher_forms.rs`) | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-canonical-frame/field_frame`, `ct-core-types`, `chaintorrent-products/deployment_identity`, `chaintorrent-products/merkle_commitment`, `chaintorrent-products/key_commitment` | LC-13, PC-03, BS32, BS33, X33, XA-01 explicit-nonce signed intent and `L0` object-hash-bound claim-voucher intake forms |
| `chaintorrent-products/compatibility_suite` | See [chaintorrent-products/compatibility_suite ownership](#chaintorrent-productscompatibility_suite-ownership) below | `ct-canonical-frame/field_frame`, `ct-core-types`, `chaintorrent-products/deployment_identity`, `chaintorrent-products/piece_geometry`, `chaintorrent-products/merkle_commitment`, `chaintorrent-products/key_commitment`, `chaintorrent-products/swarm_locators`, `chaintorrent-products/credential_forms`, `chaintorrent-products/envelope_and_pop_forms`, `chaintorrent-products/delivery_statements` | IC-05, IC-09, CR-06, FF-04, LI-01, XA-01, BS33 compatibility-statement and outside-in 20-slot `BS33` `DeploymentHashCardProduct` conformance |
| `ct-lattice-prover/discrete_gaussian` | `[L1-CT]` Algebraic-capability (split from `lattice-capability/discrete_gaussian`, importing `L0` `ct-lattice-verify`): deterministic `tiny-keccak` `SHAKE256`-seeded constant-time discrete Gaussian, 1D integer coset (`D_{Z, σ, c}`), `CBD_2`, and ternary samplers (`subtle`, zero floats); declares `criterion` `bench.rs` | `ct-boundary-wrappers/secret_wrapper`, `ct-lattice-verify/ntt_ring` | CR-07, CR-08, E93, E94 constant-time Gaussian/coset samplers and microbenchmark |
| `ct-lattice-prover/mp12_trapdoor` | `[L1-CT]` Algebraic-capability (split from `lattice-capability/mp12_trapdoor`): `[MP12]` (`E78`) `GenTrap` (`R_Z` zeroized), `SampleG`/`SampleD` perturbation sampling, and Planted-Bézout `(1+fg, f)` hint-column capability; declares `criterion` `bench.rs` | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-lattice-verify/ntt_ring`, `ct-lattice-prover/discrete_gaussian` | CR-07, CR-08, E93, E94 `[MP12]` gadget-trapdoor capability and microbenchmark |
| `ct-lattice-prover/c12_mp_kem` | `[L1-CT]` Algebraic-capability (split from `lattice-capability/c12_mp_kem`): reusable `[MP12]` `C12-MP` KEM operations (`setup`, `issue` with `e_{rest}` & `I_ν` `a_head` reconstruction, 1D coset `reissue` preserving `Φ_1`/`Φ_2` across `∞` hops `R09`, `check_credential`, `SHAKE256` `G_FO` `encapsulate`, 0-byte `FO` `decapsulate` + `KMAC256`) | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-lattice-verify/ntt_ring`, `chaintorrent-products/credential_forms`, `chaintorrent-products/capsule_and_key_forms`, `ct-lattice-prover/discrete_gaussian`, `ct-lattice-prover/mp12_trapdoor` | CR-08, CD-08, R09, E93, E94 shared pure-Rust `C12-MP` KEM capability |
| `ct-lattice-prover/mlwe_envelope_pop` | `[L1-CT]` Algebraic-capability (split from `lattice-capability/mlwe_envelope_pop` prover, importing `L0` `ct-lattice-verify/mlwe_envelope_pop`): `Module-LWE` `(seed_B, t_B)` keygen, `0x09` `T1` short-key PoP prover, and `E81` `I_ν`-omitted stream mask/unmask; declares `criterion` `bench.rs` | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-lattice-verify/ntt_ring`, `ct-lattice-verify/abdlop_commitment`, `ct-lattice-verify/mlwe_envelope_pop`, `chaintorrent-products/credential_forms`, `chaintorrent-products/envelope_and_pop_forms`, `ct-lattice-prover/discrete_gaussian` | CR-04, LC-08 `Module-LWE` recipient envelope, `T1` short-key PoP prover capability, and microbenchmark |
| `ct-lattice-prover/lnp22_ve_prover` | See [ct-lattice-prover/lnp22_ve_prover ownership](#ct-lattice-proverlnp22_ve_prover-ownership) below | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-lattice-verify/ntt_ring`, `ct-lattice-verify/abdlop_commitment`, `ct-lattice-verify/lnp22_ve_verifier`, `chaintorrent-products/deployment_identity`, `chaintorrent-products/key_commitment`, `chaintorrent-products/credential_forms`, `chaintorrent-products/envelope_and_pop_forms`, `chaintorrent-products/delivery_statements`, `ct-lattice-prover/discrete_gaussian`, `ct-lattice-prover/mp12_trapdoor`, `ct-lattice-prover/c12_mp_kem`, `ct-lattice-prover/mlwe_envelope_pop` | CR-09, CD-01, CD-02, X29, X31 1-step unchained `LNP22` delivery VE prover and microbenchmark |
| `pairing-capability/pairing_trait` | `[L1-CT]` Algebraic-capability: `IPairingCapability` generic trait (`&self, params, payload` method signatures), curve/verifier-form/target-encoding identifiers, subgroup-checked bounds, and `test-support` generic element builders + pairing conformance runner | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-codec-evm/evm_abi` | CR-10 algebraic pairing capability surface below pairing concretes |
| `pairing-capability/bn254_arkworks` | `[L1-CT]` Algebraic-capability: BN254 `IPairingCapability` implementation on `ark-bn254`/`ark-ec`/`ark-ff` (`subtle`, `num-bigint` in `dev-dependencies`) with `EIP-196`/`197` encodings and exact `(p^12 - 1)/r` Miller-loop proof; declares `criterion` `bench.rs` | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-codec-evm/evm_abi`, `pairing-capability/pairing_trait` | CR-10, E93 BN254 `arkworks` exact pairing proof and curve microbenchmarks |
| `pairing-capability/bn254_halo2curves` | `[L1-CT]` Algebraic-capability: BN254 `IPairingCapability` implementation on published `chaintorrent-halo2curves` (`package = "..."`, `[patch.crates-io]` `halo2curves` fork `Retired 2027-01-01` in Phase 3a) with exact `(p^12 - 1)/r` target-group parity; declares `criterion` `bench.rs` | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-codec-evm/evm_abi`, `pairing-capability/pairing_trait` | CR-10, E93 BN254 `chaintorrent-halo2curves` exact pairing parity and curve microbenchmarks |
| `pairing-capability/bls12_381_arkworks` | `[L1-CT]` Algebraic-capability: BLS12-381 `IPairingCapability` implementation on `ark-bls12-381` with `EIP-2537` encodings, exact `(p^12 - 1)/r` exponentiation, and CFRG vectors; declares `criterion` `bench.rs` | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-codec-evm/evm_abi`, `pairing-capability/pairing_trait` | CR-10, E93 BLS12-381 `arkworks` CFRG proof and curve microbenchmarks |
| `pairing-capability/bls12_381_halo2curves` | `[L1-CT]` Algebraic-capability: BLS12-381 `IPairingCapability` implementation on published `chaintorrent-halo2curves` (`package = "..."`, `[patch.crates-io]` `Retired 2027-01-01` in Phase 3a) with `EIP-2537` and CFRG vector parity; declares `criterion` `bench.rs` | `ct-boundary-wrappers/secret_wrapper`, `ct-canonical-codec-evm/evm_abi`, `pairing-capability/pairing_trait` | CR-10, E93 BLS12-381 `chaintorrent-halo2curves` CFRG parity and curve microbenchmarks |
| `hash-to-scalar-capability/scalar_hash_trait` | `[L1-CT]` Algebraic-capability: `IHashToScalarCapability` generic trait mapping domain-tagged bytes into a `params`-named scalar field modulus with zero `pairing` and zero `alloy-*` dependency, plus `test-support` builders and conformance runner | `ct-canonical-frame/field_frame` | CR-08, CR-10 `params`-scoped scalar-field mapping trait |
| `hash-to-scalar-capability/cshake256_scalar` | `[L1-CT]` Algebraic-capability: `cSHAKE256-512` domain-tagged wide-reduction scalar-field mapping over `IHashToScalarCapability` for `TorrentChain` `Alternative D` (`S32`) via `tiny-keccak` (`cshake`) and `crypto-bigint`; declares `criterion` `bench.rs` | `ct-canonical-frame/field_frame`, `hash-to-scalar-capability/scalar_hash_trait` | CR-08, CR-10, CR-11, S32, E93 `cSHAKE256` wide-reduction scalar-field mapping and microbenchmark |
| `hash-to-scalar-capability/keccak256_scalar` | `[L1-CT]` Algebraic-capability: `keccak256` domain-tagged scalar-field mapping implementation over `IHashToScalarCapability` via `tiny-keccak` (`keccak`) and `crypto-bigint` constant-time `U256` modular reduction; declares `criterion` `bench.rs` | `ct-canonical-frame/field_frame`, `hash-to-scalar-capability/scalar_hash_trait` | CR-08, CR-10, CR-11, E93 `keccak256` scalar-field mapping and microbenchmark |
| `pairing-protocol-capability/bb1_kem` | `[L1-CT]` Algebraic-capability (`0` `bench.rs`): generic depth-one Boneh–Boyen credential KEM arithmetic generic over `IPairingCapability` and `IHashToScalarCapability` | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `chaintorrent-products/credential_forms`, `chaintorrent-products/capsule_and_key_forms`, `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait` | CR-08, CD-08 generic classical Boneh–Boyen KEM operations |
| `pairing-protocol-capability/elgamal_envelope` | `[L1-CT]` Algebraic-capability (`0` `bench.rs`): generic dual-secret pairing ElGamal recipient envelope and Schnorr proof-of-possession arithmetic generic over `IPairingCapability` and `IHashToScalarCapability` | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `chaintorrent-products/credential_forms`, `chaintorrent-products/envelope_and_pop_forms`, `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait` | CR-04, LC-08 generic classical pairing ElGamal and Schnorr PoP operations |
| `pairing-protocol-capability/schnorr_prover` | `[L1-CT]` Algebraic-capability (`0` `bench.rs`): generic `E_o`-chained Schnorr Fiat–Shamir mint/transfer prover (`G2`-direct and `BN254` `G2`-first-message forms) and transcript builder generic over `IPairingCapability` and `IHashToScalarCapability` | `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `chaintorrent-products/deployment_identity`, `chaintorrent-products/merkle_commitment`, `chaintorrent-products/key_commitment`, `chaintorrent-products/credential_forms`, `chaintorrent-products/envelope_and_pop_forms`, `chaintorrent-products/delivery_statements`, `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait`, `pairing-protocol-capability/bb1_kem`, `pairing-protocol-capability/elgamal_envelope` | CR-09, CD-01, CD-02 generic classical Schnorr delivery-proof prover |
| `pairing-protocol-capability/schnorr_verifier` | `[L1-CT]` Algebraic-capability (`0` `bench.rs`): generic dual-form (`G2`-direct MSM and `BN254` hash-weighted pairing-product) Schnorr delivery-proof reference verifier generic over `IPairingCapability` and `IHashToScalarCapability` | `chaintorrent-products/envelope_and_pop_forms`, `chaintorrent-products/delivery_statements`, `pairing-capability/pairing_trait`, `hash-to-scalar-capability/scalar_hash_trait`, `pairing-protocol-capability/schnorr_prover` | CR-09, CD-03 generic classical Schnorr dual-form reference verifier |

#### ct-core-types and ct-chain-boundary ownership

- **`[L0]` `ct-core-types` (`#![forbid(unsafe_code)]`, `wasm32`-clean, `0 KB` lookup tables, zero IEEE-754 floats, zero `alloy-*`):** Owns private-field `BS33` boundary product wrappers (`HashCardProduct`, `MetaRefProduct`, `ClaimVoucherProduct`) with closed non-`#[non_exhaustive]` `*FormDescriptor`s and bijection-enforcing `decode_*_receipt` decoders ([hash-card-conclusion.md](../../research/hash-card-conclusion.md) §§1–3):
  - *15-slot `@v1` `HashCard` / `HashCardProduct` (`b"CTHC"`/`b"CTHS"`, `<= 56 KiB` unsigned / `<= 64 KiB` signed, zero extension hooks, zero price/currency fields):* Signature-byte-independent `card_id_64B` (`X33`), `0 KB`-table `core::str` UTF-8 text tiers (`144/576 B`, `288/1,152 B`, `10,000/40,000 B`), `PayloadDisclosure`, `p == 0` `manifest_object` (`> 32` members), BEP-52 5-role `BoundedVec<ContainerMemberRefV1, 32>` (`ContentObjectCommitment` + `1`-B-omitted `MediaPreviewHintsV1` + `0..=8` `OutboundUriLocator`s), `CardLineageEdgesV1`, `AuthorDiscoveryMetadataV1`, orthogonal `SpoilerWarningV1`, 9-axis `CardSensitivityDeclaration` (`+ 0..=16` `member_overrides`), and float-free `H3CellId`/calendar `XyztAttributionSlotV1`.
  - *9-slot `@v1` `MetaRefV1` / `MetaRefProduct` (`b"CTMR"`/`b"CTMS"`, `<= 80 KiB` signed, `metaref_id_64B` `X33`):* OCI `v1.1.0` Referrers-style backward facet record across closed 5-variant `MetaRefAnchorKind`, `(SchemaNsid, NonZeroU16)` facets narrowed per consumer crate into closed enums (`<= 64 KiB` `BS33` payload), deterministic `Remove-Wins` LWW social/rating/spoiler/calendar stances, and 2-of-3-quorum 3-variant `VerifiableTipProof`.
  - *11-slot object-hash-bound `@v1` `ClaimVoucher` / `ClaimVoucherProduct` (`CT-CLAIM-VOUCHER-V1`, `b"CTCV"`/`b"CTCS"`, `<= 16 KiB` signed, `voucher_digest_64B` `X33`):* Binds `ClaimSubjectKind { ContentObjectRoot64, HashCardId64 }`, `1..=64` sorted deduplicated `subject_hashes_64B`, `claimant_principal`, `claimant_key_commitment_64B`, `claimant_param_set_digest_64B`, and `voucher_nonce` (`[u8; 32]`), verified against plain `VerifierKeys` with zero `ClaimDomainId` registry (package-only `ClaimProofClassIdentifier` and `upstream_package_identifier` fields `Retired 2027-01-01`).
- **`[L0]` `ct-chain-boundary` (**Handoff 1** to external `L1-TC` `TorrentChain` / `chain-core`, `#![forbid(unsafe_code)]`, `wasm32`-clean, zero `alloy-*` and zero `L1-CT <-> L1-TC` edge):** Owns `ContentRegistry` `5 × 64 B = 320 B` `HashCard` and `3 × 64 B = 192 B` `MetaRefV1` 512-bit `QRVM`-word-aligned `CT-JMT-512` active state tuples (`99.24%` active state reduction), `[exec_gas, transient_witness_bytes, archive_bytes]` Dim 2 `archive_bytes` `tx_envelope_root_64B` / `receipts_root_64B` `CardRegistered` full-frame proof packets, `< 4 KiB` `CtJmtStateProofPacket` (`is_inclusion: bool`), authorization verdicts, and pure synchronous traits `IChainCommitmentVerifier` and `IChainIntentCodec` ([hash-card-conclusion.md](../../research/hash-card-conclusion.md) §4).

#### ct-test-support/capture ownership

- Native-host-only `[dev-dependencies]` test-support crate (`L0` `+1` of `7+1`, excluded from `L0` `wasm32` verification via `cargo check --workspace --exclude ct-test-support --target wasm32-unknown-unknown --no-default-features --locked`) evolved from `telemetry-capture/capture`:
  - Owns the sole workspace recording `tracing::Subscriber`, its `OnceLock` + `set_global_default` installation (panicking with the `Err` message on failure), `register_callsite -> Interest::sometimes()`, `max_level_hint -> None`, `enabled -> is_current_thread_armed()`, drop/panic-safe thread-local arming guard with caller target filter and bounded record limit failing the test on overflow, `tracing::callsite::rebuild_interest_cache()` at every arm, consumer-agnostic span/event data types with collector timestamps (zero durations), and deterministic unarmed-first-callsite regression proof ([telemetry-capture.md](../../agents/standards/testing/tests/telemetry-capture.md), [placement.md](../../agents/standards/structure/boundaries/placement.md)).
  - Built directly on `tracing` `0.1.45` with transitive `tracing-core >= 0.1.38` (`[patch.crates-io]` `tracing-core` fork `Retired 2027-01-01` in Phase 3a, zero new third-party capture crate under [third-party-capabilities.md](../../agents/standards/families/third-party-capabilities.md)); `capture` items export strictly behind `feature = "test-support"` and are consumed solely by adapter packages via `[dev-dependencies]` or optional `test-support` with zero non-adapter or production consumers, alongside `ct-test-support` valid + shrinking malformed-encoding `proptest` product form generators and `XA-01` fuzz targets `fuzz_hash_card_and_metaref` and `fuzz_claim_voucher`.

#### chaintorrent-products/merkle_commitment ownership

- Split from `protocol-products/merkle_commitment` into `L1-CT` `chaintorrent-products` (zero `alloy-*`): defines `CommitmentSchemeId`, `PlaintextRootDisclosureMode` (`Public`/`Keyed`/`Absent`), closed bounded `BS33` form descriptors reusing `L0` `ct-crypto-merkle` Option C1 universal `CT-MERKLE-512-4K-V1` `4 KiB`-leaf `O(log N)` streaming sponge tree alongside classical `BLAKE3`/`Bao` `1 KiB`-leaf ciphertext/sidecar trees (`<= 1 MiB` verified slice / `<= 2 MiB` frame ceilings; `~64 MiB` monolithic `MerkleOutboardProduct` ceiling `Retired 2027-01-01`), additive-versioned private `BS33` encodings, encoders, and receipt decoders refusing all-zero roots (`XA-01`).
- Exports `proptest`-backed multi-sample seeded form builders and shrinking malformed-encoding generators behind `test-support` plus `fuzz/fuzz_targets/merkle_commitment.rs` with persisted regression replay ([fuzz.md](../../agents/standards/testing/scopes/fuzz.md)).

#### chaintorrent-products/credential_forms ownership

- Split from `protocol-products/credential_forms` into `L1-CT` `chaintorrent-products` (zero `alloy-*`): defines `IdentityScope` (`Asset`, `Entitlement`), `AlgebraicCapabilityChoice` (`ModuleLweCat5`, `ModuleLweCat3`, `Bls12_381`, `Bn254`, `DualModuleLweBls12_381`), `CredentialForm`, and closed bounded `BS33` form descriptors (`C12-MP` asset-scope `Module-LWE`, `BonehBoyen` classical curve-parameterized entitlement/escrow-asset scope, and `Alternative D` dual-KEM combiner) for parameter-set public material, single-use issuance secrets, secret credentials, and single-use reissue witnesses wrapped in `ct-boundary-wrappers/{secret_wrapper,single_use_wrapper}`.
- Exports `BS33` form encoders, borrow-decoding receipt decoders, `proptest`-backed `test-support` multi-sample seeded form builders + shrinking malformed-encoding generators, and `fuzz/fuzz_targets/credential_forms.rs` with persisted regression replay.

#### chaintorrent-products/delivery_statements ownership

- Split from `protocol-products/delivery_statements` into `L1-CT` `chaintorrent-products` (zero `alloy-*`): defines `VerifierForm`, `DeliveryStatementVersion`, `DeliveryPurpose` (`1..=4`), and closed bounded `BS33` form descriptors for `E_o`-chained `SchnorrFs`, 1-step unchained `E_n` `Lnp22Ve`, and `Alternative D` conjunctive (`AlternativeDConjunctive` `S32`) delivery statements and proofs over `L0` `ct-canonical-frame/field_frame`.
- Owns additive-versioned private canonical `BS33` encodings, form encoders, receipt-decoder conformance checks (`XA-01`), `proptest`-backed `test-support` multi-sample seeded form builders + shrinking malformed-encoding generators, and `fuzz/fuzz_targets/delivery_statements.rs` so raw field lists never cross family boundaries.

#### chaintorrent-products/compatibility_suite ownership

- Split from `protocol-products/compatibility_suite` into `L1-CT` `chaintorrent-products` (**zero `alloy-*`**; `EvmAbiCodec` confined strictly to `L1-CT` `ct-canonical-codec-evm`, `concrete-chain-forms-evm`, and Stage-1 `adapter-chain-base`): owns immutable `CompatibilityStatementProduct`, `ReleaseCompatibilitySetProduct` (`IC-05`, `IC-09`), and — under **Owner Ruling A1** ([hash-card-conclusion.md](../../research/hash-card-conclusion.md) §3) — the outside-in **20-slot `BS33` `chaintorrent-products::DeploymentHashCardProduct`** (`b"CTED"` unsigned / `b"CTES"` signed `@v1`, `record_digest_64B = cSHAKE256-512("", "CT-DEPLOYMENT-RECORD-V1", unsigned_bytes)`), replacing the `Retired 2027-01-01` non-conforming 24-slot `EvmAbiCodec`-coupled `DeploymentHashCardProduct` layout in place.
- Slots `0..=19` of `DeploymentHashCardProduct` bind `(card_id_64B, target_member_index)` to `(deployment_id_64B, compatibility_statement, counter_layout, payload_cipher_iv, piece_geometry, commitment_scheme_id, ciphertext_root_64B, deployment_locators, plaintext_commitment_mode, tau_soft_seconds, tau_wallet_seconds, min_settlement_tier, registry_contract, entitlement_contract, authority_principal, authority_pq_key_commitment_64B, content_terms, live_sidecars)` (`FF-04`, `R01`, `LI-01`, `BS20`, `BS33`), enforcing BEP-52 outer-free (`p == 0`) vs. inner-priced (`p > 0`) deployment isolation alongside `test-support` `proptest` generators and `fuzz/fuzz_targets/compatibility_suite.rs`.

#### ct-lattice-prover/lnp22_ve_prover ownership

- Split from `lattice-capability/lnp22_ve_prover` into `L1-CT` `ct-lattice-prover` (zero `pairing-capability` dep), importing `L0` `ct-lattice-verify/{ntt_ring,abdlop_commitment,lnp22_ve_verifier}` directly so ring, NTT, `ABDLOP`, and QROM Fiat–Shamir constants never diverge between `L1-CT` provers and `L0` / external `L1-TC` `0x0A` verifiers.
- Owns the `E77`+`E84` 1-step unchained `E_n` exact (`c_bar = 1, α_slack = 1`) linear verifiable-encryption prover and 4-round `512`-bit `cSHAKE256-512` QROM Fiat–Shamir transcript builder (`Regime B` & `Regime A`, zero outer `FS[Π^t]` parallel repetition `X31`, scope-gated `IdentityScope::Asset` grant admission, and pre-commit single-use witness/coin recovery) plus external `criterion` `bench.rs`.

---

## Dependencies

```mermaid
flowchart TB
    subgraph l0_pkg["L0 chain-foundation (7 wasm32-clean production crates + dev-only ct-test-support)"]
        direction TB
        bw_sec["ct-boundary-wrappers/secret_wrapper"]
        bw_su["ct-boundary-wrappers/single_use_wrapper"]
        bw_idem["ct-boundary-wrappers/idempotency_primitives"]
        cc_frame["ct-canonical-frame/field_frame"]
        l0_merk["ct-crypto-merkle"]
        l0_mldsa["ct-crypto-mldsa"]
        lv_ntt["ct-lattice-verify/ntt_ring"]
        lv_abd["ct-lattice-verify/abdlop_commitment"]
        lv_pop["ct-lattice-verify/mlwe_envelope_pop"]
        lv_vev["ct-lattice-verify/lnp22_ve_verifier"]
        l0_core["ct-core-types"]
        l0_cb["ct-chain-boundary"]
        tc_cap["ct-test-support/capture (dev-dependencies only)"]
        bw_sec --> bw_su
        bw_sec --> bw_idem
        bw_sec --> l0_merk
        cc_frame --> l0_merk
        l0_merk --> l0_mldsa
        bw_sec --> lv_ntt
        cc_frame --> lv_ntt
        lv_ntt --> lv_abd --> lv_pop --> lv_vev
        l0_merk --> lv_abd
        bw_su --> l0_core
        l0_mldsa --> l0_core
        l0_core --> l0_cb
        lv_vev --> l0_cb
    end

    subgraph evm_codec_pkg["L1-CT ct-canonical-codec-evm (Stage-1 Base only)"]
        direction TB
        cc_evm["ct-canonical-codec-evm/evm_abi"]
    end

    subgraph prod_pkg["L1-CT chaintorrent-products (BS33 shared-product, zero alloy-*)"]
        direction TB
        pp_dep["chaintorrent-products/deployment_identity"]
        pp_geom["chaintorrent-products/piece_geometry"]
        pp_merk["chaintorrent-products/merkle_commitment"]
        pp_keyc["chaintorrent-products/key_commitment"]
        pp_loc["chaintorrent-products/swarm_locators"]
        pp_cred["chaintorrent-products/credential_forms"]
        pp_capk["chaintorrent-products/capsule_and_key_forms"]
        pp_envp["chaintorrent-products/envelope_and_pop_forms"]
        pp_deliv["chaintorrent-products/delivery_statements"]
        pp_intv["chaintorrent-products/intent_and_voucher_forms"]
        pp_suite["chaintorrent-products/compatibility_suite"]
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

    subgraph lat_pkg["L1-CT ct-lattice-prover (imports L0 ct-lattice-verify)"]
        direction TB
        lc_dg["ct-lattice-prover/discrete_gaussian"]
        lc_mp["ct-lattice-prover/mp12_trapdoor"]
        lc_c12["ct-lattice-prover/c12_mp_kem"]
        lc_env["ct-lattice-prover/mlwe_envelope_pop"]
        lc_vep["ct-lattice-prover/lnp22_ve_prover"]
        lc_dg --> lc_mp --> lc_c12 --> lc_vep
        lc_dg --> lc_env --> lc_vep
    end

    subgraph alg_pkg["L1-CT pairing & scalar algebraic-capability packages"]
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

    cc_frame --> cc_evm
    bw_su --> pp_dep
    cc_frame --> pp_dep
    cc_frame --> pp_geom
    l0_merk --> pp_merk
    l0_core --> pp_intv
    l0_core --> pp_suite
    lv_ntt --> lc_dg
    lv_pop --> lc_env
    lv_vev --> lc_vep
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
    l0_cb --> d_crypto
    pp_suite --> d_crypto
    bw_idem --> d_ledg
    l0_cb --> d_ledg
    pp_suite --> d_ledg
    bw_idem --> d_hostp
    l0_core --> d_hostp
    pp_suite --> d_hostp
    bw_idem --> d_cconc
    cc_evm --> d_cconc
    l0_cb --> d_cconc
    pp_suite --> d_cconc
    lc_vep --> d_cconc
    pc_bls_ark --> d_cconc
    h2s_cshake --> d_cconc
    h2s_kec --> d_cconc
    ppc_sv --> d_cconc
    bw_idem --> d_swad
    cc_frame --> d_swad
    pp_suite --> d_swad
    bw_idem --> d_hcad
    cc_evm --> d_hcad
    l0_cb --> d_hcad
    pp_suite --> d_hcad
    lc_vep --> d_hcad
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
- **Producers:** `[L0]` `ct-boundary-wrappers/secret_wrapper`, `ct-boundary-wrappers/single_use_wrapper`, `ct-boundary-wrappers/idempotency_primitives` (evolved from `boundary-wrappers/*`, `wasm32`-clean)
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
- **Producers:** `[L0]` `ct-canonical-frame/field_frame` (`BS33`, zero `alloy-*`, `wasm32`-clean) and `[L1-CT]` `ct-canonical-codec-evm/evm_abi` (Stage-1 `Base` only, private pure-data `alloy-primitives` + `alloy-sol-types`, split from `canonical-codec/*`; excluded from `L0`, `chaintorrent-products`, `concrete-chain-forms-pq`, `L2` `adapter-chain-torrentchain`, and Ring 2b workflows/settings)
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: canonical-codec](./cryptographic-and-process-concretes.md#import-canonical-codec)
  - [signature-and-chain-forms-concretes.md — Import: canonical-codec](./signature-and-chain-forms-concretes.md#import-canonical-codec)
  - [swarm-and-storage-adapters.md — Import: canonical-codec](./swarm-and-storage-adapters.md#import-canonical-codec)
  - [platform-boundary-adapters.md — Import: canonical-codec](./platform-boundary-adapters.md#import-canonical-codec)
  - [core-custody-identity-and-sponsored-submission-adapters.md — Import: canonical-codec](./core-custody-identity-and-sponsored-submission-adapters.md#import-canonical-codec)
  - [host-custody-and-submission-adapters.md — Import: canonical-codec](./host-custody-and-submission-adapters.md#import-canonical-codec)

### Export: telemetry-capture
- **Producers:** `[L0]` `ct-test-support/capture` (evolved from `telemetry-capture/capture` on `tracing` `0.1.45` + `tracing-core >= 0.1.38`; native-host-only `[dev-dependencies]` excluded on `wasm32` via `--exclude ct-test-support`; exported strictly behind `feature = "test-support"`, consumed solely by adapter packages via `[dev-dependencies]` or optional `test-support` with zero non-adapter or production consumers; records spans/events with collector timestamps and zero durations; also houses `proptest` form generators and `fuzz_hash_card_and_metaref` / `fuzz_claim_voucher`)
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
- **Producers:** `[L0]` `ct-core-types` (15-slot `@v1` `HashCard` / `HashCardProduct`, 9-slot `@v1` `MetaRefV1` / `MetaRefProduct`, 11-slot object-hash-bound `@v1` `ClaimVoucher` / `ClaimVoucherProduct` with `claimant_key_commitment_64B`), `[L0]` `ct-chain-boundary` (**Handoff 1** `320 B`/`192 B` `CT-JMT-512` state + Dim 2 `archive_bytes` + `< 4 KiB` `CtJmtStateProofPacket`, `IChainCommitmentVerifier`, `IChainIntentCodec`), and `[L1-CT]` `chaintorrent-products/{deployment_identity,piece_geometry,merkle_commitment,key_commitment,swarm_locators,credential_forms,capsule_and_key_forms,envelope_and_pop_forms,delivery_statements,intent_and_voucher_forms,compatibility_suite}` (split from `protocol-products/*`, zero `alloy-*`, housing outside-in 20-slot `BS33` `DeploymentHashCardProduct` replacing `Retired 2027-01-01` 24-slot `EvmAbiCodec`-coupled layout in place)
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
- **Producers:** `[L0]` `ct-crypto-merkle`, `[L0]` `ct-crypto-mldsa`, `[L0]` `ct-lattice-verify/{ntt_ring,abdlop_commitment,mlwe_envelope_pop,lnp22_ve_verifier}` (`wasm32`-clean deterministic `0x09`/`0x0A` verifier subset), and `[L1-CT]` `ct-lattice-prover/{discrete_gaussian,mp12_trapdoor,c12_mp_kem,mlwe_envelope_pop,lnp22_ve_prover}` (split from `lattice-capability/*`, importing `L0` `ct-lattice-verify` directly so ring/NTT constants never diverge)
- **Downstream consumers:**
  - [cryptographic-and-process-concretes.md — Import: lattice-capability](./cryptographic-and-process-concretes.md#import-lattice-capability)
  - [kem-concretes.md — Import: lattice-capability](./kem-concretes.md#import-lattice-capability)
  - [envelope-concretes.md — Import: lattice-capability](./envelope-concretes.md#import-lattice-capability)
  - [delivery-proof-concretes.md — Import: lattice-capability](./delivery-proof-concretes.md#import-lattice-capability)
  - [host-custody-and-submission-adapters.md — Import: lattice-capability](./host-custody-and-submission-adapters.md#import-lattice-capability)

### Export: pairing-capability
- **Producers:** `[L1-CT]` `pairing-capability/pairing_trait`, `pairing-capability/bn254_arkworks`, `pairing-capability/bn254_halo2curves`, `pairing-capability/bls12_381_arkworks`, `pairing-capability/bls12_381_halo2curves` (published `chaintorrent-halo2curves` in Phase 3a; `[patch.crates-io]` `Retired 2027-01-01`)
- **Downstream consumers:**
  - [kem-concretes.md — Import: pairing-capability](./kem-concretes.md#import-pairing-capability)
  - [envelope-concretes.md — Import: pairing-capability](./envelope-concretes.md#import-pairing-capability)
  - [delivery-proof-concretes.md — Import: pairing-capability](./delivery-proof-concretes.md#import-pairing-capability)
  - [host-custody-and-submission-adapters.md — Import: pairing-capability](./host-custody-and-submission-adapters.md#import-pairing-capability)

### Export: hash-to-scalar-capability
- **Producers:** `[L1-CT]` `hash-to-scalar-capability/scalar_hash_trait`, `hash-to-scalar-capability/cshake256_scalar`, `hash-to-scalar-capability/keccak256_scalar`
- **Downstream consumers:**
  - [kem-concretes.md — Import: hash-to-scalar-capability](./kem-concretes.md#import-hash-to-scalar-capability)
  - [envelope-concretes.md — Import: hash-to-scalar-capability](./envelope-concretes.md#import-hash-to-scalar-capability)
  - [delivery-proof-concretes.md — Import: hash-to-scalar-capability](./delivery-proof-concretes.md#import-hash-to-scalar-capability)
  - [host-custody-and-submission-adapters.md — Import: hash-to-scalar-capability](./host-custody-and-submission-adapters.md#import-hash-to-scalar-capability)

### Export: pairing-protocol-capability
- **Producers:** `[L1-CT]` `pairing-protocol-capability/bb1_kem`, `pairing-protocol-capability/elgamal_envelope`, `pairing-protocol-capability/schnorr_prover`, `pairing-protocol-capability/schnorr_verifier`
- **Downstream consumers:**
  - [kem-concretes.md — Import: pairing-protocol-capability](./kem-concretes.md#import-pairing-protocol-capability)
  - [envelope-concretes.md — Import: pairing-protocol-capability](./envelope-concretes.md#import-pairing-protocol-capability)
  - [delivery-proof-concretes.md — Import: pairing-protocol-capability](./delivery-proof-concretes.md#import-pairing-protocol-capability)

---

## Threshold Splits

- **Folder split threshold:** All units in this subgroup are mapped at `<package>/<folder>` source-unit resolution (with Step 2a `L0` `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-core-types`, and `ct-chain-boundary` splits declared ahead of `frame`/`plan`); any folder whose responsibility grows beyond one primary function or `< 600` lines per file splits into two flat child node folders ([standalone-signature.md](../../agents/standards/code/composition/standalone-signature.md), [file-length.md](../../agents/process/proof/file-length.md)).
- **Subgroup split threshold & cut seams ([./README.md](./README.md)):** Whenever additions push this file past `~450` lines or `~40` internal Mermaid nodes / `~100` directed edges, split along the strictly one-way `L0` `chain-foundation` → `L1-CT` shared-product/codec → `L1-CT` concrete-only algebraic-capability seams into `l0-chain-foundation.md` (`ct-boundary-wrappers`, `ct-canonical-frame`, `ct-crypto-merkle`, `ct-crypto-mldsa`, `ct-lattice-verify`, `ct-core-types`, `ct-chain-boundary`, `ct-test-support`), `l1-shared-products-and-evm-codec.md` (`ct-canonical-codec-evm`, `chaintorrent-products`), and `l1-algebraic-capabilities.md` (`ct-lattice-prover`, `pairing-capability`, `hash-to-scalar-capability`, `pairing-protocol-capability`).
