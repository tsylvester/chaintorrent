//! `Module-LWE` recipient key generation, short-key proof-of-possession proving and verification, and stream-envelope masking and unmasking algebraic capability over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`crate::ntt_ring`], [`crate::discrete_gaussian`], and [`crate::abdlop_commitment`].
//!
//! This algebraic-capability folder sits inside `lattice-capability` strictly below post-quantum (`concrete-envelope-mlwe-cat5`, `concrete-envelope-mlwe-cat3`, `concrete-proof-lnp22-ve-cat5`, `concrete-proof-lnp22-ve-cat3`) and `Alternative D` (`concrete-envelope-dual-mlwe-elgamal-bls12-381`, `concrete-proof-dual-lnp22-schnorr-bls12-381`) concrete packages and `adapter-chain-pq` (excluded from shared-product, `*-port`, and workflow-orchestrator packages), carrying zero `pairing-capability` or process-boundary port dependency and never sending raw algebraic values across a family boundary outside an owning product wrapper's canonical encoding.
//!
//! Algebraic, QROM, and constant-time rationales:
//! - Compact `(seed_B, t_B)` recipient `Module-LWE` public keys with `e_B`-omitted `s_B` secret custody (`E77` §6.3, `E93`, `E94`): expanding public matrix `B_0 ∈ R_p^{ν_{env} × ν_{env}}` (`d = 256`, `p ≡ 5 mod 8`, `ν_{env} = 4` at Category 3 and `ν_{env} = 6` at Category 5) deterministically from `32`-byte `matrix_seed_b` and computing `t_B = B_0^T · s_B + e_B mod p ∈ R_p^{ν_{env}}` over `s_B, e_B ← CBD_2^{ν_{env}}` (`[-2, 2]^d`) keeps recipient public keys to `3.78–4.28 KiB` (Category 3) and `6.03–6.59 KiB` (Category 5). Storing `s_B` alone inside `SecretWrapper` (`SecretMaterialKind::RecipientEnvelopeSecret`) suffices for both decryption and `T1` PoP proving because `e_B = center_lift(t_B - B_0^T · s_B mod p)` is uniquely determined modulo `p`, letting `prove_short_key_pop` detect mismatched `(s_B, t_B)` pairs deterministically via `‖e_B‖_∞ <= 2` before running `ABDLOP`.
//! - `0x09` `ctMlwePopVerify` `T1` short-key proof of possession over `p | q_{pop}` composite CRT (`LC-08`, `E77` §5.2 & Theorem 5.3, `E84`, `X29`, `X31`): choosing `q_{pop} = p * q_{2,pop}` with `p, q_{2,pop} ≡ 5 (mod 8)` embeds the `R_p` key relation directly into the primary CRT factor (`approximate_norm_proof = 0`) while keeping `3 * B_{pop}^2 + B_{proj}^2 < q_{pop}` wrap-free so `[s_B ; e_B ; x_{pop}] ∈ R^{2 * ν_{env} + 1}` lifts exact (`c_bar = 1, α_slack = 1`) integer `L2` bounds `‖(s_B, e_B)‖_2^2 <= B_{pop}^2` (`B_{pop}^2 = 8 * ν_{env} * d` admitting every honest `CBD_2` draw with zero keygen rejection) and exact `B_0^T · z_{1, s} + z_{1, e} == u_{mask} + c · t_B mod p` across the four ordered `E84` `512`-bit `cSHAKE256-512` QROM Fiat–Shamir stages (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1`) bound to suite, recipient principal, signer key commitment, and public key.
//! - Zero-error balanced base-`3` `Module-LWE` ephemeral-seed KEM plus `E81` §4.1 `I_ν`-omitted `8 * e_{rest}` linear stream masking (`CR-04`): encoding `s_{eph} ∈ {-1, 0, 1}^{ν_{env}}` as the `R_p`-linear sum `m_{eph} = ∑_{j=0}^{ν_{env}-1} 3^j · s_{eph, j}` scaled by `Δ_{kem} = ⌊p / 3^{ν_{env}}⌋` inside `ct_{kem} = (u_{kem} = B_0 · r_{kem, 0} + e_{kem, 0}, v_{kem} = t_B^T · r_{kem, 0} + e_{kem, 1} + Δ_{kem} · m_{eph})` (`ν_{env} + 1` bit-packed `R_p` polynomials) achieves IND-CPA security under `Module-LWE_{ν_{env}, ν_{env} + 1, p, CBD_2}` with zero reuse of `t_B^T · r_{kem, 0}`, zero decryption failure (`2 * (8 * ν_{env} * d + 2) < Δ_{kem}`), and pure `R_p`-linearity in `(r_{kem, 0}, s_{eph})` for downstream `LNP22` verifiable encryption.
//!   Masking only the `(μ - ν)` non-identity `C12-MP` credential polynomials `e_{rest}` via `ct_{pay} = A_{str} · s_{eph} + e_{str} + 8 · e_{rest} mod p` (`‖e_{str}‖_∞ <= 2 < 4`) enables `1`-step pure-integer `(w_{pay} + 4).div_euclid(8)` recovery while constant-time KEM and stream noise-box checks (`|w_{pay} - 8 · e_{rest}| <= 2`) reject swapped keys, digests, or ciphertexts closed.
//! - Pre-effect single-use move recovery (`CR-04`): single-use wrap-seed consumption validates parameters, recipient keys, credential payloads, and seed descriptors ahead of `SingleUseWrapper::commit`, returning any unconsumed `SingleUseWrapper` by move inside `MlweSingleUseMaskError` on pre-output refusal and emitting scoped `AssetScoped` or `EntitlementScoped` single-use wrap-coin witnesses inspectable via borrow-only `SingleUseWrapper::inspect_for_receipt`.
//!
//! Requirements:
//! - `CR-04@v2`
//! - `LC-08`
//!
//! Architectural surface and owned types:
//! - Bounds, scaling factors, dimension presets, and domain-customization constants (`E77`, `E81`, `E84`, `E93`, `E94`):
//!   `MIN_MLWE_NU_ENV` (`3`, guaranteeing `3 * 96 = 288 >= MIN_MLWE_SECRET_KEY_BYTES`), `MAX_MLWE_NU_ENV` (`8`), `MLWE_CAT3_NU_ENV` (`4`), `MLWE_CAT5_NU_ENV` (`6`), `TERNARY_RADIX_BASE` (`3`), `STREAM_PAYLOAD_SCALE` (`8`), `STREAM_ROUNDING_OFFSET` (`4`),
//!   `POP_BINDING_DIGEST_BYTES` (`64`), `EVM_PRINCIPAL_BYTES` (`20`), `PQ_PRINCIPAL_BYTES` (`64`), `MAX_POP_REJECTION_TRIALS` (`256`), `POP_EXACT_NORM_EVALUATION_COUNT` (`2`), `POP_BIMODAL_SIGN_EVALUATION_COUNT` (`255`),
//!   `C12_CAT3_STAT_E_REST_LEN` (`44`), `C12_CAT3_CS_E_REST_LEN` (`50`), `C12_CAT5_STAT_E_REST_LEN` (`52`), `C12_CAT5_CS_E_REST_LEN` (`68`), `DEFAULT_C12_PAYLOAD_ABS_BOUND` (`8_388_607`, `2^{23} - 1`, enclosing `C12-MP` `20 * σ_a` tailcuts within `(p - 5) / 16` across all `E93` primes),
//!   and domain tags `MLWE_B0_DOMAIN_TAG` (`b"CT-MLWE-ENVELOPE-B0-V1"`), `MLWE_A_STR_DOMAIN_TAG` (`b"CT-MLWE-ENVELOPE-A-STR-V1"`), `MLWE_KEYGEN_DOMAIN_TAG` (`b"CT-MLWE-ENVELOPE-KEYGEN-V1"`), `MLWE_WRAP_COINS_DOMAIN_TAG` (`b"CT-MLWE-ENVELOPE-COINS-V1"`), and `MLWE_T1_POP_CONTEXT_TAG` (`b"CT-MLWE-T1-POP-0X09-V1"`).
//! - Closed identifiers (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, zero shared prefix or suffix across variants, each exposing `ALL` in strictly ascending `Ord` and nonzero `tag` order):
//!   - `MlweSecurityCategory` (`Cat3`, `Cat5`) with `MlweSecurityCategory::ALL`, `const fn name(self) -> &'static str` (`"mlwe_cat3"`, `"mlwe_cat5"`), `const fn tag(self) -> u8` (`1_u8`, `2_u8`), `const fn default_nu_env(self) -> usize` (`4`, `6`), `try_from_name(name: &str) -> MlweSecurityCategoryTryFromNameReturn` (`TryFrom<&str>`), and `try_from_envelope_algebra(algebra: EnvelopeAlgebraIdentifier) -> MlweSecurityCategoryFromAlgebraReturn` (mapping `ModuleLweCat3` to `Cat3`, `ModuleLweCat5` and `DualModuleLweBls12_381` to `Cat5`, and refusing non-`Module-LWE` algebras);
//!   - `MlweParameterPreset` (`Cat3SubgaussianFo`, `Cat3CauchySchwarzZeroError`, `Cat5SubgaussianFo`, `Cat5CauchySchwarzZeroError`) with `MlweParameterPreset::ALL`, `const fn name(self) -> &'static str` (`"cat3_subgaussian_fo"`, `"cat3_cauchy_schwarz_zero_error"`, `"cat5_subgaussian_fo"`, `"cat5_cauchy_schwarz_zero_error"`), `const fn tag(self) -> u8` (`1_u8..=4_u8`), `const fn security_category(self) -> MlweSecurityCategory`, and `try_from_name(name: &str) -> MlweParameterPresetTryFromNameReturn` (`TryFrom<&str>`);
//!   - `MlwePackedComponent` (`PublicVectorTb`, `SecretKeySb`, `KemCiphertextCtKem`, `PayloadStreamCtPay`, `CredentialERest`, `WrapCoins`) with `MlwePackedComponent::ALL`, `const fn name(self) -> &'static str` (`"public_vector_t_b"`, `"secret_key_s_b"`, `"kem_ciphertext_ct_kem"`, `"payload_stream_ct_pay"`, `"credential_e_rest"`, `"wrap_coins"`), `const fn tag(self) -> u8` (`1_u8..=6_u8`), and `try_from_name(name: &str) -> MlwePackedComponentTryFromNameReturn` (`TryFrom<&str>`).
//! - Validated parameter, matrix, key, registration-context, PoP-proof, ciphertext, and secret value objects:
//!   - `MlweEnvelopeParameterSet` (constructed exclusively via `MlweEnvelopeParameterSet::try_new(params: MlweEnvelopeParameterSetConstructorParams) -> MlweEnvelopeParameterSetTryNewReturn` or `MlweEnvelopeParameterSet::from_preset(preset: MlweParameterPreset) -> MlweEnvelopeParameterSetTryNewReturn`, exposing `security_category`, `payload_ring`, `nu_env`, `e_rest_len`, `payload_abs_bound`, `kem_message_scale`, `max_kem_noise`, `pop_abdlop`, `pop_bound_squared`, `max_pop_rejection_trials`, `t_b_packed_bytes`, `secret_key_packed_bytes`, `ct_kem_packed_bytes`, `ct_pay_packed_bytes`, `e_rest_packed_bytes`, and `wrap_coins_packed_bytes`);
//!   - `MlweRecipientPublicMatrix` (`B_0 ∈ R_p^{ν_{env} × ν_{env}}` with private precomputed NTT rows and transpose rows, exposing read-only slice/reference accessors `rows`, `ntt_rows`, `ntt_columns`, `transpose_ntt_rows`, `matrix_seed_b`, and `parameters`) and `MlweStreamMatrix` (`A_{str} ∈ R_p^{e\_rest\_len × ν_{env}}` with private precomputed NTT rows, exposing read-only slice/reference accessors `rows`, `ntt_rows`, `parameter_set_digest`, `matrix_seed_b`, and `parameters`);
//!   - `MlweRecipientPublicKey` (private `parameters`, validated non-zero `matrix_seed_b`, `t_b_polynomials`, and bit-packed `public_vector_t_b` in `MIN_MLWE_PUBLIC_VECTOR_TB_BYTES..=MAX_MLWE_PUBLIC_VECTOR_TB_BYTES`, constructed via `MlweRecipientPublicKey::try_new(params: MlweRecipientPublicKeyConstructorParams) -> MlweRecipientPublicKeyTryNewReturn` with two-arm `Result<MlweRecipientPublicKey, MlweEnvelopePopError>` and exposing read-only slice/reference accessors)
//!     and `MlwePopRegistrationContext` (private validated `envelope_algebra`, non-zero `suite_id_bytes`, `20`- or `64`-byte non-zero `principal_bytes` with nonzero `principal_wire_code`, nonzero `signer_commitment_wire_code` and `signer_scheme_id` with non-zero `signer_key_commitment_bytes`, and non-zero `public_key_digest`, constructed via `MlwePopRegistrationContext::try_new(params: MlwePopRegistrationContextConstructorParams) -> MlwePopRegistrationContextTryNewReturn` with two-arm `Result<MlwePopRegistrationContext, MlweEnvelopePopError>` and exposing read-only slice/reference accessors plus `transcript_statement_bytes`);
//!   - `MlweT1PopProof` (private `parameters`, validated `T1` PoP transcript components, and canonical `t1_pop_proof_bytes` in `MIN_MLWE_T1_POP_PROOF_BYTES..=MAX_MLWE_T1_POP_PROOF_BYTES`, constructed via `MlweT1PopProof::try_new(params: MlweT1PopProofConstructorParams) -> MlweT1PopProofTryNewReturn` with two-arm `Result<MlweT1PopProof, MlweEnvelopePopError>` and exposing read-only slice/reference accessors)
//!     and `MlweEnvelopeCiphertext` (private `parameters`, validated `u_kem`, `v_kem`, `ct_pay_polynomials`, and bit-packed `kem_ciphertext_ct_kem` and `payload_stream_ct_pay`, constructed via `MlweEnvelopeCiphertext::try_new(params: MlweEnvelopeCiphertextConstructorParams) -> MlweEnvelopeCiphertextTryNewReturn` with two-arm `Result<MlweEnvelopeCiphertext, MlweEnvelopePopError>` and exposing read-only slice/reference accessors);
//!   - Zeroize-on-drop secret containers `MlweRecipientSecretKey` (private `parameters`, `s_b_polynomials`, and `short_secret_s_b: SecretWrapper` under `SecretMaterialKind::RecipientEnvelopeSecret`, constructed via `MlweRecipientSecretKey::try_new(params: MlweRecipientSecretKeyConstructorParams) -> MlweRecipientSecretKeyTryNewReturn`),
//!     `MlweSampledWrapCoins` (private `parameters`, `s_eph`, `r_kem_0`, `e_kem_0`, `e_kem_1`, and `e_str`, constructed via `MlweSampledWrapCoins::try_new(params: MlweSampledWrapCoinsConstructorParams) -> MlweSampledWrapCoinsTryNewReturn`), and `MlweUnmaskedCredential` (private `parameters`, `e_rest_polynomials`, and `credential_e_rest: SecretWrapper` under `SecretMaterialKind::DecryptedCredential`, constructed via `MlweUnmaskedCredential::try_new(params: MlweUnmaskedCredentialConstructorParams) -> MlweUnmaskedCredentialTryNewReturn`),
//!     each pairing its `try_new` constructor with a two-arm `Result<Self, MlweEnvelopePopError>` `*TryNewReturn` alias, exposing read-only slice/reference accessors over its private fields, redacting secret coefficients and bytes in `Debug`/`Display`, scrubbing buffers via `zeroize::Zeroize` on `Drop`, and implementing `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`;
//!   - Behind `#[cfg(test)]`, private thread-local `Drop` observers for `MlweRecipientSecretKey`, `MlweSampledWrapCoins`, and `MlweUnmaskedCredential` are gated by thread-local `ARMED: std::cell::Cell<bool>` initialized to `false` and capped at `MAX_SCRUBBED_CONTAINER_OBSERVATIONS` (`64`): `clear_scrubbed_observations` sets `ARMED` to `true`, clears the thread-local store, and returns a `#[must_use]` `ScrubbedObservationGuard` whose `Drop` resets `ARMED` to `false` and empties the store on scope exit or panic unwind, while `observe_scrubbed_container_cleared` returns immediately without recording when `ARMED` is `false` and `take_scrubbed_cleared_containers` resets `ARMED` to `false` and drains the store;
//!   - Move-only `!Clone`, `!Copy` pre-effect recovery error `MlweSingleUseMaskError` (`Send + Sync + 'static`, holding private `reason: MlweEnvelopePopError` and `unconsumed: SingleUseWrapper`, constructed infallibly via `MlweSingleUseMaskError::new(params: MlweSingleUseMaskErrorConstructorParams) -> Self` and exposing non-consuming `reason(&self) -> &MlweEnvelopePopError` and `unconsumed_form_descriptor(&self) -> SingleUseFormDescriptor`, consuming `into_unconsumed(self) -> SingleUseWrapper`, form-descriptor-only `Debug` and `Display`, `std::error::Error::source`, and `#[cfg(any(test, feature = "test-support"))]` `subtle::ConstantTimeEq`, `PartialEq`, and `Eq`).
//! - Cohesive algebraic-capability trait `IMlweEnvelopePopCapability: Send + Sync` (implemented by stateless `MlweEnvelopePopEngine<R = LatticeRingEngine, G = DiscreteGaussianEngine, A = AbdlopCommitmentEngine<R, G>>`, constructed via `MlweEnvelopePopEngine::new(params: MlweEnvelopePopEngineConstructorParams<R, G, A>) -> MlweEnvelopePopEngine<R, G, A>` for `R: ILatticeRingCapability, G: IDiscreteGaussianCapability, A: IAbdlopCommitmentCapability`) exposing fixed 3-arity methods `(&self, params, payload) -> <Op>Return` (`Result<<Op>SuccessReturn, MlweEnvelopePopError>`, or `Result<MaskCredentialSingleUseSuccessReturn, MlweSingleUseMaskError>` for `mask_credential_from_single_use_seed`) with checked integer arithmetic, zero IEEE-754 floating-point operations, zeroized working buffers, and zero numeric `as` casts:
//!   - Recipient `Module-LWE` key generation and key codecs: `expand_recipient_public_matrix` (`ExpandRecipientMatrixParams`, `ExpandRecipientMatrixPayload`, `ExpandRecipientMatrixSuccessReturn`, `ExpandRecipientMatrixReturn`), `generate_recipient_keypair` (`GenerateRecipientKeypairParams`, `GenerateRecipientKeypairPayload`, `GenerateRecipientKeypairSuccessReturn`, `GenerateRecipientKeypairReturn`),
//!     `decode_recipient_public_key` (`DecodeRecipientPublicKeyParams`, `DecodeRecipientPublicKeyPayload`, `DecodeRecipientPublicKeySuccessReturn`, `DecodeRecipientPublicKeyReturn`), and `decode_recipient_secret_key` (`DecodeRecipientSecretKeyParams`, `DecodeRecipientSecretKeyPayload`, `DecodeRecipientSecretKeySuccessReturn`, `DecodeRecipientSecretKeyReturn`);
//!   - `0x09` `ctMlwePopVerify` `T1` short-key proof-of-possession prover and verifier: `prove_short_key_pop` (`ProveShortKeyPopParams`, `ProveShortKeyPopPayload`, `ProveShortKeyPopSuccessReturn`, `ProveShortKeyPopReturn`) and `verify_short_key_pop` (`VerifyShortKeyPopParams`, `VerifyShortKeyPopPayload`, `VerifyShortKeyPopSuccessReturn`, `VerifyShortKeyPopReturn`);
//!   - `E81` `I_ν`-omitted stream-envelope matrix expansion, coin/payload codecs, single-use custody, masking, and `1`-step unmasking: `expand_stream_matrix` (`ExpandStreamMatrixParams`, `ExpandStreamMatrixPayload`, `ExpandStreamMatrixSuccessReturn`, `ExpandStreamMatrixReturn`), `sample_wrap_coins` (`SampleWrapCoinsParams`, `SampleWrapCoinsPayload`, `SampleWrapCoinsSuccessReturn`, `SampleWrapCoinsReturn`), `pack_wrap_coins` (`PackWrapCoinsParams`, `PackWrapCoinsPayload`, `PackWrapCoinsSuccessReturn`, `PackWrapCoinsReturn`),
//!     `unpack_wrap_coins` (`UnpackWrapCoinsParams`, `UnpackWrapCoinsPayload`, `UnpackWrapCoinsSuccessReturn`, `UnpackWrapCoinsReturn`), `encode_single_use_wrap_coins` (`EncodeSingleUseWrapCoinsParams`, `EncodeSingleUseWrapCoinsPayload`, `EncodeSingleUseWrapCoinsSuccessReturn`, `EncodeSingleUseWrapCoinsReturn`), `inspect_single_use_wrap_coins` (`InspectSingleUseWrapCoinsParams`, `InspectSingleUseWrapCoinsPayload`, `InspectSingleUseWrapCoinsSuccessReturn`, `InspectSingleUseWrapCoinsReturn`),
//!     `pack_credential_e_rest` (`PackCredentialERestParams`, `PackCredentialERestPayload`, `PackCredentialERestSuccessReturn`, `PackCredentialERestReturn`), `unpack_credential_e_rest` (`UnpackCredentialERestParams`, `UnpackCredentialERestPayload`, `UnpackCredentialERestSuccessReturn`, `UnpackCredentialERestReturn`), `mask_credential_stream` (`MaskCredentialStreamParams`, `MaskCredentialStreamPayload`, `MaskCredentialStreamSuccessReturn`, `MaskCredentialStreamReturn`),
//!     `mask_credential_from_single_use_seed` (`MaskCredentialSingleUseParams`, `MaskCredentialSingleUsePayload`, `MaskCredentialSingleUseSuccessReturn`, `MaskCredentialSingleUseReturn`), `decode_envelope_ciphertext` (`DecodeEnvelopeCiphertextParams`, `DecodeEnvelopeCiphertextPayload`, `DecodeEnvelopeCiphertextSuccessReturn`, `DecodeEnvelopeCiphertextReturn`), and `unmask_credential_stream` (`UnmaskCredentialStreamParams`, `UnmaskCredentialStreamPayload`, `UnmaskCredentialStreamSuccessReturn`, `UnmaskCredentialStreamReturn`).
//! - Secret-free uniquely owned thread-safe error `MlweEnvelopePopError` (`Send + Sync + 'static`, `Clone`, `Debug`, `PartialEq`, `Eq`, `Display`, `std::error::Error`, omitting rejected secret seed bytes, polynomial coefficients, noise residuals, and witness norms while carrying callee errors intact under noun-named variants with zero shared prefix or suffix):
//!   `UnknownSecurityCategoryName`, `UnknownParameterPresetName`, `UnknownPackedComponentName`, `UnsupportedEnvelopeAlgebra`, `CategoryMismatch`, `IncompatibleCredentialForm`, `PrimaryDegreeRequired`, `ModulusSplittingNotFiveModEight`, `RecipientRankOutOfBounds`, `PayloadDimensionOutOfBounds`, `KemModulusTooSmallForZeroError`, `PayloadBoundExceedsWrapFreeLimit`, `PackedWidthOutsideProductBounds`, `PopAbdlopConfigurationInvalid`, `PopNormBoundInvalid`, `PopRejectionBudgetOutOfBounds`,
//!   `ZeroMatrixSeed`, `ZeroParameterSetDigest`, `InvalidRegistrationContext`, `SeedByteLengthOutOfBounds`, `SingleUseSeedNotSecret`, `TranscriptContextExceedsMaximum`, `ParameterSetMismatch`, `VectorLengthMismatch`, `PackedByteLengthMismatch`, `SecretMaterialKindMismatch`, `SecretCoefficientOutOfBounds`,
//!   `DegenerateZeroPublicKey`, `DegenerateZeroSecretKey`, `DegenerateZeroWrapCoins`, `DegenerateZeroCredentialPayload`, `DegenerateZeroCiphertext`, `SecretKeyPublicKeyMismatch`, `PopRejectionBudgetExhausted`, `InvalidPopProofEncoding`, `PopChallengeMismatch`, `PopQuadraticNormRelationMismatch`, `PopLinearKeyRelationMismatch`, `KemDecryptionNoiseOutOfBounds`, `StreamNoiseOutOfBounds`, `PayloadCoefficientOutOfBounds`,
//!   `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`, `CredentialForms(CredentialFormsError)`, `EnvelopeForms(EnvelopeFormsError)`, `LatticeRing(LatticeRingError)`, `DiscreteGaussian(DiscreteGaussianError)`, and `AbdlopCommitment(AbdlopCommitmentError)`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `<Type>Overrides` (`Default`, hand-implemented without `T: Default` on generic structs) and `build_*` builders for every public owned struct, constructor-params struct, value object, method `Params`, `Payload`, and `SuccessReturn`, and error type (handing borrowed references, move-only `SingleUseWrapper` fields, and generic capability handles ahead of `overrides` in field order), alongside `build_default_mlwe_envelope_pop_engine`;
//!   - Fixture constants `DEFAULT_MLWE_TEST_SEED`, `DEFAULT_MLWE_PARAMETER_SET_DIGEST`, and `DEFAULT_MLWE_TRANSCRIPT_CONTEXT`, plus deterministic `SHAKE256`-seeded Category 3 and Category 5 (`CompressingRegimeB` and `StatisticallyBindingRegimeA`) generator helpers `SeededMlweParameterSetParams`, `SeededMlweParameterSetParamsOverrides`, `build_seeded_mlwe_parameter_set_params`, `build_seeded_mlwe_parameter_set`, `build_seeded_e_rest_vector`,
//!     `SeededMlweEnvelopeFixtureParams`, `SeededMlweEnvelopeFixtureParamsOverrides`, `build_seeded_mlwe_envelope_fixture_params`, `SeededMlweEnvelopeFixture`, and `build_seeded_mlwe_envelope_fixture`;
//!   - Reusable four-slot conformance runner `run_mlwe_envelope_pop_conformance` generic over `C: IMlweEnvelopePopCapability` (`MlweEnvelopePopConformanceReturn = Result<MlweEnvelopePopConformanceSuccessReturn, MlweEnvelopePopConformanceError>`) over `MlweEnvelopePopConformanceDeps<'_, C>`, `MlweEnvelopePopConformanceParams`, `MlweEnvelopePopConformancePayload`, `MlweEnvelopePopConformanceRegressionCase`, and closed `MlweEnvelopePopConformanceCheck` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`, `ALL`, `name`: `RecipientKeygenDeterminismAndPackingRoundTrip`, `T1ShortKeyPopRegimeBCompletenessAndBinding`, `T1ShortKeyPopRegimeACompletenessAndTamperRefusal`, `E81StreamMaskUnmaskZeroErrorRoundTrip`, `SingleUseSeedAndWrapCoinsPreEffectRecovery`, `CrossKeyCoinAndAlgebraSwapRefusal`, `SecretRedactionAndZeroizationSafety`).
//! - External deterministic `criterion` microbenchmark `src/mlwe_envelope_pop/bench.rs` (`[[bench]] name = "mlwe_envelope_pop"`, `harness = false`, `required-features = ["test-support"]`, never declared via `mod bench;` in `mod.rs` and exercising only the public and `test-support` surface) measuring synchronous CPU and throughput across Category 3 `0x09` `ctMlwePopVerify` `T1` short-key PoP verification (`Ro2AggregatedSystem` / `RO3` CRT-NTT quadratic evaluation) and `E81` `I_ν`-omitted stream-envelope masking and unmasking.
//!
//! Branches (`MlweSecurityCategory::name`, `tag`, `default_nu_env`, `try_from_name`, and `try_from_envelope_algebra`):
//! - `BRANCH-SECURITY-CATEGORY-METADATA`: Condition: any closed `MlweSecurityCategory` variant (`Cat3` or `Cat5`) is queried for its canonical spelling, framing tag, or default `Module-LWE` recipient rank.
//!   Decision: exhaustive `match` maps `Cat3` to `("mlwe_cat3", 1_u8, 4)` and `Cat5` to `("mlwe_cat5", 2_u8, 6)`.
//!   Dependency: none.
//!   Outcome: returns the matched static `&'static str`, nonzero `u8` tag, or `usize` rank.
//! - `BRANCH-SECURITY-CATEGORY-NAME-KNOWN`: Condition: boundary `name` matches one of the canonical spellings in `MlweSecurityCategory::ALL`.
//!   Decision: total spelling scan matches the unique `MlweSecurityCategory` variant owning `name`.
//!   Dependency: `MlweSecurityCategory::name`.
//!   Outcome: returns `Ok(MlweSecurityCategory)` for `name`.
//! - `BRANCH-SECURITY-CATEGORY-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `MlweSecurityCategory::ALL`.
//!   Decision: spelling scan exhausts `MlweSecurityCategory::ALL` without match.
//!   Dependency: `MlweSecurityCategory::name`.
//!   Outcome: returns `Err(MlweEnvelopePopError::UnknownSecurityCategoryName { unrecognized_name: name.to_owned() })`.
//! - `BRANCH-SECURITY-CATEGORY-FROM-ALGEBRA-ADMITTED`: Condition: `algebra` is `EnvelopeAlgebraIdentifier::ModuleLweCat3`, `EnvelopeAlgebraIdentifier::ModuleLweCat5`, or `EnvelopeAlgebraIdentifier::DualModuleLweBls12_381`.
//!   Decision: exhaustive `match` maps `ModuleLweCat3` onto `MlweSecurityCategory::Cat3` and maps `ModuleLweCat5` and `DualModuleLweBls12_381` onto `MlweSecurityCategory::Cat5`.
//!   Dependency: none.
//!   Outcome: returns `Ok(MlweSecurityCategory)`.
//! - `BRANCH-SECURITY-CATEGORY-FROM-ALGEBRA-REFUSED`: Condition: `algebra` is `ElGamalBls12_381`, `ElGamalBn254`, `MlKem1024Pairwise`, or `MlKem1024P384Pairwise`.
//!   Decision: exhaustive `match` refuses non-`Module-LWE` classical pairing and `Q17g` `ML-KEM-1024` pairwise algebras.
//!   Dependency: none.
//!   Outcome: returns `Err(MlweEnvelopePopError::UnsupportedEnvelopeAlgebra { algebra })`.
//!
//! Branches (`MlweParameterPreset::name`, `tag`, `security_category`, and `try_from_name`):
//! - `BRANCH-PRESET-METADATA`: Condition: any closed `MlweParameterPreset` variant (`Cat3SubgaussianFo`, `Cat3CauchySchwarzZeroError`, `Cat5SubgaussianFo`, or `Cat5CauchySchwarzZeroError`) is queried for its canonical spelling, framing tag, or `MlweSecurityCategory`.
//!   Decision: exhaustive `match` maps the four presets to `("cat3_subgaussian_fo", 1_u8, Cat3)`, `("cat3_cauchy_schwarz_zero_error", 2_u8, Cat3)`, `("cat5_subgaussian_fo", 3_u8, Cat5)`, and `("cat5_cauchy_schwarz_zero_error", 4_u8, Cat5)`.
//!   Dependency: none.
//!   Outcome: returns the matched static `&'static str`, nonzero `u8` tag, or `MlweSecurityCategory`.
//! - `BRANCH-PRESET-NAME-KNOWN`: Condition: boundary `name` matches one of the canonical spellings in `MlweParameterPreset::ALL`.
//!   Decision: total spelling scan matches the unique `MlweParameterPreset` variant owning `name`.
//!   Dependency: `MlweParameterPreset::name`.
//!   Outcome: returns `Ok(MlweParameterPreset)` for `name`.
//! - `BRANCH-PRESET-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `MlweParameterPreset::ALL`.
//!   Decision: spelling scan exhausts `MlweParameterPreset::ALL` without match.
//!   Dependency: `MlweParameterPreset::name`.
//!   Outcome: returns `Err(MlweEnvelopePopError::UnknownParameterPresetName { unrecognized_name: name.to_owned() })`.
//!
//! Branches (`MlwePackedComponent::name`, `tag`, and `try_from_name`):
//! - `BRANCH-PACKED-COMPONENT-METADATA`: Condition: any closed `MlwePackedComponent` variant (`PublicVectorTb`, `SecretKeySb`, `KemCiphertextCtKem`, `PayloadStreamCtPay`, `CredentialERest`, or `WrapCoins`) is queried for its canonical spelling or framing tag.
//!   Decision: exhaustive `match` maps the six components to `("public_vector_t_b", 1_u8)`, `("secret_key_s_b", 2_u8)`, `("kem_ciphertext_ct_kem", 3_u8)`, `("payload_stream_ct_pay", 4_u8)`, `("credential_e_rest", 5_u8)`, and `("wrap_coins", 6_u8)`.
//!   Dependency: none.
//!   Outcome: returns the matched static `&'static str` spelling or nonzero `u8` tag.
//! - `BRANCH-PACKED-COMPONENT-NAME-KNOWN`: Condition: boundary `name` matches one of the canonical spellings in `MlwePackedComponent::ALL`.
//!   Decision: total spelling scan matches the unique `MlwePackedComponent` variant owning `name`.
//!   Dependency: `MlwePackedComponent::name`.
//!   Outcome: returns `Ok(MlwePackedComponent)` for `name`.
//! - `BRANCH-PACKED-COMPONENT-NAME-UNKNOWN`: Condition: boundary `name` matches no spelling in `MlwePackedComponent::ALL`.
//!   Decision: spelling scan exhausts `MlwePackedComponent::ALL` without match.
//!   Dependency: `MlwePackedComponent::name`.
//!   Outcome: returns `Err(MlweEnvelopePopError::UnknownPackedComponentName { unrecognized_name: name.to_owned() })`.
//!
//! Branches (`MlweEnvelopeParameterSet::try_new` and `MlweEnvelopeParameterSet::from_preset`):
//! - `BRANCH-PARAM-RING-OR-RANK-INVALID`: Condition: `params.payload_ring.degree() != CyclotomicDegree::Primary256`, `params.payload_ring.splitting_kind() != ModulusSplittingKind::FiveModEight`, `params.nu_env` lies outside `MIN_MLWE_NU_ENV..=MAX_MLWE_NU_ENV` (`3..=8`), or `params.e_rest_len` lies outside `1..=MAX_MODULE_DIMENSION` (`1..=256`).
//!   Decision: validates `Primary256` `FiveModEight` prime ring structure, recipient `Module-LWE` rank bounds, and `I_ν`-omitted credential tail arity in order before arithmetic scale checks.
//!   Dependency: `PrimeRingDescriptor::degree`, `PrimeRingDescriptor::splitting_kind`, `PrimeRingDescriptor::modulus`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`PrimaryDegreeRequired`, `ModulusSplittingNotFiveModEight`, `RecipientRankOutOfBounds`, or `PayloadDimensionOutOfBounds`).
//! - `BRANCH-PARAM-ZERO-ERROR-OR-PAYLOAD-BOUND-INVALID`: Condition: ring and dimensions are valid, and either checked base-`3` scaling `kem_message_scale = p / 3^{nu_env}` fails `2 * (8 * nu_env * 256 + 2) < kem_message_scale`, or `params.payload_abs_bound == 0` or `params.payload_abs_bound > (p - 5) / 16`.
//!   Decision: checked integer guards refuse moduli or payload amplitude bounds that could permit `ct_kem` base-`3` rounding errors or `8 * e_{rest} + e_{str} mod^± p` wraparound (`CR-04`).
//!   Dependency: `PrimeRingDescriptor::modulus`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`KemModulusTooSmallForZeroError` or `PayloadBoundExceedsWrapFreeLimit`).
//! - `BRANCH-PARAM-PRODUCT-BYTE-WIDTH-OUT-OF-BOUNDS`: Condition: algebraic scales are valid, and checked packed byte widths (`t_b_packed_bytes`, `secret_key_packed_bytes`, `ct_kem_packed_bytes`, `ct_pay_packed_bytes`, `e_rest_packed_bytes`, or `wrap_coins_packed_bytes`) fall outside the shared-product bounds in [`protocol_products::credential_forms`] (`4_096..=131_072` for `MlwePackedComponent::CredentialERest`) and [`protocol_products::envelope_and_pop_forms`] (`1_024..=16_384` for `PublicVectorTb`, `256..=24_576` for `SecretKeySb`, `1_024..=32_768` for `KemCiphertextCtKem`, `4_096..=131_072` for `PayloadStreamCtPay`, and `256..=65_536` for `WrapCoins`).
//!   Decision: boundary-width guard refuses parameter combinations whose packed representations cannot cross shared product forms, identifying the offending `component: MlwePackedComponent` without holding closed-set names as text.
//!   Dependency: `PrimeRingDescriptor::modulus_bits`.
//!   Outcome: returns `Err(MlweEnvelopePopError::PackedWidthOutsideProductBounds { component, min_bytes, max_bytes, actual_bytes })`.
//! - `BRANCH-PARAM-POP-ABDLOP-OR-NORM-INVALID`: Condition: packed byte widths hold, and `params.pop_abdlop` is not `Primary256` `CompositeCrt` with primary factor equal to `params.payload_ring`, `ajtai_cols_m1() != 2 * nu_env + 1`, `bdlop_rows_ell() != projection_rows() / 256 + garbage_boost_lambda() / 2 + 2`, `projection_rows() + 257 > MAX_EVALUATION_RELATIONS` (`4_352`), `params.pop_bound_squared < 8 * nu_env * 256`, `3 * params.pop_bound_squared + max_projection_l2_squared >= q_{pop}`, `4 * params.pop_bound_squared >= p^2`, or `params.max_pop_rejection_trials` lies outside `1..=MAX_POP_REJECTION_TRIALS` (`256`).
//!   Decision: enforces `p | q_{pop}` composite lifting, exact witness/BDLOP arity (`[y^{(e)} ; b^{(e)} ; g_0..g_{λ/2-1} ; q_1_mask]`) and `RO2` evaluation-count ceiling, `CBD_2` completeness (`B_{pop}^2 >= 8 * nu_env * 256`), `E77` Theorem 5.3 wrap-free integer lifting, `Module-LWE` short-key soundness (`2 * B_{pop} < p`), and bounded rejection budget (`LC-08`).
//!   Dependency: `AbdlopParameterSet::modulus_ring`, `AbdlopModulusRing::is_composite_crt`, `AbdlopModulusRing::modulus`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`PopAbdlopConfigurationInvalid`, `PopNormBoundInvalid`, or `PopRejectionBudgetOutOfBounds`).
//! - `BRANCH-PARAM-VALID-AND-PRESET`: Condition: `MlweEnvelopeParameterSet::try_new` receives parameters satisfying all ring, zero-error scale, product-bound, and `T1` PoP `ABDLOP` invariants, or `MlweEnvelopeParameterSet::from_preset` is called on any closed `MlweParameterPreset` variant.
//!   Decision: `from_preset` instantiates the verified `E93`/`E94` `PrimeRingDescriptor`, `CompositeCrtRingDescriptor` (`p * q_{2,pop}`), and QROM `CompressingRegimeB` `AbdlopParameterSet` and delegates to `try_new`, caching exact scale constants and packed byte widths.
//!   Dependency: `PrimeRingDescriptor::try_new`, `CompositeCrtRingDescriptor::try_new`, `GaussianWidth::try_new`, `AbdlopModulusRing::try_new`, `AbdlopParameterSet::try_new`.
//!   Outcome: returns `Ok(MlweEnvelopeParameterSet)`.
//!
//! Branches (`MlwePopRegistrationContext::try_new`, `MlweRecipientPublicKey::try_new`, `MlweRecipientSecretKey::try_new`, `MlweSampledWrapCoins::try_new`, `MlweT1PopProof::try_new`, `MlweEnvelopeCiphertext::try_new`, `MlweUnmaskedCredential::try_new`, diagnostic redaction, zeroization, constant-time equality, error formatting, and `MlweEnvelopePopEngine::new`):
//! - `BRANCH-REGISTRATION-CONTEXT-INVALID`: Condition: `params.envelope_algebra` fails `MlweSecurityCategory::try_from_envelope_algebra`, `params.suite_id_bytes`, `params.signer_key_commitment_bytes`, or `params.public_key_digest` is all-zero, `params.principal_wire_code == 0`, `params.principal_bytes` is all-zero or its length is neither `EVM_PRINCIPAL_BYTES` (`20`) nor `PQ_PRINCIPAL_BYTES` (`64`), `params.signer_commitment_wire_code == 0`, or `params.signer_scheme_id == 0`.
//!   Decision: rejects non-`Module-LWE` algebras, zero registration digests, invalid `20`/`64`-byte principal widths, or zero wire/scheme discriminants before `T1` PoP transcript framing (`LC-08`).
//!   Dependency: `MlweSecurityCategory::try_from_envelope_algebra`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`UnsupportedEnvelopeAlgebra` or `InvalidRegistrationContext`).
//! - `BRANCH-REGISTRATION-CONTEXT-VALID`: Condition: `params.envelope_algebra` is a `Module-LWE`-backed recipient algebra and all registration digests, wire codes, scheme identifiers, and `20`/`64`-byte principal slices are valid and non-zero.
//!   Decision: stores the registration statement context and exposes injective length-prefixed `transcript_statement_bytes` binding `envelope_algebra.wire_code()`, `suite_id_bytes`, `principal_wire_code`, `principal_bytes`, `signer_commitment_wire_code`, `signer_scheme_id`, `signer_key_commitment_bytes`, `public_key_digest`, `matrix_seed_b`, and `public_vector_t_b`.
//!   Dependency: `MlweSecurityCategory::try_from_envelope_algebra`, `EnvelopeAlgebraIdentifier::wire_code`.
//!   Outcome: returns `Ok(MlwePopRegistrationContext)`.
//! - `BRANCH-VALUE-OBJECT-CONSTRUCTOR-REFUSAL`: Condition: `MlweRecipientPublicKey::try_new`, `MlweRecipientSecretKey::try_new`, `MlweSampledWrapCoins::try_new`, `MlweT1PopProof::try_new`, `MlweEnvelopeCiphertext::try_new`, or `MlweUnmaskedCredential::try_new` receives a zero `matrix_seed_b`, mismatched polynomial count/ring/degree, wrong `SecretMaterialKind` or packed byte length, out-of-bounds secret coefficient (`|s_B| > 2`, `|s_eph| > 1`, `|CBD_2| > 2`, or `|e_rest| > payload_abs_bound`), out-of-bounds `t1_pop_proof_bytes` length outside `1_024..=262_144`, or algebraically all-zero public/secret/coin/ciphertext material.
//!   Decision: validates metadata, vector lengths, ring descriptors, constant-time secret amplitude bounds, and non-zero domain hygiene in order, zeroizing rejected secret inputs in place and omitting secret values from errors.
//!   Dependency: `SecretWrapper::form_descriptor`, `RingPolynomial::ring`, `SignedPolynomial::degree`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`ZeroMatrixSeed`, `VectorLengthMismatch`, `ParameterSetMismatch`, `SecretMaterialKindMismatch`, `PackedByteLengthMismatch`, `SecretCoefficientOutOfBounds`, `InvalidPopProofEncoding`, `DegenerateZeroPublicKey`, `DegenerateZeroSecretKey`, `DegenerateZeroWrapCoins`, `DegenerateZeroCredentialPayload`, or `DegenerateZeroCiphertext`).
//! - `BRANCH-VALUE-OBJECT-CONSTRUCTOR-VALID`: Condition: public or secret value-object constructor inputs match `params.parameters` in dimension, ring/degree, `SecretMaterialKind`, byte width, amplitude bounds, and non-zero hygiene.
//!   Decision: moves validated polynomials and packed byte slices or `SecretWrapper` buffers into private custody (`zeroize`-on-drop for secret containers).
//!   Dependency: none.
//!   Outcome: returns `Ok` holding the constructed `MlweRecipientPublicKey`, `MlweRecipientSecretKey`, `MlweSampledWrapCoins`, `MlweT1PopProof`, `MlweEnvelopeCiphertext`, or `MlweUnmaskedCredential`.
//! - `BRANCH-SECRET-CONTAINERS-REDACTED-ZEROIZED-AND-CT-EQ@v2`: Condition: `MlweRecipientSecretKey`, `MlweSampledWrapCoins`, `MlweUnmaskedCredential`, or `MlweSingleUseMaskError` is formatted via `Debug`/`Display`, drops (inside or outside an armed `#[cfg(test)]` `ScrubbedObservationGuard` zeroization assertion window), or is compared under `#[cfg(any(test, feature = "test-support"))]`.
//!   Decision: `Debug`/`Display` emit non-secret category, dimensions, `SecretFormDescriptor` / `SingleUseFormDescriptor`, or `reason` alone without reading secret bytes or coefficients, `Drop` scrubs private `SignedPolynomial` vectors via `zeroize::Zeroize` alongside `SecretWrapper`/`SingleUseWrapper` drop clearing while `#[cfg(test)]` `observe_scrubbed_container_cleared` checks thread-local `ARMED: std::cell::Cell<bool>` (`false` by default, set `true` by `clear_scrubbed_observations` returning `ScrubbedObservationGuard`, and reset `false` with store clear/drain by `take_scrubbed_cleared_containers` or `ScrubbedObservationGuard::drop` on scope exit or panic unwind) and caps armed entries at `MAX_SCRUBBED_CONTAINER_OBSERVATIONS` (`64`), and test-only `ct_eq`/`eq` compare metadata and secret coefficients/wrappers in constant time without early branching.
//!   Dependency: `zeroize::Zeroize::zeroize`, `subtle::ConstantTimeEq::ct_eq`, `SecretWrapper::ct_eq`, `SingleUseWrapper::ct_eq`.
//!   Outcome: writes secret-free diagnostics, zeroes released memory on drop (recording bounded post-scrub container labels during armed `#[cfg(test)]` `ScrubbedObservationGuard` windows and retaining zero records when disarmed or after guard drop/unwind), or returns constant-time equality result.
//! - `BRANCH-ERROR-DISPLAY-AND-SOURCE`: Condition: any `MlweEnvelopePopError` variant is formatted via `std::fmt::Display` or inspected via `std::error::Error::source`.
//!   Decision: exhaustive `match` formats secret-free bounds, dimensions, indices, or identifier spellings (or delegates to inner error `Display`) and returns `Some(inner)` on `SecretWrapper`, `SingleUseWrapper`, `CredentialForms`, `EnvelopeForms`, `LatticeRing`, `DiscreteGaussian`, and `AbdlopCommitment` variants and `None` on direct variants.
//!   Dependency: `MlweSecurityCategory::name`, `MlweParameterPreset::name`, `MlwePackedComponent::name`, `EnvelopeAlgebraIdentifier::name`, `CredentialForm::name`, `SecretMaterialKind::name`.
//!   Outcome: writes a secret-free diagnostic message or returns the intact optional error source.
//! - `BRANCH-ENGINE-NEW`: Condition: caller supplies `MlweEnvelopePopEngineConstructorParams { lattice_ring, discrete_gaussian, abdlop_commitment }`.
//!   Decision: constructs stateless `MlweEnvelopePopEngine<R, G, A>` holding the injected ring, sampler, and `ABDLOP` capability engines.
//!   Dependency: none.
//!   Outcome: returns `MlweEnvelopePopEngine<R, G, A>`.
//!
//! Branches (`expand_recipient_public_matrix`, `generate_recipient_keypair`, `decode_recipient_public_key`, and `decode_recipient_secret_key`):
//! - `BRANCH-EXPAND-B0-ZERO-SEED`: Condition: `payload.matrix_seed_b == [0_u8; MLWE_MATRIX_SEED_B_BYTES]`.
//!   Decision: refuses all-zero public matrix seed before `SHAKE256` absorption (`CR-04`, `LC-08`).
//!   Dependency: none.
//!   Outcome: returns `Err(MlweEnvelopePopError::ZeroMatrixSeed)`.
//! - `BRANCH-EXPAND-B0-SUCCESS`: Condition: `payload.matrix_seed_b` contains at least one nonzero byte.
//!   Decision: absorbs `(MLWE_B0_DOMAIN_TAG, params.parameters.security_category().tag(), u64le(p), u32le(nu_env), matrix_seed_b, row_u16, col_u16)` into `tiny_keccak::Shake::v256` with unbiased `modulus_bits`-masked rejection `< p` to sample `B_0 ∈ R_p^{nu_env × nu_env}` and precomputes `NttPolynomial` columns (`B_0`) and transpose rows (`B_0^T`).
//!   Dependency: `tiny_keccak::Shake::v256`, `RingPolynomial::try_new`, `ILatticeRingCapability::ntt_forward`.
//!   Outcome: returns `Ok(ExpandRecipientMatrixSuccessReturn { matrix })`.
//! - `BRANCH-KEYGEN-BOUNDS-INVALID`: Condition: `payload.keygen_seed.form_descriptor().declared_byte_length()` falls outside `MIN_SAMPLER_SEED_BYTE_LENGTH..=MAX_SAMPLER_SEED_BYTE_LENGTH` (`32..=1024`) or `payload.transcript_context.len() > MAX_TRANSCRIPT_CONTEXT_BYTE_LENGTH` (`65_536`).
//!   Decision: validates `SecretWrapper` seed descriptor length and transcript context ceiling before borrowing secret seed bytes.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`SeedByteLengthOutOfBounds` or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-KEYGEN-SUCCESS`: Condition: `payload.keygen_seed` byte width lies within `32..=1024` and `payload.transcript_context.len() <= 65_536`.
//!   Decision: derives non-zero `matrix_seed_b: [u8; 32]` via `tiny_keccak::Shake::v256` under `MLWE_KEYGEN_DOMAIN_TAG` (re-squeezing if all-zero), expands `B_0`, samples `s_B ← CBD_2^{nu_env}` and `e_B ← CBD_2^{nu_env}` via `IDiscreteGaussianCapability::sample_cbd2_vector`, computes `t_B = B_0^T · s_B + e_B mod p` via `ILatticeRingCapability::ntt_inner_product`, packs `public_vector_t_b` (`pack_bit_packed_polynomial`) and `short_secret_s_b` (`pack_secret_polynomials` under `SecretMaterialKind::RecipientEnvelopeSecret` and `CBD2_ABS_BOUND`), and scrubs `e_B` and XOF buffers.
//!   Dependency: `tiny_keccak::Shake::v256`, `SecretWrapper::expose_secret_bytes`, `IDiscreteGaussianCapability::sample_cbd2_vector`, `ILatticeRingCapability::embed_signed`, `ILatticeRingCapability::ntt_forward`, `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::ntt_inverse`, `ILatticeRingCapability::add_mod`, `ILatticeRingCapability::pack_bit_packed_polynomial`, `ILatticeRingCapability::pack_secret_polynomials`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(GenerateRecipientKeypairSuccessReturn { public_key, secret_key, public_matrix })`.
//! - `BRANCH-DECODE-PUBLIC-KEY-REFUSAL`: Condition: `payload.matrix_seed_b` is all-zero, `payload.public_vector_t_b.len() != params.parameters.t_b_packed_bytes()`, any `modulus_bits`-packed polynomial slice fails `ILatticeRingCapability::unpack_bit_packed_polynomial` (`>= p`), or all unpacked `t_B` coefficients are zero.
//!   Decision: checks non-zero `matrix_seed_b`, exact category byte length, canonical `< p` coefficient unpacking, and non-zero `t_B` hygiene (`CR-04`, `LC-08`).
//!   Dependency: `ILatticeRingCapability::unpack_bit_packed_polynomial`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`ZeroMatrixSeed`, `PackedByteLengthMismatch`, `LatticeRing`, or `DegenerateZeroPublicKey`).
//! - `BRANCH-DECODE-PUBLIC-KEY-SUCCESS`: Condition: `payload.matrix_seed_b` is non-zero, `payload.public_vector_t_b` matches `t_b_packed_bytes()`, every coefficient unpacks `< p`, and `t_B` is non-zero.
//!   Decision: constructs validated `MlweRecipientPublicKey`.
//!   Dependency: `ILatticeRingCapability::unpack_bit_packed_polynomial`, `MlweRecipientPublicKey::try_new`.
//!   Outcome: returns `Ok(DecodeRecipientPublicKeySuccessReturn { public_key })`.
//! - `BRANCH-DECODE-SECRET-KEY-REFUSAL`: Condition: `payload.short_secret_s_b` fails `ILatticeRingCapability::unpack_secret_polynomials` (`SecretMaterialKind::RecipientEnvelopeSecret`, `nu_env`, `CBD2_ABS_BOUND = 2`) or unpacks to an algebraically all-zero `s_B` vector.
//!   Decision: constant-time unpacking and non-zero scan refuse misclassified, wrong-length, out-of-range, or zero secret keys, scrubbing unpacked working vectors before returning.
//!   Dependency: `ILatticeRingCapability::unpack_secret_polynomials`, `subtle::ConstantTimeEq`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`LatticeRing` or `DegenerateZeroSecretKey`).
//! - `BRANCH-DECODE-SECRET-KEY-SUCCESS`: Condition: `payload.short_secret_s_b` unpacks cleanly to `nu_env` non-zero `SignedPolynomial` elements in `[-2, 2]^{256}` under `SecretMaterialKind::RecipientEnvelopeSecret`.
//!   Decision: wraps the unpacked polynomials and cloned zeroizing `SecretWrapper` in `MlweRecipientSecretKey`.
//!   Dependency: `ILatticeRingCapability::unpack_secret_polynomials`, `MlweRecipientSecretKey::try_new`.
//!   Outcome: returns `Ok(DecodeRecipientSecretKeySuccessReturn { secret_key })`.
//!
//! Branches (`prove_short_key_pop` and `verify_short_key_pop` — `0x09` `ctMlwePopVerify` `T1` short-key proof of possession):
//! - `BRANCH-POP-PROVE-INPUT-OR-CATEGORY-MISMATCH`: Condition: `MlweSecurityCategory::try_from_envelope_algebra(payload.registration_context.envelope_algebra())` differs from `params.parameters.security_category()`, `payload.public_key` or `payload.secret_key` disagrees with `params.parameters`, `payload.proving_seed` byte length falls outside `32..=1024`, or `payload.transcript_context.len() > 65_536`.
//!   Decision: checks category alignment between registration algebra and parameter set, key parameter matching, and proving-seed/context bounds ahead of witness reconstruction (`LC-08`).
//!   Dependency: `MlweSecurityCategory::try_from_envelope_algebra`, `SecretWrapper::form_descriptor`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`UnsupportedEnvelopeAlgebra`, `CategoryMismatch`, `ParameterSetMismatch`, `SeedByteLengthOutOfBounds`, or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-POP-PROVE-KEYPAIR-MISMATCH`: Condition: proving inputs match `params.parameters`, and reconstructing `e_B = center_lift(t_B - B_0^T · s_B mod p)` finds `‖e_B‖_∞ > CBD2_ABS_BOUND` (`2`) or `‖(s_B, e_B)‖_2^2 > params.parameters.pop_bound_squared()`.
//!   Decision: constant-time norm verification detects that `payload.secret_key` is not a valid short `CBD_2` preimage of `payload.public_key`, scrubs `e_B`, and refuses without running `ABDLOP`.
//!   Dependency: `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::sub_mod`, `ILatticeRingCapability::center_lift`, `ILatticeRingCapability::vector_norms`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(MlweEnvelopePopError::SecretKeyPublicKeyMismatch)`.
//! - `BRANCH-POP-PROVE-REJECTION-EXHAUSTED`: Condition: `(s_B, e_B)` is a valid short preimage of `(seed_B, t_B)` and every trial in `0..params.parameters.max_pop_rejection_trials()` raises `AbdlopCommitmentError::RejectionSampleAborted` during `project_approximate_range` (`BimodalRej0`) or `compute_opening_response` (`StandardRej1`).
//!   Decision: zeroizes all per-trial masks, openings, and `e_B` buffers and fails closed once the deterministic trial budget is exhausted.
//!   Dependency: `IAbdlopCommitmentCapability::project_approximate_range`, `IAbdlopCommitmentCapability::compute_opening_response`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(MlweEnvelopePopError::PopRejectionBudgetExhausted { max_trials: params.parameters.max_pop_rejection_trials() })`.
//! - `BRANCH-POP-PROVE-SUCCESS`: Condition: `(s_B, e_B)` satisfies `B_0^T · s_B + e_B = t_B mod p` and `‖(s_B, e_B)‖_2^2 <= pop_bound_squared`, and a deterministic trial within `0..max_pop_rejection_trials` passes rejection sampling.
//!   Decision: decomposes exact (`c_bar = 1, α_slack = 1`) binary slack `x_{pop}` (`decompose_exact_l2_norm_slack`), commits `s_1 = [s_B ; e_B ; x_{pop}]` and BDLOP message `m = [y^{(e)} ; b^{(e)} ; g_0..g_{λ/2-1} ; q_1_mask]` (`commit_messages`), and chains all four `E84` `cSHAKE256-512` QROM stages (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1`, `MLWE_T1_POP_CONTEXT_TAG`, `registration_context.transcript_statement_bytes(&public_key)`).
//!   Aggregates the `projection_rows + 257` constant-coefficient evaluations (range-projection rows, bimodal-sign non-constant rows `[T(X^k, b^{(e)})]_0 = 0`, and `evaluate_exact_norm_residuals` `[T(x_{pop}, x_{pop} - 1_d)]_0 = 0` and `[T(w_{pop}, w_{pop}) + T(p_{pop}, x_{pop}) - B_{pop}^2]_0 = 0`) under `RO2` scalars `Γ` into `h_0..h_{λ/2-1}` (`pack_trace_garbage_evaluations`), batches the `λ / 2 + 1` full-ring trace-garbage well-formedness and `(b^{(e)} - 1)(b^{(e)} + 1) = 0` identities under `RO3` weights `μ` into `(w_{high_or_full}, d_1 = g_1 - q_1_mask, v_{quad} = g_0 + b_{1, quad}^T · y_{2, 1}, u_{mask} = B_0^T · y_{1, s} + y_{1, e} mod p)`, runs `compute_opening_response`, serializes `MlweT1PopProof` within `1_024..=262_144` bytes, and scrubs all secret buffers (`LC-08`, `CR-04`).
//!   Dependency: `IAbdlopCommitmentCapability::expand_public_matrix`, `IAbdlopCommitmentCapability::sample_abdlop_randomness_and_masks`, `IAbdlopCommitmentCapability::decompose_exact_l2_norm_slack`, `IAbdlopCommitmentCapability::evaluate_exact_norm_residuals`, `IAbdlopCommitmentCapability::commit_messages`, `IAbdlopCommitmentCapability::derive_projection_stage_challenge`, `IAbdlopCommitmentCapability::project_approximate_range`,
//!   `IAbdlopCommitmentCapability::derive_aggregation_stage_challenge`, `IAbdlopCommitmentCapability::pack_trace_garbage_evaluations`, `IAbdlopCommitmentCapability::derive_batching_stage_challenge`, `IAbdlopCommitmentCapability::compute_masked_commitment_round`, `IAbdlopCommitmentCapability::derive_challenge_stage_symmetric`, `IAbdlopCommitmentCapability::compute_opening_response`, `IAbdlopCommitmentCapability::encode_commitment_frame`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(ProveShortKeyPopSuccessReturn { pop_proof, final_chaining_digest })`.
//! - `BRANCH-POP-VERIFY-CATEGORY-OR-DECODE-REFUSAL`: Condition: `MlweSecurityCategory::try_from_envelope_algebra(payload.registration_context.envelope_algebra())` differs from `params.parameters.security_category()`, `payload.public_key` disagrees with `params.parameters`, or `payload.t1_pop_proof_bytes` falls outside `MIN_MLWE_T1_POP_PROOF_BYTES..=MAX_MLWE_T1_POP_PROOF_BYTES` (`1_024..=262_144`), carries truncated/trailing bytes, or fails commitment/polynomial unpacking.
//!   Decision: refuses mismatched algebra/key parameters or malformed `T1` PoP wire bytes before replaying the `E84` QROM transcript (`LC-08`).
//!   Dependency: `MlweSecurityCategory::try_from_envelope_algebra`, `IAbdlopCommitmentCapability::decode_commitment_frame`, `ILatticeRingCapability::unpack_bit_packed_polynomial`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`UnsupportedEnvelopeAlgebra`, `CategoryMismatch`, `ParameterSetMismatch`, `InvalidPopProofEncoding`, `AbdlopCommitment`, or `LatticeRing`).
//! - `BRANCH-POP-VERIFY-CHALLENGE-OR-STAGE-REFUSAL`: Condition: `payload.t1_pop_proof_bytes` decodes structurally, and replaying the four ordered `E84` `cSHAKE256-512` QROM Fiat–Shamir stages (`SINGLE_PROTOCOL_EXECUTION_COUNT = 1`) over `registration_context.transcript_statement_bytes(&public_key)` fails `validate_symmetric_challenge` or produces a `challenge` differing from the proof's recorded `c`.
//!   Decision: rejects tampered registration context (swapped suite, principal, signer key commitment, or public key) or invalid symmetric challenge (`LC-08`).
//!   Dependency: `IAbdlopCommitmentCapability::derive_projection_stage_challenge`, `IAbdlopCommitmentCapability::derive_aggregation_stage_challenge`, `IAbdlopCommitmentCapability::derive_batching_stage_challenge`, `IAbdlopCommitmentCapability::derive_challenge_stage_symmetric`, `IAbdlopCommitmentCapability::validate_symmetric_challenge`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`AbdlopCommitment` or `PopChallengeMismatch`).
//! - `BRANCH-POP-VERIFY-RANGE-TRACE-OR-OPENING-REFUSAL`: Condition: `E84` QROM challenge replay matches, and `verify_approximate_range_bound` over `z^{(e)}`, `verify_trace_garbage_vanishing` over the proof's `λ / 2` trace-packed evaluation polynomials `h_0..h_{λ/2-1}` (`h_j[0] == h_j[128] == 0 mod q_{pop}`), or `verify_opening_relation` over `(t_A, w_{high_or_full}, z_1, z_2, hints, c)` fails.
//!   Decision: surfaces the underlying `ABDLOP` range, trace-garbage, hint, norm, or commitment-opening violation intact.
//!   Dependency: `IAbdlopCommitmentCapability::verify_approximate_range_bound`, `IAbdlopCommitmentCapability::verify_trace_garbage_vanishing`, `IAbdlopCommitmentCapability::verify_opening_relation`.
//!   Outcome: returns `Err(MlweEnvelopePopError::AbdlopCommitment(error))`.
//! - `BRANCH-POP-VERIFY-NORM-OR-KEY-RELATION-MISMATCH`: Condition: `ABDLOP` opening, range, and trace-vanishing checks pass, and either the `RO3`-batched full-ring `R_{q_{pop}}` quadratic verification equation `Z^T R_2 Z + c · r_1^T Z + c^2 · r_0 - f_{quad} != v_{quad} mod q_{pop}` over `Z = [z_1, σ_{-1}(z_1), z_{m, 0..ℓ-2}, σ_{-1}(z_{m, 0..ℓ-2})]` (`z_{m, k} = c · t_{B, k} - b_{1, k}^T · z_{2, 1} mod q_{pop}` and `f_{quad} = c · (t_{B, quad} + d_1) - b_{1, quad}^T · z_{2, 1} mod q_{pop}`, binding `h_0..h_{λ/2-1}` well-formedness, `b^{(e)} ∈ {-1, 1}`, `[T(x_{pop}, x_{pop} - 1_d)]_0 = 0`, and `[T(w_{pop}, w_{pop}) + T(p_{pop}, x_{pop}) - B_{pop}^2]_0 = 0`) or `B_0^T · z_{1, s} + z_{1, e} != u_{mask} + c · t_B mod p`.
//!   Decision: refuses proofs whose committed witness violates exact binary-slack `L2` shortness `‖(s_B, e_B)‖_2^2 <= B_{pop}^2` or fails the `R_p`-linear `Module-LWE` public-key equation (`LC-08`, `CR-04`).
//!   Dependency: `IAbdlopCommitmentCapability::conjugate_inner_product`, `ILatticeRingCapability::conjugate_automorphism`, `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::add_mod`, `ILatticeRingCapability::sub_mod`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`PopQuadraticNormRelationMismatch` or `PopLinearKeyRelationMismatch`).
//! - `BRANCH-POP-VERIFY-SUCCESS`: Condition: algebra, key, proof framing, `4`-stage `E84` `cSHAKE256-512` QROM challenge replay, `ABDLOP` range/trace/opening relations, exact (`c_bar = 1, α_slack = 1`) quadratic norm relation modulo `q_{pop}`, and `B_0^T · z_{1, s} + z_{1, e} == u_{mask} + c · t_B mod p` all hold.
//!   Decision: accepts the `0x09` `ctMlwePopVerify` `T1` short-key proof of possession (`LC-08`).
//!   Dependency: `IAbdlopCommitmentCapability::verify_opening_relation`, `IAbdlopCommitmentCapability::conjugate_inner_product`, `ILatticeRingCapability::ntt_inner_product`.
//!   Outcome: returns `Ok(VerifyShortKeyPopSuccessReturn { final_chaining_digest })`.
//!
//! Branches (`expand_stream_matrix`, `sample_wrap_coins`, `pack_wrap_coins`, `unpack_wrap_coins`, `encode_single_use_wrap_coins`, `inspect_single_use_wrap_coins`, `pack_credential_e_rest`, and `unpack_credential_e_rest`):
//! - `BRANCH-EXPAND-STREAM-MATRIX-ZERO-INPUT`: Condition: `payload.parameter_set_digest == [0_u8; POP_BINDING_DIGEST_BYTES]` or `payload.matrix_seed_b == [0_u8; MLWE_MATRIX_SEED_B_BYTES]`.
//!   Decision: refuses all-zero deployment parameter-set digest or recipient matrix seed before `SHAKE256` absorption (`CR-04`).
//!   Dependency: none.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`ZeroParameterSetDigest` or `ZeroMatrixSeed`).
//! - `BRANCH-EXPAND-STREAM-MATRIX-SUCCESS`: Condition: `payload.parameter_set_digest` and `payload.matrix_seed_b` are both non-zero.
//!   Decision: absorbs `(MLWE_A_STR_DOMAIN_TAG, params.parameters.security_category().tag(), u64le(p), u32le(e_rest_len), u32le(nu_env), parameter_set_digest, matrix_seed_b, row_u16, col_u16)` into `tiny_keccak::Shake::v256` with unbiased `modulus_bits`-masked rejection `< p` to sample `A_{str} ∈ R_p^{e_rest_len × nu_env}` and precomputes `NttPolynomial` rows.
//!   Dependency: `tiny_keccak::Shake::v256`, `RingPolynomial::try_new`, `ILatticeRingCapability::ntt_forward`.
//!   Outcome: returns `Ok(ExpandStreamMatrixSuccessReturn { stream_matrix })`.
//! - `BRANCH-SAMPLE-COINS-BOUNDS-INVALID`: Condition: `payload.wrap_seed.form_descriptor().declared_byte_length()` falls outside `32..=1024` or `payload.transcript_context.len() > 65_536`.
//!   Decision: validates `SecretWrapper` seed descriptor width and transcript context ceiling before borrowing secret seed bytes.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretFormDescriptor::declared_byte_length`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`SeedByteLengthOutOfBounds` or `TranscriptContextExceedsMaximum`).
//! - `BRANCH-SAMPLE-COINS-SUCCESS`: Condition: `payload.wrap_seed` byte length lies within `32..=1024` and `payload.transcript_context.len() <= 65_536`.
//!   Decision: samples `s_eph ← UniformTernary^{nu_env}` (`[-1, 1]^{256}`), `r_{kem, 0} ← CBD_2^{nu_env}`, `e_{kem, 0} ← CBD_2^{nu_env}`, `e_{kem, 1} ← CBD_2^1`, and `e_{str} ← CBD_2^{e_rest_len}` under distinct sub-domain tags below `MLWE_WRAP_COINS_DOMAIN_TAG` via `IDiscreteGaussianCapability` and constructs zeroize-on-drop `MlweSampledWrapCoins`.
//!   Dependency: `IDiscreteGaussianCapability::sample_uniform_ternary_vector`, `IDiscreteGaussianCapability::sample_cbd2_vector`, `IDiscreteGaussianCapability::sample_cbd2_polynomial`, `MlweSampledWrapCoins::try_new`.
//!   Outcome: returns `Ok(SampleWrapCoinsSuccessReturn { wrap_coins })`.
//! - `BRANCH-PACK-COINS-MISMATCH`: Condition: `payload.wrap_coins.parameters() != &params.parameters`.
//!   Decision: refuses parameter-set mismatch ahead of secret buffer allocation.
//!   Dependency: none.
//!   Outcome: returns `Err(MlweEnvelopePopError::ParameterSetMismatch)`.
//! - `BRANCH-PACK-COINS-SUCCESS`: Condition: `payload.wrap_coins.parameters() == &params.parameters`.
//!   Decision: packs ternary `s_eph` (`TERNARY_ABS_BOUND = 1`, `64` B/poly) and `CBD_2` `(r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})` (`CBD2_ABS_BOUND = 2`, `96` B/poly) in constant time into `wrap_coins_packed_bytes()` bytes (`256..=65_536`), zeroizes intermediate slices, and wraps into `SecretWrapper` under `SecretMaterialKind::ProtocolWitness`.
//!   Dependency: `ILatticeRingCapability::pack_secret_polynomials`, `SecretWrapper::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(PackWrapCoinsSuccessReturn { lattice_wrap_coins })`.
//! - `BRANCH-UNPACK-COINS-REFUSAL`: Condition: `payload.lattice_wrap_coins.form_descriptor().material_kind() != SecretMaterialKind::ProtocolWitness`, `declared_byte_length() != params.parameters.wrap_coins_packed_bytes()`, any unpacked entry violates `|s_eph| <= 1` or `|CBD_2| <= 2` in constant time, or all unpacked polynomials are zero.
//!   Decision: checks `SecretMaterialKind::ProtocolWitness` and exact byte width before exposing secret bytes, scans amplitude and non-zero bounds in constant time via `subtle::ConditionallySelectable`, and scrubs working buffers on failure.
//!   Dependency: `SecretWrapper::form_descriptor`, `SecretWrapper::expose_secret_bytes`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`SecretMaterialKindMismatch`, `PackedByteLengthMismatch`, `SecretCoefficientOutOfBounds`, or `DegenerateZeroWrapCoins`).
//! - `BRANCH-UNPACK-COINS-SUCCESS`: Condition: `payload.lattice_wrap_coins` carries `SecretMaterialKind::ProtocolWitness` of exact `wrap_coins_packed_bytes()` width and unpacks to non-zero ternary `s_eph` and `CBD_2` `(r_{kem, 0}, e_{kem, 0}, e_{kem, 1}, e_{str})`.
//!   Decision: moves unpacked zeroize-on-drop polynomials into `MlweSampledWrapCoins`.
//!   Dependency: `SecretWrapper::expose_secret_bytes`, `SignedPolynomial::try_new`, `MlweSampledWrapCoins::try_new`.
//!   Outcome: returns `Ok(UnpackWrapCoinsSuccessReturn { wrap_coins })`.
//! - `BRANCH-SINGLE-USE-COINS-ENCODE-REFUSAL`: Condition: `payload.wrap_coins.parameters() != &params.parameters`, or packing `payload.wrap_coins` or `SingleUseWrapper::try_new` refuses the constructed wrapper.
//!   Decision: refuses parameter-set mismatch ahead of secret packing or surfaces wrapper construction refusal intact with zero `unwrap` or `expect` (`CR-04`).
//!   Dependency: `IdentityScope::to_single_use_form_descriptor`, `SecretWrapper::try_new`, `SingleUseWrapper::try_new`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`ParameterSetMismatch`, `SecretWrapper`, or `SingleUseWrapper`).
//! - `BRANCH-SINGLE-USE-COINS-ENCODE-SUCCESS`: Condition: `payload.wrap_coins.parameters() == &params.parameters` across `params.identity_scope` (`IdentityScope::Asset` or `IdentityScope::Entitlement`), and `SecretWrapper::try_new` and `SingleUseWrapper::try_new` succeed.
//!   Decision: packs `payload.wrap_coins` into `SecretWrapper` (`SecretMaterialKind::ProtocolWitness`, `MemoryOnly`) and wraps it in a move-only `SingleUseWrapper` under `params.identity_scope.to_single_use_form_descriptor(secret_form)` (`AssetScoped` or `EntitlementScoped`).
//!   Dependency: `IdentityScope::to_single_use_form_descriptor`, `SecretWrapper::try_new`, `SingleUseWrapper::try_new`.
//!   Outcome: returns `Ok(EncodeSingleUseWrapCoinsSuccessReturn { single_use_wrap_coins })`.
//! - `BRANCH-SINGLE-USE-COINS-INSPECT-REFUSAL`: Condition: `payload.single_use_wrap_coins.inspect_for_receipt(ReceiptInspectionParams { accepted_form })` (where `accepted_form = params.identity_scope.to_single_use_form_descriptor(SecretFormDescriptor::ProtocolWitness { declared_byte_length: params.parameters.wrap_coins_packed_bytes() })`) fails or constant-time coin unpacking fails.
//!   Decision: borrows `payload.single_use_wrap_coins` without consuming it and refuses scope, material, byte-width, or coefficient violations while preserving the wrapper unconsumed for pre-effect recovery (`CR-04`).
//!   Dependency: `IdentityScope::to_single_use_form_descriptor`, `SingleUseWrapper::inspect_for_receipt`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`SingleUseWrapper`, `SecretCoefficientOutOfBounds`, or `DegenerateZeroWrapCoins`).
//! - `BRANCH-SINGLE-USE-COINS-INSPECT-SUCCESS`: Condition: borrow-only `SingleUseWrapper::inspect_for_receipt` matches `params.identity_scope` and `ProtocolWitness` byte width and constant-time unpacking succeeds.
//!   Decision: reconstructs `MlweSampledWrapCoins` in place without consuming `payload.single_use_wrap_coins`.
//!   Dependency: `IdentityScope::to_single_use_form_descriptor`, `SingleUseWrapper::inspect_for_receipt`, `MlweSampledWrapCoins::try_new`.
//!   Outcome: returns `Ok(InspectSingleUseWrapCoinsSuccessReturn { wrap_coins })`.
//! - `BRANCH-CREDENTIAL-E-REST-PACK-REFUSAL`: Condition: `payload.e_rest_polynomials.len() != params.parameters.e_rest_len()`, any polynomial disagrees with `Primary256` or exceeds `params.parameters.payload_abs_bound()`, or all coefficients are zero.
//!   Decision: checks vector length, degree, constant-time `|e_rest| <= payload_abs_bound` via `ILatticeRingCapability::pack_secret_polynomials`, and non-zero hygiene (`CR-04`).
//!   Dependency: `ILatticeRingCapability::pack_secret_polynomials`, `subtle::ConstantTimeEq`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`VectorLengthMismatch`, `LatticeRing`, or `DegenerateZeroCredentialPayload`).
//! - `BRANCH-CREDENTIAL-E-REST-PACK-SUCCESS`: Condition: `payload.e_rest_polynomials` has `e_rest_len()` non-zero `Primary256` polynomials within `[-payload_abs_bound, payload_abs_bound]`.
//!   Decision: packs `payload.e_rest_polynomials` in constant time into `SecretWrapper` under `SecretMaterialKind::DecryptedCredential` (`4_096..=131_072` bytes).
//!   Dependency: `ILatticeRingCapability::pack_secret_polynomials`.
//!   Outcome: returns `Ok(PackCredentialERestSuccessReturn { credential_e_rest })`.
//! - `BRANCH-CREDENTIAL-E-REST-UNPACK-REFUSAL`: Condition: `payload.credential_e_rest` fails `ILatticeRingCapability::unpack_secret_polynomials` (`SecretMaterialKind::DecryptedCredential`, `e_rest_len()`, `payload_abs_bound()`) or unpacks to an all-zero vector.
//!   Decision: refuses wrong material classification, wrong byte width, out-of-range coefficients, or zero credential tails in constant time and scrubs working vectors.
//!   Dependency: `ILatticeRingCapability::unpack_secret_polynomials`, `subtle::ConstantTimeEq`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`LatticeRing` or `DegenerateZeroCredentialPayload`).
//! - `BRANCH-CREDENTIAL-E-REST-UNPACK-SUCCESS`: Condition: `payload.credential_e_rest` unpacks cleanly to `e_rest_len()` non-zero `SignedPolynomial` elements within `[-payload_abs_bound, payload_abs_bound]` under `SecretMaterialKind::DecryptedCredential`.
//!   Decision: wraps the unpacked polynomials and cloned zeroizing `SecretWrapper` in `MlweUnmaskedCredential`.
//!   Dependency: `ILatticeRingCapability::unpack_secret_polynomials`, `MlweUnmaskedCredential::try_new`.
//!   Outcome: returns `Ok(UnpackCredentialERestSuccessReturn { credential })`.
//!
//! Branches (`mask_credential_stream`, `mask_credential_from_single_use_seed`, `MlweSingleUseMaskError` recovery, `decode_envelope_ciphertext`, and `unmask_credential_stream`):
//! - `BRANCH-MASK-STREAM-MISMATCH-OR-BOUND-EXCEEDED`: Condition: `payload.public_key`, `payload.public_matrix`, `payload.stream_matrix`, or `payload.wrap_coins` disagrees with `params.parameters` (or `public_matrix`/`stream_matrix` `matrix_seed_b` differs from `public_key.matrix_seed_b()`), `payload.e_rest_polynomials.len() != e_rest_len()`, any `e_rest` polynomial disagrees with `Primary256` or exceeds `payload_abs_bound()` at the lowest offending `(polynomial_index, coefficient_index)` in constant time, or `payload.e_rest_polynomials` is all-zero.
//!   Decision: validates parameter/seed consistency, vector arity, constant-time `|e_rest| <= payload_abs_bound()` (`8 * payload_abs_bound + 2 <= (p - 1) / 2`), and non-zero credential hygiene ahead of masking (`CR-04`).
//!   Dependency: `SignedPolynomial::degree`, `subtle::ConditionallySelectable`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`ParameterSetMismatch`, `VectorLengthMismatch`, `PayloadCoefficientOutOfBounds`, or `DegenerateZeroCredentialPayload`).
//! - `BRANCH-MASK-STREAM-SUCCESS`: Condition: matrices, recipient public key, wrap coins, and `e_rest_polynomials` match `params.parameters` and satisfy `|e_rest| <= payload_abs_bound()`.
//!   Decision: computes `u_{kem} = B_0 · r_{kem, 0} + e_{kem, 0} mod p`, `m_{eph} = ∑_{j=0}^{nu_env - 1} 3^j · s_{eph, j}`, `v_{kem} = t_B^T · r_{kem, 0} + e_{kem, 1} + Δ_{kem} · m_{eph} mod p`, and `E81` `I_ν`-omitted `ct_{pay} = A_{str} · s_{eph} + e_{str} + 8 · e_{rest} mod p`, bit-packs `(u_{kem}, v_{kem})` into `kem_ciphertext_ct_kem` and `ct_{pay}` into `payload_stream_ct_pay`, and scrubs intermediate secret NTT vectors (`CR-04`).
//!   Dependency: `ILatticeRingCapability::embed_signed`, `ILatticeRingCapability::ntt_forward`, `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::ntt_inverse`, `ILatticeRingCapability::scale_mod`, `ILatticeRingCapability::add_mod`, `ILatticeRingCapability::pack_bit_packed_polynomial`, `MlweEnvelopeCiphertext::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(MaskCredentialStreamSuccessReturn { ciphertext })`.
//! - `BRANCH-MASK-SINGLE-USE-PRE-COMMIT-RECOVERY`: Condition: `mask_credential_from_single_use_seed` encounters an unsupported or category-mismatched `(params.envelope_algebra, params.credential_form)` pair (`!envelope_algebra.admits_credential_form(credential_form)`), zero `parameter_set_digest`, mismatched `payload.public_key`, invalid `payload.credential_e_rest`, non-secret or out-of-bounds `payload.wrap_seed` (`payload_kind() != Secret` or byte length outside `32..=1024`), `transcript_context.len() > 65_536`, or a `SingleUseWrapper::commit` refusal.
//!   Decision: validates all algebra/credential forms, digests, recipient key, `credential_e_rest`, coin sampling, stream masking, and successor single-use wrap-coins encoding before committing `payload.wrap_seed` (or recovers `into_unconsumed` from `SingleUseCommitError`), scrubbing intermediate secrets and returning `payload.wrap_seed` unconsumed by move inside `MlweSingleUseMaskError` (`CR-04`).
//!   Dependency: `MlweSecurityCategory::try_from_envelope_algebra`, `EnvelopeAlgebraIdentifier::admits_credential_form`, `SingleUseWrapper::form_descriptor`, `SingleUseWrapper::commit`, `SingleUseCommitError::into_unconsumed`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(MlweSingleUseMaskError)` carrying `reason` and unconsumed `SingleUseWrapper`.
//! - `BRANCH-MASK-SINGLE-USE-SUCCESS`: Condition: `(params.envelope_algebra, params.credential_form)` is compatible with `params.parameters`, `parameter_set_digest`, `public_key`, `credential_e_rest`, and secret-backed `payload.wrap_seed` (`32..=1024` B) are valid, and `SingleUseWrapper::commit(SingleUseCommitParams { mode: SingleUseCommitMode::OutputEmission })` succeeds.
//!   Decision: borrows `payload.wrap_seed.expose_secret_bytes()` to sample `MlweSampledWrapCoins`, masks `credential_e_rest` into `MlweEnvelopeCiphertext`, wraps `MlweSampledWrapCoins` in a successor `SingleUseWrapper` scoped to `params.credential_form.identity_scope()`, and commits consumption of `payload.wrap_seed` once under `SingleUseCommitMode::OutputEmission` (`CR-04`).
//!   Dependency: `SingleUseWrapper::expose_secret_bytes`, `CredentialForm::identity_scope`, `SingleUseWrapper::try_new`, `SingleUseWrapper::commit`.
//!   Outcome: returns `Ok(MaskCredentialSingleUseSuccessReturn { ciphertext, single_use_wrap_coins, seed_commit_receipt })`.
//! - `BRANCH-SINGLE-USE-MASK-ERROR-RECOVERY-AND-SOURCE`: Condition: caller inspects `MlweSingleUseMaskError::reason(&self)`, `std::error::Error::source(&self)`, or consumes `MlweSingleUseMaskError::into_unconsumed(self)`.
//!   Decision: `reason` and `source` borrow `&self.reason` without touching `self.unconsumed`, and `into_unconsumed` consumes the error by value to recover the unconsumed `SingleUseWrapper` by move.
//!   Dependency: none.
//!   Outcome: returns `&MlweEnvelopePopError`, `Some(&self.reason)`, or `SingleUseWrapper`.
//! - `BRANCH-DECODE-CIPHERTEXT-REFUSAL`: Condition: `payload.kem_ciphertext_ct_kem.len() != params.parameters.ct_kem_packed_bytes()`, `payload.payload_stream_ct_pay.len() != params.parameters.ct_pay_packed_bytes()`, any `modulus_bits`-packed polynomial slice fails `ILatticeRingCapability::unpack_bit_packed_polynomial` (`>= p`), or `ct_kem` or `ct_pay` is all-zero.
//!   Decision: checks exact packed byte lengths, canonical `< p` residues, and non-zero ciphertext hygiene ahead of unmasking (`CR-04`).
//!   Dependency: `ILatticeRingCapability::unpack_bit_packed_polynomial`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`PackedByteLengthMismatch`, `LatticeRing`, or `DegenerateZeroCiphertext`).
//! - `BRANCH-DECODE-CIPHERTEXT-SUCCESS`: Condition: `kem_ciphertext_ct_kem` and `payload_stream_ct_pay` match `params.parameters` packed byte widths, unpack to canonical `< p` residues, and are both non-zero.
//!   Decision: constructs validated `MlweEnvelopeCiphertext`.
//!   Dependency: `ILatticeRingCapability::unpack_bit_packed_polynomial`, `MlweEnvelopeCiphertext::try_new`.
//!   Outcome: returns `Ok(DecodeEnvelopeCiphertextSuccessReturn { ciphertext })`.
//! - `BRANCH-UNMASK-PARAMETER-MISMATCH`: Condition: `payload.secret_key`, `payload.stream_matrix`, or `payload.ciphertext` disagrees with `params.parameters`.
//!   Decision: refuses mismatched parameter sets ahead of secret key inner products.
//!   Dependency: none.
//!   Outcome: returns `Err(MlweEnvelopePopError::ParameterSetMismatch)`.
//! - `BRANCH-UNMASK-KEM-NOISE-OUT-OF-BOUNDS`: Condition: inputs match `params.parameters`, and evaluating `w_{kem} = center_lift(v_{kem} - s_B^T · u_{kem} mod p)` finds `|w_{kem}[i] - Δ_{kem} · m_hat[i]| > params.parameters.max_kem_noise()` or `|m_hat[i]| > (3^{nu_env} - 1) / 2` at the lowest offending `coefficient_index` in constant time.
//!   Decision: constant-time KEM noise-box scan detects a mismatched recipient secret key or corrupted `ct_kem`, scrubs `w_{kem}` and `m_hat`, and omits secret residuals from the error (`CR-04`).
//!   Dependency: `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::sub_mod`, `ILatticeRingCapability::center_lift`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(MlweEnvelopePopError::KemDecryptionNoiseOutOfBounds { coefficient_index, max_kem_noise: params.parameters.max_kem_noise() })`.
//! - `BRANCH-UNMASK-STREAM-OR-PAYLOAD-OUT-OF-BOUNDS`: Condition: `s_{eph} ∈ {-1, 0, 1}^{nu_env}` recovers within the KEM noise box, and evaluating `w_{pay} = center_lift(ct_{pay} - A_{str} · s_{eph} mod p)` and `e_hat = (w_{pay} + 4).div_euclid(8)` finds `|w_{pay} - 8 · e_hat| > CBD2_ABS_BOUND` (`2`), `|e_hat| > params.parameters.payload_abs_bound()`, or all-zero `e_hat` in constant time.
//!   Decision: constant-time stream noise-box and payload-amplitude scans detect swapped keys, digests, or tampered `ct_pay`, scrub `s_{eph}`, `w_{pay}`, and `e_hat` buffers, and fail closed without emitting invalid credential bytes (`CR-04`).
//!   Dependency: `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::sub_mod`, `ILatticeRingCapability::center_lift`, `subtle::ConditionallySelectable`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(MlweEnvelopePopError)` (`StreamNoiseOutOfBounds`, `PayloadCoefficientOutOfBounds`, or `DegenerateZeroCredentialPayload`).
//! - `BRANCH-UNMASK-SUCCESS`: Condition: KEM noise lies within `[-max_kem_noise, max_kem_noise]`, stream noise lies within `[-2, 2]`, and recovered `e_{rest}` is non-zero within `[-payload_abs_bound, payload_abs_bound]`.
//!   Decision: packs `e_{rest}` in constant time via `ILatticeRingCapability::pack_secret_polynomials` into `SecretWrapper` (`SecretMaterialKind::DecryptedCredential`), scrubs `s_{eph}` and intermediate buffers, and returns `MlweUnmaskedCredential` (`CR-04`).
//!   Dependency: `ILatticeRingCapability::ntt_inner_product`, `ILatticeRingCapability::center_lift`, `ILatticeRingCapability::pack_secret_polynomials`, `MlweUnmaskedCredential::try_new`, `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Ok(UnmaskCredentialStreamSuccessReturn { credential })`.
//!
//! Branches (`run_mlwe_envelope_pop_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-VIOLATION`: Condition: tested `C: IMlweEnvelopePopCapability` violates any `MlweEnvelopePopConformanceCheck` law (`RecipientKeygenDeterminismAndPackingRoundTrip`, `T1ShortKeyPopRegimeBCompletenessAndBinding`, `T1ShortKeyPopRegimeACompletenessAndTamperRefusal`, `E81StreamMaskUnmaskZeroErrorRoundTrip`, `SingleUseSeedAndWrapCoinsPreEffectRecovery`, `CrossKeyCoinAndAlgebraSwapRefusal`, or `SecretRedactionAndZeroizationSafety`) across persisted regression cases, boundary extremes, or deterministic `SHAKE256`-seeded Category 3 and Category 5 samples.
//!   Decision: conformance runner halts at the violated law and records the offending check, category, binding regime, and sample index in `MlweEnvelopePopConformanceError`.
//!   Dependency: `IMlweEnvelopePopCapability` methods, `build_secret_wrapper`, `build_single_use_wrapper`.
//!   Outcome: returns `Err(MlweEnvelopePopConformanceError)`.
//! - `BRANCH-CONFORMANCE-SUCCESS`: Condition: tested `C: IMlweEnvelopePopCapability` satisfies all `7` `MlweEnvelopePopConformanceCheck` laws across persisted regression cases, boundary extremes, and deterministic `SHAKE256`-seeded Category 3 and Category 5 samples (`CompressingRegimeB` and `StatisticallyBindingRegimeA`).
//!   Decision: all `(seed_B, t_B)` keygen/codec round trips, `0x09` `T1` short-key PoP proving/verification and context-binding refusals (`LC-08`), `E81` `I_ν`-omitted stream mask/unmask exact round trips, single-use pre-effect move recovery, cross-key/coin/digest swap refusals (`CR-04`), and secret redaction/zeroization laws complete without discrepancy.
//!   Dependency: `IMlweEnvelopePopCapability` methods, `build_secret_wrapper`, `build_single_use_wrapper`.
//!   Outcome: returns `Ok(MlweEnvelopePopConformanceSuccessReturn { cases_verified })`.
//!
//! Branches (canonical closed-set ordering across `MlweSecurityCategory`, `MlweParameterPreset`, `MlwePackedComponent`, and `#[cfg(any(test, feature = "test-support"))]` `MlweEnvelopePopConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `MlweSecurityCategory`, `MlweParameterPreset`, `MlwePackedComponent`, or `MlweEnvelopePopConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration (and `tag`) order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod capability_impl;
mod ciphertext_and_recovery;
mod coins_and_payload_ops;
mod containers;
mod descriptors;
mod error_fmt;
mod interface;
mod interface_containers;
mod interface_envelope_ops;
mod interface_error;
mod interface_keygen_pop_ops;
mod keygen_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_envelope_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_laws;
#[cfg(any(test, feature = "test-support"))]
mod mock_containers;
#[cfg(any(test, feature = "test-support"))]
mod mock_envelope_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock_keygen_pop_ops;
#[cfg(any(test, feature = "test-support"))]
mod mock_seeded;
#[cfg(any(test, feature = "test-support"))]
mod mock_stream_mask_ops;
mod parameter_set;
mod pop_algebra;
mod pop_ops;
mod pop_quadratic;
mod pop_verify_ops;
mod pop_wire;
mod pop_witness_ops;
mod secret_containers;
mod single_use_mask_ops;
mod stream_mask_ops;
mod stream_unmask_ops;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_coins_and_payload;
#[cfg(test)]
mod test_conformance;
#[cfg(test)]
mod test_keygen_and_pop_prove;
#[cfg(test)]
mod test_parameters_and_containers;
#[cfg(test)]
mod test_pop_prove;
#[cfg(test)]
mod test_pop_verify;
#[cfg(test)]
mod test_stream_mask_and_conformance;

pub use self::interface::{
    C12_CAT3_CS_E_REST_LEN, C12_CAT3_STAT_E_REST_LEN, C12_CAT5_CS_E_REST_LEN,
    C12_CAT5_STAT_E_REST_LEN, DEFAULT_C12_PAYLOAD_ABS_BOUND, EVM_PRINCIPAL_BYTES, MAX_MLWE_NU_ENV,
    MAX_POP_REJECTION_TRIALS, MIN_MLWE_NU_ENV, MLWE_A_STR_DOMAIN_TAG, MLWE_B0_DOMAIN_TAG,
    MLWE_CAT3_NU_ENV, MLWE_CAT5_NU_ENV, MLWE_KEYGEN_DOMAIN_TAG, MLWE_T1_POP_CONTEXT_TAG,
    MLWE_WRAP_COINS_DOMAIN_TAG, MlweEnvelopeCiphertext, MlweEnvelopeCiphertextConstructorParams,
    MlweEnvelopeCiphertextTryNewReturn, MlweEnvelopeParameterSet,
    MlweEnvelopeParameterSetConstructorParams, MlweEnvelopeParameterSetTryNewReturn,
    MlweEnvelopePopEngine, MlweEnvelopePopEngineConstructorParams, MlweEnvelopePopError,
    MlwePackedComponent, MlwePackedComponentTryFromNameReturn, MlweParameterPreset,
    MlweParameterPresetTryFromNameReturn, MlwePopRegistrationContext,
    MlwePopRegistrationContextConstructorParams, MlwePopRegistrationContextTryNewReturn,
    MlweRecipientPublicKey, MlweRecipientPublicKeyConstructorParams,
    MlweRecipientPublicKeyTryNewReturn, MlweRecipientPublicMatrix, MlweRecipientSecretKey,
    MlweRecipientSecretKeyConstructorParams, MlweRecipientSecretKeyTryNewReturn,
    MlweSampledWrapCoins, MlweSampledWrapCoinsConstructorParams, MlweSampledWrapCoinsTryNewReturn,
    MlweSecurityCategory, MlweSecurityCategoryFromAlgebraReturn,
    MlweSecurityCategoryTryFromNameReturn, MlweSingleUseMaskError,
    MlweSingleUseMaskErrorConstructorParams, MlweStreamMatrix, MlweT1PopProof,
    MlweT1PopProofConstructorParams, MlweT1PopProofTryNewReturn, MlweUnmaskedCredential,
    MlweUnmaskedCredentialConstructorParams, MlweUnmaskedCredentialTryNewReturn,
    POP_BIMODAL_SIGN_EVALUATION_COUNT, POP_BINDING_DIGEST_BYTES, POP_EXACT_NORM_EVALUATION_COUNT,
    PQ_PRINCIPAL_BYTES, STREAM_PAYLOAD_SCALE, STREAM_ROUNDING_OFFSET, TERNARY_RADIX_BASE,
};
pub use self::interface_envelope_ops::{
    DecodeEnvelopeCiphertextParams, DecodeEnvelopeCiphertextPayload,
    DecodeEnvelopeCiphertextReturn, DecodeEnvelopeCiphertextSuccessReturn,
    EncodeSingleUseWrapCoinsParams, EncodeSingleUseWrapCoinsPayload,
    EncodeSingleUseWrapCoinsReturn, EncodeSingleUseWrapCoinsSuccessReturn,
    ExpandStreamMatrixParams, ExpandStreamMatrixPayload, ExpandStreamMatrixReturn,
    ExpandStreamMatrixSuccessReturn, IMlweEnvelopePopCapability, InspectSingleUseWrapCoinsParams,
    InspectSingleUseWrapCoinsPayload, InspectSingleUseWrapCoinsReturn,
    InspectSingleUseWrapCoinsSuccessReturn, MaskCredentialSingleUseParams,
    MaskCredentialSingleUsePayload, MaskCredentialSingleUseReturn,
    MaskCredentialSingleUseSuccessReturn, MaskCredentialStreamParams, MaskCredentialStreamPayload,
    MaskCredentialStreamReturn, MaskCredentialStreamSuccessReturn, PackCredentialERestParams,
    PackCredentialERestPayload, PackCredentialERestReturn, PackCredentialERestSuccessReturn,
    PackWrapCoinsParams, PackWrapCoinsPayload, PackWrapCoinsReturn, PackWrapCoinsSuccessReturn,
    SampleWrapCoinsParams, SampleWrapCoinsPayload, SampleWrapCoinsReturn,
    SampleWrapCoinsSuccessReturn, UnmaskCredentialStreamParams, UnmaskCredentialStreamPayload,
    UnmaskCredentialStreamReturn, UnmaskCredentialStreamSuccessReturn, UnpackCredentialERestParams,
    UnpackCredentialERestPayload, UnpackCredentialERestReturn, UnpackCredentialERestSuccessReturn,
    UnpackWrapCoinsParams, UnpackWrapCoinsPayload, UnpackWrapCoinsReturn,
    UnpackWrapCoinsSuccessReturn,
};
pub use self::interface_keygen_pop_ops::{
    DecodeRecipientPublicKeyParams, DecodeRecipientPublicKeyPayload,
    DecodeRecipientPublicKeyReturn, DecodeRecipientPublicKeySuccessReturn,
    DecodeRecipientSecretKeyParams, DecodeRecipientSecretKeyPayload,
    DecodeRecipientSecretKeyReturn, DecodeRecipientSecretKeySuccessReturn,
    ExpandRecipientMatrixParams, ExpandRecipientMatrixPayload, ExpandRecipientMatrixReturn,
    ExpandRecipientMatrixSuccessReturn, GenerateRecipientKeypairParams,
    GenerateRecipientKeypairPayload, GenerateRecipientKeypairReturn,
    GenerateRecipientKeypairSuccessReturn, ProveShortKeyPopParams, ProveShortKeyPopPayload,
    ProveShortKeyPopReturn, ProveShortKeyPopSuccessReturn, VerifyShortKeyPopParams,
    VerifyShortKeyPopPayload, VerifyShortKeyPopReturn, VerifyShortKeyPopSuccessReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    DEFAULT_MLWE_PARAMETER_SET_DIGEST, DEFAULT_MLWE_TEST_SEED, DEFAULT_MLWE_TRANSCRIPT_CONTEXT,
    MlweEnvelopeCiphertextConstructorParamsOverrides,
    MlweEnvelopeParameterSetConstructorParamsOverrides,
    MlweEnvelopePopEngineConstructorParamsOverrides, MlweEnvelopePopErrorOverrides,
    MlwePopRegistrationContextConstructorParamsOverrides,
    MlweRecipientPublicKeyConstructorParamsOverrides, MlweRecipientPublicMatrixOverrides,
    MlweRecipientSecretKeyConstructorParamsOverrides,
    MlweSampledWrapCoinsConstructorParamsOverrides,
    MlweSingleUseMaskErrorConstructorParamsOverrides, MlweStreamMatrixOverrides,
    MlweT1PopProofConstructorParamsOverrides, MlweUnmaskedCredentialConstructorParamsOverrides,
    SeededMlweEnvelopeFixture, SeededMlweEnvelopeFixtureParams,
    SeededMlweEnvelopeFixtureParamsOverrides, SeededMlweParameterSetParams,
    SeededMlweParameterSetParamsOverrides, build_default_mlwe_envelope_pop_engine,
    build_mlwe_envelope_ciphertext, build_mlwe_envelope_ciphertext_constructor_params,
    build_mlwe_envelope_parameter_set, build_mlwe_envelope_parameter_set_constructor_params,
    build_mlwe_envelope_pop_engine, build_mlwe_envelope_pop_engine_constructor_params,
    build_mlwe_envelope_pop_error, build_mlwe_pop_registration_context,
    build_mlwe_pop_registration_context_constructor_params, build_mlwe_recipient_public_key,
    build_mlwe_recipient_public_key_constructor_params, build_mlwe_recipient_public_matrix,
    build_mlwe_recipient_secret_key, build_mlwe_recipient_secret_key_constructor_params,
    build_mlwe_sampled_wrap_coins, build_mlwe_sampled_wrap_coins_constructor_params,
    build_mlwe_single_use_mask_error, build_mlwe_single_use_mask_error_constructor_params,
    build_mlwe_stream_matrix, build_mlwe_t1_pop_proof, build_mlwe_t1_pop_proof_constructor_params,
    build_mlwe_unmasked_credential, build_mlwe_unmasked_credential_constructor_params,
    build_seeded_e_rest_vector, build_seeded_mlwe_envelope_fixture,
    build_seeded_mlwe_envelope_fixture_params, build_seeded_mlwe_parameter_set,
    build_seeded_mlwe_parameter_set_params,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    MlweEnvelopePopConformanceCheck, MlweEnvelopePopConformanceDeps,
    MlweEnvelopePopConformanceDepsOverrides, MlweEnvelopePopConformanceError,
    MlweEnvelopePopConformanceErrorOverrides, MlweEnvelopePopConformanceParams,
    MlweEnvelopePopConformanceParamsOverrides, MlweEnvelopePopConformancePayload,
    MlweEnvelopePopConformancePayloadOverrides, MlweEnvelopePopConformanceRegressionCase,
    MlweEnvelopePopConformanceRegressionCaseOverrides, MlweEnvelopePopConformanceReturn,
    MlweEnvelopePopConformanceSuccessReturn, MlweEnvelopePopConformanceSuccessReturnOverrides,
    build_mlwe_envelope_pop_conformance_deps, build_mlwe_envelope_pop_conformance_error,
    build_mlwe_envelope_pop_conformance_params, build_mlwe_envelope_pop_conformance_payload,
    build_mlwe_envelope_pop_conformance_regression_case,
    build_mlwe_envelope_pop_conformance_success_return, run_mlwe_envelope_pop_conformance,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_envelope_ops::{
    DecodeEnvelopeCiphertextParamsOverrides, DecodeEnvelopeCiphertextPayloadOverrides,
    DecodeEnvelopeCiphertextSuccessReturnOverrides, EncodeSingleUseWrapCoinsParamsOverrides,
    EncodeSingleUseWrapCoinsPayloadOverrides, EncodeSingleUseWrapCoinsSuccessReturnOverrides,
    ExpandStreamMatrixParamsOverrides, ExpandStreamMatrixPayloadOverrides,
    ExpandStreamMatrixSuccessReturnOverrides, InspectSingleUseWrapCoinsParamsOverrides,
    InspectSingleUseWrapCoinsPayloadOverrides, InspectSingleUseWrapCoinsSuccessReturnOverrides,
    MaskCredentialSingleUseParamsOverrides, MaskCredentialSingleUsePayloadOverrides,
    MaskCredentialSingleUseSuccessReturnOverrides, MaskCredentialStreamParamsOverrides,
    MaskCredentialStreamPayloadOverrides, MaskCredentialStreamSuccessReturnOverrides,
    PackCredentialERestParamsOverrides, PackCredentialERestPayloadOverrides,
    PackCredentialERestSuccessReturnOverrides, PackWrapCoinsParamsOverrides,
    PackWrapCoinsPayloadOverrides, PackWrapCoinsSuccessReturnOverrides,
    SampleWrapCoinsParamsOverrides, SampleWrapCoinsPayloadOverrides,
    SampleWrapCoinsSuccessReturnOverrides, UnmaskCredentialStreamParamsOverrides,
    UnmaskCredentialStreamPayloadOverrides, UnmaskCredentialStreamSuccessReturnOverrides,
    UnpackCredentialERestParamsOverrides, UnpackCredentialERestPayloadOverrides,
    UnpackCredentialERestSuccessReturnOverrides, UnpackWrapCoinsParamsOverrides,
    UnpackWrapCoinsPayloadOverrides, UnpackWrapCoinsSuccessReturnOverrides,
    build_decode_envelope_ciphertext_params, build_decode_envelope_ciphertext_payload,
    build_decode_envelope_ciphertext_success_return, build_encode_single_use_wrap_coins_params,
    build_encode_single_use_wrap_coins_payload, build_encode_single_use_wrap_coins_success_return,
    build_expand_stream_matrix_params, build_expand_stream_matrix_payload,
    build_expand_stream_matrix_success_return, build_inspect_single_use_wrap_coins_params,
    build_inspect_single_use_wrap_coins_payload,
    build_inspect_single_use_wrap_coins_success_return, build_mask_credential_single_use_params,
    build_mask_credential_single_use_payload, build_mask_credential_single_use_success_return,
    build_mask_credential_stream_params, build_mask_credential_stream_payload,
    build_mask_credential_stream_success_return, build_pack_credential_e_rest_params,
    build_pack_credential_e_rest_payload, build_pack_credential_e_rest_success_return,
    build_pack_wrap_coins_params, build_pack_wrap_coins_payload,
    build_pack_wrap_coins_success_return, build_sample_wrap_coins_params,
    build_sample_wrap_coins_payload, build_sample_wrap_coins_success_return,
    build_unmask_credential_stream_params, build_unmask_credential_stream_payload,
    build_unmask_credential_stream_success_return, build_unpack_credential_e_rest_params,
    build_unpack_credential_e_rest_payload, build_unpack_credential_e_rest_success_return,
    build_unpack_wrap_coins_params, build_unpack_wrap_coins_payload,
    build_unpack_wrap_coins_success_return,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_keygen_pop_ops::{
    DecodeRecipientPublicKeyParamsOverrides, DecodeRecipientPublicKeyPayloadOverrides,
    DecodeRecipientPublicKeySuccessReturnOverrides, DecodeRecipientSecretKeyParamsOverrides,
    DecodeRecipientSecretKeyPayloadOverrides, DecodeRecipientSecretKeySuccessReturnOverrides,
    ExpandRecipientMatrixParamsOverrides, ExpandRecipientMatrixPayloadOverrides,
    ExpandRecipientMatrixSuccessReturnOverrides, GenerateRecipientKeypairParamsOverrides,
    GenerateRecipientKeypairPayloadOverrides, GenerateRecipientKeypairSuccessReturnOverrides,
    ProveShortKeyPopParamsOverrides, ProveShortKeyPopPayloadOverrides,
    ProveShortKeyPopSuccessReturnOverrides, VerifyShortKeyPopParamsOverrides,
    VerifyShortKeyPopPayloadOverrides, VerifyShortKeyPopSuccessReturnOverrides,
    build_decode_recipient_public_key_params, build_decode_recipient_public_key_payload,
    build_decode_recipient_public_key_success_return, build_decode_recipient_secret_key_params,
    build_decode_recipient_secret_key_payload, build_decode_recipient_secret_key_success_return,
    build_expand_recipient_matrix_params, build_expand_recipient_matrix_payload,
    build_expand_recipient_matrix_success_return, build_generate_recipient_keypair_params,
    build_generate_recipient_keypair_payload, build_generate_recipient_keypair_success_return,
    build_prove_short_key_pop_params, build_prove_short_key_pop_payload,
    build_prove_short_key_pop_success_return, build_verify_short_key_pop_params,
    build_verify_short_key_pop_payload, build_verify_short_key_pop_success_return,
};
