//! Generic bilinear-pairing algebraic capability surface over [`boundary_wrappers::secret_wrapper`] and [`canonical_codec::evm_abi`].
//!
//! This folder sits in the upstream pure-Rust algebraic-capability package `pairing-capability`, depends solely on
//! [`boundary_wrappers::secret_wrapper`] and [`canonical_codec::evm_abi`], and defines the generic Type-3 prime-order
//! bilinear-pairing capability contract `e: G1 x G2 -> GT` consumed by `pairing-protocol-capability`, classical and
//! dual-combiner pairing concretes, and private EVM precompile codecs. It operates strictly over owned value types below
//! concrete and adapter packages rather than as a bounded product-transform family: no `IPairingCapability` value crosses a
//! family-port boundary outside an owning product wrapper's canonical encoding, pure post-quantum packages carry zero
//! dependency on `pairing-capability`, and nothing above `IPairingCapability` performs target-group `GT` arithmetic outside
//! boolean pairing-product verification and exact-exponent pairing-product encoding into zeroize-on-drop secret custody.
//!
//! Requirements:
//! - `CR-10`
//!
//! Architectural surface — constants, closed identifiers, declaration, admission, and error contract:
//! - Word-aligned width, modulus, and arity constants anchored to `EVM_ABI_WORD_BYTES` (`32`) from
//!   [`canonical_codec::evm_abi`]: `SCALAR_CANONICAL_BYTES` (`32`), `WIDE_SCALAR_REDUCTION_BYTES` (`64`), `MAX_MSM_TERMS`
//!   (`64`, accommodating batched classical KEM, ElGamal, and 16-term Schnorr delivery-proof scalar equations while
//!   bounding per-call in-memory MSM scratch allocation), `MAX_PAIRING_PRODUCT_PAIRS` (`32`, accommodating Boneh-Boyen and
//!   8-to-10-pair weighted `BN254` Schnorr verification checks while bounding per-call Miller-loop evaluation),
//!   `BN254_BASE_FIELD_BYTES` (`32`), `BN254_G1_COMPRESSED_BYTES` (`32`),
//!   `BN254_G2_COMPRESSED_BYTES` (`64`), `BN254_G1_EVM_BYTES` (`64`), `BN254_G2_EVM_BYTES` (`128`),
//!   `BN254_TARGET_GROUP_BYTES` (`384`), `BN254_SCALAR_MODULUS_BE` (`[u8; 32]` big-endian prime subgroup order
//!   `0x30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001`), `BLS12_381_BASE_FIELD_BYTES` (`48`),
//!   `BLS12_381_EVM_PADDED_FIELD_BYTES` (`64`), `BLS12_381_G1_COMPRESSED_BYTES` (`48`), `BLS12_381_G2_COMPRESSED_BYTES`
//!   (`96`), `BLS12_381_G1_EVM_BYTES` (`128`), `BLS12_381_G2_EVM_BYTES` (`256`), `BLS12_381_TARGET_GROUP_BYTES` (`576`),
//!   and `BLS12_381_SCALAR_MODULUS_BE` (`[u8; 32]` big-endian prime subgroup order
//!   `0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`).
//! - Closed typed identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `Hash`), each
//!   exposing `ALL` in strictly ascending `Ord` and `tag` order and never carried or compared as text between boundaries:
//!   - `PairingIdentifierDomain` (`Curve`, `VerifierForm`, `TargetGroupEncoding`, `SourceGroupEncodingFormat`, `Group`,
//!     `ScalarZeroPolicy`, `IdentityPointPolicy`) with `name(self) -> &'static str` and distinct nonzero `tag(self) -> u8`
//!     (`1_u8..=7_u8`).
//!   - `PairingCurveIdentifier` (`Bn254` `"bn254"` tag `1_u8`, `Bls12_381` `"bls12_381"` tag `2_u8`) with `name`,
//!     `from_name`, `tag`, `scalar_modulus_be`, `verifier_form`, `canonical_target_group_encoding`,
//!     `g1_encoded_byte_length`, `g2_encoded_byte_length`, `target_group_byte_length`, `ephemeral_scalar_secret_form`, and
//!     `ephemeral_target_group_secret_form` (returning `SecretFormDescriptor::EphemeralPairingSecret` from
//!     [`boundary_wrappers::secret_wrapper`]).
//!   - `PairingVerifierFormIdentifier` (`G1ArithmeticOnly` `"g1_arithmetic_and_pairing_product"` tag `1_u8`
//!     declaring `supports_verifier_g2_arithmetic() == false` for `BN254` `EIP-196`/`EIP-197`;
//!     `BothSourceGroupsMsm` `"g1_and_g2_msm_with_pairing_product"` tag `2_u8` declaring
//!     `supports_verifier_g2_arithmetic() == true` for `BLS12-381` `EIP-2537`) with `name`, `from_name`, `tag`, and
//!     `supports_verifier_g2_arithmetic`.
//!   - `TargetGroupEncodingIdentifier` (`Bn254Eip197` `"bn254_eip197_optimal_ate_exact"` tag `1_u8` over
//!     `EIP-197` optimal ate pairing and generators on tower `Fp2 = Fp[u]/(u^2 + 1)`, `Fp6 = Fp2[v]/(v^3 - (u + 9))`,
//!     `Fp12 = Fp6[w]/(w^2 - v)` raised to exact `(p^12 - 1) / r` as `12` unpadded `32`-byte big-endian `Fp` coefficients in
//!     order `c0.c0.c0 .. c1.c2.c1` = `384` bytes; `Bls12_381Cfrg` `"bls12_381_cfrg_optimal_ate_exact"` tag
//!     `2_u8` over CFRG optimal ate pairing and `EIP-2537` generators on tower `Fp2 = Fp[u]/(u^2 + 1)`,
//!     `Fp6 = Fp2[v]/(v^3 - (u + 1))`, `Fp12 = Fp6[w]/(w^2 - v)` raised to exact `(p^12 - 1) / r` as `12` unpadded
//!     `48`-byte big-endian `Fp` coefficients in order `c0.c0.c0 .. c1.c2.c1` = `576` bytes) with `name`, `from_name`,
//!     `tag`, `curve`, and `encoded_byte_length`.
//!   - `SourceGroupEncodingFormat` (`EvmPrecompile` `"evm_precompile"` tag `1_u8`; `Compressed` `"compressed"` tag `2_u8`),
//!     `PairingGroupIdentifier` (`G1` `"g1"` tag `1_u8`; `G2` `"g2"` tag `2_u8`), `ScalarZeroPolicy` (`Allow`
//!     `"allow_zero"` tag `1_u8`; `Reject` `"require_non_zero"` tag `2_u8`), and `IdentityPointPolicy`
//!     (`Allow` `"allow_identity"` tag `1_u8`; `Reject` `"reject_identity"` tag `2_u8`), each with `name`,
//!     `from_name`, and `tag`.
//! - Validated capability descriptor `PairingCapabilityDeclaration` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`)
//!   constructed exclusively via
//!   `PairingCapabilityDeclaration::try_new(params: PairingCapabilityDeclarationConstructorParams) -> PairingCapabilityDeclarationReturn`
//!   (`Result<PairingCapabilityDeclaration, PairingCapabilityError>`) enforcing curve-consistent `verifier_form`,
//!   `target_group_encoding`, and `scalar_modulus_be`, with accessors `curve`, `verifier_form`, `target_group_encoding`, and
//!   `scalar_modulus_be`.
//! - Standalone four-slot collaborator admission function
//!   `admit_pairing_collaborator(deps: &AdmitPairingCollaboratorDeps, params: AdmitPairingCollaboratorParams, payload: AdmitPairingCollaboratorPayload) -> AdmitPairingCollaboratorReturn`
//!   (`AdmitPairingCollaboratorFn`) comparing a candidate `PairingCapabilityDeclaration` against a concrete's declared
//!   `expected_curve`, `expected_verifier_form`, `expected_target_group_encoding`, and `expected_scalar_modulus_be` and
//!   refusing mismatches ahead of any algebraic evaluation.
//! - Secret-free typed error `PairingCapabilityError` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Display`,
//!   `std::error::Error`, `Send + Sync + 'static`) enumerating `UnrecognizedIdentifier { domain }`,
//!   `VerifierFormIncompatibleWithCurve { curve, verifier_form }`,
//!   `TargetEncodingIncompatibleWithCurve { curve, target_group_encoding }`,
//!   `ScalarModulusIncompatibleWithCurve { curve }`, `CollaboratorCurveMismatch { expected, actual }`,
//!   `CollaboratorVerifierFormMismatch { expected, actual }`, `CollaboratorTargetEncodingMismatch { expected, actual }`,
//!   `CollaboratorScalarModulusMismatch { curve }`, `InvalidScalarByteLength { expected_bytes, actual_bytes }`,
//!   `NonCanonicalScalar { curve }`, `ZeroScalarDisallowed { curve }`,
//!   `InvalidPointByteLength { curve, group, format, expected_bytes, actual_bytes }`,
//!   `MalformedPointEncodingFlags { curve, group, format }`, `CoordinateOutOfField { curve, group }`,
//!   `PointNotOnCurve { curve, group }`, `PointOutsidePrimeSubgroup { curve, group }`,
//!   `IdentityPointDisallowed { curve, group }`, `EmptyMsmTerms { group }`,
//!   `MsmTermsExceedMaximum { group, actual_terms, max_terms }`, `EmptyPairingTerms`,
//!   `PairingTermsExceedMaximum { actual_pairs, max_pairs }`, and `SecretWrapper { source }` (carrying
//!   `SecretWrapperError` from [`boundary_wrappers::secret_wrapper`] unchanged).
//!
//! Architectural surface — `IPairingCapability` generic trait, encoding rules, and `test-support` runners:
//! - Generic capability trait `IPairingCapability: Send + Sync + 'static` with associated types
//!   `Scalar: Clone + Debug + PartialEq + Eq + subtle::ConstantTimeEq + zeroize::Zeroize + Send + Sync + 'static` (redacting
//!   field limbs in `Debug`), `G1Element: Clone + Debug + PartialEq + Eq + Send + Sync + 'static`, and
//!   `G2Element: Clone + Debug + PartialEq + Eq + Send + Sync + 'static` (every constructed `G1Element` and `G2Element`
//!   guaranteed on-curve/on-twist and inside the prime-order `r`-torsion subgroup, including the group identity `O`), where
//!   every method takes fixed 3-arity `(&self, params, payload)` over named types carrying only the type parameters their
//!   fields depend on:
//!   - Declaration: `declaration(&self, params: DeclarationParams, payload: DeclarationPayload) -> PairingCapabilityDeclaration`.
//!   - Scalar field `Fr`: `scalar_zero` and `scalar_one` (`ScalarConstantParams`, `ScalarConstantPayload` -> `Self::Scalar`),
//!     constant-time `scalar_is_zero` (`ScalarInspectParams`, `ScalarInspectPayload<'_, Self::Scalar>` -> `bool`),
//!     `scalar_neg` (`ScalarUnaryParams`, `ScalarUnaryPayload<'_, Self::Scalar>` -> `Self::Scalar`), `scalar_add`,
//!     `scalar_sub`, and `scalar_mul` (`ScalarBinaryParams`, `ScalarBinaryPayload<'_, Self::Scalar>` -> `Self::Scalar`),
//!     `scalar_invert` (`ScalarInvertParams`, `ScalarUnaryPayload<'_, Self::Scalar>` ->
//!     `ScalarValueReturn<Self::Scalar>`), `decode_scalar` (`DecodeScalarParams { zero_policy }`,
//!     `DecodeScalarPayload<'_> { bytes }` -> `ScalarValueReturn<Self::Scalar>`), `decode_secret_scalar`
//!     (`DecodeScalarParams { zero_policy }`, `DecodeSecretScalarPayload<'_> { secret }` borrowing `&SecretWrapper` via
//!     `SecretWrapper::expose_secret_bytes` -> `ScalarValueReturn<Self::Scalar>`), `reduce_wide_scalar`
//!     (`ReduceWideScalarParams { zero_policy }`, `ReduceWideScalarPayload<'_> { wide_bytes }` reducing `64`-byte big-endian
//!     input modulo `r` -> `ScalarValueReturn<Self::Scalar>`), `reduce_secret_wide_scalar`
//!     (`ReduceWideScalarParams { zero_policy }`, `ReduceSecretWideScalarPayload<'_> { secret }` ->
//!     `ScalarValueReturn<Self::Scalar>`), `encode_scalar` (`EncodeScalarParams`,
//!     `ScalarInspectPayload<'_, Self::Scalar>` -> `EncodedScalar { bytes: [u8; SCALAR_CANONICAL_BYTES] }`), and
//!     `encode_secret_scalar` (`EncodeSecretScalarParams { form_descriptor }`,
//!     `ScalarInspectPayload<'_, Self::Scalar>` -> `SecretMaterialReturn` wrapping canonical `32`-byte big-endian bytes into
//!     `SecretWrapper::try_new` and scrubbing any transient buffer).
//!   - Source groups `G1` and `G2`: `g1_identity` / `g2_identity` and `g1_generator` / `g2_generator` (`GroupConstantParams`,
//!     `GroupConstantPayload`), `g1_is_identity` / `g2_is_identity` (`GroupInspectParams`, `GroupInspectPayload<'_, G>` ->
//!     `bool`), `g1_neg` / `g2_neg` (`GroupUnaryParams`, `GroupUnaryPayload<'_, G>` -> `G`), `g1_add` / `g2_add`
//!     (`GroupBinaryParams`, `GroupBinaryPayload<'_, G>` -> `G`), `g1_mul` / `g2_mul` (`GroupScalarMulParams`,
//!     `GroupScalarMulPayload<'_, G, Self::Scalar>` -> `G`), subgroup-preserving bounded multi-scalar multiplication
//!     `g1_msm` / `g2_msm` (`GroupMsmParams`, `GroupMsmPayload<'_, G, Self::Scalar> { terms: &[MsmTerm<G, Self::Scalar>] }`
//!     over `1..=MAX_MSM_TERMS` -> `GroupValueReturn<G>`), explicit untrusted encoded-point subgroup checks
//!     `check_g1_subgroup` / `check_g2_subgroup` (`CheckSubgroupParams { format }`, `EncodedPointPayload<'_> { bytes }` ->
//!     `CheckSubgroupReturn` yielding `Ok(CheckSubgroupSuccessReturn { in_prime_subgroup })` for valid on-curve/on-twist
//!     points and `Err(PairingCapabilityError)` for malformed or off-curve inputs), subgroup-enforcing `decode_g1` /
//!     `decode_g2` (`DecodePointParams { format, identity_policy }`, `EncodedPointPayload<'_> { bytes }` ->
//!     `GroupValueReturn<G>`), and deterministic `encode_g1` / `encode_g2` (`EncodePointParams { format }`,
//!     `GroupInspectPayload<'_, G>` -> `EncodedPoint { bytes: Vec<u8> }`).
//!   - Canonical source-group wire layouts deterministic across `arkworks` and `halo2curves`:
//!     - `BN254` `EvmPrecompile` (`EIP-196`/`EIP-197`): `G1` = `64` bytes (`[0_u8; 64]` for `O`, else `x_be_32 || y_be_32`
//!       with `x, y < p` on `y^2 = x^3 + 3`); `G2` = `128` bytes (`[0_u8; 128]` for `O`, else
//!       `x_c1_be_32 || x_c0_be_32 || y_c1_be_32 || y_c0_be_32` imaginary-first per `EIP-197` on twist
//!       `y^2 = x^3 + 3/(u + 9)` in the `r`-torsion subgroup).
//!     - `BN254` `Compressed`: `G1` = `32` bytes (`x_be_32` with `byte[0]` bit `7` `0x80` infinity requiring `[0x80, 0, ..]`
//!       and bit `6` `0x40` lexicographic `y > (p - 1)/2` required `0` on infinity or `y == 0`); `G2` = `64` bytes
//!       (`x_c1_be_32 || x_c0_be_32` with `byte[0]` bit `7` `0x80` infinity requiring `[0x80, 0, ..]` across `64` bytes and
//!       bit `6` `0x40` lexicographic `Fp2` `y` sign `y_c1 > (p - 1)/2 || (y_c1 == 0 && y_c0 > (p - 1)/2)` required `0` on
//!       infinity or `y == 0`), yielding `128` bytes for a 3-element `(U, V, W)` Boneh-Boyen capsule.
//!     - `BLS12-381` `EvmPrecompile` (`EIP-2537`): `G1` = `128` bytes (`[0_u8; 128]` for `O`, else `x_pad_64 || y_pad_64`
//!       with `16` zero bytes + `48`-byte big-endian `< p` on `y^2 = x^3 + 4` in the `r`-torsion subgroup); `G2` = `256`
//!       bytes (`[0_u8; 256]` for `O`, else `x_c0_pad_64 || x_c1_pad_64 || y_c0_pad_64 || y_c1_pad_64` real-first per
//!       `EIP-2537` on twist `y^2 = x^3 + 4(u + 1)` in the `r`-torsion subgroup).
//!     - `BLS12-381` `Compressed` (CFRG / Zcash): `G1` = `48` bytes and `G2` = `96` bytes (`x_c1_be_48 || x_c0_be_48` with
//!       top 3 bits of `byte[48]` zero), requiring `byte[0]` bit `7` `0x80` compressed flag `1`, bit `6` `0x40` infinity
//!       (`[0xc0, 0, ..]`), and bit `5` `0x20` lexicographic `y` sign (required `0` on infinity or `y == 0`), yielding `192`
//!       bytes for a 3-element `(U, V, W)` Boneh-Boyen capsule.
//!   - Target-group `GT` pairing products (sole `GT` entrypoints): `pairing_product_is_one` (`PairingProductParams`,
//!     `PairingProductPayload<'_, Self::G1Element, Self::G2Element> { terms: &[PairingTerm<Self::G1Element, Self::G2Element>] }`
//!     over `1..=MAX_PAIRING_PRODUCT_PAIRS` -> `PairingProductCheckReturn`) and `encode_pairing_product`
//!     (`EncodePairingProductParams { form_descriptor }`,
//!     `PairingProductPayload<'_, Self::G1Element, Self::G2Element>` -> `SecretMaterialReturn` adapting any library
//!     reduced-pairing multiple to exact `(p^12 - 1) / r`, serializing the `12` unpadded big-endian `Fp` coefficients under
//!     `target_group_encoding`, wrapping into `SecretWrapper::try_new`, and zeroizing transient buffers).
//! - Behind `#[cfg(any(test, feature = "test-support"))]`: owned-object `Overrides` and `build_*` builders for every owned
//!   struct, `mock_admit_pairing_collaborator`, generic element builders `build_pairing_scalar`, `build_g1_element`, and
//!   `build_g2_element` over any `P: IPairingCapability` (implementing `Default` manually on generic overrides structs
//!   without `Default` bounds on `P`'s associated types), `PairingKnownAnswerVector<'_>`, `PairingConformanceFixtures<'_>`,
//!   reusable single-backend conformance runner `run_pairing_capability_conformance`, and cross-library byte-parity runner
//!   `run_cross_library_pairing_parity`.
//!
//! Branches (`PairingIdentifierDomain::name` and `PairingIdentifierDomain::tag`):
//! - `BRANCH-IDENTIFIER-DOMAIN-SPELLING-AND-TAG`: Condition: `self` is any closed `PairingIdentifierDomain` variant
//!   (`Curve`, `VerifierForm`, `TargetGroupEncoding`, `SourceGroupEncodingFormat`, `Group`, `ScalarZeroPolicy`, or
//!   `IdentityPointPolicy`).
//!   Decision: exhaustive `match` maps each variant to its distinct canonical snake-case `&'static str` spelling and distinct
//!   nonzero `u8` tag in `1_u8..=7_u8`.
//!   Dependency: none.
//!   Outcome: `name` returns the canonical `&'static str` spelling and `tag` returns the variant's distinct nonzero `u8` tag.
//!
//! Branches (`PairingCurveIdentifier` methods):
//! - `BRANCH-CURVE-SPELLING-AND-TAG`: Condition: `self` is `PairingCurveIdentifier::Bn254` or
//!   `PairingCurveIdentifier::Bls12_381`.
//!   Decision: exhaustive `match` maps `Bn254` to `"bn254"` (`1_u8`) and `Bls12_381` to `"bls12_381"` (`2_u8`).
//!   Dependency: none.
//!   Outcome: `name` returns `"bn254"` or `"bls12_381"` and `tag` returns `1_u8` or `2_u8`.
//! - `BRANCH-CURVE-FROM-NAME-ADMITTED`: Condition: `name` equals `"bn254"` or `"bls12_381"`.
//!   Decision: compares `name` against the closed canonical spellings of `PairingCurveIdentifier`.
//!   Dependency: none.
//!   Outcome: returns `Ok(PairingCurveIdentifier::Bn254)` or `Ok(PairingCurveIdentifier::Bls12_381)`.
//! - `BRANCH-CURVE-FROM-NAME-REFUSED`: Condition: `name` matches neither `"bn254"` nor `"bls12_381"`.
//!   Decision: refuses unrecognized boundary text without retaining untrusted text.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::UnrecognizedIdentifier { domain: PairingIdentifierDomain::Curve })`.
//! - `BRANCH-CURVE-GEOMETRY-AND-SECRET-DESCRIPTORS`: Condition: caller queries `scalar_modulus_be`, `verifier_form`,
//!   `canonical_target_group_encoding`, `g1_encoded_byte_length(format)`, `g2_encoded_byte_length(format)`,
//!   `target_group_byte_length`, `ephemeral_scalar_secret_form`, or `ephemeral_target_group_secret_form` on `self`.
//!   Decision: exhaustive `match` resolves `Bn254` to `(BN254_SCALAR_MODULUS_BE, G1ArithmeticOnly,
//!   Bn254Eip197, 64/32, 128/64, 384)` and `Bls12_381` to `(BLS12_381_SCALAR_MODULUS_BE,
//!   BothSourceGroupsMsm, Bls12_381Cfrg, 128/48, 256/96, 576)` (with `EvmPrecompile` byte lengths
//!   exact multiples of `EVM_ABI_WORD_BYTES`), and builds `SecretFormDescriptor::EphemeralPairingSecret` for
//!   `SCALAR_CANONICAL_BYTES` (`32`) or `self.target_group_byte_length()`.
//!   Dependency: `EVM_ABI_WORD_BYTES` from [`canonical_codec::evm_abi`] and `SecretFormDescriptor` from
//!   [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns the deterministic modulus, paired identifier, exact byte length, or closed `SecretFormDescriptor`.
//!
//! Branches (`PairingVerifierFormIdentifier` methods):
//! - `BRANCH-VERIFIER-FORM-SPELLING-TAG-AND-G2-SUPPORT`: Condition: `self` is `G1ArithmeticOnly` or
//!   `BothSourceGroupsMsm`.
//!   Decision: exhaustive `match` maps `G1ArithmeticOnly` to `("g1_arithmetic_and_pairing_product", 1_u8, false)`
//!   and `BothSourceGroupsMsm` to `("g1_and_g2_msm_with_pairing_product", 2_u8, true)`.
//!   Dependency: none.
//!   Outcome: returns the canonical `&'static str` spelling, nonzero `u8` tag, or `bool` second-group verifier capability.
//! - `BRANCH-VERIFIER-FORM-FROM-NAME-ADMITTED`: Condition: `name` equals `"g1_arithmetic_and_pairing_product"` or
//!   `"g1_and_g2_msm_with_pairing_product"`.
//!   Decision: admits boundary text matching a declared `PairingVerifierFormIdentifier` spelling.
//!   Dependency: none.
//!   Outcome: returns `Ok(PairingVerifierFormIdentifier)` for the matched variant.
//! - `BRANCH-VERIFIER-FORM-FROM-NAME-REFUSED`: Condition: `name` matches no `PairingVerifierFormIdentifier` spelling.
//!   Decision: refuses unknown verifier-form spelling.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::UnrecognizedIdentifier { domain: PairingIdentifierDomain::VerifierForm })`.
//!
//! Branches (`TargetGroupEncodingIdentifier` methods):
//! - `BRANCH-TARGET-ENCODING-SPELLING-TAG-CURVE-AND-WIDTH`: Condition: `self` is `Bn254Eip197` or
//!   `Bls12_381Cfrg`.
//!   Decision: exhaustive `match` maps `Bn254Eip197` to `("bn254_eip197_optimal_ate_exact", 1_u8,
//!   PairingCurveIdentifier::Bn254, 384)` and `Bls12_381Cfrg` to `("bls12_381_cfrg_optimal_ate_exact", 2_u8,
//!   PairingCurveIdentifier::Bls12_381, 576)`.
//!   Dependency: none.
//!   Outcome: returns the canonical `&'static str` spelling, nonzero `u8` tag, owning `PairingCurveIdentifier`, or unpadded
//!   `12`-coefficient byte length.
//! - `BRANCH-TARGET-ENCODING-FROM-NAME-ADMITTED`: Condition: `name` equals `"bn254_eip197_optimal_ate_exact"` or
//!   `"bls12_381_cfrg_optimal_ate_exact"`.
//!   Decision: admits boundary text matching a declared `TargetGroupEncodingIdentifier` spelling.
//!   Dependency: none.
//!   Outcome: returns `Ok(TargetGroupEncodingIdentifier)` for the matched variant.
//! - `BRANCH-TARGET-ENCODING-FROM-NAME-REFUSED`: Condition: `name` matches no `TargetGroupEncodingIdentifier` spelling.
//!   Decision: refuses unknown target-group encoding spelling.
//!   Dependency: none.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::UnrecognizedIdentifier { domain: PairingIdentifierDomain::TargetGroupEncoding })`.
//!
//! Branches (`SourceGroupEncodingFormat`, `PairingGroupIdentifier`, `ScalarZeroPolicy`, and `IdentityPointPolicy` methods):
//! - `BRANCH-POLICY-AND-FORMAT-SPELLING-AND-TAG`: Condition: `self` is any closed variant of `SourceGroupEncodingFormat`,
//!   `PairingGroupIdentifier`, `ScalarZeroPolicy`, or `IdentityPointPolicy`.
//!   Decision: exhaustive `match` maps each two-variant closed enum to its distinct canonical snake-case `&'static str`
//!   spelling and distinct nonzero `u8` tag (`1_u8` or `2_u8`).
//!   Dependency: none.
//!   Outcome: `name` returns the canonical `&'static str` spelling and `tag` returns `1_u8` or `2_u8`.
//! - `BRANCH-POLICY-AND-FORMAT-FROM-NAME-ADMITTED`: Condition: `name` equals one of the target enum's canonical spellings.
//!   Decision: admits boundary text into the matching closed enum variant.
//!   Dependency: none.
//!   Outcome: returns `Ok(variant)` for the matched enum member.
//! - `BRANCH-POLICY-AND-FORMAT-FROM-NAME-REFUSED`: Condition: `name` matches neither canonical spelling of the target enum.
//!   Decision: refuses unknown boundary text tagged with the corresponding `PairingIdentifierDomain`.
//!   Dependency: none.
//!   Outcome: returns `Err(PairingCapabilityError::UnrecognizedIdentifier { domain })` for `SourceGroupEncodingFormat`,
//!   `Group`, `ScalarZeroPolicy`, or `IdentityPointPolicy`.
//!
//! Branches (`PairingCapabilityError::fmt` for `std::fmt::Display` and `PairingCapabilityError::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `PairingCapabilityError` variant formatted through
//!   `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`name()`), non-secret byte-length or arity bounds,
//!   or secret-free `SecretWrapperError` text without reading or emitting any scalar or target-group secret byte.
//!   Dependency: identifier `name` methods, `SecretWrapperError::fmt`, and `std::fmt::Formatter::write_fmt`.
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-CUSTODY-DELEGATION`: Condition: `std::error::Error::source` called on
//!   `PairingCapabilityError::SecretWrapper { source }`.
//!   Decision: exposes the inner `SecretWrapperError` by shared reference for typed error-chain inspection.
//!   Dependency: none.
//!   Outcome: returns `Some(source)` as `&dyn std::error::Error`.
//! - `BRANCH-ERROR-SOURCE-LEAF`: Condition: `std::error::Error::source` called on any `PairingCapabilityError` variant other
//!   than `SecretWrapper`.
//!   Decision: classifies the error as a leaf algebraic or admission refusal originating in `pairing-capability`.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`PairingCapabilityDeclaration::try_new` and `PairingCapabilityDeclaration` accessors):
//! - `BRANCH-DECLARATION-VERIFIER-FORM-INCOMPATIBLE`: Condition: `params.verifier_form != params.curve.verifier_form()`.
//!   Decision: refuses declaration pairing a curve with an unsupported verifier-form capability.
//!   Dependency: `PairingCurveIdentifier::verifier_form`.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::VerifierFormIncompatibleWithCurve { curve: params.curve, verifier_form: params.verifier_form })`.
//! - `BRANCH-DECLARATION-TARGET-ENCODING-INCOMPATIBLE`: Condition: `params.verifier_form == params.curve.verifier_form()` and
//!   `params.target_group_encoding.curve() != params.curve`.
//!   Decision: refuses declaration pairing a curve with another curve's target-group encoding identifier.
//!   Dependency: `PairingCurveIdentifier::verifier_form` and `TargetGroupEncodingIdentifier::curve`.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::TargetEncodingIncompatibleWithCurve { curve: params.curve, target_group_encoding: params.target_group_encoding })`.
//! - `BRANCH-DECLARATION-SCALAR-MODULUS-INCOMPATIBLE`: Condition: `params.verifier_form == params.curve.verifier_form()`,
//!   `params.target_group_encoding.curve() == params.curve`, and `params.scalar_modulus_be != params.curve.scalar_modulus_be()`.
//!   Decision: refuses declaration carrying a `32`-byte scalar modulus disagreeing with the curve's prime subgroup order `r`.
//!   Dependency: `PairingCurveIdentifier::scalar_modulus_be`.
//!   Outcome: returns `Err(PairingCapabilityError::ScalarModulusIncompatibleWithCurve { curve: params.curve })`.
//! - `BRANCH-DECLARATION-VALID`: Condition: `params.verifier_form == params.curve.verifier_form()`,
//!   `params.target_group_encoding.curve() == params.curve`, and `params.scalar_modulus_be == params.curve.scalar_modulus_be()`.
//!   Decision: constructs validated `PairingCapabilityDeclaration` holding private curve-consistent identifiers and modulus.
//!   Dependency: `PairingCurveIdentifier::verifier_form`, `TargetGroupEncodingIdentifier::curve`, and
//!   `PairingCurveIdentifier::scalar_modulus_be`.
//!   Outcome: returns `Ok(PairingCapabilityDeclaration)`.
//! - `BRANCH-DECLARATION-INSPECT-PROPERTIES`: Condition: caller inspects `curve`, `verifier_form`, `target_group_encoding`, or
//!   `scalar_modulus_be` on a validated `PairingCapabilityDeclaration`.
//!   Decision: returns the validated field by value.
//!   Dependency: none.
//!   Outcome: returns `PairingCurveIdentifier`, `PairingVerifierFormIdentifier`, `TargetGroupEncodingIdentifier`, or
//!   `[u8; SCALAR_CANONICAL_BYTES]`.
//!
//! Branches (`admit_pairing_collaborator`):
//! - `BRANCH-ADMIT-COLLABORATOR-CURVE-MISMATCH`: Condition: `payload.declaration.curve() != params.expected_curve`.
//!   Decision: collaborator-admission guard refuses curve mismatch before any group, scalar, or pairing operation executes.
//!   Dependency: `PairingCapabilityDeclaration::curve`.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::CollaboratorCurveMismatch { expected: params.expected_curve, actual: payload.declaration.curve() })`.
//! - `BRANCH-ADMIT-COLLABORATOR-VERIFIER-FORM-MISMATCH`: Condition: `payload.declaration.curve() == params.expected_curve` and
//!   `payload.declaration.verifier_form() != params.expected_verifier_form`.
//!   Decision: collaborator-admission guard refuses verifier-form mismatch.
//!   Dependency: `PairingCapabilityDeclaration::verifier_form`.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::CollaboratorVerifierFormMismatch { expected: params.expected_verifier_form, actual: payload.declaration.verifier_form() })`.
//! - `BRANCH-ADMIT-COLLABORATOR-TARGET-ENCODING-MISMATCH`: Condition: `curve` and `verifier_form` match `params`, and
//!   `payload.declaration.target_group_encoding() != params.expected_target_group_encoding`.
//!   Decision: collaborator-admission guard refuses target-group encoding mismatch so incompatible `GT` byte encodings are
//!   never mixed inside a suite.
//!   Dependency: `PairingCapabilityDeclaration::target_group_encoding`.
//!   Outcome: returns
//!   `Err(PairingCapabilityError::CollaboratorTargetEncodingMismatch { expected: params.expected_target_group_encoding, actual: payload.declaration.target_group_encoding() })`.
//! - `BRANCH-ADMIT-COLLABORATOR-SCALAR-MODULUS-MISMATCH`: Condition: `curve`, `verifier_form`, and `target_group_encoding`
//!   match `params`, and `payload.declaration.scalar_modulus_be() != params.expected_scalar_modulus_be`.
//!   Decision: collaborator-admission guard refuses scalar-field modulus mismatch against the concrete's declared `hash-to-scalar`
//!   modulus parameter.
//!   Dependency: `PairingCapabilityDeclaration::scalar_modulus_be`.
//!   Outcome: returns `Err(PairingCapabilityError::CollaboratorScalarModulusMismatch { curve: payload.declaration.curve() })`.
//! - `BRANCH-ADMIT-COLLABORATOR-ACCEPTED`: Condition: `payload.declaration` matches `params.expected_curve`,
//!   `params.expected_verifier_form`, `params.expected_target_group_encoding`, and `params.expected_scalar_modulus_be`.
//!   Decision: admits the pairing capability collaborator for the concrete's declared suite parameters.
//!   Dependency: `PairingCapabilityDeclaration` accessors.
//!   Outcome: returns `Ok(AdmitPairingCollaboratorSuccessReturn { declaration: payload.declaration })`.
//!
//! Branches (`build_pairing_scalar`, `build_g1_element`, and `build_g2_element`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-BUILD-GENERIC-ELEMENTS`: Condition: caller supplies handed `capability: &P` (`P: IPairingCapability`) and
//!   `PairingScalarBuilderOverrides` or `GroupElementBuilderOverrides`.
//!   Decision: encodes the overridable nonzero `u64` seed index into a `32`-byte big-endian buffer, decodes a canonical
//!   `P::Scalar` via `IPairingCapability::decode_scalar`, and for `G1` or `G2` multiplies `g1_generator` or `g2_generator` by
//!   that scalar via `g1_mul` or `g2_mul` without requiring `Default` on `P`'s associated types.
//!   Dependency: `IPairingCapability::decode_scalar`, `g1_generator`, `g1_mul`, `g2_generator`, and `g2_mul`.
//!   Outcome: returns a deterministic prime-subgroup `P::Scalar`, `P::G1Element`, or `P::G2Element`.
//!
//! Branches (`run_pairing_capability_conformance`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CONFORMANCE-RUNNER-VIOLATION`: Condition: `capability: &P` (`P: IPairingCapability`) disagrees with
//!   `params.expected_declaration`, accepts a mismatched collaborator admission, violates `Fr` field identities/inversion,
//!   accepts a non-canonical (`>= r`), wrong-length, or disallowed-zero scalar, disagrees between public and `SecretWrapper`
//!   scalar codecs or `64`-byte wide reductions, violates `G1`/`G2` group laws, MSM equivalence, or `1..=MAX_MSM_TERMS`
//!   bounds, emits non-word-aligned `EvmPrecompile` encodings, fails `EvmPrecompile` or `Compressed` round trips, accepts
//!   malformed flags/padding, off-curve/off-twist coordinates, disallowed identity points, or cofactor-coset fixtures outside
//!   the `r`-torsion prime subgroup in `check_g1_subgroup`/`check_g2_subgroup`/`decode_g1`/`decode_g2`, violates
//!   `1..=MAX_PAIRING_PRODUCT_PAIRS` bounds or bilinearity in `pairing_product_is_one`/`encode_pairing_product`, or produces
//!   `SecretWrapper` target-group bytes disagreeing with `payload.expected_generator_pairing_gt_bytes` or any entry in
//!   `payload.known_answer_vectors` (exact `(p^12 - 1) / r` Miller-loop and `EIP-197` / `EIP-2537` / CFRG vectors).
//!   Decision: halts at the offending obligation and classifies the contract violation without panicking or leaking secret
//!   bytes.
//!   Dependency: `admit_pairing_collaborator`, `IPairingCapability` methods, `EVM_ABI_WORD_BYTES` from
//!   [`canonical_codec::evm_abi`], and `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(PairingConformanceError)` identifying the failed conformance obligation.
//! - `BRANCH-CONFORMANCE-RUNNER-PASS`: Condition: `capability: &P` satisfies declaration and collaborator-admission checks,
//!   `Fr` field laws, canonical/wide/`SecretWrapper` scalar codecs, `G1`/`G2` group and MSM laws, `EvmPrecompile` and
//!   `Compressed` round trips, malformed/off-curve/cofactor-coset subgroup rejections, `1..=MAX_PAIRING_PRODUCT_PAIRS`
//!   bounds, pairing bilinearity, and exact byte equality on generator and standards/CFRG `(p^12 - 1) / r` `GT` vectors.
//!   Decision: completes the single-backend `CR-10` conformance suite cleanly.
//!   Dependency: `admit_pairing_collaborator`, `IPairingCapability` methods, `EVM_ABI_WORD_BYTES` from
//!   [`canonical_codec::evm_abi`], and `SecretWrapper::expose_secret_bytes` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(PairingConformanceSuccessReturn)`.
//!
//! Branches (`run_cross_library_pairing_parity`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-CROSS-LIBRARY-PARITY-MISMATCH`: Condition: `left: &L` and `right: &R` (`L, R: IPairingCapability`) differ in
//!   `PairingCapabilityDeclaration`, or across `payload.scalar_seeds` and multi-pair combinations produce differing canonical
//!   `32`-byte `Scalar` encodings, differing `EvmPrecompile` or `Compressed` `G1` or `G2` encodings (including MSM outputs),
//!   differing `pairing_product_is_one` boolean verdicts, or differing `SecretWrapper` `encode_pairing_product` target-group
//!   bytes.
//!   Decision: detects cross-library representation or `(p^12 - 1) / r` target-group divergence between the two curve
//!   backends.
//!   Dependency: `IPairingCapability` methods and `SecretWrapper::expose_secret_bytes` from
//!   [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Err(PairingConformanceError)` identifying the diverging cross-library check.
//! - `BRANCH-CROSS-LIBRARY-PARITY-PASS`: Condition: `left: &L` and `right: &R` report identical
//!   `PairingCapabilityDeclaration` values and produce byte-for-byte identical canonical `Scalar`, `G1` (`EvmPrecompile` and
//!   `Compressed`), `G2` (`EvmPrecompile` and `Compressed`), MSM, `pairing_product_is_one`, and `encode_pairing_product` `GT`
//!   outputs across all seeded samples and multi-pair products.
//!   Decision: confirms bit-for-bit cross-library algebraic and target-group encoding parity (`CR-10`).
//!   Dependency: `IPairingCapability` methods and `SecretWrapper::expose_secret_bytes` from
//!   [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(CrossLibraryPairingParitySuccessReturn)`.
//!
//! Branches (canonical closed-set ordering across all eight closed identifiers and `#[cfg(any(test, feature = "test-support"))]` `PairingConformanceCheck`):
//! - `BRANCH-CLOSED-SET-ORDER`: Condition: closed-set members of `PairingIdentifierDomain`, `PairingCurveIdentifier`, `PairingVerifierFormIdentifier`, `TargetGroupEncodingIdentifier`, `SourceGroupEncodingFormat`, `PairingGroupIdentifier`, `ScalarZeroPolicy`, `IdentityPointPolicy`, or `PairingConformanceCheck` are compared via `PartialOrd`/`Ord` or collected into `BTreeSet`.
//!   Decision: derived `Ord` orders every closed set strictly in ascending declaration (and `tag` on all eight identifiers) order matching its `ALL` slice.
//!   Dependency: none.
//!   Outcome: `ALL` is strictly ascending under `Ord` and collecting reversed `ALL` into `BTreeSet` reproduces `ALL`.

mod declaration_and_admission;
mod identifiers_and_error;
mod interface;
mod interface_capability;
#[cfg(any(test, feature = "test-support"))]
mod mock;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_groups;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_pairing;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_runner;
#[cfg(any(test, feature = "test-support"))]
mod mock_conformance_scalars;
#[cfg(any(test, feature = "test-support"))]
mod mock_groups;
#[cfg(any(test, feature = "test-support"))]
mod mock_parity_runner;
#[cfg(test)]
mod test;
#[cfg(test)]
mod test_conformance_and_parity;
#[cfg(test)]
mod test_declaration_and_admission;
#[cfg(test)]
mod test_policy_identifiers;
#[cfg(test)]
mod test_synthetic_alt;
#[cfg(test)]
mod test_synthetic_codec;
#[cfg(test)]
mod test_synthetic_model;

pub use self::declaration_and_admission::admit_pairing_collaborator;
pub use self::interface::{
    AdmitPairingCollaboratorDeps, AdmitPairingCollaboratorFn, AdmitPairingCollaboratorParams,
    AdmitPairingCollaboratorPayload, AdmitPairingCollaboratorReturn,
    AdmitPairingCollaboratorSuccessReturn, BLS12_381_BASE_FIELD_BYTES,
    BLS12_381_EVM_PADDED_FIELD_BYTES, BLS12_381_G1_COMPRESSED_BYTES, BLS12_381_G1_EVM_BYTES,
    BLS12_381_G2_COMPRESSED_BYTES, BLS12_381_G2_EVM_BYTES, BLS12_381_SCALAR_MODULUS_BE,
    BLS12_381_TARGET_GROUP_BYTES, BN254_BASE_FIELD_BYTES, BN254_G1_COMPRESSED_BYTES,
    BN254_G1_EVM_BYTES, BN254_G2_COMPRESSED_BYTES, BN254_G2_EVM_BYTES, BN254_SCALAR_MODULUS_BE,
    BN254_TARGET_GROUP_BYTES, IdentityPointPolicy, IdentityPointPolicyFromNameReturn,
    MAX_MSM_TERMS, MAX_PAIRING_PRODUCT_PAIRS, PairingCapabilityDeclaration,
    PairingCapabilityDeclarationConstructorParams, PairingCapabilityDeclarationReturn,
    PairingCapabilityError, PairingCurveFromNameReturn, PairingCurveIdentifier,
    PairingGroupFromNameReturn, PairingGroupIdentifier, PairingIdentifierDomain,
    PairingVerifierFormFromNameReturn, PairingVerifierFormIdentifier, SCALAR_CANONICAL_BYTES,
    ScalarZeroPolicy, ScalarZeroPolicyFromNameReturn, SourceGroupEncodingFormat,
    SourceGroupEncodingFormatFromNameReturn, TargetGroupEncodingFromNameReturn,
    TargetGroupEncodingIdentifier, WIDE_SCALAR_REDUCTION_BYTES,
};
pub use self::interface_capability::{
    CheckSubgroupParams, CheckSubgroupReturn, CheckSubgroupSuccessReturn, DeclarationParams,
    DeclarationPayload, DecodePointParams, DecodeScalarParams, DecodeScalarPayload,
    DecodeSecretScalarPayload, EncodePairingProductParams, EncodePointParams, EncodeScalarParams,
    EncodeSecretScalarParams, EncodedPoint, EncodedPointPayload, EncodedScalar, GroupBinaryParams,
    GroupBinaryPayload, GroupConstantParams, GroupConstantPayload, GroupInspectParams,
    GroupInspectPayload, GroupMsmParams, GroupMsmPayload, GroupScalarMulParams,
    GroupScalarMulPayload, GroupUnaryParams, GroupUnaryPayload, GroupValueReturn,
    IPairingCapability, MsmTerm, PairingProductCheckReturn, PairingProductParams,
    PairingProductPayload, PairingTerm, ReduceSecretWideScalarPayload, ReduceWideScalarParams,
    ReduceWideScalarPayload, ScalarBinaryParams, ScalarBinaryPayload, ScalarConstantParams,
    ScalarConstantPayload, ScalarInspectParams, ScalarInspectPayload, ScalarInvertParams,
    ScalarUnaryParams, ScalarUnaryPayload, ScalarValueReturn, SecretMaterialReturn,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock::{
    AdmitPairingCollaboratorDepsOverrides, AdmitPairingCollaboratorParamsOverrides,
    AdmitPairingCollaboratorPayloadOverrides, AdmitPairingCollaboratorSuccessReturnOverrides,
    DeclarationParamsOverrides, DeclarationPayloadOverrides, DecodeScalarParamsOverrides,
    DecodeScalarPayloadOverrides, DecodeSecretScalarPayloadOverrides, EncodeScalarParamsOverrides,
    EncodeSecretScalarParamsOverrides, EncodedScalarOverrides,
    PairingCapabilityDeclarationConstructorParamsOverrides, ReduceSecretWideScalarPayloadOverrides,
    ReduceWideScalarParamsOverrides, ReduceWideScalarPayloadOverrides, ScalarBinaryParamsOverrides,
    ScalarBinaryPayloadOverrides, ScalarConstantParamsOverrides, ScalarConstantPayloadOverrides,
    ScalarInspectParamsOverrides, ScalarInspectPayloadOverrides, ScalarInvertParamsOverrides,
    ScalarUnaryParamsOverrides, ScalarUnaryPayloadOverrides, build_admit_pairing_collaborator_deps,
    build_admit_pairing_collaborator_params, build_admit_pairing_collaborator_payload,
    build_admit_pairing_collaborator_success_return, build_declaration_params,
    build_declaration_payload, build_decode_scalar_params, build_decode_scalar_payload,
    build_decode_secret_scalar_payload, build_encode_scalar_params,
    build_encode_secret_scalar_params, build_encoded_scalar, build_pairing_capability_declaration,
    build_pairing_capability_declaration_constructor_params,
    build_reduce_secret_wide_scalar_payload, build_reduce_wide_scalar_params,
    build_reduce_wide_scalar_payload, build_scalar_binary_params, build_scalar_binary_payload,
    build_scalar_constant_params, build_scalar_constant_payload, build_scalar_inspect_params,
    build_scalar_inspect_payload, build_scalar_invert_params, build_scalar_unary_params,
    build_scalar_unary_payload, mock_admit_pairing_collaborator,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance::{
    CrossLibraryPairingParityDeps, CrossLibraryPairingParityDepsOverrides,
    CrossLibraryPairingParityParams, CrossLibraryPairingParityParamsOverrides,
    CrossLibraryPairingParityPayload, CrossLibraryPairingParityPayloadOverrides,
    CrossLibraryPairingParityReturn, CrossLibraryPairingParitySuccessReturn,
    CrossLibraryPairingParitySuccessReturnOverrides, PairingConformanceCheck,
    PairingConformanceDeps, PairingConformanceDepsOverrides, PairingConformanceError,
    PairingConformanceFixtures, PairingConformanceFixturesOverrides, PairingConformanceParams,
    PairingConformanceParamsOverrides, PairingConformanceReturn, PairingConformanceSuccessReturn,
    PairingConformanceSuccessReturnOverrides, PairingKnownAnswerPair,
    PairingKnownAnswerPairOverrides, PairingKnownAnswerVector, PairingKnownAnswerVectorOverrides,
    PairingPointFixture, PairingPointFixtureOverrides, build_cross_library_pairing_parity_deps,
    build_cross_library_pairing_parity_params, build_cross_library_pairing_parity_payload,
    build_cross_library_pairing_parity_success_return, build_pairing_conformance_deps,
    build_pairing_conformance_fixtures, build_pairing_conformance_params,
    build_pairing_conformance_success_return, build_pairing_known_answer_pair,
    build_pairing_known_answer_vector, build_pairing_point_fixture,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_conformance_runner::run_pairing_capability_conformance;
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_groups::{
    CheckSubgroupParamsOverrides, CheckSubgroupSuccessReturnOverrides, DecodePointParamsOverrides,
    EncodePairingProductParamsOverrides, EncodePointParamsOverrides, EncodedPointOverrides,
    EncodedPointPayloadOverrides, GroupBinaryParamsOverrides, GroupBinaryPayloadOverrides,
    GroupConstantParamsOverrides, GroupConstantPayloadOverrides, GroupElementBuilderOverrides,
    GroupInspectParamsOverrides, GroupInspectPayloadOverrides, GroupMsmParamsOverrides,
    GroupMsmPayloadOverrides, GroupScalarMulParamsOverrides, GroupScalarMulPayloadOverrides,
    GroupUnaryParamsOverrides, GroupUnaryPayloadOverrides, MsmTermOverrides,
    PairingProductParamsOverrides, PairingProductPayloadOverrides, PairingScalarBuilderOverrides,
    PairingTermOverrides, build_check_subgroup_params, build_check_subgroup_success_return,
    build_decode_point_params, build_encode_pairing_product_params, build_encode_point_params,
    build_encoded_point, build_encoded_point_payload, build_g1_element, build_g1_msm_term,
    build_g2_element, build_g2_msm_term, build_group_binary_params, build_group_binary_payload,
    build_group_constant_params, build_group_constant_payload, build_group_inspect_params,
    build_group_inspect_payload, build_group_msm_params, build_group_msm_payload,
    build_group_scalar_mul_params, build_group_scalar_mul_payload, build_group_unary_params,
    build_group_unary_payload, build_pairing_product_params, build_pairing_product_payload,
    build_pairing_scalar, build_pairing_term,
};
#[cfg(any(test, feature = "test-support"))]
pub use self::mock_parity_runner::run_cross_library_pairing_parity;
