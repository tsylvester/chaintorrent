//! Generic dual-secret pairing ElGamal recipient envelope and Schnorr proof-of-possession algebraic capability over [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`], [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`], [`pairing_capability::pairing_trait`], and [`hash_to_scalar_capability::scalar_hash_trait`].
//!
//! This folder sits in the upstream pure-Rust algebraic-capability package `pairing-protocol-capability` strictly below
//! classical pairing concretes, the `Alternative D` dual-combiner envelope concrete, and sibling Schnorr delivery-proof
//! proving. It operates exclusively over owned algebraic and boundary-product value types generic over `IPairingCapability`
//! from [`pairing_capability::pairing_trait`] and `IHashToScalarCapability` from
//! [`hash_to_scalar_capability::scalar_hash_trait`] with zero process-boundary dependencies, zero OS entropy or hashing
//! port calls, and zero leaked curve-backend vendor types across family boundaries. Secret scalars, transient nonces, wrap
//! coins, and recovered credential group-element encodings stay inside zeroize-on-drop `SecretWrapper` custody from
//! [`boundary_wrappers::secret_wrapper`] and move-only `SingleUseWrapper` custody from
//! [`boundary_wrappers::single_use_wrapper`], and boundary products from [`protocol_products::credential_forms`] and
//! [`protocol_products::envelope_and_pop_forms`] are produced exclusively through their owning `try_new` form encoders and
//! inspected exclusively through their borrow-decoding `decode_receipt` conformance checks without premature single-use
//! consumption.
//!
//! Requirements:
//! - `CR-04`
//! - `LC-08`
//!
//! Architectural surface — constants, closed identifiers, registration context, and seed intake:
//! - Domain-separation and width constants (reusing `SCALAR_CANONICAL_BYTES` and `WIDE_SCALAR_REDUCTION_BYTES` from
//!   [`pairing_capability::pairing_trait`] alongside `PAIRING_SCALAR_BYTES`, `BLS12_381_EIP2537_G1_BYTES`,
//!   `BLS12_381_EIP2537_G2_BYTES`, `BN254_EIP196_G1_BYTES`, and `BN254_EIP197_G2_BYTES` from
//!   [`protocol_products::credential_forms`]):
//!   - `ELGAMAL_SCHNORR_POP_CHALLENGE_DOMAIN_TAG` (`"chaintorrent.elgamal-envelope.schnorr-pop.v1"`),
//!     `BYTES64_DIGEST_LENGTH` (`64`), `EVM_PRINCIPAL_BYTE_LENGTH` (`20`), `PROTOCOL_PRINCIPAL_BYTE_LENGTH` (`64`),
//!     `EVM_PRINCIPAL_FRAME_TAG` (`1_u8`), and `PROTOCOL_PRINCIPAL_FRAME_TAG` (`2_u8`).
//! - Closed typed identifier enums (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`), never carried or compared as text
//!   between boundaries, each exposing `ALL`, total lowercase snake-case `const fn name(self) -> &'static str`, and boundary
//!   text admission `try_from_name(name: &str)` (delegated by `TryFrom<&str>`) returning its named two-arm
//!   `*AdmissionReturn` (`Result<Self, ElGamalEnvelopeError>`):
//!   - `ElGamalEnvelopeIdentifierDomain` (`Domain`, `SecretSlot`, `PopContextField`, `ConformanceCheck`; admission return
//!     `ElGamalEnvelopeIdentifierDomainAdmissionReturn`) typing unknown-spelling refusals without holding closed-set domain
//!     names as text.
//!   - `ElGamalSecretSlot` (`RecipientScalarX`, `RecipientScalarY`, `PopNonceK1`, `PopNonceK2`, `WrapCoinRho`,
//!     `WrapCoinSigma`; admission return `ElGamalSecretSlotAdmissionReturn`) with
//!     `const fn canonical_material_kind(self) -> SecretMaterialKind` mapping recipient key slots to
//!     `SecretMaterialKind::RecipientEnvelopeSecret`, Schnorr PoP nonce slots to
//!     `SecretMaterialKind::EphemeralPairingSecret`, and wrap-coin slots to `SecretMaterialKind::ProtocolWitness`, plus
//!     `const fn admits_seed_material_kind(self, is_wide: bool, actual_kind: SecretMaterialKind) -> bool` admitting
//!     `self.canonical_material_kind()` or `SecretMaterialKind::EntropyDraw` and reporting `SecretMaterialKind::EntropyDraw`
//!     as expected for `64`-byte wide draws and `self.canonical_material_kind()` as expected for `32`-byte canonical seeds.
//!   - `ElGamalPopContextField` (`SuiteId`, `RecipientPrincipal`, `SignerKeyCommitment`, `PublicKeyDigest`; admission return
//!     `ElGamalPopContextFieldAdmissionReturn`) typing zero-digest and zero-principal PoP context refusals.
//! - Closed principal-width value enum `ElGamalPopPrincipalBytes` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`)
//!   enumerating `Evm20([u8; EVM_PRINCIPAL_BYTE_LENGTH])` and `Protocol64([u8; PROTOCOL_PRINCIPAL_BYTE_LENGTH])` with
//!   `const fn frame_tag(self) -> u8` (`EVM_PRINCIPAL_FRAME_TAG` `1_u8`, `PROTOCOL_PRINCIPAL_FRAME_TAG` `2_u8`),
//!   `const fn as_bytes(&self) -> &[u8]`, and `fn is_all_zero(&self) -> bool`.
//! - Validated Schnorr PoP registration context `ElGamalPopContext` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`,
//!   holding private `envelope_algebra: EnvelopeAlgebraIdentifier`, `suite_id_bytes: [u8; BYTES64_DIGEST_LENGTH]`,
//!   `recipient_principal: ElGamalPopPrincipalBytes`, `signer_scheme_id: u16`,
//!   `signer_key_commitment_bytes: [u8; BYTES64_DIGEST_LENGTH]`, and `public_key_digest: [u8; BYTES64_DIGEST_LENGTH]`),
//!   constructed exclusively via
//!   `ElGamalPopContext::try_new(params: ElGamalPopContextConstructorParams) -> ElGamalPopContextTryNewReturn`
//!   (`Result<ElGamalPopContext, ElGamalEnvelopeError>`) enforcing pairing recipient algebra membership, non-zero
//!   `signer_scheme_id`, and non-zero `suite_id_bytes`, `recipient_principal`, `signer_key_commitment_bytes`, and
//!   `public_key_digest` (binding the combined `Module-LWE` + `BLS12-381` public-key digest under `Alternative D`
//!   `DualModuleLweBls12_381`), with value accessors `envelope_algebra`, `suite_id_bytes`, `recipient_principal`,
//!   `signer_scheme_id`, `signer_key_commitment_bytes`, and `public_key_digest`.
//! - Parameter-free validated capability descriptor `ElGamalEnvelopeSuiteDeclaration` (`Clone`, `Copy`, `Debug`,
//!   `PartialEq`, `Eq`, `Hash`) exposing `curve(&self) -> PairingCurveIdentifier`,
//!   `verifier_form(&self) -> PairingVerifierFormIdentifier`,
//!   `target_group_encoding(&self) -> TargetGroupEncodingIdentifier`,
//!   `scalar_modulus_id(&self) -> ScalarFieldModulusId`, and
//!   `scalar_hash_algorithm(&self) -> HashToScalarAlgorithmId`, plus deterministic curve/algebra/credential-form predicates
//!   `admits_envelope_algebra(&self, envelope_algebra: EnvelopeAlgebraIdentifier) -> bool` (`ElGamalBls12_381` and
//!   `DualModuleLweBls12_381` on `Bls12_381`; `ElGamalBn254` on `Bn254`) and
//!   `admits_credential_form(&self, envelope_algebra: EnvelopeAlgebraIdentifier, credential_form: CredentialForm) -> bool`.
//! - Non-consuming secret-scalar seed and credential borrow inputs:
//!   - `SecretScalarMaterialInput<'a>` (`CanonicalSecret(&'a SecretWrapper)` of length `SCALAR_CANONICAL_BYTES` `32`,
//!     `WideSecret(&'a SecretWrapper)` of length `WIDE_SCALAR_REDUCTION_BYTES` `64`,
//!     `SingleUseCanonical { wrapper: &'a SingleUseWrapper, accepted_form: SingleUseFormDescriptor }` of length `32`, and
//!     `SingleUseWide { wrapper: &'a SingleUseWrapper, accepted_form: SingleUseFormDescriptor }` of length `64`), borrowing
//!     secret or move-only single-use entropy without consuming `SingleUseWrapper` on validation or refusal.
//!   - `ElGamalCredentialSource<'a>` (`Credential(&'a CredentialProduct)`,
//!     `SingleUseCredential(&'a SingleUseCredentialProduct)`), borrowing multi-use or single-use credentials via
//!     `decode_receipt` without consuming `SingleUseCredentialProduct` ahead of caller output emission.
//!
//! Architectural surface — algebraic material types, capability trait, error contract, and `test-support` runners:
//! - Owned algebraic material and output structs (each carrying only the type parameters its fields depend on):
//!   - `ElGamalPublicKeyMaterial<G1, G2>` (`Clone`, `Debug`, `PartialEq`, `Eq`): validated non-identity prime-subgroup
//!     `curve: PairingCurveIdentifier`, `envelope_algebra: EnvelopeAlgebraIdentifier`, `pk1_g1: G1`, `pk2_g2: G2`,
//!     `pk1_g1_evm_bytes: Vec<u8>`, and `pk2_g2_evm_bytes: Vec<u8>`.
//!   - `ElGamalSecretKeyMaterial<S: zeroize::Zeroize>` (`Clone`, secret-redacting `Debug`, `Drop` zeroizing `scalar_x` and
//!     `scalar_y`, test-only `subtle::ConstantTimeEq`, `PartialEq`, `Eq`): `curve: PairingCurveIdentifier`,
//!     `envelope_algebra: EnvelopeAlgebraIdentifier`, `scalar_x: S`, `scalar_y: S`, `scalar_x_secret: SecretWrapper`, and
//!     `scalar_y_secret: SecretWrapper` (`SecretMaterialKind::RecipientEnvelopeSecret`, constant-time `scalar_x != scalar_y`).
//!   - `ElGamalDerivedKeypair<S: zeroize::Zeroize, G1, G2>` (`Clone`, secret-redacting `Debug`, test-only `PartialEq`, `Eq`):
//!     `public_key: ElGamalPublicKeyMaterial<G1, G2>` and `secret_key: ElGamalSecretKeyMaterial<S>`.
//!   - `SchnorrPopProofMaterial<G1, G2, S>` (`Clone`, `Debug`, `PartialEq`, `Eq`): `curve: PairingCurveIdentifier`,
//!     `envelope_algebra: EnvelopeAlgebraIdentifier`, `public_key_digest: [u8; BYTES64_DIGEST_LENGTH]`,
//!     `commitment_r1_g1: G1`, `response_s1: S`, `commitment_r2_g2: G2` (`G2` first message on both `BLS12-381` and `BN254`),
//!     `response_s2: S`, `commitment_r1_g1_evm_bytes: Vec<u8>`, `response_s1_be_bytes: [u8; SCALAR_CANONICAL_BYTES]`,
//!     `commitment_r2_g2_evm_bytes: Vec<u8>`, and `response_s2_be_bytes: [u8; SCALAR_CANONICAL_BYTES]`.
//!   - `SchnorrPopVerifiedOutput` (`Clone`, `Copy`, `Debug`, `PartialEq`, `Eq`, `Hash`): `curve: PairingCurveIdentifier`,
//!     `envelope_algebra: EnvelopeAlgebraIdentifier`, `verifier_form: PairingVerifierFormIdentifier`, and
//!     `challenge_be_bytes: [u8; SCALAR_CANONICAL_BYTES]`.
//!   - `ElGamalCredentialMaterial<G1, G2>` (`Clone`, secret-redacting `Debug`, test-only `subtle::ConstantTimeEq`,
//!     `PartialEq`, `Eq`): `curve: PairingCurveIdentifier`, `credential_form: CredentialForm`, `point_a_g1: G1`,
//!     `point_b_g2: G2`, `point_a_g1_secret: SecretWrapper`, and `point_b_g2_secret: SecretWrapper`
//!     (`SecretMaterialKind::DecryptedCredential`, `SecretCustodyClass::MemoryOnly`).
//!   - Move-only `!Clone` `ElGamalWrapCoinsMaterial<S: zeroize::Zeroize>` (secret-redacting `Debug`, `Drop` zeroizing
//!     `coin_rho` and `coin_sigma`, test-only `subtle::ConstantTimeEq`, `PartialEq`, `Eq`):
//!     `curve: PairingCurveIdentifier`, `credential_form: CredentialForm`, `identity_scope: IdentityScope`, `coin_rho: S`,
//!     `coin_sigma: S`, `coin_rho_secret: SecretWrapper`, `coin_sigma_secret: SecretWrapper`
//!     (`SecretMaterialKind::ProtocolWitness`), `coin_rho_single_use: SingleUseWrapper`, and
//!     `coin_sigma_single_use: SingleUseWrapper` (scoped via `IdentityScope::to_single_use_scope`, constant-time
//!     `coin_rho != coin_sigma`).
//!   - `ElGamalCiphertextMaterial<G1, G2>` (`Clone`, `Debug`, `PartialEq`, `Eq`): `curve: PairingCurveIdentifier`,
//!     `envelope_algebra: EnvelopeAlgebraIdentifier`, `credential_form: CredentialForm`, `c1_g1: G1`, `c2_g1: G1`,
//!     `d1_g2: G2`, `d2_g2: G2`, `c1_g1_evm_bytes: Vec<u8>`, `c2_g1_evm_bytes: Vec<u8>`, `d1_g2_evm_bytes: Vec<u8>`, and
//!     `d2_g2_evm_bytes: Vec<u8>`.
//!   - Move-only `!Clone` `ElGamalWrappedMaterialOutput<S: zeroize::Zeroize, G1, G2>` (`ciphertext`, `wrap_coins`),
//!     move-only `!Clone` `ElGamalClassicalWrapOutput<S: zeroize::Zeroize, G1, G2>` (`envelope_product: EnvelopeProduct`,
//!     `wrap_coins_product: WrapCoinsProduct`, `ciphertext`, `wrap_coins`), and `ElGamalClassicalUnwrapOutput<G1, G2>`
//!     (`credential_product: CredentialProduct`, `credential: ElGamalCredentialMaterial<G1, G2>`).
//! - Generic algebraic-capability trait `IElGamalEnvelopeCapability: Send + Sync + 'static` with associated types
//!   `Scalar: Clone + Debug + PartialEq + Eq + subtle::ConstantTimeEq + zeroize::Zeroize + Send + Sync + 'static`,
//!   `G1Element: Clone + Debug + PartialEq + Eq + Send + Sync + 'static`, and
//!   `G2Element: Clone + Debug + PartialEq + Eq + Send + Sync + 'static`, implemented by
//!   `ElGamalEnvelopeCapability<P: IPairingCapability, H: IHashToScalarCapability>` (constructed exclusively via
//!   `ElGamalEnvelopeCapability::try_new(params: ElGamalEnvelopeCapabilityConstructorParams<P, H>) -> ElGamalEnvelopeCapabilityTryNewReturn<P, H>`
//!   with borrowed collaborator accessors `pairing(&self) -> &P` and `scalar_hash(&self) -> &H`, hosting zero standalone
//!   exported production functions), where every trait method takes fixed 3-arity `(&self, params, payload)` returning a
//!   named two-arm `Result` alias (or `ElGamalEnvelopeSuiteDeclaration` on infallible declaration inspection):
//!   - `suite_declaration` (`SuiteDeclarationParams`, `SuiteDeclarationPayload` -> `ElGamalEnvelopeSuiteDeclaration`);
//!   - `derive_recipient_keypair` (`DeriveRecipientKeypairParams`, `DeriveRecipientKeypairPayload<'_>` ->
//!     `DeriveRecipientKeypairReturn<Self::Scalar, Self::G1Element, Self::G2Element>`);
//!   - `decode_public_key_product` (`DecodePublicKeyProductParams`, `DecodePublicKeyProductPayload<'_>` ->
//!     `DecodePublicKeyProductReturn<Self::G1Element, Self::G2Element>`);
//!   - `decode_secret_key_product` (`DecodeSecretKeyProductParams`,
//!     `DecodeSecretKeyProductPayload<'_, Self::G1Element, Self::G2Element>` ->
//!     `DecodeSecretKeyProductReturn<Self::Scalar>`);
//!   - `decode_pop_proof_product` (`DecodePopProofProductParams`, `DecodePopProofProductPayload<'_>` ->
//!     `DecodePopProofProductReturn<Self::G1Element, Self::G2Element, Self::Scalar>`);
//!   - `prove_schnorr_pop` (`ProveSchnorrPopParams`,
//!     `ProveSchnorrPopPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>` ->
//!     `ProveSchnorrPopReturn<Self::G1Element, Self::G2Element, Self::Scalar>`);
//!   - `verify_schnorr_pop` (`VerifySchnorrPopParams`,
//!     `VerifySchnorrPopPayload<'_, Self::G1Element, Self::G2Element, Self::Scalar>` -> `VerifySchnorrPopReturn`);
//!   - `verify_pop_products` (`VerifyPopProductsParams`, `VerifyPopProductsPayload<'_>` -> `VerifyPopProductsReturn`);
//!   - `decode_credential_material` (`DecodeCredentialMaterialParams`, `DecodeCredentialMaterialPayload<'_>` ->
//!     `DecodeCredentialMaterialReturn<Self::G1Element, Self::G2Element>`);
//!   - `decode_wrap_coins_product` (`DecodeWrapCoinsProductParams`, `DecodeWrapCoinsProductPayload<'_>` ->
//!     `DecodeWrapCoinsProductReturn<Self::Scalar>`);
//!   - `decode_envelope_product` (`DecodeEnvelopeProductParams`, `DecodeEnvelopeProductPayload<'_>` ->
//!     `DecodeEnvelopeProductReturn<Self::G1Element, Self::G2Element>`);
//!   - `wrap_credential_material` (`WrapCredentialMaterialParams`,
//!     `WrapCredentialMaterialPayload<'_, Self::G1Element, Self::G2Element>` ->
//!     `WrapCredentialMaterialReturn<Self::Scalar, Self::G1Element, Self::G2Element>`);
//!   - `wrap_classical_credential` (`WrapClassicalCredentialParams`, `WrapClassicalCredentialPayload<'_>` ->
//!     `WrapClassicalCredentialReturn<Self::Scalar, Self::G1Element, Self::G2Element>`);
//!   - `unwrap_envelope_material` (`UnwrapEnvelopeMaterialParams`,
//!     `UnwrapEnvelopeMaterialPayload<'_, Self::Scalar, Self::G1Element, Self::G2Element>` ->
//!     `UnwrapEnvelopeMaterialReturn<Self::G1Element, Self::G2Element>`); and
//!   - `unwrap_classical_envelope` (`UnwrapClassicalEnvelopeParams`, `UnwrapClassicalEnvelopePayload<'_>` ->
//!     `UnwrapClassicalEnvelopeReturn<Self::G1Element, Self::G2Element>`).
//! - Uniquely owned secret-free thread-safe error `ElGamalEnvelopeError` (`Clone`, `Debug`, `PartialEq`, `Eq`, `Display`,
//!   `std::error::Error`, `Send + Sync + 'static`, holding zero `Arc`/`Rc` handles and zero raw secret bytes):
//!   - Callee-error variants: `SecretWrapper(SecretWrapperError)`, `SingleUseWrapper(SingleUseWrapperError)`,
//!     `CredentialForms(CredentialFormsError)`, `EnvelopeForms(EnvelopeFormsError)`,
//!     `PairingCapability(PairingCapabilityError)`, and `ScalarHash(ScalarHashError)`.
//!   - Collaborator, identifier, and algebra/form compatibility variants:
//!     `UnknownIdentifierName { domain: ElGamalEnvelopeIdentifierDomain, unrecognized_name: String }`,
//!     `ScalarHashAlgorithmMismatch { expected_algorithm: HashToScalarAlgorithmId, actual_algorithm: HashToScalarAlgorithmId }`,
//!     `ScalarModulusDisagreesWithCurve { curve: PairingCurveIdentifier, modulus_id: ScalarFieldModulusId }`,
//!     `NonPairingEnvelopeAlgebra { envelope_algebra: EnvelopeAlgebraIdentifier }`,
//!     `EnvelopeAlgebraIncompatibleWithCurve { curve: PairingCurveIdentifier, envelope_algebra: EnvelopeAlgebraIdentifier }`,
//!     `NonPairingCredentialForm { credential_form: CredentialForm }`,
//!     `CredentialFormIncompatibleWithAlgebra { envelope_algebra: EnvelopeAlgebraIdentifier, credential_form: CredentialForm }`,
//!     and `ClassicalProductOperationRejectsDualAlgebra { envelope_algebra: EnvelopeAlgebraIdentifier }`.
//!   - Secret-seed, PoP, and ElGamal algebraic refusal variants:
//!     `SecretSeedMaterialKindMismatch { slot: ElGamalSecretSlot, expected_kind: SecretMaterialKind, actual_kind: SecretMaterialKind }`,
//!     `DuplicateRecipientSecretScalars`, `DuplicatePopNonceScalars`, `DuplicateWrapCoinScalars`,
//!     `IdentityPublicKeyElement { group: PairingGroupIdentifier }`,
//!     `IdentityPopCommitmentElement { group: PairingGroupIdentifier }`,
//!     `ZeroPopContextComponent { field: ElGamalPopContextField }`, `ZeroPopSignerSchemeId`,
//!     `SecretKeyPublicKeyMismatch { group: PairingGroupIdentifier }`, `SuiteIdDisagreementBetweenPublicKeyAndPop`,
//!     `PublicKeyDigestDisagreementInPop`, `ZeroSchnorrPopResponse { group: PairingGroupIdentifier }`,
//!     `SchnorrPopVerificationFailed { group: PairingGroupIdentifier }`,
//!     `IdentityCredentialElement { group: PairingGroupIdentifier }`,
//!     `IdentityEnvelopeCiphertextElement { group: PairingGroupIdentifier }`, and
//!     `IdentityRecoveredCredentialElement { group: PairingGroupIdentifier }`.
//! - Behind `#[cfg(any(test, feature = "test-support"))]`:
//!   - Owned-object `Overrides` and `build_*` builders across all constructor-params, method `Params`/`Payload`, algebraic
//!     material/output, and conformance structs (handing borrows and generic capability instances as leading parameters ahead
//!     of `overrides`, implementing `Default` manually on generic `*Overrides` structs without `Default` bounds on generic
//!     parameters, and producing real `ElGamalEnvelopeCapability` and `ElGamalPopContext` instances via `try_new`).
//!   - Closed conformance-check identifier `ElGamalEnvelopeConformanceCheck` (`ALL`, `const fn name(self) -> &'static str`,
//!     `try_from_name`, `TryFrom<&str>`), persisted regression fixture `ElGamalEnvelopeRegressionCase`, and reusable
//!     four-slot capability conformance runner
//!     `run_elgamal_envelope_conformance<P: IPairingCapability, H: IHashToScalarCapability>(deps: &ElGamalEnvelopeConformanceDeps<P, H>, params: ElGamalEnvelopeConformanceParams, payload: ElGamalEnvelopeConformancePayload) -> ElGamalEnvelopeConformanceReturn`
//!     (`Result<ElGamalEnvelopeConformanceSuccessReturn, ElGamalEnvelopeConformanceError>`) plus cross-library deterministic
//!     byte-parity runner `run_cross_library_elgamal_envelope_parity`.
//!
//! Branches (`ElGamalEnvelopeIdentifierDomain`, `ElGamalSecretSlot`, and `ElGamalPopContextField` methods):
//! - `BRANCH-IDENTIFIER-SPELLING`: Condition: `self` is any closed variant of `ElGamalEnvelopeIdentifierDomain`,
//!   `ElGamalSecretSlot`, or `ElGamalPopContextField`.
//!   Decision: exhaustive `match` maps each closed variant to its distinct canonical lowercase snake-case `&'static str`
//!   spelling.
//!   Dependency: none.
//!   Outcome: returns the variant's distinct static `&'static str` identifier spelling.
//! - `BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME`: Condition: boundary `name` matches one canonical spelling in the target
//!   identifier's `ALL` slice.
//!   Decision: total spelling comparison locates the unique identifier variant owning `name`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns `Ok(variant)` for the matched enum member.
//! - `BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME`: Condition: boundary `name` matches no spelling in the target identifier's
//!   `ALL` slice.
//!   Decision: boundary admission fails closed on unrecognized text tagged with the target `ElGamalEnvelopeIdentifierDomain`.
//!   Dependency: `<Identifier>::name`.
//!   Outcome: returns
//!   `Err(ElGamalEnvelopeError::UnknownIdentifierName { domain, unrecognized_name: name.to_owned() })`.
//! - `BRANCH-SECRET-SLOT-MATERIAL-CLASSIFICATION`: Condition: caller queries `canonical_material_kind` or
//!   `admits_seed_material_kind(is_wide, actual_kind)` on `ElGamalSecretSlot`.
//!   Decision: maps `RecipientScalarX` and `RecipientScalarY` to `SecretMaterialKind::RecipientEnvelopeSecret`,
//!   `PopNonceK1` and `PopNonceK2` to `SecretMaterialKind::EphemeralPairingSecret`, and `WrapCoinRho` and `WrapCoinSigma` to
//!   `SecretMaterialKind::ProtocolWitness` from [`boundary_wrappers::secret_wrapper`], admitting
//!   `actual_kind == self.canonical_material_kind() || actual_kind == SecretMaterialKind::EntropyDraw` and rejecting all
//!   other `SecretMaterialKind` classifications.
//!   Dependency: `SecretMaterialKind` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns the slot's `SecretMaterialKind` or `bool` seed-material admission verdict.
//!
//! Branches (`ElGamalPopPrincipalBytes` methods and `ElGamalPopContext::try_new` / accessors):
//! - `BRANCH-POP-PRINCIPAL-PROJECTIONS`: Condition: `self` is `ElGamalPopPrincipalBytes::Evm20(bytes)` or
//!   `ElGamalPopPrincipalBytes::Protocol64(bytes)`.
//!   Decision: `frame_tag` maps `Evm20` to `EVM_PRINCIPAL_FRAME_TAG` (`1_u8`) and `Protocol64` to
//!   `PROTOCOL_PRINCIPAL_FRAME_TAG` (`2_u8`), `as_bytes` borrows the `20`-byte or `64`-byte slice, and `is_all_zero` scans
//!   for an all-zero principal identifier.
//!   Dependency: none.
//!   Outcome: returns the nonzero `u8` framing tag, `&[u8]` slice (`20` or `64` bytes), or `bool` all-zero verdict.
//! - `BRANCH-POP-CONTEXT-NON-PAIRING-ALGEBRA`: Condition: `!params.envelope_algebra.uses_pairing_algebra()` (so
//!   `params.envelope_algebra` is `ModuleLwe`, `MlKem1024Pairwise`, or `MlKem1024P384Pairwise`).
//!   Decision: refuses non-pairing envelope algebra ahead of Schnorr PoP context construction (`CR-04`, `LC-08`).
//!   Dependency: `EnvelopeAlgebraIdentifier::uses_pairing_algebra` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { envelope_algebra: params.envelope_algebra })`.
//! - `BRANCH-POP-CONTEXT-ZERO-SIGNER-SCHEME-ID`: Condition: `params.envelope_algebra.uses_pairing_algebra()` and
//!   `params.signer_scheme_id == 0`.
//!   Decision: refuses unpopulated zero `SignatureSchemeId` wire code in registration context (`LC-08`).
//!   Dependency: none.
//!   Outcome: returns `Err(ElGamalEnvelopeError::ZeroPopSignerSchemeId)`.
//! - `BRANCH-POP-CONTEXT-ZERO-COMPONENT`: Condition: `params.envelope_algebra.uses_pairing_algebra()`,
//!   `params.signer_scheme_id != 0`, and `params.suite_id_bytes`, `params.recipient_principal`,
//!   `params.signer_key_commitment_bytes`, or `params.public_key_digest` is all-zero.
//!   Decision: rejects degenerate all-zero suite, principal, signer key-commitment, or public-key commitment bytes in
//!   deterministic field order (`SuiteId`, `RecipientPrincipal`, `SignerKeyCommitment`, `PublicKeyDigest`).
//!   Dependency: `ElGamalPopPrincipalBytes::is_all_zero`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::ZeroPopContextComponent { field })` naming the offending
//!   `ElGamalPopContextField`.
//! - `BRANCH-POP-CONTEXT-VALID-AND-INSPECT`: Condition: `params.envelope_algebra.uses_pairing_algebra()`,
//!   `params.signer_scheme_id != 0`, and all four registration-commitment fields are non-zero.
//!   Decision: constructs validated `ElGamalPopContext` and exposes read-only value accessors `envelope_algebra`,
//!   `suite_id_bytes`, `recipient_principal`, `signer_scheme_id`, `signer_key_commitment_bytes`, and `public_key_digest`.
//!   Dependency: `EnvelopeAlgebraIdentifier::uses_pairing_algebra` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: `try_new` returns `Ok(ElGamalPopContext)` and accessors return the validated context fields by value.
//!
//! Branches (`ElGamalEnvelopeSuiteDeclaration` methods):
//! - `BRANCH-SUITE-DECLARATION-INSPECT-AND-COMPATIBILITY`: Condition: caller inspects `curve`, `verifier_form`,
//!   `target_group_encoding`, `scalar_modulus_id`, `scalar_hash_algorithm`, `admits_envelope_algebra`, or
//!   `admits_credential_form` on `ElGamalEnvelopeSuiteDeclaration`.
//!   Decision: projects the validated declaration fields and admits `(Bls12_381, ElGamalBls12_381 | DualModuleLweBls12_381)`
//!   and `(Bn254, ElGamalBn254)` in `admits_envelope_algebra`, combining that check with
//!   `credential_form.capability_choice().uses_pairing_algebra()` and
//!   `envelope_algebra.admits_credential_form(credential_form)` in `admits_credential_form`.
//!   Dependency: `AlgebraicCapabilityChoice::uses_pairing_algebra` and `CredentialForm::capability_choice` from
//!   [`protocol_products::credential_forms`], and `EnvelopeAlgebraIdentifier::admits_credential_form` from
//!   [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns the exact typed identifier or `bool` compatibility verdict.
//!
//! Branches (`ElGamalEnvelopeError::fmt` for `std::fmt::Display` and `ElGamalEnvelopeError::source`):
//! - `BRANCH-ERROR-DISPLAY-SECRET-FREE`: Condition: any `ElGamalEnvelopeError` variant is formatted via `std::fmt::Display`.
//!   Decision: exhaustive `match` renders canonical identifier spellings (`name()`), non-secret structural slots, or
//!   secret-free callee error text without reading or emitting any scalar, nonce, coin, or credential byte.
//!   Dependency: identifier `name` methods and callee error `Display` implementations across
//!   [`boundary_wrappers::secret_wrapper`], [`boundary_wrappers::single_use_wrapper`],
//!   [`protocol_products::credential_forms`], [`protocol_products::envelope_and_pop_forms`],
//!   [`pairing_capability::pairing_trait`], and [`hash_to_scalar_capability::scalar_hash_trait`].
//!   Outcome: writes a secret-free diagnostic message and returns `std::fmt::Result`.
//! - `BRANCH-ERROR-SOURCE-DELEGATE`: Condition: `std::error::Error::source` is called on `SecretWrapper`,
//!   `SingleUseWrapper`, `CredentialForms`, `EnvelopeForms`, `PairingCapability`, or `ScalarHash`.
//!   Decision: exhaustive `match` surfaces the carried callee error by shared reference for typed error-chain inspection.
//!   Dependency: none.
//!   Outcome: returns `Some(inner)` as `&dyn std::error::Error`.
//! - `BRANCH-ERROR-SOURCE-LEAF`: Condition: `std::error::Error::source` is called on any direct algebraic, compatibility, or
//!   hygiene `ElGamalEnvelopeError` variant.
//!   Decision: classifies the error as originating directly in `elgamal_envelope` with zero lower error source.
//!   Dependency: none.
//!   Outcome: returns `None`.
//!
//! Branches (`ElGamalEnvelopeCapability::try_new`, collaborator accessors, and `IElGamalEnvelopeCapability::suite_declaration`):
//! - `BRANCH-CAPABILITY-TRY-NEW-PAIRING-REFUSAL`: Condition: `params.pairing.declaration(...)` fails
//!   `admit_pairing_collaborator` against `params.expected_curve`, `params.expected_curve.verifier_form()`,
//!   `params.expected_curve.canonical_target_group_encoding()`, and `params.expected_curve.scalar_modulus_be()`.
//!   Decision: refuses mismatched curve, verifier form, target-group encoding, or prime subgroup modulus before constructing
//!   the capability instance.
//!   Dependency: `IPairingCapability::declaration` and `admit_pairing_collaborator` from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::PairingCapability(error))` carrying `PairingCapabilityError` unchanged.
//! - `BRANCH-CAPABILITY-TRY-NEW-SCALAR-MODULUS-MISMATCH`: Condition: `admit_pairing_collaborator` succeeds, and the mapped
//!   `ScalarFieldModulusId` (`Bn254ScalarField` for `Bn254`, `Bls12381ScalarField` for `Bls12_381`) has
//!   `modulus_be_bytes() != declaration.scalar_modulus_be()`.
//!   Decision: refuses cross-capability prime-order disagreement between `pairing-capability` and
//!   `hash-to-scalar-capability`.
//!   Dependency: `PairingCapabilityDeclaration::scalar_modulus_be` from [`pairing_capability::pairing_trait`] and
//!   `ScalarFieldModulusId::modulus_be_bytes` from [`hash_to_scalar_capability::scalar_hash_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::ScalarModulusDisagreesWithCurve { curve, modulus_id })`.
//! - `BRANCH-CAPABILITY-TRY-NEW-SCALAR-HASH-ALGORITHM-MISMATCH`: Condition: pairing declaration and scalar-field modulus
//!   agree, and `params.scalar_hash.algorithm_id(...) != params.expected_scalar_hash_algorithm`.
//!   Decision: refuses mismatched scalar-hash algorithm collaborator before any Schnorr PoP challenge evaluation.
//!   Dependency: `IHashToScalarCapability::algorithm_id` from [`hash_to_scalar_capability::scalar_hash_trait`].
//!   Outcome: returns
//!   `Err(ElGamalEnvelopeError::ScalarHashAlgorithmMismatch { expected_algorithm, actual_algorithm })`.
//! - `BRANCH-CAPABILITY-TRY-NEW-VALID-AND-INSPECT`: Condition: `params.pairing` passes `admit_pairing_collaborator`, prime
//!   subgroup modulus matches `ScalarFieldModulusId::modulus_be_bytes()`, and `params.scalar_hash.algorithm_id(...)` matches
//!   `params.expected_scalar_hash_algorithm`.
//!   Decision: constructs `ElGamalEnvelopeCapability<P, H>` holding validated `ElGamalEnvelopeSuiteDeclaration` plus owned
//!   `pairing` and `scalar_hash` collaborators, exposing `pairing(&self) -> &P`, `scalar_hash(&self) -> &H`, and
//!   `IElGamalEnvelopeCapability::suite_declaration`.
//!   Dependency: `admit_pairing_collaborator` from [`pairing_capability::pairing_trait`] and
//!   `IHashToScalarCapability::algorithm_id` from [`hash_to_scalar_capability::scalar_hash_trait`].
//!   Outcome: `try_new` returns `Ok(ElGamalEnvelopeCapability)` and `suite_declaration` returns
//!   `ElGamalEnvelopeSuiteDeclaration`.
//!
//! Branches (`IElGamalEnvelopeCapability::derive_recipient_keypair`):
//! - `BRANCH-KEYGEN-ALGEBRA-REFUSAL`: Condition: `!params.envelope_algebra.uses_pairing_algebra()`, or
//!   `!self.suite_declaration(...).admits_envelope_algebra(params.envelope_algebra)`.
//!   Decision: refuses non-pairing algebras (`ModuleLwe`, `MlKem1024Pairwise`, `MlKem1024P384Pairwise`) and cross-curve
//!   pairing algebras ahead of secret-seed inspection (`CR-04`, `LC-08`).
//!   Dependency: `EnvelopeAlgebraIdentifier::uses_pairing_algebra` from [`protocol_products::envelope_and_pop_forms`] and
//!   `ElGamalEnvelopeSuiteDeclaration::admits_envelope_algebra`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { envelope_algebra })` or
//!   `Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { curve, envelope_algebra })`.
//! - `BRANCH-KEYGEN-SEED-MATERIAL-OR-SINGLE-USE-REFUSAL`: Condition: `params.envelope_algebra` is admitted, and
//!   `payload.scalar_x_seed` or `payload.scalar_y_seed` fails non-consuming `SingleUseWrapper::inspect_for_receipt` or
//!   carries a `SecretMaterialKind` rejected by `ElGamalSecretSlot::admits_seed_material_kind`.
//!   Decision: refuses mismatched single-use descriptor or misclassified secret material without consuming any
//!   `SingleUseWrapper` input.
//!   Dependency: `SecretWrapper::form_descriptor` from [`boundary_wrappers::secret_wrapper`],
//!   `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`], and
//!   `ElGamalSecretSlot::admits_seed_material_kind`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::SingleUseWrapper(error))` or
//!   `Err(ElGamalEnvelopeError::SecretSeedMaterialKindMismatch { slot, expected_kind, actual_kind })`.
//! - `BRANCH-KEYGEN-SCALAR-DECODE-OR-ZERO-REFUSAL`: Condition: seed wrapper checks pass, and `scalar_x_seed` or
//!   `scalar_y_seed` fails `decode_secret_scalar`, `decode_scalar`, `reduce_secret_wide_scalar`, or `reduce_wide_scalar`
//!   under `ScalarZeroPolicy::RequireNonZero` (wrong byte length, non-canonical `>= r` on `32`-byte seeds, or `0 mod r`).
//!   Decision: scrubs any decoded scalar or transient seed staging slice via `zeroize::Zeroize::zeroize` and propagates the
//!   typed pairing scalar refusal (`LC-08`).
//!   Dependency: `IPairingCapability` scalar decode/reduce methods from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::PairingCapability(error))` unchanged.
//! - `BRANCH-KEYGEN-DUPLICATE-SECRET-SCALARS`: Condition: both `x` and `y` decode to nonzero scalars in `Fr \ {0}`, and
//!   constant-time `bool::from(x.ct_eq(&y))` is `true`.
//!   Decision: rejects shared `G1`/`G2` ElGamal secret scalars (`x == y`) to prevent bilinear pairing DDH tests (`CR-04`,
//!   `LC-08`), scrubbing both `x` and `y` in place prior to returning.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq` and `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `x` and `y` and returns `Err(ElGamalEnvelopeError::DuplicateRecipientSecretScalars)`.
//! - `BRANCH-KEYGEN-VALID`: Condition: `params.envelope_algebra` is admitted and `x, y in Fr \ {0}` satisfy constant-time
//!   `x != y`.
//!   Decision: computes `pk1 = g1^x` and `pk2 = g2^y`, enforces non-identity `!g1_is_identity(&pk1)` and
//!   `!g2_is_identity(&pk2)` (returning `IdentityPublicKeyElement { group }` on violation), serializes `pk1` and `pk2` in
//!   `SourceGroupEncodingFormat::EvmPrecompile`, and wraps canonical `32`-byte `x` and `y` into `SecretWrapper` under
//!   `SecretFormDescriptor::RecipientEnvelopeSecret { declared_byte_length: SCALAR_CANONICAL_BYTES }`.
//!   Dependency: `IPairingCapability` (`g1_generator`, `g1_mul`, `g1_is_identity`, `encode_g1`, `g2_generator`, `g2_mul`,
//!   `g2_is_identity`, `encode_g2`, `encode_secret_scalar`) from [`pairing_capability::pairing_trait`] and
//!   `SecretFormDescriptor` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(ElGamalDerivedKeypair)` holding validated `ElGamalPublicKeyMaterial` and
//!   `ElGamalSecretKeyMaterial`.
//!
//! Branches (`IElGamalEnvelopeCapability::decode_public_key_product`):
//! - `BRANCH-PUBLIC-KEY-DECODE-ALGEBRA-REFUSAL`: Condition: `!params.expected_algebra.uses_pairing_algebra()`, or
//!   `!self.suite_declaration(...).admits_envelope_algebra(params.expected_algebra)`.
//!   Decision: refuses non-pairing or cross-curve `EnvelopeAlgebraIdentifier` ahead of product receipt decoding.
//!   Dependency: `EnvelopeAlgebraIdentifier::uses_pairing_algebra` from [`protocol_products::envelope_and_pop_forms`] and
//!   `ElGamalEnvelopeSuiteDeclaration::admits_envelope_algebra`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { envelope_algebra })` or
//!   `Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { curve, envelope_algebra })`.
//! - `BRANCH-PUBLIC-KEY-DECODE-RECEIPT-REFUSAL`: Condition: `params.expected_algebra` is admitted, and
//!   `payload.public_key_product.decode_receipt` fails under
//!   `EnvelopePublicKeyFormDescriptor::from_algebra(params.expected_algebra)`.
//!   Decision: delegates form-descriptor, `EvmAbiCodec`, non-zero slice, and `EIP-2537` padding checks to
//!   `EnvelopePublicKeyProduct::decode_receipt`.
//!   Dependency: `EnvelopePublicKeyFormDescriptor::from_algebra` and `EnvelopePublicKeyProduct::decode_receipt` from
//!   [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::EnvelopeForms(error))` unchanged.
//! - `BRANCH-PUBLIC-KEY-DECODE-CURVE-OR-SUBGROUP-REFUSAL`: Condition: `EnvelopePublicKeyProduct::decode_receipt` succeeds
//!   (`ElGamalBls12_381`, `ElGamalBn254`, or `AlternativeDDual` pairing half), and `decode_g1` on `pk1_g1` or `decode_g2` on
//!   `pk2_g2` under `(SourceGroupEncodingFormat::EvmPrecompile, IdentityPointPolicy::RejectIdentity)` rejects an identity,
//!   off-curve/off-twist, out-of-field, or wrong-subgroup point.
//!   Decision: maps `PairingCapabilityError::IdentityPointDisallowed` to
//!   `ElGamalEnvelopeError::IdentityPublicKeyElement { group }` and carries all other curve and prime-subgroup rejections
//!   unchanged (`CR-04`, `LC-08`).
//!   Dependency: `IPairingCapability::decode_g1` and `IPairingCapability::decode_g2` from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::IdentityPublicKeyElement { group })` or
//!   `Err(ElGamalEnvelopeError::PairingCapability(error))`.
//! - `BRANCH-PUBLIC-KEY-DECODE-VALID`: Condition: `decode_receipt`, `decode_g1`, and `decode_g2` all succeed with
//!   non-identity prime-order subgroup points `pk1_g1 in G1 \ {O}` and `pk2_g2 in G2 \ {O}`.
//!   Decision: re-encodes canonical `EvmPrecompile` byte vectors and constructs `ElGamalPublicKeyMaterial`.
//!   Dependency: `EnvelopePublicKeyProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`] and
//!   `IPairingCapability` (`decode_g1`, `decode_g2`, `encode_g1`, `encode_g2`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(ElGamalPublicKeyMaterial)`.
//!
//! Branches (`IElGamalEnvelopeCapability::decode_secret_key_product`):
//! - `BRANCH-SECRET-KEY-DECODE-ALGEBRA-REFUSAL`: Condition: `!params.expected_algebra.uses_pairing_algebra()`,
//!   `!self.suite_declaration(...).admits_envelope_algebra(params.expected_algebra)`, or `payload.expected_public_key` has
//!   `curve != self.suite_declaration(...).curve()` or `envelope_algebra != params.expected_algebra`.
//!   Decision: refuses non-pairing, cross-curve, or mismatched-keypair `EnvelopeAlgebraIdentifier` ahead of secret decoding.
//!   Dependency: `EnvelopeAlgebraIdentifier::uses_pairing_algebra` from [`protocol_products::envelope_and_pop_forms`] and
//!   `ElGamalEnvelopeSuiteDeclaration::admits_envelope_algebra`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { envelope_algebra })` or
//!   `Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { curve, envelope_algebra })`.
//! - `BRANCH-SECRET-KEY-DECODE-RECEIPT-REFUSAL`: Condition: `params.expected_algebra` is admitted, and borrow-decoding
//!   `payload.secret_key_product.decode_receipt` fails under
//!   `EnvelopeSecretKeyFormDescriptor::from_algebra(params.expected_algebra)`.
//!   Decision: delegates custody-material, wire-frame, non-zero, and slice-level `x != y` checks to
//!   `EnvelopeSecretKeyProduct::decode_receipt`.
//!   Dependency: `EnvelopeSecretKeyFormDescriptor::from_algebra` and `EnvelopeSecretKeyProduct::decode_receipt` from
//!   [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::EnvelopeForms(error))` unchanged.
//! - `BRANCH-SECRET-KEY-DECODE-SCALAR-OR-DUPLICATE-REFUSAL`: Condition: `decode_receipt` yields `scalar_x` and `scalar_y`
//!   (`ElGamalRecipient` or `AlternativeDDual` pairing half), and `decode_secret_scalar(ScalarZeroPolicy::RequireNonZero)`
//!   rejects a non-canonical (`>= r`) or zero scalar, or constant-time `bool::from(x.ct_eq(&y))` holds.
//!   Decision: scrubs any decoded scalar in place via `zeroize::Zeroize::zeroize` and refuses non-canonical, zero, or
//!   duplicate secret scalars (`CR-04`).
//!   Dependency: `IPairingCapability::decode_secret_scalar` from [`pairing_capability::pairing_trait`] and
//!   `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::PairingCapability(error))` or
//!   `Err(ElGamalEnvelopeError::DuplicateRecipientSecretScalars)`.
//! - `BRANCH-SECRET-KEY-DECODE-PUBLIC-KEY-MISMATCH`: Condition: `x, y in Fr \ {0}` (`x != y`) decode cleanly,
//!   `payload.expected_public_key` is `Some(pk)`, and `g1^x != pk.pk1_g1` or `g2^y != pk.pk2_g2`.
//!   Decision: checks `G1` before `G2`, scrubs `x` and `y` in place, and refuses keypair inconsistency (`CR-04`, `LC-08`).
//!   Dependency: `IPairingCapability` (`g1_generator`, `g1_mul`, `g2_generator`, `g2_mul`) from
//!   [`pairing_capability::pairing_trait`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::SecretKeyPublicKeyMismatch { group })` naming `G1` or `G2`.
//! - `BRANCH-SECRET-KEY-DECODE-VALID`: Condition: `x, y in Fr \ {0}` (`x != y`) decode cleanly and match
//!   `payload.expected_public_key` when provided.
//!   Decision: retains `SecretWrapper` handles under `SecretMaterialKind::RecipientEnvelopeSecret` alongside `x` and `y`.
//!   Dependency: `EnvelopeSecretKeyProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`] and
//!   `IPairingCapability::decode_secret_scalar` from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(ElGamalSecretKeyMaterial)`.
//!
//! Branches (`IElGamalEnvelopeCapability::decode_pop_proof_product`):
//! - `BRANCH-POP-PROOF-DECODE-ALGEBRA-REFUSAL`: Condition: `!params.expected_algebra.uses_pairing_algebra()`, or
//!   `!self.suite_declaration(...).admits_envelope_algebra(params.expected_algebra)`.
//!   Decision: refuses non-pairing or cross-curve `EnvelopeAlgebraIdentifier` ahead of PoP receipt decoding.
//!   Dependency: `EnvelopeAlgebraIdentifier::uses_pairing_algebra` from [`protocol_products::envelope_and_pop_forms`] and
//!   `ElGamalEnvelopeSuiteDeclaration::admits_envelope_algebra`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { envelope_algebra })` or
//!   `Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { curve, envelope_algebra })`.
//! - `BRANCH-POP-PROOF-DECODE-RECEIPT-REFUSAL`: Condition: `params.expected_algebra` is admitted, and
//!   `payload.pop_statement_product.decode_receipt` fails under
//!   `PopStatementFormDescriptor::from_algebra(params.expected_algebra)`.
//!   Decision: delegates registration header, `EvmAbiCodec`, non-zero component, and `EIP-2537` padding checks to
//!   `PopStatementProduct::decode_receipt`.
//!   Dependency: `PopStatementFormDescriptor::from_algebra` and `PopStatementProduct::decode_receipt` from
//!   [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::EnvelopeForms(error))` unchanged.
//! - `BRANCH-POP-PROOF-DECODE-POINT-OR-SCALAR-REFUSAL`: Condition: `PopStatementProduct::decode_receipt` succeeds
//!   (`SchnorrBls12_381Pop`, `SchnorrBn254Pop`, or `AlternativeDDualPop` Schnorr tuple), and `decode_g1` on `commitment_r1_g1`
//!   or `decode_g2` on `commitment_r2_g2` under `(EvmPrecompile, RejectIdentity)` fails, or
//!   `decode_scalar(ScalarZeroPolicy::RequireNonZero)` rejects `response_s1` or `response_s2`.
//!   Decision: maps `IdentityPointDisallowed` to `IdentityPopCommitmentElement { group }`, maps `ZeroScalarDisallowed` to
//!   `ZeroSchnorrPopResponse { group }`, and carries all other point/scalar rejections as `PairingCapability(error)`
//!   (`LC-08`).
//!   Dependency: `IPairingCapability` (`decode_g1`, `decode_g2`, `decode_scalar`) from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::IdentityPopCommitmentElement { group })`,
//!   `Err(ElGamalEnvelopeError::ZeroSchnorrPopResponse { group })`, or
//!   `Err(ElGamalEnvelopeError::PairingCapability(error))`.
//! - `BRANCH-POP-PROOF-DECODE-VALID`: Condition: `decode_receipt`, `decode_g1`, `decode_g2`, and `decode_scalar` all succeed
//!   with `R1 in G1 \ {O}`, `R2 in G2 \ {O}`, and `s1, s2 in Fr \ {0}`.
//!   Decision: constructs `SchnorrPopProofMaterial` preserving `public_key_digest`, typed group/scalar values, and canonical
//!   `EvmPrecompile` and `32`-byte encodings.
//!   Dependency: `PopStatementProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`] and
//!   `IPairingCapability` (`decode_g1`, `decode_g2`, `decode_scalar`, `encode_g1`, `encode_g2`, `encode_scalar`) from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(SchnorrPopProofMaterial)`.
//!
//! Branches (`IElGamalEnvelopeCapability::prove_schnorr_pop`):
//! - `BRANCH-POP-PROVE-ALGEBRA-OR-KEY-HYGIENE-REFUSAL`: Condition: `!params.envelope_algebra.uses_pairing_algebra()`,
//!   `!self.suite_declaration(...).admits_envelope_algebra(params.envelope_algebra)`, any of `payload.public_key`,
//!   `payload.secret_key`, or `payload.pop_context` disagrees with `(curve, params.envelope_algebra)`, `pk1` or `pk2` is
//!   identity, `scalar_x` or `scalar_y` is zero or equal under `ct_eq`, or `g1^x != pk1` / `g2^y != pk2`.
//!   Decision: enforces algebra/curve agreement, non-identity public keys, independent nonzero secrets, and `G1`/`G2`
//!   keypair consistency ahead of nonce evaluation (`CR-04`, `LC-08`).
//!   Dependency: `ElGamalEnvelopeSuiteDeclaration::admits_envelope_algebra`, `IPairingCapability` (`g1_is_identity`,
//!   `g2_is_identity`, `scalar_is_zero`, `g1_generator`, `g1_mul`, `g2_generator`, `g2_mul`) from
//!   [`pairing_capability::pairing_trait`], and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { ... })`,
//!   `Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { ... })`,
//!   `Err(ElGamalEnvelopeError::IdentityPublicKeyElement { group })`,
//!   `Err(ElGamalEnvelopeError::PairingCapability(PairingCapabilityError::ZeroScalarDisallowed { curve }))`,
//!   `Err(ElGamalEnvelopeError::DuplicateRecipientSecretScalars)`, or
//!   `Err(ElGamalEnvelopeError::SecretKeyPublicKeyMismatch { group })`.
//! - `BRANCH-POP-PROVE-NONCE-SEED-OR-DUPLICATE-REFUSAL`: Condition: keypair and context validate, and `payload.nonce_k1_seed`
//!   or `payload.nonce_k2_seed` fails `SingleUseWrapper::inspect_for_receipt`, violates
//!   `ElGamalSecretSlot::admits_seed_material_kind`, fails nonzero scalar decode/reduction (`RequireNonZero`), or satisfies
//!   constant-time `bool::from(k1.ct_eq(&k2))`.
//!   Decision: scrubs any decoded nonce in place via `zeroize::Zeroize::zeroize` without consuming any `SingleUseWrapper`,
//!   and refuses invalid, zero, or reused `G1`/`G2` Schnorr nonces (`LC-08`).
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`],
//!   `IPairingCapability` scalar decode/reduce methods from [`pairing_capability::pairing_trait`],
//!   `subtle::ConstantTimeEq::ct_eq`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::SingleUseWrapper(error))`,
//!   `Err(ElGamalEnvelopeError::SecretSeedMaterialKindMismatch { slot, expected_kind, actual_kind })`,
//!   `Err(ElGamalEnvelopeError::PairingCapability(error))`, or `Err(ElGamalEnvelopeError::DuplicatePopNonceScalars)`.
//! - `BRANCH-POP-PROVE-CHALLENGE-OR-ZERO-RESPONSE-REFUSAL`: Condition: `k1, k2 in Fr \ {0}` (`k1 != k2`) produce
//!   `R1 = g1^{k1}` and `R2 = g2^{k2}`, and `ScalarHashDomainTag::try_new` or `IHashToScalarCapability::hash_bytes_to_scalar`
//!   fails, `decode_scalar(RequireNonZero)` rejects a zero Fiat–Shamir challenge, or `s1 = k1 + c * x` or `s2 = k2 + c * y`
//!   equals zero.
//!   Decision: scrubs `k1` and `k2` in place via `zeroize::Zeroize::zeroize` and refuses zero challenges or degenerate zero
//!   Schnorr responses (`LC-08`).
//!   Dependency: `ScalarHashDomainTag::try_new` and `IHashToScalarCapability::hash_bytes_to_scalar` from
//!   [`hash_to_scalar_capability::scalar_hash_trait`], `IPairingCapability` (`decode_scalar`, `scalar_mul`, `scalar_add`,
//!   `scalar_is_zero`) from [`pairing_capability::pairing_trait`], and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::ScalarHash(error))`,
//!   `Err(ElGamalEnvelopeError::PairingCapability(error))`, or
//!   `Err(ElGamalEnvelopeError::ZeroSchnorrPopResponse { group })`.
//! - `BRANCH-POP-PROVE-VALID`: Condition: keypair, context, independent nonzero nonces `k1 != k2`, nonzero Fiat–Shamir
//!   challenge `c`, and nonzero responses `s1 = k1 + c * x` and `s2 = k2 + c * y` all hold.
//!   Decision: computes `R1 = g1^{k1} != O` and `R2 = g2^{k2} != O`, hashes the injective big-endian registration transcript
//!   `[curve.tag(), envelope_algebra.wire_code()] || suite_id_bytes || [recipient_principal.frame_tag()] || u16be(recipient_principal.len()) || recipient_principal || u16be(signer_scheme_id) || signer_key_commitment_bytes || public_key_digest || u32be(pk1_evm.len()) || pk1_evm || u32be(pk2_evm.len()) || pk2_evm || u32be(r1_evm.len()) || r1_evm || u32be(r2_evm.len()) || r2_evm`
//!   under `ELGAMAL_SCHNORR_POP_CHALLENGE_DOMAIN_TAG`, computes `(s1, s2)`, zeroizes `k1` and `k2`, and encodes canonical
//!   `EvmPrecompile` commitments and `32`-byte big-endian responses.
//!   Dependency: `IHashToScalarCapability::hash_bytes_to_scalar` from [`hash_to_scalar_capability::scalar_hash_trait`],
//!   `IPairingCapability` (`g1_mul`, `g2_mul`, `encode_g1`, `encode_g2`, `decode_scalar`, `scalar_mul`, `scalar_add`,
//!   `encode_scalar`) from [`pairing_capability::pairing_trait`], and `zeroize::Zeroize::zeroize`.
//!   Outcome: zeroizes `k1` and `k2` and returns `Ok(SchnorrPopProofMaterial)`.
//!
//! Branches (`IElGamalEnvelopeCapability::verify_schnorr_pop`):
//! - `BRANCH-POP-VERIFY-ALGEBRA-DIGEST-OR-ELEMENT-HYGIENE-REFUSAL`: Condition:
//!   `!params.envelope_algebra.uses_pairing_algebra()`,
//!   `!self.suite_declaration(...).admits_envelope_algebra(params.envelope_algebra)`, any of `public_key`, `pop_context`, or
//!   `pop_proof` disagrees with `(curve, params.envelope_algebra)`,
//!   `pop_proof.public_key_digest != pop_context.public_key_digest()`, `pk1` or `pk2` is identity, `R1` or `R2` is identity,
//!   or `s1` or `s2` is zero.
//!   Decision: rejects mismatched algebra/curve, mismatched `public_key_digest`, identity public-key or commitment elements,
//!   and zero responses before algebraic equation evaluation (`CR-04`, `LC-08`).
//!   Dependency: `ElGamalEnvelopeSuiteDeclaration::admits_envelope_algebra` and `IPairingCapability` (`g1_is_identity`,
//!   `g2_is_identity`, `scalar_is_zero`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { ... })`,
//!   `Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { ... })`,
//!   `Err(ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop)`,
//!   `Err(ElGamalEnvelopeError::IdentityPublicKeyElement { group })`,
//!   `Err(ElGamalEnvelopeError::IdentityPopCommitmentElement { group })`, or
//!   `Err(ElGamalEnvelopeError::ZeroSchnorrPopResponse { group })`.
//! - `BRANCH-POP-VERIFY-CHALLENGE-REFUSAL`: Condition: hygiene checks pass, and `ScalarHashDomainTag::try_new` or
//!   `IHashToScalarCapability::hash_bytes_to_scalar` fails or `decode_scalar(RequireNonZero)` rejects a zero Fiat–Shamir
//!   challenge.
//!   Decision: refuses challenge-derivation failure or zero challenge scalar ahead of group equation checks.
//!   Dependency: `ScalarHashDomainTag::try_new` and `IHashToScalarCapability::hash_bytes_to_scalar` from
//!   [`hash_to_scalar_capability::scalar_hash_trait`] and `IPairingCapability::decode_scalar` from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::ScalarHash(error))` or
//!   `Err(ElGamalEnvelopeError::PairingCapability(error))`.
//! - `BRANCH-POP-VERIFY-G1-EQUATION-FAILED`: Condition: challenge `c in Fr \ {0}` computes cleanly, and `g1_msm` over
//!   `[(g1, s1), (-R1, 1), (pk1, -c)]` fails or produces a non-identity `G1` residual (`g1^{s1} != R1 * pk1^c`).
//!   Decision: rejects invalid `G1` Schnorr proof of possession ahead of `G2` evaluation (`LC-08`).
//!   Dependency: `IPairingCapability` (`g1_generator`, `g1_neg`, `scalar_one`, `scalar_neg`, `g1_msm`, `g1_is_identity`)
//!   from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::PairingCapability(error))` or
//!   `Err(ElGamalEnvelopeError::SchnorrPopVerificationFailed { group: PairingGroupIdentifier::G1 })`.
//! - `BRANCH-POP-VERIFY-G2-DIRECT-MSM-FAILED`: Condition: `G1` equation holds,
//!   `self.suite_declaration(...).verifier_form().supports_verifier_g2_arithmetic() == true`
//!   (`G1AndG2MsmWithPairingProduct` on `BLS12-381`, covering both `ElGamalBls12_381` and `DualModuleLweBls12_381`), and
//!   `g2_msm` over `[(g2, s2), (-R2, 1), (pk2, -c)]` fails or produces a non-identity `G2` residual (`g2^{s2} != R2 * pk2^c`).
//!   Decision: rejects invalid `G2` Schnorr proof of possession via direct `G2` multi-scalar multiplication (`LC-08`).
//!   Dependency: `PairingVerifierFormIdentifier::supports_verifier_g2_arithmetic` and `IPairingCapability` (`g2_generator`,
//!   `g2_neg`, `scalar_one`, `scalar_neg`, `g2_msm`, `g2_is_identity`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::PairingCapability(error))` or
//!   `Err(ElGamalEnvelopeError::SchnorrPopVerificationFailed { group: PairingGroupIdentifier::G2 })`.
//! - `BRANCH-POP-VERIFY-G2-DIRECT-MSM-VALID`: Condition: `G1` equation holds,
//!   `supports_verifier_g2_arithmetic() == true` (`BLS12-381`), and `g2_msm` over `[(g2, s2), (-R2, 1), (pk2, -c)]` yields
//!   `O_G2`.
//!   Decision: accepts both `G1` and `G2` Schnorr PoP equations with zero pairing evaluations (`CR-04`, `LC-08`).
//!   Dependency: `IPairingCapability` (`g1_msm`, `g2_msm`, `encode_scalar`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(SchnorrPopVerifiedOutput)`.
//! - `BRANCH-POP-VERIFY-BN254-PAIRING-PRODUCT-FAILED`: Condition: `G1` equation holds,
//!   `supports_verifier_g2_arithmetic() == false` (`G1ArithmeticAndPairingProduct` on `BN254` `EIP-196`/`EIP-197`), and
//!   3-pair `pairing_product_is_one` over `[(g1^{s2}, g2), (-g1, R2), (g1^{-c}, pk2)]` (evaluated using `G1` operations
//!   alone with zero verifier `G2` arithmetic) fails or returns `Ok(false)`.
//!   Decision: rejects invalid `BN254` `G2`-first-message Schnorr proof of possession via `EIP-197` pairing-product check
//!   (`LC-08`).
//!   Dependency: `PairingVerifierFormIdentifier::supports_verifier_g2_arithmetic` and `IPairingCapability` (`g1_generator`,
//!   `g2_generator`, `g1_mul`, `g1_neg`, `scalar_neg`, `pairing_product_is_one`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::PairingCapability(error))` or
//!   `Err(ElGamalEnvelopeError::SchnorrPopVerificationFailed { group: PairingGroupIdentifier::G2 })`.
//! - `BRANCH-POP-VERIFY-BN254-PAIRING-PRODUCT-VALID`: Condition: `G1` equation holds,
//!   `supports_verifier_g2_arithmetic() == false` (`BN254`), and 3-pair `pairing_product_is_one` over
//!   `[(g1^{s2}, g2), (-g1, R2), (g1^{-c}, pk2)]` returns `Ok(true)`.
//!   Decision: accepts `G1` MSM and `EIP-197` 3-pair `G2` Schnorr PoP check with zero verifier `G2` arithmetic (`CR-04`,
//!   `LC-08`).
//!   Dependency: `IPairingCapability` (`g1_msm`, `g1_mul`, `g1_neg`, `pairing_product_is_one`, `encode_scalar`) from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(SchnorrPopVerifiedOutput)`.
//!
//! Branches (`IElGamalEnvelopeCapability::verify_pop_products`):
//! - `BRANCH-POP-PRODUCTS-SUITE-OR-DIGEST-REFUSAL`: Condition: `params.expected_algebra` is admitted,
//!   `payload.public_key_product.decode_receipt` and `payload.pop_statement_product.decode_receipt` both succeed, and the
//!   decoded `suite_id` fields disagree (`pk_view.suite_id != pop_view.suite_id`) or `pop_view`'s
//!   `public_key_digest != payload.pop_context.public_key_digest()`.
//!   Decision: refuses cross-suite or mismatched-public-key-digest registration bundles before algebraic verification
//!   (`LC-08`).
//!   Dependency: `EnvelopePublicKeyProduct::decode_receipt` and `PopStatementProduct::decode_receipt` from
//!   [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::SuiteIdDisagreementBetweenPublicKeyAndPop)` or
//!   `Err(ElGamalEnvelopeError::PublicKeyDigestDisagreementInPop)`.
//! - `BRANCH-POP-PRODUCTS-DECODE-OR-VERIFY-REFUSAL`: Condition: `params.expected_algebra` is refused, either product fails
//!   receipt or prime-subgroup decoding (`decode_public_key_product` / `decode_pop_proof_product`), or `verify_schnorr_pop`
//!   rejects the proof.
//!   Decision: propagates the underlying algebra, receipt, subgroup/identity, or Schnorr verification refusal unchanged.
//!   Dependency: `IElGamalEnvelopeCapability::decode_public_key_product`,
//!   `IElGamalEnvelopeCapability::decode_pop_proof_product`, and `IElGamalEnvelopeCapability::verify_schnorr_pop`.
//!   Outcome: returns `Err(ElGamalEnvelopeError)` unchanged.
//! - `BRANCH-POP-PRODUCTS-VALID`: Condition: both products decode as non-identity prime-subgroup material under
//!   `params.expected_algebra`, `suite_id` and `public_key_digest` agree, and `verify_schnorr_pop` succeeds.
//!   Decision: admits the recipient envelope public key and Schnorr PoP statement bundle (`CR-04`, `LC-08`).
//!   Dependency: `IElGamalEnvelopeCapability::decode_public_key_product`,
//!   `IElGamalEnvelopeCapability::decode_pop_proof_product`, and `IElGamalEnvelopeCapability::verify_schnorr_pop`.
//!   Outcome: returns `Ok(SchnorrPopVerifiedOutput)`.
//!
//! Branches (`IElGamalEnvelopeCapability::decode_credential_material`, `decode_wrap_coins_product`, and `decode_envelope_product`):
//! - `BRANCH-DELIVERY-DECODE-ALGEBRA-OR-FORM-REFUSAL`: Condition: `!params.envelope_algebra.uses_pairing_algebra()`,
//!   `!self.suite_declaration(...).admits_envelope_algebra(params.envelope_algebra)`,
//!   `!params.expected_credential_form.capability_choice().uses_pairing_algebra()`, or
//!   `!params.envelope_algebra.admits_credential_form(params.expected_credential_form)`.
//!   Decision: refuses non-pairing algebras, cross-curve algebras, pure-lattice `C12MpAsset` credentials, and incompatible
//!   `(envelope_algebra, credential_form)` pairs ahead of receipt decoding (`CR-04`).
//!   Dependency: `CredentialForm::capability_choice` and `AlgebraicCapabilityChoice::uses_pairing_algebra` from
//!   [`protocol_products::credential_forms`], `EnvelopeAlgebraIdentifier::uses_pairing_algebra` and
//!   `EnvelopeAlgebraIdentifier::admits_credential_form` from [`protocol_products::envelope_and_pop_forms`], and
//!   `ElGamalEnvelopeSuiteDeclaration::admits_envelope_algebra`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { ... })`,
//!   `Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { ... })`,
//!   `Err(ElGamalEnvelopeError::NonPairingCredentialForm { ... })`, or
//!   `Err(ElGamalEnvelopeError::CredentialFormIncompatibleWithAlgebra { ... })`.
//! - `BRANCH-CREDENTIAL-DECODE-RECEIPT-OR-SUBGROUP-REFUSAL`: Condition: `(envelope_algebra, expected_credential_form)` is
//!   admitted, and non-consuming borrow `decode_receipt` on `CredentialProduct` or `SingleUseCredentialProduct` fails under
//!   `CredentialProductFormDescriptor::from_credential_form(expected_credential_form)`, or `decode_g1`/`decode_g2`
//!   (`EvmPrecompile`, `RejectIdentity`) rejects borrowed `point_a_g1` or `point_b_g2` (`BonehBoyen*` or `AlternativeD`
//!   pairing half).
//!   Decision: preserves any `SingleUseCredentialProduct` unconsumed, maps `IdentityPointDisallowed` to
//!   `IdentityCredentialElement { group }`, and carries product or curve/subgroup rejections unchanged (`CR-04`).
//!   Dependency: `CredentialProduct::decode_receipt` and `SingleUseCredentialProduct::decode_receipt` from
//!   [`protocol_products::credential_forms`], `SecretWrapper::expose_secret_bytes` from
//!   [`boundary_wrappers::secret_wrapper`], and `IPairingCapability` (`decode_g1`, `decode_g2`) from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::CredentialForms(error))`,
//!   `Err(ElGamalEnvelopeError::IdentityCredentialElement { group })`, or
//!   `Err(ElGamalEnvelopeError::PairingCapability(error))`.
//! - `BRANCH-CREDENTIAL-DECODE-VALID`: Condition: non-consuming `decode_receipt`, `decode_g1`, and `decode_g2` all succeed
//!   with `point_a_g1 in G1 \ {O}` and `point_b_g2 in G2 \ {O}`.
//!   Decision: constructs `ElGamalCredentialMaterial` retaining `DecryptedCredential` `SecretWrapper` fields without
//!   consuming any borrowed `SingleUseCredentialProduct`.
//!   Dependency: `CredentialProduct::decode_receipt` and `SingleUseCredentialProduct::decode_receipt` from
//!   [`protocol_products::credential_forms`] and `IPairingCapability` (`decode_g1`, `decode_g2`) from
//!   [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(ElGamalCredentialMaterial)`.
//! - `BRANCH-WRAP-COINS-DECODE-RECEIPT-OR-SCALAR-REFUSAL`: Condition: `(envelope_algebra, expected_credential_form)` is
//!   admitted, and non-consuming `payload.wrap_coins_product.decode_receipt` fails, `decode_secret_scalar(RequireNonZero)`
//!   rejects `coin_rho` or `coin_sigma` (`ElGamal*` or `AlternativeD` pairing half), or constant-time
//!   `bool::from(rho.ct_eq(&sigma))` holds.
//!   Decision: scrubs any decoded coin scalar in place without consuming `payload.wrap_coins_product` and refuses invalid,
//!   zero, or duplicate `G1`/`G2` wrap coins (`CR-04`).
//!   Dependency: `WrapCoinsProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`],
//!   `IPairingCapability::decode_secret_scalar` from [`pairing_capability::pairing_trait`],
//!   `subtle::ConstantTimeEq::ct_eq`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::EnvelopeForms(error))`,
//!   `Err(ElGamalEnvelopeError::PairingCapability(error))`, or `Err(ElGamalEnvelopeError::DuplicateWrapCoinScalars)`.
//! - `BRANCH-WRAP-COINS-DECODE-VALID`: Condition: non-consuming `WrapCoinsProduct::decode_receipt` and
//!   `decode_secret_scalar(RequireNonZero)` yield `rho, sigma in Fr \ {0}` with constant-time `rho != sigma`.
//!   Decision: constructs scoped `SingleUseWrapper` handles via `SingleUseWrapper::try_new` under
//!   `expected_credential_form.identity_scope().to_single_use_scope()` alongside `ProtocolWitness` `SecretWrapper` coins.
//!   Dependency: `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`],
//!   `WrapCoinsProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`], and `SingleUseWrapper::try_new`
//!   from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(ElGamalWrapCoinsMaterial)`.
//! - `BRANCH-ENVELOPE-DECODE-RECEIPT-OR-SUBGROUP-REFUSAL`: Condition: `(envelope_algebra, expected_credential_form)` is
//!   admitted, and `payload.envelope_product.decode_receipt` fails under
//!   `EnvelopeProductFormDescriptor::from_credential_form(expected_credential_form)`, or `decode_g1`/`decode_g2`
//!   (`EvmPrecompile`, `RejectIdentity`) rejects any of `c1_g1`, `c2_g1`, `d1_g2`, or `d2_g2` (`ElGamal*` or `AlternativeD`
//!   pairing half).
//!   Decision: maps `IdentityPointDisallowed` to `IdentityEnvelopeCiphertextElement { group }` and carries receipt or
//!   curve/subgroup rejections unchanged (`CR-04`).
//!   Dependency: `EnvelopeProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`] and
//!   `IPairingCapability` (`decode_g1`, `decode_g2`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::EnvelopeForms(error))`,
//!   `Err(ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { group })`, or
//!   `Err(ElGamalEnvelopeError::PairingCapability(error))`.
//! - `BRANCH-ENVELOPE-DECODE-VALID`: Condition: `EnvelopeProduct::decode_receipt`, `decode_g1`, and `decode_g2` all succeed
//!   with `c1_g1, c2_g1 in G1 \ {O}` and `d1_g2, d2_g2 in G2 \ {O}`.
//!   Decision: constructs `ElGamalCiphertextMaterial` holding validated group elements and canonical `EvmPrecompile` byte
//!   vectors.
//!   Dependency: `EnvelopeProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`] and
//!   `IPairingCapability` (`decode_g1`, `decode_g2`, `encode_g1`, `encode_g2`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Ok(ElGamalCiphertextMaterial)`.
//!
//! Branches (`IElGamalEnvelopeCapability::wrap_credential_material` and `wrap_classical_credential`):
//! - `BRANCH-WRAP-MATERIAL-COMPATIBILITY-OR-IDENTITY-REFUSAL`: Condition:
//!   `!self.suite_declaration(...).admits_credential_form(params.envelope_algebra, params.credential_form)`,
//!   `payload.recipient_public_key` disagrees with `(curve, params.envelope_algebra)`, `payload.credential` disagrees with
//!   `(curve, params.credential_form)`, `pk1` or `pk2` is identity, or `point_a_g1` or `point_b_g2` is identity.
//!   Decision: refuses incompatible curve/algebra/credential-form combinations and identity public-key or credential points
//!   ahead of coin evaluation (`CR-04`).
//!   Dependency: `ElGamalEnvelopeSuiteDeclaration::admits_credential_form` and `IPairingCapability` (`g1_is_identity`,
//!   `g2_is_identity`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { ... })`,
//!   `Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { ... })`,
//!   `Err(ElGamalEnvelopeError::NonPairingCredentialForm { ... })`,
//!   `Err(ElGamalEnvelopeError::CredentialFormIncompatibleWithAlgebra { ... })`,
//!   `Err(ElGamalEnvelopeError::IdentityPublicKeyElement { group })`, or
//!   `Err(ElGamalEnvelopeError::IdentityCredentialElement { group })`.
//! - `BRANCH-WRAP-MATERIAL-COIN-SEED-OR-DUPLICATE-REFUSAL`: Condition: public key and credential validate, and
//!   `payload.coin_rho_seed` or `payload.coin_sigma_seed` fails `SingleUseWrapper::inspect_for_receipt`, violates
//!   `ElGamalSecretSlot::admits_seed_material_kind`, fails nonzero scalar decode/reduction (`RequireNonZero`), or satisfies
//!   constant-time `bool::from(rho.ct_eq(&sigma))`.
//!   Decision: scrubs any decoded coin scalar in place without consuming any `SingleUseWrapper`, and refuses invalid, zero,
//!   or shared `G1`/`G2` ElGamal coins (`CR-04`).
//!   Dependency: `SingleUseWrapper::inspect_for_receipt` from [`boundary_wrappers::single_use_wrapper`],
//!   `IPairingCapability` scalar decode/reduce methods from [`pairing_capability::pairing_trait`],
//!   `subtle::ConstantTimeEq::ct_eq`, and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::SingleUseWrapper(error))`,
//!   `Err(ElGamalEnvelopeError::SecretSeedMaterialKindMismatch { slot, expected_kind, actual_kind })`,
//!   `Err(ElGamalEnvelopeError::PairingCapability(error))`, or `Err(ElGamalEnvelopeError::DuplicateWrapCoinScalars)`.
//! - `BRANCH-WRAP-MATERIAL-IDENTITY-CIPHERTEXT-REFUSAL`: Condition: `rho, sigma in Fr \ {0}` (`rho != sigma`) produce
//!   `(C1, C2, D1, D2) = (g1^rho, A * pk1^rho, g2^sigma, B * pk2^sigma)`, and any of `C1`, `C2`, `D1`, or `D2` is the group
//!   identity (`A == pk1^{-rho}` or `B == pk2^{-sigma}`).
//!   Decision: scrubs `rho` and `sigma` in place and rejects degenerate identity ciphertext elements (`CR-04`).
//!   Dependency: `IPairingCapability` (`g1_mul`, `g1_add`, `g1_is_identity`, `g2_mul`, `g2_add`, `g2_is_identity`) from
//!   [`pairing_capability::pairing_trait`] and `zeroize::Zeroize::zeroize`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { group })`.
//! - `BRANCH-WRAP-MATERIAL-VALID`: Condition: `pk1, pk2, A, B` are non-identity, `rho, sigma in Fr \ {0}` satisfy
//!   `rho != sigma`, and `C1, C2, D1, D2` are all non-identity.
//!   Decision: encodes `(C1, C2, D1, D2)` in `SourceGroupEncodingFormat::EvmPrecompile`, wraps `rho` and `sigma` into
//!   `ProtocolWitness` `SecretWrapper`s and `IdentityScope`-scoped move-only `SingleUseWrapper`s, and returns
//!   `ElGamalWrappedMaterialOutput`.
//!   Dependency: `IdentityScope::to_single_use_scope` from [`protocol_products::credential_forms`],
//!   `IPairingCapability` (`g1_mul`, `g1_add`, `g2_mul`, `g2_add`, `encode_g1`, `encode_g2`, `encode_secret_scalar`) from
//!   [`pairing_capability::pairing_trait`], and `SingleUseWrapper::try_new` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `Ok(ElGamalWrappedMaterialOutput)`.
//! - `BRANCH-WRAP-CLASSICAL-DUAL-OR-INPUT-REFUSAL`: Condition: `params.envelope_algebra` is
//!   `EnvelopeAlgebraIdentifier::DualModuleLweBls12_381`, or `decode_public_key_product`, non-consuming
//!   `decode_credential_material`, `wrap_credential_material`, `EnvelopeProduct::try_new`, or `WrapCoinsProduct::try_new`
//!   refuses its input (including all-zero `recipient_public_key_digest` or `transcript_digest`).
//!   Decision: refuses standalone classical product encoding on `DualModuleLweBls12_381` (whose dual product forms carry a
//!   `Module-LWE` half) and propagates any decode, coin, or product-encoder refusal without consuming any borrowed
//!   `SingleUseCredentialProduct` or `SingleUseWrapper`.
//!   Dependency: `IElGamalEnvelopeCapability` (`decode_public_key_product`, `decode_credential_material`,
//!   `wrap_credential_material`), `CredentialProduct::decode_receipt` and `SingleUseCredentialProduct::decode_receipt` from
//!   [`protocol_products::credential_forms`], and `EnvelopeProduct::try_new` and `WrapCoinsProduct::try_new` from
//!   [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra { envelope_algebra })` or
//!   propagates `Err(ElGamalEnvelopeError)` unchanged.
//! - `BRANCH-WRAP-CLASSICAL-VALID`: Condition: `params.envelope_algebra` is `ElGamalBls12_381` or `ElGamalBn254` compatible
//!   with `params.credential_form` and `self.curve()`, `recipient_public_key_digest` and `transcript_digest` are non-zero,
//!   and public key, borrowed credential, and independent nonzero coins `(rho, sigma)` all validate.
//!   Decision: preserves `parameter_set_digest` from the decoded `BonehBoyen*CredentialMaterialView`, encrypts `(A, B)` via
//!   `wrap_credential_material`, and encodes `EnvelopeProduct` and move-only `WrapCoinsProduct` via `try_new` without
//!   consuming any borrowed `SingleUseCredentialProduct`.
//!   Dependency: `IElGamalEnvelopeCapability::wrap_credential_material`, `CredentialProduct::decode_receipt` and
//!   `SingleUseCredentialProduct::decode_receipt` from [`protocol_products::credential_forms`], and
//!   `EnvelopeProduct::try_new` and `WrapCoinsProduct::try_new` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns `Ok(ElGamalClassicalWrapOutput)`.
//!
//! Branches (`IElGamalEnvelopeCapability::unwrap_envelope_material` and `unwrap_classical_envelope`):
//! - `BRANCH-UNWRAP-MATERIAL-COMPATIBILITY-OR-HYGIENE-REFUSAL`: Condition:
//!   `!self.suite_declaration(...).admits_credential_form(params.envelope_algebra, params.credential_form)`,
//!   `payload.recipient_secret_key` disagrees with `(curve, params.envelope_algebra)`, `payload.ciphertext` disagrees with
//!   `(curve, params.envelope_algebra, params.credential_form)`, `scalar_x` or `scalar_y` is zero or equal under `ct_eq`, or
//!   any of `c1_g1`, `c2_g1`, `d1_g2`, or `d2_g2` is identity.
//!   Decision: refuses mismatched algebra/form, degenerate secret scalars, and identity ciphertext elements ahead of group
//!   decryption (`CR-04`).
//!   Dependency: `ElGamalEnvelopeSuiteDeclaration::admits_credential_form`, `IPairingCapability` (`scalar_is_zero`,
//!   `g1_is_identity`, `g2_is_identity`) from [`pairing_capability::pairing_trait`], and `subtle::ConstantTimeEq::ct_eq`.
//!   Outcome: returns `Err(ElGamalEnvelopeError::NonPairingEnvelopeAlgebra { ... })`,
//!   `Err(ElGamalEnvelopeError::EnvelopeAlgebraIncompatibleWithCurve { ... })`,
//!   `Err(ElGamalEnvelopeError::NonPairingCredentialForm { ... })`,
//!   `Err(ElGamalEnvelopeError::CredentialFormIncompatibleWithAlgebra { ... })`,
//!   `Err(ElGamalEnvelopeError::PairingCapability(PairingCapabilityError::ZeroScalarDisallowed { curve }))`,
//!   `Err(ElGamalEnvelopeError::DuplicateRecipientSecretScalars)`, or
//!   `Err(ElGamalEnvelopeError::IdentityEnvelopeCiphertextElement { group })`.
//! - `BRANCH-UNWRAP-MATERIAL-IDENTITY-CREDENTIAL-REFUSAL`: Condition: secret key and ciphertext validate, and decrypted
//!   `A = C2 * C1^{-x}` is `O_G1` or decrypted `B = D2 * D1^{-y}` is `O_G2`.
//!   Decision: rejects envelopes that unmask to a trivial identity credential element (`CR-04`, `LC-08`).
//!   Dependency: `IPairingCapability` (`scalar_neg`, `g1_mul`, `g1_add`, `g1_is_identity`, `g2_mul`, `g2_add`,
//!   `g2_is_identity`) from [`pairing_capability::pairing_trait`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::IdentityRecoveredCredentialElement { group })`.
//! - `BRANCH-UNWRAP-MATERIAL-VALID`: Condition: secret key and ciphertext validate and recovered `A = C2 * C1^{-x}` and
//!   `B = D2 * D1^{-y}` are both non-identity prime-subgroup elements.
//!   Decision: serializes `A` and `B` in `SourceGroupEncodingFormat::EvmPrecompile` and moves each byte buffer directly into
//!   `SecretWrapper::try_new` under `SecretFormDescriptor::DecryptedCredential` (`SecretCustodyClass::MemoryOnly`) without
//!   copying raw secret bytes.
//!   Dependency: `IPairingCapability` (`scalar_neg`, `g1_mul`, `g1_add`, `encode_g1`, `g2_mul`, `g2_add`, `encode_g2`) from
//!   [`pairing_capability::pairing_trait`] and `SecretWrapper::try_new` from [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(ElGamalCredentialMaterial)`.
//! - `BRANCH-UNWRAP-CLASSICAL-DUAL-OR-INPUT-REFUSAL`: Condition: `params.envelope_algebra` is
//!   `EnvelopeAlgebraIdentifier::DualModuleLweBls12_381`, or `decode_secret_key_product`, `decode_envelope_product`,
//!   `unwrap_envelope_material`, or `CredentialProduct::try_new` refuses its input.
//!   Decision: refuses standalone classical `CredentialProduct` reconstruction on `DualModuleLweBls12_381` (whose dual
//!   credential requires the `Module-LWE` `e_rest` half) and propagates any receipt, subgroup, or identity-recovery refusal
//!   unchanged.
//!   Dependency: `IElGamalEnvelopeCapability` (`decode_secret_key_product`, `decode_envelope_product`,
//!   `unwrap_envelope_material`), `EnvelopeProduct::decode_receipt` from [`protocol_products::envelope_and_pop_forms`], and
//!   `CredentialProduct::try_new` from [`protocol_products::credential_forms`].
//!   Outcome: returns `Err(ElGamalEnvelopeError::ClassicalProductOperationRejectsDualAlgebra { envelope_algebra })` or
//!   propagates `Err(ElGamalEnvelopeError)` unchanged.
//! - `BRANCH-UNWRAP-CLASSICAL-VALID`: Condition: `params.envelope_algebra` is `ElGamalBls12_381` or `ElGamalBn254` compatible
//!   with `params.credential_form` and `self.curve()`, and `recipient_secret_key_product` and `envelope_product` decode and
//!   unmask to non-identity `(A, B)`.
//!   Decision: preserves `parameter_set_digest` from the decoded `ElGamal*EnvelopeView` and encodes `CredentialProduct` via
//!   `CredentialProduct::try_new` under `CredentialProductFormDescriptor::from_credential_form(params.credential_form)`.
//!   Dependency: `IElGamalEnvelopeCapability::unwrap_envelope_material`, `EnvelopeProduct::decode_receipt` from
//!   [`protocol_products::envelope_and_pop_forms`], and `CredentialProduct::try_new` from
//!   [`protocol_products::credential_forms`].
//!   Outcome: returns `Ok(ElGamalClassicalUnwrapOutput)`.
//!
//! Branches (`Debug` and `Drop` across secret-bearing material structs):
//! - `BRANCH-SECRET-MATERIAL-DEBUG-REDACTED`: Condition: `ElGamalSecretKeyMaterial`, `ElGamalDerivedKeypair`,
//!   `ElGamalCredentialMaterial`, `ElGamalWrapCoinsMaterial`, `ElGamalWrappedMaterialOutput`, `ElGamalClassicalWrapOutput`,
//!   or `ElGamalClassicalUnwrapOutput` is formatted via `std::fmt::Debug`.
//!   Decision: emits non-secret curve/algebra/form identifiers and delegates secret fields exclusively to
//!   `SecretWrapper` / `SingleUseWrapper` form-descriptor-only `Debug` and `IPairingCapability::Scalar` limb-redacting
//!   `Debug`, never exposing raw secret or credential bytes.
//!   Dependency: `SecretWrapper::fmt` from [`boundary_wrappers::secret_wrapper`] and `SingleUseWrapper::fmt` from
//!   [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: writes secret-free `Debug` output and returns `std::fmt::Result`.
//! - `BRANCH-SECRET-MATERIAL-DROP-ZEROIZE`: Condition: `ElGamalSecretKeyMaterial` or `ElGamalWrapCoinsMaterial` drops at
//!   scope exit or error unwind.
//!   Decision: overwrites `scalar_x`/`scalar_y` or `coin_rho`/`coin_sigma` in place via `zeroize::Zeroize::zeroize` before
//!   inner `SecretWrapper` and `SingleUseWrapper` buffers zeroize on drop.
//!   Dependency: `zeroize::Zeroize::zeroize`, `SecretWrapper::drop` from [`boundary_wrappers::secret_wrapper`], and
//!   `SingleUseWrapper::drop` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: leaves zero residual scalar or secret wrapper bytes in memory after drop.
//!
//! Branches (`ct_eq`, `eq`, `build_*`, `run_elgamal_envelope_conformance`, and `run_cross_library_elgamal_envelope_parity`, `#[cfg(any(test, feature = "test-support"))]`):
//! - `BRANCH-TEST-CT-EQ-MATCH-AND-MISMATCH`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two instances
//!   of `ElGamalSecretKeyMaterial`, `ElGamalCredentialMaterial`, or `ElGamalWrapCoinsMaterial` are compared via
//!   `subtle::ConstantTimeEq::ct_eq` or `PartialEq::eq`.
//!   Decision: combines constant-time identifier tag comparisons with `S::ct_eq`, `SecretWrapper::ct_eq`, and
//!   `SingleUseWrapper::ct_eq` without early secret-dependent branching, returning `Choice(1)` / `true` when all identifiers
//!   and secret contents match and `Choice(0)` / `false` when any identifier or secret byte differs.
//!   Dependency: `subtle::ConstantTimeEq::ct_eq`, `SecretWrapper::ct_eq` from [`boundary_wrappers::secret_wrapper`], and
//!   `SingleUseWrapper::ct_eq` from [`boundary_wrappers::single_use_wrapper`].
//!   Outcome: returns `subtle::Choice` and `bool` reflecting constant-time equality.
//! - `BRANCH-TEST-BUILDERS-AND-CONFORMANCE-CHECK-SPELLING`: Condition: under `#[cfg(any(test, feature = "test-support"))]`,
//!   caller invokes any `build_*` builder or queries `ElGamalEnvelopeConformanceCheck::name` / `try_from_name`.
//!   Decision: constructs valid owned objects from handed collaborators/borrows and `Option` overrides without `Default`
//!   bounds on generic parameters, and maps every `ElGamalEnvelopeConformanceCheck::ALL` variant to its unique static
//!   lowercase snake-case spelling.
//!   Dependency: `ElGamalEnvelopeCapability::try_new`, `ElGamalPopContext::try_new`, `build_secret_wrapper` from
//!   [`boundary_wrappers::secret_wrapper`], `build_single_use_wrapper` from [`boundary_wrappers::single_use_wrapper`],
//!   `build_credential_product` and `build_single_use_credential_product` from [`protocol_products::credential_forms`], and
//!   `build_envelope_public_key_product`, `build_envelope_secret_key_product`, `build_pop_statement_product`,
//!   `build_envelope_product`, and `build_wrap_coins_product` from [`protocol_products::envelope_and_pop_forms`].
//!   Outcome: returns valid built instances, canonical `&'static str` check spellings, or `UnknownIdentifierName` on unknown
//!   boundary check text.
//! - `BRANCH-CONFORMANCE-RUNNER-VIOLATION`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, tested
//!   `(P, H)` capability pair fails suite-declaration admission, independent dual-secret keygen (`x != y`), identity/subgroup
//!   public-key or PoP rejection, Schnorr PoP completeness or mutation soundness (under `BLS12-381` `G2`-direct MSM or
//!   `BN254` `EIP-197` 3-pair pairing-product verification), `Alternative D` `DualModuleLweBls12_381` pairing-half
//!   extraction/PoP/wrap/unwrap parity, independent wrap-coin (`rho != sigma`) enforcement, classical product wrap/unwrap
//!   round-trip fidelity (preserving unconsumed `SingleUseCredentialProduct` borrows), or cross-algebra/cross-curve isolation
//!   across persisted `payload.regression_cases` and seeded `proptest` samples.
//!   Decision: halts at the violated `ElGamalEnvelopeConformanceCheck` and records secret-free diagnostic context and any
//!   minimized regression fixture in `ElGamalEnvelopeConformanceError`.
//!   Dependency: `ElGamalEnvelopeCapability::try_new` and `IElGamalEnvelopeCapability` methods.
//!   Outcome: returns `Err(ElGamalEnvelopeConformanceError)`.
//! - `BRANCH-CONFORMANCE-RUNNER-PASS`: Condition: tested `(P, H)` capability pair satisfies every
//!   `ElGamalEnvelopeConformanceCheck::ALL` obligation across persisted `payload.regression_cases`, boundary extremes, and
//!   seeded `proptest` samples.
//!   Decision: completes the single-backend `CR-04` and `LC-08` algebraic conformance suite without discrepancy.
//!   Dependency: `ElGamalEnvelopeCapability::try_new` and `IElGamalEnvelopeCapability` methods.
//!   Outcome: returns `Ok(ElGamalEnvelopeConformanceSuccessReturn { cases_verified })`.
//! - `BRANCH-CROSS-LIBRARY-PARITY-MISMATCH-OR-PASS`: Condition: under `#[cfg(any(test, feature = "test-support"))]`, two
//!   curve backends `(P_left, H_left)` and `(P_right, H_right)` for the same `PairingCurveIdentifier` are compared across
//!   identical keygen, Schnorr PoP, and ElGamal wrap/unwrap seed fixtures in `run_cross_library_elgamal_envelope_parity`.
//!   Decision: compares `ElGamalEnvelopeSuiteDeclaration`, `EvmPrecompile` public-key bytes, `SecretWrapper` secret-key
//!   bytes, Schnorr PoP `(R1, s1, R2, s2)` bytes and `verify_schnorr_pop` challenges, ElGamal `(C1, C2, D1, D2)` ciphertext
//!   bytes, `SecretWrapper` wrap-coin bytes, and recovered `DecryptedCredential` `(A, B)` bytes across both backends,
//!   returning `Err(ElGamalEnvelopeConformanceError)` on any byte divergence and
//!   `Ok(CrossLibraryElGamalEnvelopeParitySuccessReturn { cases_verified })` when bit-for-bit identical.
//!   Dependency: `IElGamalEnvelopeCapability` methods and `SecretWrapper::expose_secret_bytes` from
//!   [`boundary_wrappers::secret_wrapper`].
//!   Outcome: returns `Ok(CrossLibraryElGamalEnvelopeParitySuccessReturn)` or `Err(ElGamalEnvelopeConformanceError)`.
