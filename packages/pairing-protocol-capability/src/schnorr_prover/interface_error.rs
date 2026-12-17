//! Uniquely owned thread-safe secret-free [`SchnorrProverError`], move-only pre-commit recovery types [`SchnorrUnconsumedSingleUseInputs`] and [`SchnorrClassicalProveError`], and `test-support` fixture, conformance, and cross-library parity types for [`super`].

use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapperError};
#[cfg(any(test, feature = "test-support"))]
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use hash_to_scalar_capability::scalar_hash_trait::ScalarHashError;
#[cfg(any(test, feature = "test-support"))]
use pairing_capability::pairing_trait::SCALAR_CANONICAL_BYTES;
use pairing_capability::pairing_trait::{
    PairingCapabilityError, PairingCurveIdentifier, PairingGroupIdentifier,
};
use protocol_products::credential_forms::{
    CredentialForm, CredentialFormsError, ReissueWitnessProduct,
};
#[cfg(any(test, feature = "test-support"))]
use protocol_products::delivery_statements::{DeliveryProofProduct, DeliveryStatementProduct};
use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementsError, VerifierForm,
};
use protocol_products::deployment_identity::DeploymentIdentityError;
use protocol_products::envelope_and_pop_forms::{EnvelopeFormsError, WrapCoinsProduct};
#[cfg(any(test, feature = "test-support"))]
use protocol_products::envelope_and_pop_forms::{EnvelopeProduct, EnvelopePublicKeyProduct};
use protocol_products::key_commitment::KeyCommitmentError;

use crate::elgamal_envelope::ElGamalEnvelopeError;

#[cfg(any(test, feature = "test-support"))]
use super::interface::SchnorrStatementContext;
use super::interface::{
    SchnorrContextField, SchnorrIdentityScope, SchnorrMintEquationSlot,
    SchnorrProverIdentifierDomain, SchnorrSecretSlot, SchnorrTransferEquationSlot,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_material::{
    SchnorrMintProofMaterial, SchnorrMintStatementMaterial, SchnorrProverCapability,
    SchnorrTransferProofMaterial, SchnorrTransferStatementMaterial, SchnorrVerificationAnchor,
};

/// Uniquely owned secret-free thread-safe error returned by identifier admission, statement context construction, capability construction, and [`super::ISchnorrProverCapability`] operations.
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-LEAF
/// // Contract: SchnorrProverError formats secret-free Display text, delegates Error::source on callee variants, and returns None on leaf variants.
/// // Arrange: one callee SingleUseWrapper variant and one direct DuplicateWrapCoinScalars leaf variant.
/// // Act: format both via Display and inspect std::error::Error::source.
/// // Assert: callee variant downcasts to SingleUseWrapperError::ZeroDeclaredByteLength and leaf variant returns None.
/// use std::error::Error;
/// use boundary_wrappers::single_use_wrapper::SingleUseWrapperError;
/// use pairing_protocol_capability::schnorr_prover::SchnorrProverError;
///
/// // Arrange
/// let callee = SchnorrProverError::SingleUseWrapper(SingleUseWrapperError::ZeroDeclaredByteLength);
/// let leaf = SchnorrProverError::DuplicateWrapCoinScalars;
///
/// // Act
/// let callee_text = callee.to_string();
/// let leaf_text = leaf.to_string();
/// let source = callee
///     .source()
///     .and_then(|err| err.downcast_ref::<SingleUseWrapperError>())
///     .cloned();
///
/// // Assert
/// assert!(!callee_text.is_empty());
/// assert!(leaf_text.contains("coin"));
/// assert_eq!(source, Some(SingleUseWrapperError::ZeroDeclaredByteLength));
/// assert!(leaf.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchnorrProverError {
    /// Underlying [`SingleUseWrapperError`] surfaced unchanged.
    SingleUseWrapper(SingleUseWrapperError),
    /// Underlying [`DeploymentIdentityError`] surfaced unchanged.
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`KeyCommitmentError`] surfaced unchanged.
    KeyCommitment(KeyCommitmentError),
    /// Underlying [`CredentialFormsError`] surfaced unchanged.
    CredentialForms(CredentialFormsError),
    /// Underlying [`EnvelopeFormsError`] surfaced unchanged.
    EnvelopeForms(EnvelopeFormsError),
    /// Underlying [`DeliveryStatementsError`] surfaced unchanged.
    DeliveryStatements(DeliveryStatementsError),
    /// Underlying [`PairingCapabilityError`] surfaced unchanged.
    PairingCapability(PairingCapabilityError),
    /// Underlying [`ScalarHashError`] surfaced unchanged.
    ScalarHash(ScalarHashError),
    /// Underlying [`ElGamalEnvelopeError`] surfaced unchanged.
    ElGamalEnvelope(ElGamalEnvelopeError),
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: SchnorrProverIdentifierDomain,
        /// Unrecognized boundary identifier text.
        unrecognized_name: String,
    },
    /// Supplied [`VerifierForm`] does not use a pairing Schnorr verifier (`Lnp22Ve*`).
    NonPairingVerifierForm {
        /// Rejected pure-lattice [`VerifierForm`].
        verifier_form: VerifierForm,
    },
    /// Pairing [`VerifierForm`] is incompatible with the capability's `curve`.
    VerifierFormIncompatibleWithCurve {
        /// Suite [`PairingCurveIdentifier`].
        curve: PairingCurveIdentifier,
        /// Cross-curve or unsupported [`VerifierForm`].
        verifier_form: VerifierForm,
    },
    /// `Alternative D` conjunctive [`VerifierForm`] was requested under [`SchnorrIdentityScope::Asset`].
    AlternativeDRequiresEntitlementScope {
        /// Conjunctive [`VerifierForm`].
        verifier_form: VerifierForm,
        /// Rejected non-entitlement [`SchnorrIdentityScope`].
        identity_scope: SchnorrIdentityScope,
    },
    /// Decoded post-quantum anchor scheme wire code was not `ML-DSA-87` (`0x0001`).
    NonMlDsa87PqAnchorScheme {
        /// Actual rejected `u16` signature-scheme wire code.
        actual_scheme_wire_code: u16,
    },
    /// Standalone classical `prove_classical_mint` or `prove_classical_transfer` rejected conjunctive `Alternative D` [`VerifierForm`].
    ClassicalProofOperationRejectsConjunctiveForm {
        /// Rejected conjunctive [`VerifierForm`].
        verifier_form: VerifierForm,
    },
    /// Holder-assisted zero-price grant authorship (`DeliveryPurpose::Grant`) was refused under `identity_scope` (`CD-08`).
    HolderAssistedGrantRefusedForScope {
        /// Non-asset [`SchnorrIdentityScope`] that refused grant authorship.
        identity_scope: SchnorrIdentityScope,
    },
    /// Operation relation mode (mint/replacement vs `E_o`-chained transfer/grant) disagreed with `purpose`.
    RelationModeDisagreesWithPurpose {
        /// `true` when chained transfer/grant was expected; `false` when unchained mint/replacement was expected.
        expected_chained_transfer: bool,
        /// Actual [`DeliveryPurpose`] encountered.
        purpose: DeliveryPurpose,
    },
    /// Statement context `chain_id` was `0`.
    ZeroChainId,
    /// Statement context `expiry_unix_seconds` was `0`.
    ZeroSettlementExpiry,
    /// Statement context or verification anchor component `field` was all-zero.
    ZeroContextComponent {
        /// Closed [`SchnorrContextField`] that was all-zero.
        field: SchnorrContextField,
    },
    /// Principal frame widths (`Evm20` vs `Protocol64`) disagreed across `entitlement_contract`, `author_principal`, and `recipient_principal`.
    PrincipalWidthDisagreement,
    /// Entitlement frame widths (`EvmUint256` vs `Protocol64`) disagreed between `source_entitlement` and `target_entitlement`.
    EntitlementWidthDisagreement,
    /// Principal addressing width (`Evm20`/`Protocol64`) was paired with an incompatible entitlement width (`Protocol64`/`EvmUint256`).
    IncompatiblePrincipalAndEntitlementWidths,
    /// `(source_entitlement, target_entitlement)` equality/inequality violated `purpose` (`Grant` requires `!=`; `Mint`/`Resale`/`Replacement` require `==`).
    EntitlementTransitionViolation {
        /// [`DeliveryPurpose`] whose entitlement transition invariant was violated.
        purpose: DeliveryPurpose,
    },
    /// `(old_interval, new_interval)` violated `purpose` progression (`(0, 0)` on `Mint`, `new == 0` on `Grant`, `old + 1 == new` on `Resale`/`Replacement`).
    IntervalTransitionViolation {
        /// [`DeliveryPurpose`] whose interval transition failed.
        purpose: DeliveryPurpose,
        /// Supplied `old_interval`.
        old_interval: u64,
        /// Supplied `new_interval`.
        new_interval: u64,
    },
    /// `author_principal == recipient_principal` on `Resale` or `Grant`.
    SelfTransferPrincipalDisallowed {
        /// [`DeliveryPurpose`] forbidding self-transfer.
        purpose: DeliveryPurpose,
    },
    /// `shared_t3_context_digest` presence (`is_some()`) disagreed with `verifier_form.is_conjunctive_hybrid()`.
    SharedT3ContextDigestPresenceMismatch {
        /// [`VerifierForm`] whose `shared_t3_context_digest` presence requirement was violated.
        verifier_form: VerifierForm,
    },
    /// `previous_envelope_digest` presence (`is_some()`) disagreed with `purpose.chains_previous_envelope_in_schnorr()`.
    PreviousEnvelopeDigestPresenceMismatch {
        /// [`DeliveryPurpose`] whose `previous_envelope_digest` presence requirement was violated.
        purpose: DeliveryPurpose,
    },
    /// Material struct carried a `curve` disagreeing with the capability's suite curve.
    CurveDisagreement {
        /// Expected suite [`PairingCurveIdentifier`].
        expected_curve: PairingCurveIdentifier,
        /// Actual [`PairingCurveIdentifier`] encountered.
        actual_curve: PairingCurveIdentifier,
    },
    /// Cross-slot [`VerifierForm`] disagreed between anchor, context, or statement.
    VerifierFormDisagreement {
        /// Expected [`VerifierForm`].
        expected_form: VerifierForm,
        /// Actual [`VerifierForm`] encountered.
        actual_form: VerifierForm,
    },
    /// Cross-slot [`SchnorrIdentityScope`] disagreed between anchor, context, target slices, or statement.
    IdentityScopeDisagreement {
        /// Expected [`SchnorrIdentityScope`].
        expected_scope: SchnorrIdentityScope,
        /// Actual [`SchnorrIdentityScope`] encountered.
        actual_scope: SchnorrIdentityScope,
    },
    /// Cross-slot [`CredentialForm`] disagreed between parameter set, context, witness, or statement.
    CredentialFormDisagreement {
        /// Expected [`CredentialForm`].
        expected_form: CredentialForm,
        /// Actual [`CredentialForm`] encountered.
        actual_form: CredentialForm,
    },
    /// Reconstructed [`super::SchnorrStatementContext`] disagreed with `statement_product` form or caller `expected_context`.
    StatementContextDisagreesWithProduct,
    /// Cross-slot `parameter_set_digest` disagreed across anchor, context, parameter set, witness, wrap coins, or envelopes.
    ParameterSetDigestDisagreement,
    /// Embedded `EnvelopePublicKeyProduct` `suite_id` disagreed with the delivery statement's `suite_id`.
    SuiteIdDisagreement,
    /// Chained transfer `previous_envelope` (`E_o`) equaled `new_envelope` (`E_n`).
    UnchangedChainedEnvelope,
    /// Parameter-set or anchor generator `g1` or `g2` differed from the pairing capability's canonical generator.
    ParameterSetGeneratorMismatch {
        /// Source group (`G1` or `G2`) whose canonical generator check failed.
        group: PairingGroupIdentifier,
    },
    /// Verification-anchor element (`g1`, `u0`, `u1`, `g2`, or `hpub`) was the group identity `O`.
    IdentityAnchorElement {
        /// Source group (`G1` or `G2`) holding the identity anchor element.
        group: PairingGroupIdentifier,
    },
    /// Boneh–Boyen identity target point `F_I = u0 · u1^I` equaled `O_G1`.
    IdentityTargetPointIsIdentity,
    /// Author or recipient public-key element in `group` was the group identity `O`.
    IdentityPublicKeyElement {
        /// Source group (`G1` or `G2`) holding the identity public-key point.
        group: PairingGroupIdentifier,
    },
    /// Prior or newly delivered ElGamal envelope ciphertext element in `group` was the group identity `O`.
    IdentityEnvelopeElement {
        /// Source group (`G1` or `G2`) holding the identity ciphertext point.
        group: PairingGroupIdentifier,
    },
    /// Target entitlement byte slice length fell outside `MIN_BB1_IDENTITY_COMPONENT_BYTES..=MAX_BB1_IDENTITY_COMPONENT_BYTES`.
    IdentityComponentLengthOutOfBounds {
        /// Minimum permitted identity component byte length (`1`).
        min_bytes: usize,
        /// Maximum permitted identity component byte length (`512`).
        max_bytes: usize,
        /// Actual byte length supplied.
        actual_bytes: usize,
    },
    /// Cached `EvmPrecompile` or `SecretWrapper` bytes disagreed with canonical element serialization or `Bb1BoundIdentity` `u0 · u1^I`.
    InconsistentMaterialEncoding,
    /// Single-use nonce seed carried non-secret [`SingleUseFormDescriptor::PublicUnscoped`].
    PublicSingleUseSeedRejected {
        /// Target [`SchnorrSecretSlot`] that refused the public single-use wrapper.
        slot: SchnorrSecretSlot,
        /// Rejected non-secret [`SingleUseFormDescriptor`].
        actual_form: SingleUseFormDescriptor,
    },
    /// Secret wrapper or seed carried a [`SecretFormDescriptor`] incompatible with `(slot, is_wide)`.
    SecretSeedFormMismatch {
        /// Target [`SchnorrSecretSlot`].
        slot: SchnorrSecretSlot,
        /// Canonical expected [`SecretFormDescriptor`] for `(slot, is_wide)`.
        expected_form: SecretFormDescriptor,
        /// Rejected actual [`SecretFormDescriptor`].
        actual_form: SecretFormDescriptor,
    },
    /// Witness scalar in `slot` equaled `0 mod r`.
    ZeroWitnessScalar {
        /// Closed [`SchnorrSecretSlot`] holding the zero witness scalar.
        slot: SchnorrSecretSlot,
    },
    /// Author `G1` and `G2` ElGamal secret scalars were equal (`x_s == y_s`).
    DuplicateAuthorSecretScalars,
    /// `G1` and `G2` ElGamal wrap coins were equal (`rho == sigma`).
    DuplicateWrapCoinScalars,
    /// Two blinding nonces `first_slot` and `second_slot` were equal under constant-time comparison.
    DuplicateBlindingNonceScalars {
        /// Earlier [`SchnorrSecretSlot`] in nonce order.
        first_slot: SchnorrSecretSlot,
        /// Later [`SchnorrSecretSlot`] whose nonce scalar equaled `first_slot`.
        second_slot: SchnorrSecretSlot,
    },
    /// Derived, decrypted, or reissued credential point `A` (`G1`) or `B` (`G2`) collapsed to the group identity `O`.
    DegenerateCredentialPoint {
        /// Source group (`G1` or `G2`) in which the degenerate credential point occurred.
        group: PairingGroupIdentifier,
    },
    /// Decrypted and reissued transfer credential `(A_n, B_n)` failed `e(A_n, g2) · e(-g1, hpub) · e(-F_I, B_n) == 1_GT`.
    InvalidCredentialPairingEquation,
    /// Mint or replacement witness failed `R_M` source-group equation `equation`.
    MintWitnessEquationViolation {
        /// Violated [`SchnorrMintEquationSlot`].
        equation: SchnorrMintEquationSlot,
    },
    /// Chained resale or grant witness failed `R_T` source-group equation `equation`.
    TransferWitnessEquationViolation {
        /// Violated [`SchnorrTransferEquationSlot`].
        equation: SchnorrTransferEquationSlot,
    },
    /// First-message Schnorr commitment `R_*` in `group` collapsed to the group identity `O`.
    IdentityFirstMessageCommitment {
        /// Source group (`G1` or `G2`) holding the identity first-message commitment.
        group: PairingGroupIdentifier,
    },
    /// Checked `u32::try_from` or `usize::checked_add` overflowed while framing an identity or Fiat–Shamir challenge transcript.
    TranscriptLengthOverflow {
        /// Byte length of the component at which checked framing overflowed.
        component_byte_length: usize,
    },
    /// Schnorr scalar response `s_w = k_w + c * w` for `slot` equaled `0 mod r`.
    ZeroSchnorrResponseScalar {
        /// Closed [`SchnorrSecretSlot`] whose Schnorr response was zero.
        slot: SchnorrSecretSlot,
    },
}

/// Move-only `!Clone` container holding unconsumed single-use witness and wrap-coin boundary products recovered on [`SchnorrClassicalProveError`].
pub struct SchnorrUnconsumedSingleUseInputs {
    /// Unconsumed [`ReissueWitnessProduct`] (`Some` on every pre-commit refusal and first-commit refusal; `None` only if `wrap_coins.commit` fails after witness commit).
    pub unconsumed_reissue_witness: Option<ReissueWitnessProduct>,
    /// Unconsumed [`WrapCoinsProduct`] recovered intact by move.
    pub unconsumed_wrap_coins: WrapCoinsProduct,
}

/// Move-only `!Clone` pre-commit single-use recovery error returned by [`super::ISchnorrProverCapability::prove_classical_mint`] and [`super::ISchnorrProverCapability::prove_classical_transfer`].
pub struct SchnorrClassicalProveError {
    pub(super) reason: SchnorrProverError,
    pub(super) unconsumed: Box<SchnorrUnconsumedSingleUseInputs>,
}

/// End-to-end cryptographically valid `R_M` mint or replacement fixture bundle exposing public verification-anchor, statement, and proof values without naming `credential_forms`, `bb1_kem`, `elgamal_envelope`, or `boundary_wrappers` types.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrValidMintFixture<G1, G2, S> {
    /// Resolved public [`SchnorrVerificationAnchor`] `(g1, g2, hpub_g2, target_point_f_i_g1)`.
    pub anchor: SchnorrVerificationAnchor<G1, G2>,
    /// Validated [`SchnorrStatementContext`].
    pub statement_context: SchnorrStatementContext,
    /// Decoded [`SchnorrMintStatementMaterial`].
    pub statement_material: SchnorrMintStatementMaterial<G1, G2>,
    /// Canonically encoded [`DeliveryStatementProduct`].
    pub statement_product: DeliveryStatementProduct,
    /// Embedded recipient [`EnvelopePublicKeyProduct`] matching `statement_product`.
    pub recipient_public_key_product: EnvelopePublicKeyProduct,
    /// Embedded newly delivered [`EnvelopeProduct`] `E_n` matching `statement_product`.
    pub new_envelope_product: EnvelopeProduct,
    /// Proved [`SchnorrMintProofMaterial`].
    pub proof_material: SchnorrMintProofMaterial<G1, G2, S>,
    /// Canonically encoded [`DeliveryProofProduct`].
    pub proof_product: DeliveryProofProduct,
}

/// End-to-end cryptographically valid `E_o`-chained `R_T` resale or `Asset`-scoped grant fixture bundle exposing public verification-anchor, statement, and proof values without naming `credential_forms`, `bb1_kem`, `elgamal_envelope`, or `boundary_wrappers` types.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrValidTransferFixture<G1, G2, S> {
    /// Resolved public [`SchnorrVerificationAnchor`] `(g1, g2, hpub_g2, target_point_f_i_g1)`.
    pub anchor: SchnorrVerificationAnchor<G1, G2>,
    /// Validated [`SchnorrStatementContext`].
    pub statement_context: SchnorrStatementContext,
    /// Decoded [`SchnorrTransferStatementMaterial`].
    pub statement_material: SchnorrTransferStatementMaterial<G1, G2>,
    /// Canonically encoded [`DeliveryStatementProduct`].
    pub statement_product: DeliveryStatementProduct,
    /// Embedded author [`EnvelopePublicKeyProduct`] matching `statement_product`.
    pub author_public_key_product: EnvelopePublicKeyProduct,
    /// Embedded recipient [`EnvelopePublicKeyProduct`] matching `statement_product`.
    pub recipient_public_key_product: EnvelopePublicKeyProduct,
    /// Embedded prior settled [`EnvelopeProduct`] `E_o` matching `statement_product`.
    pub previous_envelope_product: EnvelopeProduct,
    /// Embedded newly delivered [`EnvelopeProduct`] `E_n` matching `statement_product`.
    pub new_envelope_product: EnvelopeProduct,
    /// Proved [`SchnorrTransferProofMaterial`].
    pub proof_material: SchnorrTransferProofMaterial<G1, G2, S>,
    /// Canonically encoded [`DeliveryProofProduct`].
    pub proof_product: DeliveryProofProduct,
}

/// Closed identifier naming each `CR-09`, `CD-01`, and `CD-02` conformance or cross-library byte-parity obligation verified by [`super::run_schnorr_prover_conformance`] and [`super::run_cross_library_schnorr_prover_parity`].
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-TEST-CT-EQ-AND-BUILDERS
/// // Contract: SchnorrProverConformanceCheck maps all eight closed variants to distinct snake-case spellings and tags, and build_schnorr_prover_suite_declaration builds curve-consistent declarations.
/// // Arrange: SchnorrProverConformanceCheck::MintAndReplacementRelationEnforcement and BLS12-381 suite overrides.
/// // Act: project name() and tag(), round-trip via try_from_name, and build a BLS12-381 SchnorrProverSuiteDeclaration.
/// // Assert: ALL has 8 variants, spelling round-trips with tag 4_u8, and built declaration projects Bls12_381.
/// use pairing_capability::pairing_trait::PairingCurveIdentifier;
/// use pairing_protocol_capability::schnorr_prover::{
///     SchnorrProverConformanceCheck, SchnorrProverError,
///     SchnorrProverSuiteDeclarationOverrides, build_schnorr_prover_suite_declaration,
/// };
///
/// // Arrange
/// let check = SchnorrProverConformanceCheck::MintAndReplacementRelationEnforcement;
///
/// // Act
/// let admitted = SchnorrProverConformanceCheck::try_from_name(check.name())?;
/// let decl = build_schnorr_prover_suite_declaration(SchnorrProverSuiteDeclarationOverrides {
///     curve: Some(PairingCurveIdentifier::Bls12_381),
///     ..SchnorrProverSuiteDeclarationOverrides::default()
/// });
///
/// // Assert
/// assert_eq!(SchnorrProverConformanceCheck::ALL.len(), 8);
/// assert_eq!(admitted, check);
/// assert_eq!(admitted.tag(), 4_u8);
/// assert_eq!(decl.curve(), PairingCurveIdentifier::Bls12_381);
/// # Ok::<(), SchnorrProverError>(())
/// ```
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrProverConformanceCheck {
    /// Collaborator declaration/hash admission and pure-lattice / cross-curve form gating (`"collaborator_and_suite_admission"`, tag `1_u8`).
    CollaboratorAndSuiteAdmission,
    /// Verification-anchor `F_I = u0 · u1^I` domain-separated `Asset` vs `Entitlement` identity binding (`"verification_anchor_identity_binding"`, tag `2_u8`).
    VerificationAnchorIdentityBinding,
    /// Injective Fiat–Shamir transcript determinism, `R_M` vs `R_T` domain isolation, and per-field mutation sensitivity (`"challenge_transcript_determinism_and_sensitivity"`, tag `3_u8`).
    ChallengeTranscriptDeterminismAndSensitivity,
    /// Five-equation `R_M` (`Mint`, `Replacement`) completeness, witness-equation refusal, and pairwise-distinct 4-nonce enforcement (`"mint_and_replacement_relation_enforcement"`, tag `4_u8`).
    MintAndReplacementRelationEnforcement,
    /// Six-equation `E_o`-chained `R_T` (`Resale`, `Asset`-scoped `Grant`) completeness, pairing/equation refusal, and pairwise-distinct 5-nonce enforcement (`"chained_resale_and_asset_grant_enforcement"`, tag `5_u8`).
    ChainedResaleAndAssetGrantEnforcement,
    /// `CD-08` `Entitlement`-scoped grant refusal and pre-commit refusal move recovery of unconsumed single-use products (`"entitlement_grant_refusal_and_single_use_recovery"`, tag `6_u8`).
    EntitlementGrantRefusalAndSingleUseRecovery,
    /// Non-consuming `Alternative D` `BLS12-381` `C11a` pairing-half borrow proving across `Mint`, `Replacement`, and `Resale` (`"alternative_d_conjunctive_pairing_half_borrow_proving"`, tag `7_u8`).
    AlternativeDConjunctivePairingHalfBorrowProving,
    /// Bit-for-bit cross-library byte parity across anchor, transcript, challenge, responses, `BN254` `G2` first messages, and `DeliveryProofProduct` receipts (`"cross_library_byte_parity"`, tag `8_u8`).
    CrossLibraryByteParity,
}

/// Named two-arm outcome of [`SchnorrProverConformanceCheck::try_from_name`] and `TryFrom<&str>`.
#[cfg(any(test, feature = "test-support"))]
pub type SchnorrProverConformanceCheckAdmissionReturn =
    Result<SchnorrProverConformanceCheck, SchnorrProverError>;

/// Persisted deterministic scalar-seed fixture replayed by [`super::run_schnorr_prover_conformance`] and [`super::run_cross_library_schnorr_prover_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrProverRegressionCase {
    /// Non-secret diagnostic label identifying this regression fixture.
    pub label: String,
    /// Canonical `32`-byte big-endian seed for Boneh–Boyen master scalar `alpha`.
    pub master_alpha_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for Boneh–Boyen issuance scalar `r`.
    pub issuance_r_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for author `G1` secret scalar `x_s`.
    pub author_x_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for author `G2` secret scalar `y_s` (`!= author_x_seed`).
    pub author_y_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for recipient `G1` secret scalar `x_b`.
    pub recipient_x_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for recipient `G2` secret scalar `y_b` (`!= recipient_x_seed`).
    pub recipient_y_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for transfer rerandomization scalar `s`.
    pub rerandomization_s_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for `G1` wrap coin `rho`.
    pub coin_rho_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Canonical `32`-byte big-endian seed for `G2` wrap coin `sigma` (`!= coin_rho_seed`).
    pub coin_sigma_seed: [u8; SCALAR_CANONICAL_BYTES],
    /// Five pairwise-distinct canonical `32`-byte blinding-nonce seeds.
    pub nonce_seeds: [[u8; SCALAR_CANONICAL_BYTES]; 5],
}

/// Collaborator dependency slot for [`super::run_schnorr_prover_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrProverConformanceDeps<P, H> {
    /// Admitted [`SchnorrProverCapability`] instance under conformance verification.
    pub capability: SchnorrProverCapability<P, H>,
}

/// Control parameters slot for [`super::run_schnorr_prover_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrProverConformanceParams {
    /// Expected pairing curve identifier of `deps.capability`.
    pub expected_curve: PairingCurveIdentifier,
    /// Expected Fiat–Shamir hash-to-scalar algorithm identifier of `deps.capability`.
    pub expected_scalar_hash_algorithm: HashToScalarAlgorithmId,
    /// Number of seeded `proptest` samples executed across mint and transfer proving obligations.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` sample generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload slot for [`super::run_schnorr_prover_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrProverConformancePayload {
    /// Persisted regression fixtures replayed ahead of seeded `proptest` sampling.
    pub regression_cases: Vec<SchnorrProverRegressionCase>,
}

/// Success summary returned when [`super::run_schnorr_prover_conformance`] passes every obligation.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrProverConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary checks, and seeded `proptest` samples verified.
    pub cases_verified: usize,
}

/// Secret-free typed conformance or cross-library byte-parity violation returned by [`super::run_schnorr_prover_conformance`] and [`super::run_cross_library_schnorr_prover_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrProverConformanceError {
    /// Closed [`SchnorrProverConformanceCheck`] obligation that failed.
    pub failed_check: SchnorrProverConformanceCheck,
    /// Secret-free diagnostic context describing the violated algebraic, transcript, or parity property.
    pub detail: String,
    /// Optional minimized or replayed [`SchnorrProverRegressionCase`] triggering the failure.
    pub minimized_regression: Option<Box<SchnorrProverRegressionCase>>,
}

/// Named two-arm outcome of [`super::run_schnorr_prover_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type SchnorrProverConformanceReturn =
    Result<SchnorrProverConformanceSuccessReturn, SchnorrProverConformanceError>;

/// Four-slot standalone function type for [`super::run_schnorr_prover_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type SchnorrProverConformanceFn<P, H> = fn(
    &SchnorrProverConformanceDeps<P, H>,
    SchnorrProverConformanceParams,
    SchnorrProverConformancePayload,
) -> SchnorrProverConformanceReturn;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalConformanceUnitReturn = Result<(), SchnorrProverConformanceError>;

/// Collaborator dependency slot for [`super::run_cross_library_schnorr_prover_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossLibrarySchnorrProverParityDeps<PL, HL, PR, HR> {
    /// Left `(PL, HL)` capability backend under cross-library byte-parity verification.
    pub left: SchnorrProverCapability<PL, HL>,
    /// Right `(PR, HR)` capability backend under cross-library byte-parity verification.
    pub right: SchnorrProverCapability<PR, HR>,
}

/// Control parameters slot for [`super::run_cross_library_schnorr_prover_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CrossLibrarySchnorrProverParityParams {
    /// Shared [`PairingCurveIdentifier`] expected on both `deps.left` and `deps.right`.
    pub expected_curve: PairingCurveIdentifier,
}

/// Deterministic fixture payload slot for [`super::run_cross_library_schnorr_prover_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossLibrarySchnorrProverParityPayload {
    /// Seeded mint, replacement, resale, and grant fixtures compared bit-for-bit across `left` and `right`.
    pub fixtures: Vec<SchnorrProverRegressionCase>,
}

/// Success summary returned when [`super::run_cross_library_schnorr_prover_parity`] confirms bit-for-bit byte parity.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CrossLibrarySchnorrProverParitySuccessReturn {
    /// Total number of cross-library mint, replacement, resale, and grant parity cases verified.
    pub cases_verified: usize,
}

/// Named two-arm outcome of [`super::run_cross_library_schnorr_prover_parity`].
#[cfg(any(test, feature = "test-support"))]
pub type CrossLibrarySchnorrProverParityReturn =
    Result<CrossLibrarySchnorrProverParitySuccessReturn, SchnorrProverConformanceError>;

/// Four-slot standalone function type for [`super::run_cross_library_schnorr_prover_parity`].
#[cfg(any(test, feature = "test-support"))]
pub type CrossLibrarySchnorrProverParityFn<PL, HL, PR, HR> =
    fn(
        &CrossLibrarySchnorrProverParityDeps<PL, HL, PR, HR>,
        CrossLibrarySchnorrProverParityParams,
        CrossLibrarySchnorrProverParityPayload,
    ) -> CrossLibrarySchnorrProverParityReturn;
