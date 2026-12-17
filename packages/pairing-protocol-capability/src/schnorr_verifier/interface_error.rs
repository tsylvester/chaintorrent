//! Uniquely owned thread-safe secret-free [`SchnorrVerifierError`] and `test-support` conformance and cross-library parity types for [`super`].

#[cfg(any(test, feature = "test-support"))]
use hash_to_scalar_capability::scalar_hash_trait::HashToScalarAlgorithmId;
use hash_to_scalar_capability::scalar_hash_trait::ScalarHashError;
use pairing_capability::pairing_trait::{PairingCapabilityError, PairingCurveIdentifier};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor,
    DeliveryStatementsError, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;

use crate::schnorr_prover::{SchnorrIdentityScope, SchnorrProverError};

use super::interface::{
    SchnorrContractStateSlot, SchnorrFirstMessageSlot, SchnorrVerifierIdentifierDomain,
};
#[cfg(any(test, feature = "test-support"))]
use super::interface_material::{
    SchnorrDecodedMintProof, SchnorrDecodedTransferProof, SchnorrVerifierCapability,
};

/// Uniquely owned secret-free thread-safe error returned by identifier admission, capability construction, and [`super::ISchnorrVerifierCapability`] operations.
///
/// # Examples
///
/// ```
/// // Covers: CR-09, CD-03, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-LEAF
/// // Contract: SchnorrVerifierError renders secret-free Display text, delegates Error::source for reference downcasting on callee variants, and returns None on leaf variants.
/// // Arrange: one callee EnvelopeForms(EmptyProductEncoding) variant and one direct ContractStateMismatch(RecipientPublicKey) leaf variant.
/// // Act: format both via Display and inspect std::error::Error::source.
/// // Assert: callee variant downcasts to EnvelopeFormsError::EmptyProductEncoding and leaf variant renders "recipient_public_key" with source() == None.
/// use std::error::Error;
/// use pairing_protocol_capability::schnorr_verifier::{
///     SchnorrContractStateSlot, SchnorrVerifierError,
/// };
/// use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
///
/// // Arrange
/// let callee = SchnorrVerifierError::EnvelopeForms(EnvelopeFormsError::EmptyProductEncoding);
/// let leaf = SchnorrVerifierError::ContractStateMismatch {
///     slot: SchnorrContractStateSlot::RecipientPublicKey,
/// };
///
/// // Act
/// let callee_text = callee.to_string();
/// let leaf_text = leaf.to_string();
/// let recovered = callee
///     .source()
///     .and_then(|err| err.downcast_ref::<EnvelopeFormsError>())
///     .cloned();
///
/// // Assert
/// assert!(!callee_text.is_empty());
/// assert!(leaf_text.contains("recipient_public_key"));
/// assert_eq!(recovered, Some(EnvelopeFormsError::EmptyProductEncoding));
/// assert!(leaf.source().is_none());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchnorrVerifierError {
    /// Underlying [`EnvelopeFormsError`] surfaced unchanged.
    EnvelopeForms(EnvelopeFormsError),
    /// Underlying [`DeliveryStatementsError`] surfaced unchanged.
    DeliveryStatements(DeliveryStatementsError),
    /// Underlying [`PairingCapabilityError`] surfaced unchanged.
    PairingCapability(PairingCapabilityError),
    /// Underlying [`ScalarHashError`] surfaced unchanged.
    ScalarHash(ScalarHashError),
    /// Underlying [`SchnorrProverError`] surfaced unchanged.
    SchnorrProver(SchnorrProverError),
    /// Boundary text matched no closed variant spelling in `domain`.
    UnknownIdentifierName {
        /// Closed identifier domain that rejected `unrecognized_name`.
        domain: SchnorrVerifierIdentifierDomain,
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
    /// Statement product form descriptor disagreed with the requested mint vs chained-transfer relation mode.
    StatementFormDisagreesWithRelation {
        /// `true` when chained transfer/grant was expected; `false` when unchained mint/replacement was expected.
        expected_chained_transfer: bool,
        /// Rejected [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
    },
    /// Proof product form descriptor disagreed with the expected [`DeliveryProofFormDescriptor`].
    ProofFormDisagreesWithExpected {
        /// Expected [`DeliveryProofFormDescriptor`].
        expected_form: DeliveryProofFormDescriptor,
        /// Actual [`DeliveryProofFormDescriptor`] encountered.
        actual_form: DeliveryProofFormDescriptor,
    },
    /// Operation relation mode (mint/replacement vs `E_o`-chained transfer/grant) disagreed with `purpose`.
    RelationModeDisagreesWithPurpose {
        /// `true` when chained transfer/grant was expected; `false` when unchained mint/replacement was expected.
        expected_chained_transfer: bool,
        /// Actual [`DeliveryPurpose`] encountered.
        purpose: DeliveryPurpose,
    },
    /// Holder-assisted zero-price grant verification (`DeliveryPurpose::Grant`) was refused under `identity_scope` (`CD-08`).
    HolderAssistedGrantRefusedForScope {
        /// Non-asset [`SchnorrIdentityScope`] that refused grant verification.
        identity_scope: SchnorrIdentityScope,
    },
    /// Proof or material struct carried a `curve` disagreeing with the capability's suite curve.
    CurveDisagreement {
        /// Expected suite [`PairingCurveIdentifier`].
        expected_curve: PairingCurveIdentifier,
        /// Actual [`PairingCurveIdentifier`] encountered.
        actual_curve: PairingCurveIdentifier,
    },
    /// Cross-slot [`VerifierForm`] disagreed between statement context and proof material.
    VerifierFormDisagreement {
        /// Expected [`VerifierForm`].
        expected_form: VerifierForm,
        /// Actual [`VerifierForm`] encountered.
        actual_form: VerifierForm,
    },
    /// Cross-slot [`DeliveryPurpose`] disagreed between statement context and proof material or decoded proof receipt.
    PurposeDisagreement {
        /// Expected [`DeliveryPurpose`].
        expected_purpose: DeliveryPurpose,
        /// Actual [`DeliveryPurpose`] encountered.
        actual_purpose: DeliveryPurpose,
    },
    /// `Alternative D` `shared_t3_context_digest` disagreed between statement context and decoded proof.
    SharedT3ContextDigestDisagreement,
    /// `bn254_g2_first_messages` or `bn254_g2_first_messages_evm_bytes` presence (`is_some()`) disagreed with `verifier_form.requires_g2_first_messages()`.
    Bn254G2FirstMessagesPresenceMismatch {
        /// [`VerifierForm`] whose `BN254` `G2` first-message presence invariant was violated.
        verifier_form: VerifierForm,
    },
    /// A `BN254` `G2` first message carried in the proof equaled the group identity `O_G2`.
    IdentityProofFirstMessage {
        /// Closed [`SchnorrFirstMessageSlot`] holding the identity proof commitment.
        slot: SchnorrFirstMessageSlot,
    },
    /// Cached `scalars_be_bytes` or `bn254_g2_first_messages_evm_bytes` disagreed with canonical scalar or `G2` element serialization.
    InconsistentProofMaterialEncoding,
    /// Checked `u32::try_from` or `usize::checked_add` overflowed while framing a `BN254` batching-weight transcript.
    WeightTranscriptLengthOverflow {
        /// Byte length of the component at which checked framing overflowed.
        component_byte_length: usize,
    },
    /// Chained transfer-only contract-state expectation (`AuthorPublicKey` or `PreviousSettledEnvelope`) was supplied on an unchained mint/replacement statement.
    UnexpectedChainedContractStateOnMint {
        /// Disallowed chained [`SchnorrContractStateSlot`].
        slot: SchnorrContractStateSlot,
    },
    /// Decoded statement context, public key, or envelope contradicted the caller's [`super::SchnorrExpectedContractState`] (`CD-03`).
    ContractStateMismatch {
        /// Contradicted [`SchnorrContractStateSlot`].
        slot: SchnorrContractStateSlot,
    },
    /// Reconstructed Schnorr first-message commitment `R'_*` collapsed to the group identity `O`.
    ReconstructedFirstMessageIsIdentity {
        /// Closed [`SchnorrFirstMessageSlot`] whose reconstructed commitment was identity.
        slot: SchnorrFirstMessageSlot,
    },
    /// Recomputed Fiat–Shamir challenge scalar `c'` disagreed with the proof's `challenge_c`.
    ChallengeScalarMismatch,
    /// Single-call `BN254` hash-weighted `8`-pair (`R_M`) or `10`-pair (`R_T`) pairing product did not equal `1_GT`.
    Bn254WeightedPairingEquationFailed,
}

/// Closed identifier naming each `CR-09` and `CD-03` conformance or cross-library parity obligation verified by [`super::run_schnorr_verifier_conformance`] and [`super::run_cross_library_schnorr_verifier_parity`].
///
/// # Examples
///
/// ```
/// // Covers: CR-09, CD-03, BRANCH-TEST-BUILDERS-AND-CHECK-IDENTIFIER, BRANCH-SUITE-DECLARATION-INSPECT-AND-ADMISSION
/// // Contract: SchnorrVerifierConformanceCheck round-trips all eight closed variants by name and tag, and build_schnorr_verifier_suite_declaration builds curve-consistent verifier declarations.
/// // Arrange: SchnorrVerifierConformanceCheck::ContractStateContradictionRejection and BLS12-381 suite declaration overrides.
/// // Act: admit check.name() via try_from_name and build a BLS12-381 SchnorrVerifierSuiteDeclaration.
/// // Assert: ALL has 8 variants, admitted check has tag 8_u8, and built declaration projects Bls12_381 and G2DirectMsm.
/// use pairing_capability::pairing_trait::PairingCurveIdentifier;
/// use pairing_protocol_capability::schnorr_verifier::{
///     SchnorrVerificationForm, SchnorrVerifierConformanceCheck, SchnorrVerifierError,
///     SchnorrVerifierSuiteDeclarationOverrides, build_schnorr_verifier_suite_declaration,
/// };
///
/// // Arrange
/// let check = SchnorrVerifierConformanceCheck::ContractStateContradictionRejection;
///
/// // Act
/// let admitted = SchnorrVerifierConformanceCheck::try_from_name(check.name())?;
/// let decl = build_schnorr_verifier_suite_declaration(SchnorrVerifierSuiteDeclarationOverrides {
///     curve: Some(PairingCurveIdentifier::Bls12_381),
///     ..SchnorrVerifierSuiteDeclarationOverrides::default()
/// });
///
/// // Assert
/// assert_eq!(SchnorrVerifierConformanceCheck::ALL.len(), 8);
/// assert_eq!(admitted, check);
/// assert_eq!(admitted.tag(), 8_u8);
/// assert_eq!(decl.curve(), PairingCurveIdentifier::Bls12_381);
/// assert_eq!(decl.verification_form(), SchnorrVerificationForm::G2DirectMsm);
/// # Ok::<(), SchnorrVerifierError>(())
/// ```
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrVerifierConformanceCheck {
    /// Collaborator declaration/hash admission and pure-lattice / cross-curve form gating (`"collaborator_and_suite_admission"`, tag `1_u8`).
    CollaboratorAndSuiteAdmission,
    /// Valid `Mint` and `Replacement` (`R_M`) dual-form verification acceptance (`"valid_mint_and_replacement_acceptance"`, tag `2_u8`).
    ValidMintAndReplacementAcceptance,
    /// Valid `E_o`-chained `Resale` and `Asset`-scoped `Grant` (`R_T`) dual-form verification acceptance (`"valid_chained_resale_and_asset_grant_acceptance"`, tag `3_u8`).
    ValidChainedResaleAndAssetGrantAcceptance,
    /// `BLS12-381` `Alternative D` `C11a` pairing-half `Mint`, `Replacement`, and `Resale` acceptance (`"alternative_d_conjunctive_pairing_half_acceptance"`, tag `4_u8`).
    AlternativeDConjunctivePairingHalfAcceptance,
    /// `CD-08` `Entitlement`-scoped holder-assisted grant refusal (`"entitlement_scope_grant_refusal"`, tag `5_u8`).
    EntitlementScopeGrantRefusal,
    /// Statement, verification-anchor, and Fiat–Shamir transcript mutation rejection (`"statement_and_transcript_mutation_rejection"`, tag `6_u8`).
    StatementAndTranscriptMutationRejection,
    /// First-message commitment and challenge/response scalar mutation rejection (`"first_message_and_response_mutation_rejection"`, tag `7_u8`).
    FirstMessageAndResponseMutationRejection,
    /// `CD-03` `SchnorrExpectedContractState` contradiction rejection across context, keys, and settled envelopes (`"contract_state_contradiction_rejection"`, tag `8_u8`).
    ContractStateContradictionRejection,
}

/// Named two-arm outcome of [`SchnorrVerifierConformanceCheck::try_from_name`] and `TryFrom<&str>`.
#[cfg(any(test, feature = "test-support"))]
pub type SchnorrVerifierConformanceCheckAdmissionReturn =
    Result<SchnorrVerifierConformanceCheck, SchnorrVerifierError>;

/// Persisted deterministic fixture seed record replayed by [`super::run_schnorr_verifier_conformance`] and [`super::run_cross_library_schnorr_verifier_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrVerifierRegressionCase {
    /// Non-secret diagnostic label identifying this regression fixture.
    pub label: String,
    /// Deterministic base seed byte (`1..=200`) driving valid mint and transfer fixture generation.
    pub seed_byte: u8,
    /// When `true`, exercises `Protocol64` principals and entitlements; otherwise `Evm20` / `EvmUint256`.
    pub use_protocol64_addressing: bool,
    /// Nonzero deterministic mutation delta (`1..=255`) applied during negative mutation checks.
    pub mutation_delta: u8,
}

/// Collaborator dependency slot for [`super::run_schnorr_verifier_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchnorrVerifierConformanceDeps<P, H> {
    /// Admitted [`SchnorrVerifierCapability`] instance under conformance verification.
    pub capability: SchnorrVerifierCapability<P, H>,
}

/// Control parameters slot for [`super::run_schnorr_verifier_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrVerifierConformanceParams {
    /// Expected pairing curve identifier of `deps.capability`.
    pub expected_curve: PairingCurveIdentifier,
    /// Expected Fiat–Shamir hash-to-scalar algorithm identifier of `deps.capability`.
    pub expected_scalar_hash_algorithm: HashToScalarAlgorithmId,
    /// Number of seeded `proptest` samples executed across dual-form verification obligations.
    pub proptest_cases: u32,
    /// Deterministic `32`-byte ChaCha seed driving `proptest` sample generation.
    pub seed: [u8; 32],
}

/// Persisted regression-replay payload slot for [`super::run_schnorr_verifier_conformance`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrVerifierConformancePayload {
    /// Persisted regression fixtures replayed ahead of seeded `proptest` sampling.
    pub regression_cases: Vec<SchnorrVerifierRegressionCase>,
}

/// Success summary returned when [`super::run_schnorr_verifier_conformance`] passes every obligation.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SchnorrVerifierConformanceSuccessReturn {
    /// Total number of persisted regressions, boundary checks, and seeded `proptest` samples verified.
    pub cases_verified: usize,
}

/// Secret-free typed conformance or cross-library parity violation returned by [`super::run_schnorr_verifier_conformance`] and [`super::run_cross_library_schnorr_verifier_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchnorrVerifierConformanceError {
    /// Closed [`SchnorrVerifierConformanceCheck`] obligation that failed.
    pub failed_check: SchnorrVerifierConformanceCheck,
    /// Secret-free diagnostic context describing the violated algebraic, transcript, contract-state, or parity property.
    pub detail: String,
    /// Optional minimized or replayed [`SchnorrVerifierRegressionCase`] triggering the failure.
    pub minimized_regression: Option<Box<SchnorrVerifierRegressionCase>>,
}

/// Named two-arm outcome of [`super::run_schnorr_verifier_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type SchnorrVerifierConformanceReturn =
    Result<SchnorrVerifierConformanceSuccessReturn, SchnorrVerifierConformanceError>;

/// Four-slot standalone function type for [`super::run_schnorr_verifier_conformance`].
#[cfg(any(test, feature = "test-support"))]
pub type SchnorrVerifierConformanceFn<P, H> = fn(
    &SchnorrVerifierConformanceDeps<P, H>,
    SchnorrVerifierConformanceParams,
    SchnorrVerifierConformancePayload,
) -> SchnorrVerifierConformanceReturn;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalConformanceUnitReturn = Result<(), SchnorrVerifierConformanceError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalConformanceDecodedMintReturn<G2, S> =
    Result<SchnorrDecodedMintProof<G2, S>, SchnorrVerifierConformanceError>;

#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalConformanceDecodedTransferReturn<G2, S> =
    Result<SchnorrDecodedTransferProof<G2, S>, SchnorrVerifierConformanceError>;

/// Collaborator dependency slot for [`super::run_cross_library_schnorr_verifier_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrossLibrarySchnorrVerifierParityDeps<PL, HL, PR, HR> {
    /// Left `(PL, HL)` verifier capability backend under cross-library parity verification.
    pub left: SchnorrVerifierCapability<PL, HL>,
    /// Right `(PR, HR)` verifier capability backend under cross-library parity verification.
    pub right: SchnorrVerifierCapability<PR, HR>,
}

/// Control parameters slot for [`super::run_cross_library_schnorr_verifier_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CrossLibrarySchnorrVerifierParityParams {
    /// Shared [`PairingCurveIdentifier`] expected on both `deps.left` and `deps.right`.
    pub expected_curve: PairingCurveIdentifier,
}

/// Deterministic fixture payload slot for [`super::run_cross_library_schnorr_verifier_parity`].
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossLibrarySchnorrVerifierParityPayload {
    /// Seeded fixtures compared for byte, mode-receipt, and acceptance/rejection verdict parity across `left` and `right`.
    pub fixtures: Vec<SchnorrVerifierRegressionCase>,
}

/// Success summary returned when [`super::run_cross_library_schnorr_verifier_parity`] confirms exact cross-library parity.
#[cfg(any(test, feature = "test-support"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CrossLibrarySchnorrVerifierParitySuccessReturn {
    /// Total number of valid and mutated cross-library parity cases verified.
    pub cases_verified: usize,
}

/// Named two-arm outcome of [`super::run_cross_library_schnorr_verifier_parity`].
#[cfg(any(test, feature = "test-support"))]
pub type CrossLibrarySchnorrVerifierParityReturn =
    Result<CrossLibrarySchnorrVerifierParitySuccessReturn, SchnorrVerifierConformanceError>;

/// Four-slot standalone function type for [`super::run_cross_library_schnorr_verifier_parity`].
#[cfg(any(test, feature = "test-support"))]
pub type CrossLibrarySchnorrVerifierParityFn<PL, HL, PR, HR> =
    fn(
        &CrossLibrarySchnorrVerifierParityDeps<PL, HL, PR, HR>,
        CrossLibrarySchnorrVerifierParityParams,
        CrossLibrarySchnorrVerifierParityPayload,
    ) -> CrossLibrarySchnorrVerifierParityReturn;
