//! Secret-free uniquely owned thread-safe [`Lnp22VeVerifierError`] surface for [`super`].

use protocol_products::delivery_statements::{
    DeliveryPurpose, DeliveryStatementFormDescriptor, DeliveryStatementsError, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;

use crate::abdlop_commitment::{AbdlopBindingRegime, AbdlopCommitmentError, FiatShamirStage};
use crate::lnp22_ve_prover::Lnp22VeProverError;
use crate::ntt_ring::LatticeRingError;

use super::interface::Lnp22VeVerificationStage;

/// Secret-free uniquely owned thread-safe error surface for [`super`] closed identifiers, verified delivery receipts,
/// `1`-step unchained statement preparation, fixed-width transcript wire decoding, `ABDLOP` opening/range/trace-garbage
/// checks, `R_p`-linear `E_n` verification, `4`-round `E84` `cSHAKE256-512` QROM Fiat–Shamir replay, and boundary
/// `(DeliveryStatementProduct, DeliveryProofProduct)` verification (`CD-03`, `CR-09`, `X29`, `X31`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, X31, BRANCH-ERROR-DISPLAY-AND-SOURCE
/// // Contract: Lnp22VeVerifierError renders secret-free diagnostics via Display and returns None from Error::source on local variants.
/// // Arrange: Lnp22VeVerifierError::ParallelRepetitionForbidden { requested_executions: 4 }.
/// // Act: format via std::fmt::Display and inspect std::error::Error::source.
/// // Assert: rendered text names requested execution count 4 without secret material and source() is None.
/// use std::error::Error;
/// use lattice_capability::lnp22_ve_verifier::Lnp22VeVerifierError;
///
/// // Arrange
/// let err = Lnp22VeVerifierError::ParallelRepetitionForbidden {
///     requested_executions: 4,
/// };
///
/// // Act
/// let message = err.to_string();
/// let has_source = err.source().is_some();
///
/// // Assert
/// assert!(message.contains('4'));
/// assert!(!has_source);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lnp22VeVerifierError {
    /// Boundary text matched no canonical spelling in [`super::Lnp22VeLinearRelationKind::ALL`].
    UnknownLinearRelationKindName {
        /// Unrecognized boundary spelling supplied to [`super::Lnp22VeLinearRelationKind::try_from_name`].
        unrecognized_name: String,
    },
    /// Boundary text matched no canonical spelling in [`Lnp22VeVerificationStage::ALL`].
    UnknownVerificationStageName {
        /// Unrecognized boundary spelling supplied to [`Lnp22VeVerificationStage::try_from_name`].
        unrecognized_name: String,
    },
    /// `execution_count != SINGLE_PROTOCOL_EXECUTION_COUNT` (`1`) requested forbidden outer parallel repetition `FS[Π^t]` (`X31`).
    ParallelRepetitionForbidden {
        /// Rejected execution count (`!= 1`).
        requested_executions: usize,
    },
    /// Public `transcript_context` byte length exceeded [`super::MAX_VERIFIER_TRANSCRIPT_CONTEXT_BYTES`] (`65_536`).
    TranscriptContextExceedsMaximum {
        /// Inclusive maximum allowed transcript-context byte length (`65_536`).
        max_byte_length: usize,
        /// Rejected transcript-context byte length supplied.
        actual_byte_length: usize,
    },
    /// Public parameters, prepared statement, or proof transcript disagreed with `params.parameters`.
    ParameterSetMismatch,
    /// Public `64`-byte `parameter_set_digest` was all-zero.
    ZeroParameterSetDigest,
    /// Prepared statement `parameter_set_digest` disagreed with `public_parameters.parameter_set_digest()`.
    ParameterSetDigestMismatch,
    /// Supplied [`VerifierForm`] is non-lattice, unadmitted by `params.parameters`, or disagreed between statement and transcript.
    UnsupportedVerifierForm {
        /// Rejected [`VerifierForm`].
        verifier_form: VerifierForm,
    },
    /// [`AbdlopBindingRegime`] disagreed with [`VerifierForm::is_statistically_binding_regime_a`].
    BindingRegimeMismatch {
        /// Expected [`AbdlopBindingRegime`].
        expected_regime: AbdlopBindingRegime,
        /// Actual [`AbdlopBindingRegime`] encountered.
        actual_regime: AbdlopBindingRegime,
    },
    /// Proof transcript [`DeliveryPurpose`] disagreed with prepared statement [`DeliveryPurpose`].
    PurposeMismatch {
        /// Expected [`DeliveryPurpose`] carried on the statement.
        expected_purpose: DeliveryPurpose,
        /// Actual [`DeliveryPurpose`] carried on the proof transcript.
        actual_purpose: DeliveryPurpose,
    },
    /// [`DeliveryPurpose`] is disallowed for the target [`DeliveryStatementFormDescriptor`].
    PurposeDisallowedForStatement {
        /// Target [`DeliveryStatementFormDescriptor`].
        statement_form: DeliveryStatementFormDescriptor,
        /// Rejected [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
    },
    /// `DeliveryPurpose::Grant` was requested under `IdentityScope::Entitlement` or conjunctive hybrid `VerifierForm` (`CD-08`).
    HolderAssistedGrantRefusedForEntitlement {
        /// Rejected grant [`DeliveryPurpose`].
        purpose: DeliveryPurpose,
    },
    /// `Alternative D` conjunctive statement, proof, or receipt lacked a non-zero `shared_t3_context_digest`.
    MissingSharedT3ContextDigest,
    /// Pure-PQ `UnchainedLnp22` statement, proof, or receipt carried an unexpected `shared_t3_context_digest`.
    UnexpectedSharedT3ContextDigest,
    /// `Alternative D` proof `shared_t3_context_digest` disagreed with the companion prepared statement's digest.
    SharedT3ContextDigestMismatch,
    /// One of the `4` `E84` `cSHAKE256-512` round challenge digests was all-zero.
    RoundChallengeDigestZero {
        /// Zero-based offending round index in `0..4`.
        round_index: usize,
    },
    /// Two of the `4` `E84` `cSHAKE256-512` round challenge digests carried identical `64`-byte digests.
    DuplicateRoundChallengeDigest {
        /// Earlier zero-based round index in `0..4`.
        first_index: usize,
        /// Later zero-based round index in `0..4` duplicating `first_index`.
        second_index: usize,
    },
    /// One of the `4` `E84` `cSHAKE256-512` round challenge digests violated `FiatShamirStage::ALL` ordering (`CR-09`, `X31`).
    RoundChallengeStageOrderInvalid {
        /// Expected [`FiatShamirStage`] at `round_index`.
        expected_stage: FiatShamirStage,
        /// Actual [`FiatShamirStage`] observed at `round_index`.
        actual_stage: FiatShamirStage,
        /// Zero-based offending round index in `0..4`.
        round_index: usize,
    },
    /// Proof wire byte length fell outside the expected fixed width or regime bounds (`16_384..=524_288` or `32_768..=1_048_576`).
    ProofWireWidthOutOfBounds {
        /// Active [`AbdlopBindingRegime`] governing the proof byte width.
        binding_regime: AbdlopBindingRegime,
        /// Inclusive minimum permitted proof byte length.
        min_bytes: usize,
        /// Inclusive maximum permitted proof byte length.
        max_bytes: usize,
        /// Actual proof byte length encountered.
        actual_bytes: usize,
    },
    /// Canonical re-serialization of unpacked transcript sections disagreed with `commitment_and_opening_bytes`.
    NonCanonicalTranscriptWireBytes {
        /// Verification stage at which non-canonical wire bytes were detected.
        stage: Lnp22VeVerificationStage,
    },
    /// `CompressingRegimeB` transcript lacked its required high-bits masked-round vector `w_1`.
    MissingRegimeBHighBitsVector,
    /// `StatisticallyBindingRegimeA` transcript carried an unexpected `CompressingRegimeB` `w_1` vector.
    UnexpectedRegimeAHighBitsVector,
    /// Verified `1`-step unchained `R_p`-linear equation count disagreed with [`super::LNP22_VE_LINEAR_EQUATION_COUNT`] (`4`).
    VerifiedEquationCountInvalid {
        /// Expected linear equation count (`4`).
        expected_count: usize,
        /// Actual linear equation count supplied.
        actual_count: usize,
    },
    /// Verified exact (`c_bar = 1, α_slack = 1`) integer norm claim count disagreed with `hint_invariant_kind.exact_norm_claim_count()`.
    VerifiedExactClaimCountInvalid {
        /// Expected active exact norm claim count (`7` or `5`).
        expected_count: usize,
        /// Actual exact norm claim count supplied.
        actual_count: usize,
    },
    /// Replayed `E84` `cSHAKE256-512` chaining digest disagreed with `transcript.round_challenge_digests()[round_index]`.
    QromRoundDigestMismatch {
        /// Lowest offending [`FiatShamirStage`] whose replayed `512`-bit digest disagreed.
        stage: FiatShamirStage,
        /// Zero-based offending round index in `0..4`.
        round_index: usize,
    },
    /// `ChallengeStage`-derived `AbdlopSymmetricChallenge` disagreed with `transcript.challenge()` despite matching `h_4`.
    SymmetricChallengeTranscriptMismatch,
    /// Intact [`EnvelopeFormsError`] surfaced from [`protocol_products::envelope_and_pop_forms`].
    EnvelopeForms(EnvelopeFormsError),
    /// Intact [`DeliveryStatementsError`] surfaced from [`protocol_products::delivery_statements`].
    DeliveryStatements(DeliveryStatementsError),
    /// Intact [`LatticeRingError`] surfaced from [`crate::ntt_ring`].
    LatticeRing(LatticeRingError),
    /// Intact [`AbdlopCommitmentError`] surfaced from [`crate::abdlop_commitment`].
    AbdlopCommitment(AbdlopCommitmentError),
    /// Intact [`Lnp22VeProverError`] surfaced from [`crate::lnp22_ve_prover`].
    Lnp22VeProver(Lnp22VeProverError),
}
