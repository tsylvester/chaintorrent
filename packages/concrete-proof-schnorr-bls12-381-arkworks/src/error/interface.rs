//! Public closed failure-classification identifiers, uniquely owned thread-safe [`SchnorrBls12_381ArkworksError`], move-only single-use recovery envelope [`SchnorrBls12_381ArkworksFailure`], and four-slot lifting signature types for [`super`].

use chain_forms_port::declaration::ChainFormsDeclarationError;
use chain_forms_port::error::ChainFormsError;
use entropy_port::declaration::EntropyDeclarationError;
use entropy_port::error::EntropyError;
use envelope_port::declaration::EnvelopeDeclarationError;
use envelope_port::error::EnvelopeError;
use hashing_port::declaration::HashingDeclarationError;
use hashing_port::error::HashingError;
use kem_port::declaration::KemDeclarationError;
use kem_port::error::KemError;
use proof_port::declaration::{
    DeliveryProofCollaboratorRole, DeliveryProofCrossSlotRelation, DeliveryProofDeclarationError,
    DeliveryProofInputSlot, DeliveryProofOperationKind,
};
use proof_port::error::{
    DeliveryProofError, DeliveryProofErrorContext, DeliveryProofUnconsumedInputs,
};

use crate::declaration::SchnorrBls12_381ArkworksDeclarationError;

/// Closed slot-encoding refusal kind classifying concrete input-slot decoding refusals without vendor or algebraic-capability leakage (`CD-01`, `CD-02`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CR-09, BRANCH-CLOSED-SET-ORDER, BRANCH-CLASSIFICATION-SPELLING-AND-DISPLAY
/// // Contract: SchnorrBls12_381ArkworksSlotRefusalKind::ALL enumerates all six closed variants in strictly ascending Ord order with distinct canonical snake-case spellings and matching Display output.
/// // Arrange: SchnorrBls12_381ArkworksSlotRefusalKind::ALL and a BTreeSet collected in reverse order.
/// // Act: project canonical spellings via name() and Display, and collect reversed ALL into a BTreeSet.
/// // Assert: spellings match canonical snake-case literals, Display matches name(), ALL is strictly ascending, and BTreeSet iteration reproduces ALL.
/// use std::collections::BTreeSet;
///
/// use concrete_proof_schnorr_bls12_381_arkworks::error::SchnorrBls12_381ArkworksSlotRefusalKind;
///
/// // Arrange
/// let all = SchnorrBls12_381ArkworksSlotRefusalKind::ALL;
///
/// // Act
/// let spellings = all.map(SchnorrBls12_381ArkworksSlotRefusalKind::name);
/// let displayed: Vec<String> = all.iter().map(ToString::to_string).collect();
/// let ordered: Vec<SchnorrBls12_381ArkworksSlotRefusalKind> = all
///     .into_iter()
///     .rev()
///     .collect::<BTreeSet<SchnorrBls12_381ArkworksSlotRefusalKind>>()
///     .into_iter()
///     .collect();
///
/// // Assert
/// assert_eq!(
///     spellings,
///     [
///         "malformed_encoding",
///         "unexpected_byte_width",
///         "non_canonical_group_element",
///         "subgroup_check_failed",
///         "scalar_out_of_range",
///         "unexpected_form_descriptor",
///     ]
/// );
/// assert_eq!(displayed, spellings);
/// assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
/// assert_eq!(ordered, all);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrBls12_381ArkworksSlotRefusalKind {
    /// Input slot byte payload failed structural decoding (`"malformed_encoding"`).
    MalformedEncoding,
    /// Input slot byte payload did not match its declared byte width (`"unexpected_byte_width"`).
    UnexpectedByteWidth,
    /// Input slot carried a non-canonical curve or target-group encoding (`"non_canonical_group_element"`).
    NonCanonicalGroupElement,
    /// Decoded group element failed prime-order subgroup membership checks (`"subgroup_check_failed"`).
    SubgroupCheckFailed,
    /// Decoded scalar fell outside the prime-order scalar field range (`"scalar_out_of_range"`).
    ScalarOutOfRange,
    /// Input slot carried a form descriptor incompatible with `SchnorrBls12_381Arkworks` (`"unexpected_form_descriptor"`).
    UnexpectedFormDescriptor,
}

/// Closed prover arithmetic stage classifying concrete `E_o`-chained Schnorr proving refusals without vendor or algebraic-capability leakage (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrBls12_381ArkworksArithmeticStage {
    /// `Keccak256` Fiat-Shamir transcript challenge derivation (`"transcript_challenge_hash"`).
    TranscriptChallengeHash,
    /// Prover zero-knowledge masking scalar sampling (`"masking_scalar_sampling"`).
    MaskingScalarSampling,
    /// Group commitment evaluation over `BLS12-381` (`"group_commitment_evaluation"`).
    GroupCommitmentEvaluation,
    /// Schnorr response scalar derivation (`"response_scalar_derivation"`).
    ResponseScalarDerivation,
    /// Canonical `G2DirectMsm` proof serialization (`"canonical_proof_serialization"`).
    CanonicalProofSerialization,
}

/// Closed verifier stage classifying concrete `G2DirectMsm` Schnorr verification refusals without vendor or algebraic-capability leakage (`CD-01`, `CD-02`, `CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SchnorrBls12_381ArkworksVerificationStage {
    /// Proof group-point decoding (`"proof_point_decode"`).
    ProofPointDecode,
    /// Fiat-Shamir challenge recomputation (`"challenge_recomputation"`).
    ChallengeRecomputation,
    /// `G2DirectMsm` verification equation check (`"g2_direct_msm_equation"`).
    G2DirectMsmEquation,
    /// Previous-envelope `E_o` transfer-chaining verification check (`"previous_envelope_chain_check"`).
    PreviousEnvelopeChainCheck,
}

/// Uniquely owned secret-safe thread-safe concrete member error for `DeliveryProofIdentifier::SchnorrBls12_381Arkworks` (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc`/`Rc`, zero raw secret bytes, `CD-01`, `CD-02`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CR-09, BRANCH-DISPOSITION-VALUE-REFUSAL-MEMBER-AND-DECLARATION, BRANCH-INNER-ERROR-ACCESSORS-AND-SOURCE-MEMBER-ORIGINATED, BRANCH-MEMBER-ERROR-DISPLAY-SECRET-FREE
/// // Contract: concrete-originated SchnorrBls12_381ArkworksError variants classify as ValueRefusal, report no lower Error::source(), and render secret-free Display text prefixed by "schnorr_bls12_381_arkworks".
/// // Arrange: a VerificationFailed error at SchnorrBls12_381ArkworksVerificationStage::G2DirectMsmEquation.
/// // Act: inspect pre_effect_disposition(), disposition(), std::error::Error::source(), and Display formatting.
/// // Assert: disposition is ValueRefusal, source() is None, and Display names both "schnorr_bls12_381_arkworks" and "g2_direct_msm_equation".
/// use std::error::Error;
///
/// use concrete_proof_schnorr_bls12_381_arkworks::error::{
///     SchnorrBls12_381ArkworksError, SchnorrBls12_381ArkworksVerificationStage,
/// };
/// use proof_port::declaration::DeliveryProofIdentifier;
/// use proof_port::error::{DeliveryProofDisposition, DeliveryProofPreEffectDisposition};
///
/// // Arrange
/// let err = SchnorrBls12_381ArkworksError::VerificationFailed {
///     stage: SchnorrBls12_381ArkworksVerificationStage::G2DirectMsmEquation,
/// };
///
/// // Act
/// let pre_effect = err.pre_effect_disposition();
/// let disposition = err.disposition();
/// let has_source = err.source().is_some();
/// let rendered = err.to_string();
///
/// // Assert
/// assert_eq!(pre_effect, DeliveryProofPreEffectDisposition::ValueRefusal);
/// assert_eq!(disposition, DeliveryProofDisposition::ValueRefusal);
/// assert!(!has_source);
/// assert!(rendered.contains(DeliveryProofIdentifier::SchnorrBls12_381Arkworks.name()));
/// assert!(rendered.contains(SchnorrBls12_381ArkworksVerificationStage::G2DirectMsmEquation.name()));
/// ```
#[derive(Debug)]
pub enum SchnorrBls12_381ArkworksError {
    /// Upstream [`crate::declaration`] error preserved unchanged inside a uniquely owned `Box`.
    Declaration(Box<SchnorrBls12_381ArkworksDeclarationError>),
    /// Upstream [`proof_port::declaration`] error preserved unchanged inside a uniquely owned `Box`.
    ProofDeclaration(Box<DeliveryProofDeclarationError>),
    /// Upstream [`entropy_port::declaration`] error preserved unchanged inside a uniquely owned `Box`.
    EntropyDeclaration(Box<EntropyDeclarationError>),
    /// Upstream [`hashing_port::declaration`] error preserved unchanged inside a uniquely owned `Box`.
    HashingDeclaration(Box<HashingDeclarationError>),
    /// Upstream [`chain_forms_port::declaration`] error preserved unchanged inside a uniquely owned `Box`.
    ChainFormsDeclaration(Box<ChainFormsDeclarationError>),
    /// Upstream [`kem_port::declaration`] error preserved unchanged inside a uniquely owned `Box`.
    KemDeclaration(Box<KemDeclarationError>),
    /// Upstream [`envelope_port::declaration`] error preserved unchanged inside a uniquely owned `Box`.
    EnvelopeDeclaration(Box<EnvelopeDeclarationError>),
    /// Inner [`entropy_port::error`] (`EntropyIdentifier::Os`) error preserved unchanged inside a uniquely owned `Box`.
    Entropy(Box<EntropyError>),
    /// Inner [`hashing_port::error`] (`HashingIdentifier::CtMerkle`) error preserved unchanged inside a uniquely owned `Box`.
    Hashing(Box<HashingError>),
    /// Inner [`chain_forms_port::error`] (`ChainFormsIdentifier::Evm`) error preserved unchanged inside a uniquely owned `Box`.
    ChainForms(Box<ChainFormsError>),
    /// Inner [`kem_port::error`] (`KemIdentifier::Bb1Bls12_381Arkworks`) error preserved unchanged inside a uniquely owned `Box`.
    Kem(Box<KemError>),
    /// Inner [`envelope_port::error`] (`EnvelopeIdentifier::ElgamalBls12_381Arkworks`) error preserved unchanged inside a uniquely owned `Box`.
    Envelope(Box<EnvelopeError>),
    /// Concrete input-slot decoding or encoding refusal typed strictly through closed identifiers.
    SlotEncoding {
        /// Delivery-proof operation during which slot decoding failed.
        operation: DeliveryProofOperationKind,
        /// Named delivery-proof input slot carrying the refused payload.
        slot: DeliveryProofInputSlot,
        /// Closed slot refusal classification.
        reason: SchnorrBls12_381ArkworksSlotRefusalKind,
    },
    /// Concrete cross-slot consistency relation violation.
    CrossSlotInvariant {
        /// Delivery-proof operation during which the cross-slot check failed.
        operation: DeliveryProofOperationKind,
        /// Violated cross-slot consistency relation.
        relation: DeliveryProofCrossSlotRelation,
    },
    /// Prover masking-entropy draw width mismatch against `[MIN_PROVER_MASKING_ENTROPY_BYTES, MAX_PROVER_MASKING_ENTROPY_BYTES]`.
    MaskingEntropyWidth {
        /// Delivery-proof proving operation that requested masking entropy.
        operation: DeliveryProofOperationKind,
        /// Expected masking-entropy byte width.
        expected_byte_length: usize,
        /// Observed masking-entropy byte width.
        actual_byte_length: usize,
    },
    /// Concrete `E_o`-chained Schnorr proving arithmetic refusal.
    ProvingArithmetic {
        /// Delivery-proof proving operation (`ProveMint` or `ProveTransfer`).
        operation: DeliveryProofOperationKind,
        /// Closed proving arithmetic stage where refusal occurred.
        stage: SchnorrBls12_381ArkworksArithmeticStage,
    },
    /// Concrete `G2DirectMsm` Schnorr verification failure.
    VerificationFailed {
        /// Closed verification stage where the check failed.
        stage: SchnorrBls12_381ArkworksVerificationStage,
    },
    /// Unexpected inner collaborator output variant observed during proving or verification.
    CollaboratorOutputMismatch {
        /// Delivery-proof operation during which the collaborator output mismatched.
        operation: DeliveryProofOperationKind,
        /// Collaborator role whose output variant disagreed with the stage expectation.
        role: DeliveryProofCollaboratorRole,
    },
}

/// Move-only constructor parameters for [`SchnorrBls12_381ArkworksFailure::new`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, `CD-01`, `CD-02`, `CR-09`).
#[derive(Debug)]
pub struct SchnorrBls12_381ArkworksFailureParams {
    /// Uniquely owned concrete member error.
    pub error: SchnorrBls12_381ArkworksError,
    /// Move-only unconsumed single-use inputs preserved for caller recovery.
    pub unconsumed_inputs: DeliveryProofUnconsumedInputs,
}

/// Move-only dismantled parts returned by [`SchnorrBls12_381ArkworksFailure::into_parts`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, `CD-01`, `CD-02`, `CR-09`).
#[derive(Debug)]
pub struct SchnorrBls12_381ArkworksFailureParts {
    /// Uniquely owned concrete member error.
    pub error: SchnorrBls12_381ArkworksError,
    /// Move-only unconsumed single-use inputs preserved for caller recovery.
    pub unconsumed_inputs: DeliveryProofUnconsumedInputs,
}

/// Move-only single-use recovery envelope pairing [`SchnorrBls12_381ArkworksError`] with unconsumed [`DeliveryProofUnconsumedInputs`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, `CD-01`, `CD-02`, `CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CD-01, CD-02, CR-09, BRANCH-FAILURE-WITHOUT-UNCONSUMED-INPUTS, BRANCH-LIFT-VALUE-REFUSAL-WITH-RECOVERY
/// // Contract: SchnorrBls12_381ArkworksFailure::without_unconsumed_inputs binds empty unconsumed inputs and lift_schnorr_bls12_381_arkworks_error lifts it into DeliveryProofError with member_identifier normalized to SchnorrBls12_381Arkworks and intact downcast recovery.
/// // Arrange: a VerificationFailed failure constructed via without_unconsumed_inputs and a Verify DeliveryProofErrorContext with member_identifier set to None.
/// // Act: inspect has_unconsumed_inputs(), lift via lift_schnorr_bls12_381_arkworks_error(), and downcast the member source on the resulting DeliveryProofError.
/// // Assert: has_unconsumed_inputs() is false, lifted disposition is ValueRefusal, context.member_identifier is Some(SchnorrBls12_381Arkworks), and downcast recovers the exact VerificationFailed error.
/// use concrete_proof_schnorr_bls12_381_arkworks::error::{
///     LiftSchnorrBls12_381ArkworksErrorDeps, LiftSchnorrBls12_381ArkworksErrorParams,
///     LiftSchnorrBls12_381ArkworksErrorPayload, SchnorrBls12_381ArkworksError,
///     SchnorrBls12_381ArkworksFailure, SchnorrBls12_381ArkworksVerificationStage,
///     lift_schnorr_bls12_381_arkworks_error,
/// };
/// use proof_port::declaration::{DeliveryProofIdentifier, DeliveryProofOperationKind};
/// use proof_port::error::{DeliveryProofDisposition, DeliveryProofErrorContext};
///
/// // Arrange
/// let failure = SchnorrBls12_381ArkworksFailure::without_unconsumed_inputs(
///     SchnorrBls12_381ArkworksError::VerificationFailed {
///         stage: SchnorrBls12_381ArkworksVerificationStage::ChallengeRecomputation,
///     },
/// );
/// let context = DeliveryProofErrorContext {
///     member_identifier: None,
///     operation: Some(DeliveryProofOperationKind::Verify),
///     purpose: None,
///     verifier_form: None,
/// };
///
/// // Act
/// let had_inputs = failure.has_unconsumed_inputs();
/// let lifted = lift_schnorr_bls12_381_arkworks_error(
///     &LiftSchnorrBls12_381ArkworksErrorDeps {},
///     LiftSchnorrBls12_381ArkworksErrorParams { context },
///     LiftSchnorrBls12_381ArkworksErrorPayload { failure },
/// );
/// let recovered = lifted.downcast_member_source::<SchnorrBls12_381ArkworksError>();
///
/// // Assert
/// assert!(!had_inputs);
/// assert_eq!(lifted.disposition(), DeliveryProofDisposition::ValueRefusal);
/// assert_eq!(
///     lifted.context().member_identifier,
///     Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks)
/// );
/// assert_eq!(
///     lifted.context().operation,
///     Some(DeliveryProofOperationKind::Verify)
/// );
/// assert_eq!(
///     recovered,
///     Some(&SchnorrBls12_381ArkworksError::VerificationFailed {
///         stage: SchnorrBls12_381ArkworksVerificationStage::ChallengeRecomputation,
///     })
/// );
/// assert!(!lifted.has_unconsumed_inputs());
/// ```
#[derive(Debug)]
pub struct SchnorrBls12_381ArkworksFailure {
    pub(super) error: SchnorrBls12_381ArkworksError,
    pub(super) unconsumed_inputs: DeliveryProofUnconsumedInputs,
}

/// Fieldless dependency struct for [`super::lift_schnorr_bls12_381_arkworks_error`], preserving the four-slot standalone signature with zero collaborator handles (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LiftSchnorrBls12_381ArkworksErrorDeps {}

/// Parameter struct for [`super::lift_schnorr_bls12_381_arkworks_error`] carrying concrete-independent [`DeliveryProofErrorContext`] (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LiftSchnorrBls12_381ArkworksErrorParams {
    /// Concrete-independent stage error context whose `member_identifier` is unconditionally normalized to `Some(DeliveryProofIdentifier::SchnorrBls12_381Arkworks)`.
    pub context: DeliveryProofErrorContext,
}

/// Move-only payload struct for [`super::lift_schnorr_bls12_381_arkworks_error`] carrying [`SchnorrBls12_381ArkworksFailure`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, `CD-01`, `CD-02`, `CR-09`).
#[derive(Debug)]
pub struct LiftSchnorrBls12_381ArkworksErrorPayload {
    /// Move-only concrete failure and unconsumed single-use input recovery envelope.
    pub failure: SchnorrBls12_381ArkworksFailure,
}

/// Total return type for [`super::lift_schnorr_bls12_381_arkworks_error`].
pub type LiftSchnorrBls12_381ArkworksErrorReturn = DeliveryProofError;

/// Four-slot standalone function signature for [`super::lift_schnorr_bls12_381_arkworks_error`].
pub type LiftSchnorrBls12_381ArkworksErrorFn = fn(
    &LiftSchnorrBls12_381ArkworksErrorDeps,
    LiftSchnorrBls12_381ArkworksErrorParams,
    LiftSchnorrBls12_381ArkworksErrorPayload,
) -> LiftSchnorrBls12_381ArkworksErrorReturn;
