//! Public failure dispositions, slot-form descriptors, family refusal details, stage error context, move-only single-use input recovery bundles, and [`DeliveryProofError`] types for [`super`].

use boundary_wrappers::idempotency_primitives::SettlementOutcomeEnvelope;
use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
use boundary_wrappers::single_use_wrapper::{SingleUseFormDescriptor, SingleUseWrapper};
use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, ParameterSetFormDescriptor, ReissueWitnessFormDescriptor,
    ReissueWitnessProduct, SingleUseCredentialProduct,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryPurpose, DeliveryStatementFormDescriptor, VerifierForm,
};
use protocol_products::envelope_and_pop_forms::{
    EnvelopeSecretKeyFormDescriptor, WrapCoinsFormDescriptor, WrapCoinsProduct,
};

use crate::declaration::{
    DeliveryProofCrossSlotRelation, DeliveryProofIdentifier, DeliveryProofInputSlot,
    DeliveryProofOperationKind,
};

/// Uniquely owned thread-safe opaque concrete or adapter member error source (`CR-09`).
pub type DeliveryProofMemberSource = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Shared reference to a thread-safe opaque concrete or adapter member error source (`CR-09`).
pub type DeliveryProofMemberSourceRef<'a> = &'a (dyn std::error::Error + Send + Sync + 'static);

/// Shared reference to a `'static` standard error trait object for `std::error::Error::source` and typed downcasting (`CR-09`).
pub type DeliveryProofStdErrorRef<'a> = &'a (dyn std::error::Error + 'static);

/// Concrete-independent delivery-proof failure disposition (`CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-DISPOSITION-SPELLING, BRANCH-DISPOSITION-PRE-EFFECT-RECOVERY-POSTURE, BRANCH-DISPOSITION-POST-CUSTODY-OR-SETTLED-POSTURE
/// // Contract: DeliveryProofDisposition and DeliveryProofPreEffectDisposition map each closed variant to canonical spellings and pre-effect vs post-custody recovery flags.
/// // Arrange: ValueRefusal and AmbiguousInFlightFailure dispositions alongside DeliveryProofPreEffectDisposition::PreEffectFailure.
/// // Act: inspect name(), preserves_unconsumed_single_use_inputs(), is_post_custody_or_effect(), and to_disposition().
/// // Assert: name() returns canonical snake-case spellings, to_disposition() maps PreEffectFailure onto DeliveryProofDisposition::PreEffectFailure, ValueRefusal preserves single-use inputs with zero post-custody effect, and AmbiguousInFlightFailure reports zero single-use preservation with active post-custody effect.
/// use proof_port::error::{DeliveryProofDisposition, DeliveryProofPreEffectDisposition};
///
/// // Arrange
/// let refusal = DeliveryProofDisposition::ValueRefusal;
/// let in_flight = DeliveryProofDisposition::AmbiguousInFlightFailure;
/// let pre_effect = DeliveryProofPreEffectDisposition::PreEffectFailure;
///
/// // Act
/// let pre_effect_converted = pre_effect.to_disposition();
///
/// // Assert
/// assert_eq!(refusal.name(), "value_refusal");
/// assert!(refusal.preserves_unconsumed_single_use_inputs());
/// assert!(!refusal.is_post_custody_or_effect());
/// assert_eq!(pre_effect.name(), "pre_effect_failure");
/// assert_eq!(pre_effect_converted, DeliveryProofDisposition::PreEffectFailure);
/// assert_eq!(in_flight.name(), "ambiguous_in_flight_failure");
/// assert!(!in_flight.preserves_unconsumed_single_use_inputs());
/// assert!(in_flight.is_post_custody_or_effect());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofDisposition {
    /// Payload, form, or cryptographic verification refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure prior to any irreversible effect entering in-flight durable custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Closed pre-effect subset of [`DeliveryProofDisposition`] where unconsumed move-only single-use inputs remain recoverable (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofPreEffectDisposition {
    /// Payload or form refusal with zero irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Pre-custody failure before any irreversible effect enters in-flight custody (`"pre_effect_failure"`).
    PreEffectFailure,
}

/// Closed expected or observed slot form descriptor across delivery-proof products and boundary wrappers (`CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-SLOT-FORM-DESCRIPTOR-KIND-AND-DISPLAY
/// // Contract: DeliveryProofSlotFormDescriptor projects canonical snake-case kind_name spellings and secret-free <kind_name>:<inner_descriptor> Display text.
/// // Arrange: ParameterSet and SecretEnvelope slot form descriptors.
/// // Act: query kind_name() and format both descriptors via Display.
/// // Assert: kind_name() and Display strings match canonical slot kind and inner descriptor spellings.
/// use boundary_wrappers::secret_wrapper::SecretFormDescriptor;
/// use proof_port::error::DeliveryProofSlotFormDescriptor;
/// use protocol_products::credential_forms::ParameterSetFormDescriptor;
///
/// // Arrange
/// let param_slot = DeliveryProofSlotFormDescriptor::ParameterSet(
///     ParameterSetFormDescriptor::C12MpCat5Asset,
/// );
/// let secret_slot = DeliveryProofSlotFormDescriptor::SecretEnvelope(
///     SecretFormDescriptor::RecipientEnvelopeSecret {
///         declared_byte_length: 32,
///     },
/// );
///
/// // Act
/// let param_kind = param_slot.kind_name();
/// let param_display = param_slot.to_string();
/// let secret_kind = secret_slot.kind_name();
/// let secret_display = secret_slot.to_string();
///
/// // Assert
/// assert_eq!(param_kind, "parameter_set");
/// assert_eq!(param_display, "parameter_set:parameter_set_c12_mp_cat5_asset");
/// assert_eq!(secret_kind, "secret_envelope");
/// assert_eq!(secret_display, "secret_envelope:recipient_envelope_secret:custody_protected:32B");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryProofSlotFormDescriptor {
    /// Public credential-KEM parameter-set form descriptor (`"parameter_set"`).
    ParameterSet(ParameterSetFormDescriptor),
    /// Public delivery-statement form descriptor (`"delivery_statement"`).
    DeliveryStatement(DeliveryStatementFormDescriptor),
    /// Move-only single-use reissue-witness form descriptor (`"reissue_witness"`).
    ReissueWitness(ReissueWitnessFormDescriptor),
    /// Move-only single-use credential product form descriptor (`"single_use_credential"`).
    SingleUseCredential(CredentialProductFormDescriptor),
    /// Move-only single-use wrap-coins form descriptor (`"wrap_coins"`).
    WrapCoins(WrapCoinsFormDescriptor),
    /// Custody-protected author recipient-envelope secret-key form descriptor (`"author_envelope_secret_key"`).
    AuthorEnvelopeSecretKey(EnvelopeSecretKeyFormDescriptor),
    /// Public delivery-proof verification input form descriptor (`"delivery_proof"`).
    DeliveryProof(DeliveryProofFormDescriptor),
    /// Boundary [`SecretFormDescriptor`] (`"secret_envelope"`).
    SecretEnvelope(SecretFormDescriptor),
    /// Boundary [`SingleUseFormDescriptor`] (`"single_use_custody"`).
    SingleUseCustody(SingleUseFormDescriptor),
}

/// Closed family-level refusal cause where no live concrete or adapter member error exists (`CR-09`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryProofRefusalDetail {
    /// Receipt form or cross-slot form relation refusal prior to single-use input consumption.
    ReceiptFormRefusal {
        /// Target [`DeliveryProofInputSlot`] whose form or cross-slot relation failed validation.
        expected_slot: DeliveryProofInputSlot,
        /// Optional violated [`DeliveryProofCrossSlotRelation`] when two slots disagree.
        violated_relation: Option<DeliveryProofCrossSlotRelation>,
        /// Optional expected [`DeliveryProofSlotFormDescriptor`] for `expected_slot`.
        expected_form: Option<DeliveryProofSlotFormDescriptor>,
        /// Optional observed [`DeliveryProofSlotFormDescriptor`] on `expected_slot`.
        actual_form: Option<DeliveryProofSlotFormDescriptor>,
    },
    /// Requested [`DeliveryProofIdentifier`] is absent from the active member selection.
    UnselectedIdentifier {
        /// Unselected [`DeliveryProofIdentifier`] requested at call time.
        identifier: DeliveryProofIdentifier,
    },
    /// Durable idempotency replay of a previously settled failure carrying data-only [`SettlementOutcomeEnvelope`].
    ReplayedFailure {
        /// Data-only [`SettlementOutcomeEnvelope`] holding zero stored errors or error codes.
        outcome: SettlementOutcomeEnvelope,
    },
    /// Active lease conflict prevented pre-effect idempotency custody acquisition.
    LiveLeaseConflict,
    /// Idempotency key payload fingerprint disagreed with the supplied inputs.
    KeyPayloadMismatch,
    /// Single-use output under the settled idempotency key was already claimed once.
    AlreadyClaimedSingleUseOutput,
}

/// Typed stage context attached to [`DeliveryProofError`] (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofErrorContext {
    /// Optional resolved [`DeliveryProofIdentifier`] of the member executing or targeted by the call.
    pub member_identifier: Option<DeliveryProofIdentifier>,
    /// Optional [`DeliveryProofOperationKind`] (`ProveMint`, `ProveTransfer`, or `Verify`).
    pub operation: Option<DeliveryProofOperationKind>,
    /// Optional [`DeliveryPurpose`] resolved from the stage or statement.
    pub purpose: Option<DeliveryPurpose>,
    /// Optional capability-isolated [`VerifierForm`] resolved from the stage or statement.
    pub verifier_form: Option<VerifierForm>,
}

/// Secret-free form-descriptor projection of [`DeliveryProofUnconsumedInputs`] (`CR-09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeliveryProofUnconsumedInputDescriptors {
    /// Optional closed [`ReissueWitnessFormDescriptor`] of an unconsumed witness wrapper.
    pub witness_form: Option<ReissueWitnessFormDescriptor>,
    /// Optional closed [`CredentialProductFormDescriptor`] of an unconsumed single-use credential wrapper.
    pub credential_form: Option<CredentialProductFormDescriptor>,
    /// Optional closed [`WrapCoinsFormDescriptor`] of an unconsumed wrap-coins wrapper.
    pub wrap_coins_form: Option<WrapCoinsFormDescriptor>,
    /// Optional closed [`SingleUseFormDescriptor`] of an unconsumed boundary single-use wrapper.
    pub single_use_wrapper_form: Option<SingleUseFormDescriptor>,
}

/// Move-only pre-effect recovery bundle returning unconsumed single-use inputs by move (`CR-09`).
pub struct DeliveryProofUnconsumedInputs {
    /// Optional unconsumed move-only [`ReissueWitnessProduct`].
    pub witness: Option<ReissueWitnessProduct>,
    /// Optional unconsumed move-only [`SingleUseCredentialProduct`].
    pub credential: Option<SingleUseCredentialProduct>,
    /// Optional unconsumed move-only [`WrapCoinsProduct`].
    pub wrap_coins: Option<WrapCoinsProduct>,
    /// Optional unconsumed move-only [`SingleUseWrapper`].
    pub single_use_wrapper: Option<SingleUseWrapper>,
}

/// Closed failure envelope coupling disposition, cause, and pre-effect single-use input recovery at compile time (`CR-09`).
#[derive(Debug)]
pub enum DeliveryProofFailureEnvelope {
    /// Pre-effect value or verification refusal originating from a concrete member error with recoverable single-use inputs.
    ValueRefusalWithMember {
        /// Uniquely owned opaque concrete or adapter member error source.
        source: DeliveryProofMemberSource,
        /// Unconsumed move-only single-use inputs preserved for caller recovery.
        unconsumed_inputs: DeliveryProofUnconsumedInputs,
    },
    /// Pre-custody failure originating from a concrete member error with recoverable single-use inputs.
    PreEffectWithMember {
        /// Uniquely owned opaque concrete or adapter member error source.
        source: DeliveryProofMemberSource,
        /// Unconsumed move-only single-use inputs preserved for caller recovery.
        unconsumed_inputs: DeliveryProofUnconsumedInputs,
    },
    /// Settled post-effect failure originating from a concrete member error with zero unconsumed single-use wrappers.
    SettledPostEffectWithMember {
        /// Uniquely owned opaque concrete or adapter member error source.
        source: DeliveryProofMemberSource,
    },
    /// Ambiguous in-flight failure originating from a concrete member error with zero unconsumed single-use wrappers.
    AmbiguousInFlightWithMember {
        /// Uniquely owned opaque concrete or adapter member error source.
        source: DeliveryProofMemberSource,
    },
    /// Family-level receipt form or cross-slot relation refusal prior to single-use input consumption.
    ReceiptForm {
        /// Target [`DeliveryProofInputSlot`] whose form or cross-slot relation failed validation.
        expected_slot: DeliveryProofInputSlot,
        /// Optional violated [`DeliveryProofCrossSlotRelation`].
        violated_relation: Option<DeliveryProofCrossSlotRelation>,
        /// Optional expected [`DeliveryProofSlotFormDescriptor`].
        expected_form: Option<DeliveryProofSlotFormDescriptor>,
        /// Optional observed [`DeliveryProofSlotFormDescriptor`].
        actual_form: Option<DeliveryProofSlotFormDescriptor>,
        /// Unconsumed move-only single-use inputs preserved for caller recovery.
        unconsumed_inputs: DeliveryProofUnconsumedInputs,
    },
    /// Family-level refusal for an unselected [`DeliveryProofIdentifier`] with recoverable single-use inputs.
    UnselectedMember {
        /// Pre-effect disposition (`ValueRefusal` or `PreEffectFailure`).
        disposition: DeliveryProofPreEffectDisposition,
        /// Requested unselected [`DeliveryProofIdentifier`].
        identifier: DeliveryProofIdentifier,
        /// Unconsumed move-only single-use inputs preserved for caller recovery.
        unconsumed_inputs: DeliveryProofUnconsumedInputs,
    },
    /// Family-level replay of a previously settled failure carrying data-only [`SettlementOutcomeEnvelope`] and zero single-use inputs.
    ReplayedOutcome {
        /// Failure disposition associated with the replayed outcome record.
        disposition: DeliveryProofDisposition,
        /// Data-only [`SettlementOutcomeEnvelope`].
        outcome: SettlementOutcomeEnvelope,
    },
    /// Pre-effect live-lease conflict preserving unconsumed move-only single-use inputs.
    LeaseConflict {
        /// Unconsumed move-only single-use inputs preserved for caller recovery.
        unconsumed_inputs: DeliveryProofUnconsumedInputs,
    },
    /// Pre-effect idempotency key payload mismatch preserving unconsumed move-only single-use inputs.
    PayloadKeyMismatch {
        /// Unconsumed move-only single-use inputs preserved for caller recovery.
        unconsumed_inputs: DeliveryProofUnconsumedInputs,
    },
    /// Repeat claim attempt against a single-use output that was already delivered once.
    ClaimedSingleUseOutput,
}

/// Constructor parameters for [`DeliveryProofError::new`] (`CR-09`).
#[derive(Debug)]
pub struct DeliveryProofErrorConstructorParams {
    /// Typed stage context attached to the failure.
    pub context: DeliveryProofErrorContext,
    /// Closed failure envelope coupling disposition, cause, and pre-effect single-use recovery.
    pub envelope: DeliveryProofFailureEnvelope,
}

/// Borrowed non-consuming view over [`DeliveryProofError`]'s underlying member source or family refusal detail (`CR-09`).
#[derive(Clone, Copy, Debug)]
pub enum DeliveryProofCauseView<'a> {
    /// Borrowed thread-safe opaque concrete or adapter member error source.
    MemberSource(DeliveryProofMemberSourceRef<'a>),
    /// Borrowed closed [`DeliveryProofRefusalDetail`].
    RefusalDetail(&'a DeliveryProofRefusalDetail),
}

pub(super) enum InternalDeliveryProofCause {
    MemberSource(DeliveryProofMemberSource),
    RefusalDetail(DeliveryProofRefusalDetail),
}

/// Thread-safe concrete-independent delivery-proof family error with opaque member-source downcasting and pre-effect single-use input recovery (`CR-09`).
///
/// # Examples
///
/// ```
/// // Covers: CR-09, BRANCH-ERROR-CONTEXT-NONE, BRANCH-UNCONSUMED-INPUTS-EMPTY, BRANCH-ERROR-NEW-PRE-EFFECT-FAMILY-REFUSAL-WITH-RECOVERY, BRANCH-ERROR-INSPECT-DISPOSITION-CONTEXT-AND-DESCRIPTORS, BRANCH-ERROR-CAUSE-AND-SOURCE-FAMILY-REFUSAL, BRANCH-ERROR-INTO-UNCONSUMED-INPUTS
/// // Contract: DeliveryProofError::new maps a pre-effect ReceiptForm envelope onto ValueRefusal, exposes the ReceiptFormRefusal detail, and returns unconsumed inputs by move.
/// // Arrange: DeliveryProofErrorContext::none() and a ReceiptForm failure envelope with empty unconsumed inputs.
/// // Act: construct DeliveryProofError, inspect disposition, context, has_unconsumed_inputs, refusal_detail, and member_source, then consume via into_unconsumed_inputs.
/// // Assert: disposition is ValueRefusal, context has all four stage fields set to None, has_unconsumed_inputs is false, refusal_detail matches ReceiptFormRefusal, member_source is None, and recovered inputs are empty.
/// use proof_port::declaration::{DeliveryProofCrossSlotRelation, DeliveryProofInputSlot};
/// use proof_port::error::{
///     DeliveryProofDisposition, DeliveryProofError, DeliveryProofErrorConstructorParams,
///     DeliveryProofErrorContext, DeliveryProofFailureEnvelope, DeliveryProofRefusalDetail,
///     DeliveryProofUnconsumedInputs,
/// };
///
/// // Arrange
/// let context = DeliveryProofErrorContext::none();
/// let error = DeliveryProofError::new(DeliveryProofErrorConstructorParams {
///     context,
///     envelope: DeliveryProofFailureEnvelope::ReceiptForm {
///         expected_slot: DeliveryProofInputSlot::ParameterSet,
///         violated_relation: Some(DeliveryProofCrossSlotRelation::ParameterSetDigestEquality),
///         expected_form: None,
///         actual_form: None,
///         unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
///     },
/// });
///
/// // Act
/// let disposition = error.disposition();
/// let actual_context = error.context();
/// let has_inputs = error.has_unconsumed_inputs();
/// let is_receipt_refusal = error.refusal_detail()
///     == Some(&DeliveryProofRefusalDetail::ReceiptFormRefusal {
///         expected_slot: DeliveryProofInputSlot::ParameterSet,
///         violated_relation: Some(DeliveryProofCrossSlotRelation::ParameterSetDigestEquality),
///         expected_form: None,
///         actual_form: None,
///     });
/// let no_member_source = error.member_source().is_none();
/// let recovered = error.into_unconsumed_inputs();
///
/// // Assert
/// assert_eq!(disposition, DeliveryProofDisposition::ValueRefusal);
/// assert_eq!(
///     actual_context,
///     DeliveryProofErrorContext {
///         member_identifier: None,
///         operation: None,
///         purpose: None,
///         verifier_form: None,
///     }
/// );
/// assert!(!has_inputs);
/// assert!(is_receipt_refusal);
/// assert!(no_member_source);
/// assert!(recovered.is_empty());
/// ```
pub struct DeliveryProofError {
    pub(super) disposition: DeliveryProofDisposition,
    pub(super) context: DeliveryProofErrorContext,
    pub(super) cause: InternalDeliveryProofCause,
    pub(super) unconsumed_inputs: DeliveryProofUnconsumedInputs,
}
