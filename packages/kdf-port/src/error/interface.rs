//! Closed failure-classification identifiers, structured receipt-form mismatch and refusal details, uniquely owned opaque member-error cause, move-only single-use input recovery carriers, thread-safe secret-safe `KdfError`, and validation error types for [`super`].

use boundary_wrappers::idempotency_primitives::{ObservedSettlementOutcome, StageIdempotencyKey};
use boundary_wrappers::single_use_wrapper::SingleUseWrapper;
use protocol_products::capsule_and_key_forms::{
    CapsuleFormDescriptor, PieceGroupKeyFormDescriptor, SidecarWrapSuiteIdentifier,
    SingleUseEncapsulatedKeyProduct,
};
use protocol_products::compatibility_suite::SuiteKdfIdentifier;
use protocol_products::credential_forms::{
    AlgebraicCapabilityChoice, CredentialForm, IdentityScope,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::piece_geometry::{CounterLayout, GroupIndexForm};

use crate::declaration::{
    KdfContextFormDescriptor, KdfCrossSlotRelation, KdfDomainProfile, KdfIdentifier, KdfInputSlot,
    KdfKeyInputFormDescriptor, KdfOperationMode, KdfOutputFormDescriptor, KdfOutputWidthDescriptor,
};

pub use super::interface_infallible::{
    KdfPostCustodyDisposition, KdfPostCustodyMemberErrorParams, KdfPreEffectDisposition,
    KdfPreEffectMemberErrorParams, KdfPreEffectProtocolRefusalKind,
    KdfPreEffectProtocolRefusalParams, KdfReceiptFormRefusalErrorParams,
    KdfReplayedFailureErrorParams, KdfUnselectedIdentifierErrorParams,
};

pub(super) type InternalAdmissionReturn<T> = Result<T, KdfErrorInvariantError>;

/// Closed identifier naming every closed-set error domain in [`super`] for typed boundary refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfErrorDomain {
    /// Closed error-domain identifier set itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Closed failure-disposition identifier set (`"disposition"`, wire code `2_u8`).
    Disposition,
    /// Closed error-cause kind identifier set (`"cause_kind"`, wire code `3_u8`).
    CauseKind,
    /// Closed family-refusal kind identifier set (`"refusal_kind"`, wire code `4_u8`).
    RefusalKind,
    /// Closed receipt-form mismatch kind identifier set (`"receipt_mismatch_kind"`, wire code `5_u8`).
    ReceiptMismatchKind,
}

/// Two-arm boundary admission return type for [`KdfErrorDomain`].
pub type KdfErrorDomainAdmissionReturn = Result<KdfErrorDomain, KdfErrorInvariantError>;

/// Concrete-independent `kdf-port` failure disposition (`CR-05@v2`, `CR-07@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, CR-07@v2, BRANCH-ERROR-IDENTIFIER-SPELLING, BRANCH-ERROR-IDENTIFIER-WIRE-CODE, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-ERROR-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-DISPOSITION-ADMITS-PRE-EFFECT-RECOVERY, BRANCH-DISPOSITION-FORBIDS-POST-CUSTODY-RECOVERY
/// // Contract: KdfDisposition maps each closed variant to a canonical snake-case spelling and nonzero wire code, round-trips boundary admissions, and admits single-use recovery solely on pre-effect dispositions.
/// // Arrange: ValueRefusal, PreEffectFailure, SettledPostEffectFailure, and AmbiguousInFlightFailure.
/// // Act: inspect name(), wire_code(), try_from_name(), try_from_wire_code(), and admits_unconsumed_single_use_recovery().
/// // Assert: pre-effect dispositions return true, post-custody dispositions return false, and boundary text/wire-code admissions round-trip.
/// use kdf_port::error::{KdfDisposition, KdfErrorInvariantError};
///
/// // Arrange
/// let refusal = KdfDisposition::ValueRefusal;
/// let pre_effect = KdfDisposition::PreEffectFailure;
/// let settled = KdfDisposition::SettledPostEffectFailure;
/// let ambiguous = KdfDisposition::AmbiguousInFlightFailure;
///
/// // Act
/// let by_name = KdfDisposition::try_from_name("pre_effect_failure")?;
/// let by_code = KdfDisposition::try_from_wire_code(3_u8)?;
///
/// // Assert
/// assert_eq!(refusal.name(), "value_refusal");
/// assert_eq!(refusal.wire_code(), 1_u8);
/// assert_eq!(by_name, pre_effect);
/// assert_eq!(by_code, settled);
/// assert!(refusal.admits_unconsumed_single_use_recovery());
/// assert!(pre_effect.admits_unconsumed_single_use_recovery());
/// assert!(!settled.admits_unconsumed_single_use_recovery());
/// assert!(!ambiguous.admits_unconsumed_single_use_recovery());
/// Ok::<(), KdfErrorInvariantError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfDisposition {
    /// Payload or receipt refusal with zero irreversible side effects performed (`"value_refusal"`, wire code `1_u8`).
    ValueRefusal,
    /// Failure before an irreversible side effect enters in-flight durable store custody (`"pre_effect_failure"`, wire code `2_u8`).
    PreEffectFailure,
    /// Observed failure after an effect settled in durable store custody (`"settled_post_effect_failure"`, wire code `3_u8`).
    SettledPostEffectFailure,
    /// Failure while an irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`, wire code `4_u8`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`KdfDisposition`].
pub type KdfDispositionAdmissionReturn = Result<KdfDisposition, KdfErrorInvariantError>;

/// Closed cause-arm identifier distinguishing live opaque member errors from family-level refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfCauseKind {
    /// Live concrete member error carried as a uniquely owned opaque boxed source (`"opaque_member_source"`, wire code `1_u8`).
    OpaqueMemberSource,
    /// Family-level refusal detail where no live member error exists (`"family_refusal"`, wire code `2_u8`).
    FamilyRefusal,
}

/// Two-arm boundary admission return type for [`KdfCauseKind`].
pub type KdfCauseKindAdmissionReturn = Result<KdfCauseKind, KdfErrorInvariantError>;

/// Closed family-level refusal classifier rendered as a canonical identifier for instrumentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfRefusalKind {
    /// Received input-slot or target-output form descriptor violated stage declarations (`"receipt_form_refusal"`, wire code `1_u8`).
    ReceiptFormRefusal,
    /// Requested `KdfIdentifier` was not selected or constructed in the plan (`"unselected_identifier"`, wire code `2_u8`).
    UnselectedIdentifier,
    /// Retry encountered an already-settled failure outcome record (`"replayed_failure"`, wire code `3_u8`).
    ReplayedFailure,
    /// Stage idempotency key is currently leased in flight by another holder (`"live_lease_conflict"`, wire code `4_u8`).
    LiveLeaseConflict,
    /// Retry under an existing stage idempotency key carried mismatched input fingerprints (`"key_payload_mismatch"`, wire code `5_u8`).
    KeyPayloadMismatch,
    /// Retry attempted to claim a single-use output product already delivered and erased (`"already_claimed_single_use_output"`, wire code `6_u8`).
    AlreadyClaimedSingleUseOutput,
}

/// Two-arm boundary admission return type for [`KdfRefusalKind`].
pub type KdfRefusalKindAdmissionReturn = Result<KdfRefusalKind, KdfErrorInvariantError>;

/// Closed identifier classifying each structured [`KdfReceiptFormMismatch`] variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfReceiptMismatchKind {
    /// Received key-input slot form is not accepted by member or profile declarations (`"unaccepted_key_input_form"`, wire code `1_u8`).
    UnacceptedKeyInputForm,
    /// Required `SecondaryKey` slot was omitted on dual-PRF combining (`"missing_secondary_key"`, wire code `2_u8`).
    MissingSecondaryKey,
    /// Forbidden `SecondaryKey` slot was supplied on single-key derivation (`"unexpected_secondary_key"`, wire code `3_u8`).
    UnexpectedSecondaryKey,
    /// Received derivation-context form is not accepted by member or profile declarations (`"unaccepted_context_form"`, wire code `4_u8`).
    UnacceptedContextForm,
    /// Deployment or parameter-set digest form descriptor disagreed across slots (`"deployment_or_parameter_set_identity_mismatch"`, wire code `5_u8`).
    DeploymentOrParameterSetIdentityMismatch,
    /// Piece-group index form or cipher counter layout disagreed across slots (`"piece_group_geometry_mismatch"`, wire code `6_u8`).
    PieceGroupGeometryMismatch,
    /// Credential form, sidecar wrap suite, or capsule form disagreed with member capability (`"sidecar_or_capsule_suite_mismatch"`, wire code `7_u8`).
    SidecarOrCapsuleSuiteMismatch,
    /// Target output form, piece-group key form, or requested output width disagreed (`"output_form_or_piece_group_target_mismatch"`, wire code `8_u8`).
    OutputFormOrPieceGroupTargetMismatch,
    /// Declared cross-slot invariance relation was violated across input and output forms (`"cross_slot_relation_violation"`, wire code `9_u8`).
    CrossSlotRelationViolation,
}

/// Two-arm boundary admission return type for [`KdfReceiptMismatchKind`].
pub type KdfReceiptMismatchKindAdmissionReturn =
    Result<KdfReceiptMismatchKind, KdfErrorInvariantError>;

/// Structured receipt-form mismatch descriptor computable strictly from declarations, plan parameters, and received form descriptors without reading secret payload bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KdfReceiptFormMismatch {
    /// Received key-input form descriptor is not accepted for the target key slot.
    UnacceptedKeyInputForm {
        /// Received closed key-input form descriptor.
        received_form: KdfKeyInputFormDescriptor,
    },
    /// Mandatory `SecondaryKey` slot was omitted on dual-PRF combining.
    MissingSecondaryKey {
        /// Active dual-PRF operation mode requiring `SecondaryKey`.
        operation_mode: KdfOperationMode,
    },
    /// Unexpected `SecondaryKey` slot was supplied on single-key derivation.
    UnexpectedSecondaryKey {
        /// Active single-key operation mode forbidding `SecondaryKey`.
        operation_mode: KdfOperationMode,
        /// Received closed key-input form descriptor on `SecondaryKey`.
        received_form: KdfKeyInputFormDescriptor,
    },
    /// Received derivation-context form descriptor is not accepted.
    UnacceptedContextForm {
        /// Received closed derivation-context form descriptor.
        received_form: KdfContextFormDescriptor,
    },
    /// Deployment identifier or parameter-set digest form descriptor disagreed across slots.
    DeploymentOrParameterSetIdentityMismatch {
        /// Deployment-identifier form descriptor observed on the mismatched slot.
        deployment_id_form: DeploymentIdFormDescriptor,
        /// Optional parameter-set digest form descriptor observed on the mismatched slot.
        parameter_set_digest_form: Option<ParameterSetDigestFormDescriptor>,
    },
    /// Piece-group index form or cipher counter layout disagreed across context and output forms.
    PieceGroupGeometryMismatch {
        /// Piece-group index form descriptor observed on the context slot.
        group_index_form: GroupIndexForm,
        /// Cipher IV/counter layout observed on the mismatched slot.
        counter_layout: CounterLayout,
    },
    /// Credential form, sidecar wrap suite, or capsule form disagreed with member capabilities.
    SidecarOrCapsuleSuiteMismatch {
        /// Credential-KEM suite form involved in the mismatch.
        credential_form: CredentialForm,
        /// Optional sidecar wrapping suite identifier involved in the mismatch.
        wrap_suite: Option<SidecarWrapSuiteIdentifier>,
        /// Optional public capsule form descriptor involved in the mismatch.
        capsule_form: Option<CapsuleFormDescriptor>,
    },
    /// Target output form, piece-group key form, or requested output width disagreed.
    OutputFormOrPieceGroupTargetMismatch {
        /// Target output form descriptor under validation.
        target_output_form: KdfOutputFormDescriptor,
        /// Optional piece-group key form descriptor involved in the mismatch.
        piece_group_key_form: Option<PieceGroupKeyFormDescriptor>,
        /// Requested output byte/bit width descriptor.
        requested_width: KdfOutputWidthDescriptor,
    },
    /// Declared cross-slot invariance relation was violated across input and output forms.
    CrossSlotRelationViolation {
        /// Violated closed cross-slot invariance relation.
        relation: KdfCrossSlotRelation,
        /// Suite KDF identifier under which the cross-slot check failed.
        suite_kdf: SuiteKdfIdentifier,
        /// Optional algebraic-capability choice projected from the violating slot.
        capability_choice: Option<AlgebraicCapabilityChoice>,
        /// Optional credential identity scope projected from the violating slot.
        identity_scope: Option<IdentityScope>,
    },
}

/// Closed family-level refusal detail where no live concrete member error exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KdfRefusalDetail {
    /// Input-slot or output-target form descriptor was refused before payload consumption.
    ReceiptFormRefusal {
        /// Input slot against which the receipt-form refusal was raised.
        expected_slot: KdfInputSlot,
        /// Structured receipt-form mismatch diagnostic.
        mismatch: KdfReceiptFormMismatch,
    },
    /// Requested `KdfIdentifier` was not selected or wired in the active plan.
    UnselectedIdentifier {
        /// Unselected closed KDF member identifier.
        identifier: KdfIdentifier,
    },
    /// Retry encountered an already-settled failure recorded as a narrowed data-only observed-settlement outcome record.
    ReplayedFailure {
        /// Narrowed data-only observed-settlement outcome record holding zero stored errors or error codes.
        outcome: ObservedSettlementOutcome,
    },
    /// Stage idempotency key is currently leased in flight by an active grant holder.
    LiveLeaseConflict,
    /// Retry under an existing stage idempotency key carried mismatched input fingerprints.
    KeyPayloadMismatch,
    /// Retry attempted to claim a single-use output product already delivered and erased.
    AlreadyClaimedSingleUseOutput,
}

/// Named uniquely owned thread-safe opaque concrete member error boxed trait object.
pub type OpaqueKdfMemberError = Box<dyn std::error::Error + Send + Sync + 'static>;

/// Uniquely owned `kdf-port` failure cause pairing opaque concrete member errors with closed family-level refusals.
#[derive(Debug)]
pub enum KdfErrorCause {
    /// Concrete member error carried unchanged as a uniquely owned opaque boxed source.
    OpaqueMemberSource(OpaqueKdfMemberError),
    /// Closed family-level refusal detail where no live member error exists.
    FamilyRefusal(KdfRefusalDetail),
}

/// Move-only single-use secret key input returned unchanged by move on pre-effect refusal (`CR-07@v2`).
pub enum KdfUnconsumedKeyInput {
    /// Move-only [`SingleUseWrapper`] carrying secret-backed single-use key material.
    SecretMaterial(SingleUseWrapper),
    /// Move-only [`SingleUseEncapsulatedKeyProduct`] carrying single-use encapsulated key material.
    EncapsulatedKey(SingleUseEncapsulatedKeyProduct),
}

/// Move-only slot-indexed carrier returning unconsumed `PrimaryKey` and `SecondaryKey` single-use inputs by move on pre-effect refusal (`CR-07@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07@v2, BRANCH-UNCONSUMED-KEY-SECRET-MATERIAL-PROJECTIONS, BRANCH-UNCONSUMED-INPUTS-COUNT-AND-SLOT-INSPECTION, BRANCH-UNCONSUMED-INPUTS-DEBUG-AND-DISPLAY-FORM-ONLY
/// // Contract: KdfUnconsumedInputs tracks primary and secondary single-use key occupancy, projects slot form descriptors without reading secret bytes, and renders form descriptors alone in Display and Debug.
/// // Arrange: construct an AssetScoped SingleUseWrapper over a 32-byte WrappingKey SecretWrapper carrying sentinel secret bytes.
/// // Act: place the wrapper in KdfUnconsumedInputs::primary_key, query occupancy and slot projections, and format Debug and Display.
/// // Assert: !is_empty(), count equals 1, primary_key_form matches SingleUseSecret, secondary_key_form is None, DerivationContext slot is None, PrimaryKey projects WrappingKey / CustodyProtected / AssetScope / IdentityScope::Asset, and Debug/Display omit sentinel secret bytes.
/// use boundary_wrappers::secret_wrapper::{
///     SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
///     SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseScope, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use kdf_port::declaration::{KdfInputSlot, KdfKeyInputFormDescriptor};
/// use kdf_port::error::{KdfUnconsumedInputs, KdfUnconsumedKeyInput};
/// use protocol_products::credential_forms::IdentityScope;
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: b"DOCTEST_SENTINEL_SECRET_KEY_32B!".to_vec(),
/// })?;
/// let single_use_form = SingleUseFormDescriptor::AssetScoped {
///     secret_form: secret.form_descriptor(),
/// };
/// let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: single_use_form,
///     material: SingleUseMaterial::Secret(secret),
/// })?;
///
/// // Act
/// let inputs = KdfUnconsumedInputs {
///     primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(single_use)),
///     secondary_key: None,
/// };
/// let debug_text = format!("{inputs:?}");
/// let display_text = format!("{inputs}");
///
/// // Assert
/// assert!(!inputs.is_empty());
/// assert_eq!(inputs.count(), 1_usize);
/// assert_eq!(
///     inputs.primary_key_form(),
///     Some(KdfKeyInputFormDescriptor::SingleUseSecret { single_use_form })
/// );
/// assert_eq!(inputs.secondary_key_form(), None);
/// assert!(inputs.slot(KdfInputSlot::DerivationContext).is_none());
/// let primary = inputs.slot(KdfInputSlot::PrimaryKey);
/// assert_eq!(primary.and_then(KdfUnconsumedKeyInput::secret_material_kind), Some(SecretMaterialKind::WrappingKey));
/// assert_eq!(primary.and_then(KdfUnconsumedKeyInput::secret_custody_class), Some(SecretCustodyClass::CustodyProtected));
/// assert_eq!(primary.map(KdfUnconsumedKeyInput::single_use_scope), Some(SingleUseScope::AssetScope));
/// assert_eq!(primary.and_then(KdfUnconsumedKeyInput::identity_scope), Some(IdentityScope::Asset));
/// assert!(!debug_text.contains("DOCTEST_SENTINEL"));
/// assert!(!display_text.contains("DOCTEST_SENTINEL"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct KdfUnconsumedInputs {
    /// Optional unconsumed move-only primary key input.
    pub primary_key: Option<KdfUnconsumedKeyInput>,
    /// Optional unconsumed move-only secondary key input.
    pub secondary_key: Option<KdfUnconsumedKeyInput>,
}

/// Constructor parameters for [`KdfError::try_new`].
#[derive(Debug)]
pub struct KdfErrorConstructorParams {
    /// Concrete-independent failure disposition.
    pub disposition: KdfDisposition,
    /// Optional active KDF member identifier (required on `OpaqueMemberSource`, forbidden on `UnselectedIdentifier`).
    pub member: Option<KdfIdentifier>,
    /// Optional protocol or custom KDF domain profile in effect when the failure occurred.
    pub domain_profile: Option<KdfDomainProfile>,
    /// Optional stage or inner-call idempotency key context.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Uniquely owned opaque member error or closed family-level refusal detail.
    pub cause: KdfErrorCause,
    /// Move-only unconsumed single-use key inputs returned on pre-effect refusal.
    pub unconsumed_inputs: KdfUnconsumedInputs,
}

/// Two-arm constructor return type for [`KdfError::try_new`].
pub type KdfErrorTryNewReturn = Result<KdfError, KdfErrorTryNewError>;

/// Decomposed owned fields extracted by move via [`KdfError::into_parts`].
#[derive(Debug)]
pub struct KdfErrorParts {
    /// Concrete-independent failure disposition.
    pub disposition: KdfDisposition,
    /// Optional active KDF member identifier.
    pub member: Option<KdfIdentifier>,
    /// Optional KDF domain profile context.
    pub domain_profile: Option<KdfDomainProfile>,
    /// Optional stage or inner-call idempotency key context.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Uniquely owned opaque member error or closed family-level refusal detail.
    pub cause: KdfErrorCause,
    /// Move-only unconsumed single-use key inputs.
    pub unconsumed_inputs: KdfUnconsumedInputs,
}

/// Uniquely owned, thread-safe, secret-safe `kdf-port` family error (`CR-05@v2`, `CR-07@v2`).
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, CR-07@v2, BRANCH-KDF-ERROR-TRY-NEW-VALID@v2, BRANCH-KDF-ERROR-CONTEXT-AND-SUITE-PROJECTIONS, BRANCH-CAUSE-OPAQUE-MEMBER-SOURCE-AND-DOWNCAST-HIT, BRANCH-KDF-ERROR-CONSUME-UNCONSUMED-AND-PARTS
/// // Contract: KdfError::try_new validates pre-effect error invariants, projects suite/wrap identifiers, recovers opaque member errors by reference downcasting, and returns unconsumed single-use inputs by move.
/// // Arrange: a 32-byte single-use secret key input and an opaque member error under KdfIdentifier::Kmac256 and KdfDisposition::ValueRefusal.
/// // Act: construct KdfError via try_new, inspect suite projections and downcast_member_source, and consume via into_unconsumed_inputs.
/// // Assert: disposition is ValueRefusal, cause_kind is OpaqueMemberSource, suite_kdf_identifier maps to SuiteKdfIdentifier::Kmac256, sidecar_wrap_suite maps to Kmac256OptionH1, downcast_member_source recovers the exact member error, has_unconsumed_inputs() is true, and into_unconsumed_inputs returns 1 unconsumed primary key.
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use kdf_port::declaration::{KdfDeclarationError, KdfDomainProfile, KdfIdentifier};
/// use kdf_port::error::{
///     KdfCauseKind, KdfDisposition, KdfError, KdfErrorCause, KdfErrorConstructorParams,
///     KdfUnconsumedInputs, KdfUnconsumedKeyInput,
/// };
/// use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
/// use protocol_products::compatibility_suite::SuiteKdfIdentifier;
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::PublisherDerivationSeed {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x42_u8; 32],
/// })?;
/// let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped {
///         secret_form: secret.form_descriptor(),
///     },
///     material: SingleUseMaterial::Secret(secret),
/// })?;
///
/// // Act
/// let error = KdfError::try_new(KdfErrorConstructorParams {
///     disposition: KdfDisposition::ValueRefusal,
///     member: Some(KdfIdentifier::Kmac256),
///     domain_profile: Some(KdfDomainProfile::PublisherPieceGroupKey),
///     stage_key: None,
///     cause: KdfErrorCause::OpaqueMemberSource(Box::new(
///         KdfDeclarationError::EmptyCustomDomainLabel,
///     )),
///     unconsumed_inputs: KdfUnconsumedInputs {
///         primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(single_use)),
///         secondary_key: None,
///     },
/// })?;
///
/// // Assert
/// assert_eq!(error.disposition(), KdfDisposition::ValueRefusal);
/// assert_eq!(error.cause_kind(), KdfCauseKind::OpaqueMemberSource);
/// assert_eq!(error.suite_kdf_identifier(), Some(SuiteKdfIdentifier::Kmac256));
/// assert_eq!(
///     error.sidecar_wrap_suite(),
///     Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1)
/// );
/// assert_eq!(
///     error.downcast_member_source::<KdfDeclarationError>(),
///     Some(&KdfDeclarationError::EmptyCustomDomainLabel)
/// );
/// assert!(error.has_unconsumed_inputs());
/// let recovered = error.into_unconsumed_inputs();
/// assert_eq!(recovered.count(), 1_usize);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct KdfError {
    pub(super) disposition: KdfDisposition,
    pub(super) member: Option<KdfIdentifier>,
    pub(super) domain_profile: Option<KdfDomainProfile>,
    pub(super) stage_key: Option<Box<StageIdempotencyKey>>,
    pub(super) cause: Box<KdfErrorCause>,
    pub(super) unconsumed_inputs: Box<KdfUnconsumedInputs>,
}

/// Secret-free validation error returned by closed error-identifier boundary admissions and [`KdfError::try_new`] invariant checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KdfErrorInvariantError {
    /// Boundary string matched no canonical spelling in the target closed error-identifier domain.
    UnknownIdentifierName {
        /// Closed error-identifier domain that refused the spelling.
        domain: KdfErrorDomain,
        /// Rejected boundary text.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code matched no declared nonzero code in the target closed error-identifier domain.
    UnknownWireCode {
        /// Closed error-identifier domain that refused the wire code.
        domain: KdfErrorDomain,
        /// Rejected `u8` wire code (including reserved `0_u8`).
        wire_code: u8,
    },
    /// [`KdfErrorCause::OpaqueMemberSource`] was supplied with `member: None`.
    MissingMemberForOpaqueSource,
    /// [`KdfRefusalDetail::UnselectedIdentifier`] was supplied with an active `member: Some(_)`.
    MemberPresentOnUnselectedIdentifier {
        /// Active member identifier erroneously attached to the refusal.
        member: KdfIdentifier,
        /// Unselected identifier carried inside the refusal detail.
        unselected: KdfIdentifier,
    },
    /// Non-empty [`KdfUnconsumedInputs`] were attached to a post-custody [`KdfDisposition`].
    UnconsumedInputsForbiddenForDisposition {
        /// Post-custody failure disposition that forbids returning single-use inputs.
        disposition: KdfDisposition,
    },
    /// Non-empty [`KdfUnconsumedInputs`] were attached to [`KdfRefusalDetail::ReplayedFailure`].
    UnconsumedInputsForbiddenOnReplayedFailure,
}

/// Decomposed owned fields extracted by move via [`KdfErrorTryNewError::into_parts`].
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct KdfErrorTryNewErrorParts {
    /// Secret-free invariant failure reason.
    pub reason: KdfErrorInvariantError,
    /// Preserved move-only unconsumed single-use key inputs returned without silent drop.
    pub unconsumed_inputs: KdfUnconsumedInputs,
}

/// Move-only constructor refusal returned by [`KdfError::try_new`] preserving unconsumed single-use key inputs by move.
///
/// # Examples
///
/// ```
/// // Covers: CR-05@v2, CR-07@v2, BRANCH-KDF-ERROR-UNCONSUMED-FORBIDDEN-FOR-DISPOSITION, BRANCH-INVARIANT-AND-TRY-NEW-ERROR-FIDELITY@v2
/// // Contract: KdfError::try_new refuses unconsumed single-use inputs on post-custody dispositions and returns them intact by move inside KdfErrorTryNewError.
/// // Arrange: a 32-byte SingleUseWrapper placed in KdfErrorConstructorParams under SettledPostEffectFailure.
/// // Act: invoke KdfError::try_new, inspect reason() and Error::source(), and recover the wrapper via into_unconsumed_inputs().
/// // Assert: reason equals UnconsumedInputsForbiddenForDisposition, Error::source downcasts to KdfErrorInvariantError, and the single-use wrapper is recovered unconsumed.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::{
///     SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
/// };
/// use boundary_wrappers::single_use_wrapper::{
///     SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapper,
///     SingleUseWrapperConstructorParams,
/// };
/// use kdf_port::declaration::KdfIdentifier;
/// use kdf_port::error::{
///     KdfDisposition, KdfError, KdfErrorCause, KdfErrorConstructorParams,
///     KdfErrorInvariantError, KdfRefusalDetail, KdfUnconsumedInputs, KdfUnconsumedKeyInput,
/// };
///
/// // Arrange
/// let secret = SecretWrapper::try_new(SecretWrapperConstructorParams {
///     form_descriptor: SecretFormDescriptor::WrappingKey {
///         declared_byte_length: 32,
///     },
///     secret_bytes: vec![0x7A_u8; 32],
/// })?;
/// let single_use = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
///     form_descriptor: SingleUseFormDescriptor::Unscoped {
///         secret_form: secret.form_descriptor(),
///     },
///     material: SingleUseMaterial::Secret(secret),
/// })?;
///
/// // Act
/// let rejected = KdfError::try_new(KdfErrorConstructorParams {
///     disposition: KdfDisposition::SettledPostEffectFailure,
///     member: Some(KdfIdentifier::Kmac256),
///     domain_profile: None,
///     stage_key: None,
///     cause: KdfErrorCause::FamilyRefusal(KdfRefusalDetail::LiveLeaseConflict),
///     unconsumed_inputs: KdfUnconsumedInputs {
///         primary_key: Some(KdfUnconsumedKeyInput::SecretMaterial(single_use)),
///         secondary_key: None,
///     },
/// })
/// .expect_err("post-custody disposition must refuse non-empty unconsumed inputs");
///
/// // Assert
/// let expected_reason = KdfErrorInvariantError::UnconsumedInputsForbiddenForDisposition {
///     disposition: KdfDisposition::SettledPostEffectFailure,
/// };
/// assert_eq!(rejected.reason(), &expected_reason);
/// assert_eq!(
///     rejected.source().and_then(|src| src.downcast_ref::<KdfErrorInvariantError>()),
///     Some(&expected_reason)
/// );
/// let recovered = rejected.into_unconsumed_inputs();
/// assert_eq!(recovered.count(), 1_usize);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct KdfErrorTryNewError {
    pub(super) reason: KdfErrorInvariantError,
    pub(super) unconsumed_inputs: Box<KdfUnconsumedInputs>,
}
