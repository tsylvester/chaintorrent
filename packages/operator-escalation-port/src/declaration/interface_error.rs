//! Uniquely owned thread-safe secret-free [`OperatorEscalationDeclarationError`] surface and internal checked-framing types for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, IdempotencyScopeKind, InputFingerprint,
    StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretMaterialKind, SecretWrapperError,
};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::credential_forms::CredentialFormsError;
use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PrincipalIdFormDescriptor,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentAndVoucherFormsError,
};
use protocol_products::key_commitment::{KeyCommitmentError, ReplayKeyingModeIdentifier};
use protocol_products::merkle_commitment::{MerkleCommitmentError, MerkleObjectRole};

use super::interface::{
    EscalatedDurableJobState, OperatorEscalationDomain, OperatorEscalationFinalityMode,
    OperatorEscalationIncidentKind,
};
use super::interface_forms_and_products::{
    CompensationStepSummary, ContentCommitmentAnchor, CustodiedMaterialSummary,
    EscalationDiagnosticContext, EscalationReplayWitness, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationReceiptFormDescriptor, ProtocolEscalationAnchor,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CheckedTranscriptDimensions {
    pub(super) context_len_u32: u32,
    pub(super) encoding_len_u32: u32,
    pub(super) capacity: usize,
}

pub(super) type InternalTranscriptDimensionsReturn =
    Result<CheckedTranscriptDimensions, OperatorEscalationDeclarationError>;
pub(super) type InternalUnitReturn = Result<(), OperatorEscalationDeclarationError>;
#[cfg(any(test, feature = "test-support"))]
pub(super) type InternalBytesReturn = Result<Vec<u8>, OperatorEscalationDeclarationError>;
pub(super) type InternalUsizeReturn = Result<usize, OperatorEscalationDeclarationError>;
pub(super) type InternalU8Return = Result<u8, OperatorEscalationDeclarationError>;
pub(super) type InternalU16Return = Result<u16, OperatorEscalationDeclarationError>;
pub(super) type InternalU32Return = Result<u32, OperatorEscalationDeclarationError>;
pub(super) type InternalU64Return = Result<u64, OperatorEscalationDeclarationError>;
pub(super) type InternalBoolReturn = Result<bool, OperatorEscalationDeclarationError>;
pub(super) type InternalStrReturn<'a> = Result<&'a str, OperatorEscalationDeclarationError>;
pub(super) type InternalSliceReturn<'a> = Result<&'a [u8], OperatorEscalationDeclarationError>;
pub(super) type InternalFixedBytesReturn<const N: usize> =
    Result<[u8; N], OperatorEscalationDeclarationError>;
pub(super) type InternalStageKeyReturn =
    Result<StageIdempotencyKey, OperatorEscalationDeclarationError>;
pub(super) type InternalFencingTokenReturn =
    Result<FencingToken, OperatorEscalationDeclarationError>;
pub(super) type InternalFingerprintReturn =
    Result<InputFingerprint, OperatorEscalationDeclarationError>;
pub(super) type InternalSecretMaterialKindReturn =
    Result<SecretMaterialKind, OperatorEscalationDeclarationError>;
pub(super) type InternalSecretFormReturn =
    Result<SecretFormDescriptor, OperatorEscalationDeclarationError>;
pub(super) type InternalPublicSingleUseKindReturn =
    Result<PublicSingleUseMaterialKind, OperatorEscalationDeclarationError>;
pub(super) type InternalSingleUseFormReturn =
    Result<SingleUseFormDescriptor, OperatorEscalationDeclarationError>;
pub(super) type InternalMerkleRoleReturn =
    Result<MerkleObjectRole, OperatorEscalationDeclarationError>;
pub(super) type InternalContentAnchorReturn =
    Result<ContentCommitmentAnchor, OperatorEscalationDeclarationError>;
pub(super) type InternalCustodySummaryReturn =
    Result<CustodiedMaterialSummary, OperatorEscalationDeclarationError>;
pub(super) type InternalDiagnosticReturn =
    Result<EscalationDiagnosticContext, OperatorEscalationDeclarationError>;
pub(super) type InternalReplayWitnessReturn =
    Result<EscalationReplayWitness, OperatorEscalationDeclarationError>;
pub(super) type InternalProtocolAnchorReturn =
    Result<ProtocolEscalationAnchor, OperatorEscalationDeclarationError>;
pub(super) type InternalCompensationStepReturn =
    Result<CompensationStepSummary, OperatorEscalationDeclarationError>;
pub(super) type InternalCompensationStepsReturn =
    Result<Vec<CompensationStepSummary>, OperatorEscalationDeclarationError>;

/// Uniquely owned thread-safe secret-free error returned by identifier admissions, member declarations, product form encoders, receipt decoders, and keyed-digest evaluation (`XA-04`, `RO-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-04@v2, RO-05, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-UPSTREAM, BRANCH-ERROR-SOURCE-NONE
/// // Contract: OperatorEscalationDeclarationError formats secret-free diagnostics and surfaces upstream callee errors via std::error::Error::source while returning None on local refusals.
/// // Arrange: upstream SecretWrapper(EmptyDigestKey) and local UnknownIdentifierName carrying an untrusted boundary string.
/// // Act: format both via Display and inspect Error::source.
/// // Assert: upstream source downcasts to SecretWrapperError::EmptyDigestKey, local source is None, and Display omits the raw untrusted text.
/// use std::error::Error;
/// use boundary_wrappers::secret_wrapper::SecretWrapperError;
/// use operator_escalation_port::declaration::{
///     OperatorEscalationDeclarationError, OperatorEscalationDomain,
/// };
///
/// // Arrange
/// let upstream =
///     OperatorEscalationDeclarationError::SecretWrapper(SecretWrapperError::EmptyDigestKey);
/// let local = OperatorEscalationDeclarationError::UnknownIdentifierName {
///     domain: OperatorEscalationDomain::RecoveryAction,
///     unrecognized_name: "SENSITIVE_BYPASS_TOKEN".to_owned(),
/// };
///
/// // Act
/// let upstream_source = upstream
///     .source()
///     .and_then(|err| err.downcast_ref::<SecretWrapperError>());
/// let local_source = local.source();
/// let local_display = local.to_string();
///
/// // Assert
/// assert_eq!(upstream_source, Some(&SecretWrapperError::EmptyDigestKey));
/// assert!(local_source.is_none());
/// assert!(local_display.contains("recovery_action"));
/// assert!(!local_display.contains("SENSITIVE_BYPASS_TOKEN"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorEscalationDeclarationError {
    /// Underlying [`SecretWrapperError`] surfaced unchanged from [`boundary_wrappers::secret_wrapper`].
    SecretWrapper(SecretWrapperError),
    /// Underlying [`IdempotencyPrimitiveError`] surfaced unchanged from [`boundary_wrappers::idempotency_primitives`].
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Underlying [`DeploymentIdentityError`] surfaced unchanged from [`protocol_products::deployment_identity`].
    DeploymentIdentity(DeploymentIdentityError),
    /// Underlying [`MerkleCommitmentError`] surfaced unchanged from [`protocol_products::merkle_commitment`].
    MerkleCommitment(MerkleCommitmentError),
    /// Underlying [`KeyCommitmentError`] surfaced unchanged from [`protocol_products::key_commitment`].
    KeyCommitment(KeyCommitmentError),
    /// Underlying [`CredentialFormsError`] surfaced unchanged from [`protocol_products::credential_forms`].
    CredentialForms(CredentialFormsError),
    /// Underlying [`IntentAndVoucherFormsError`] surfaced unchanged from [`protocol_products::intent_and_voucher_forms`].
    IntentAndVoucherForms(IntentAndVoucherFormsError),
    /// Boundary text matched no declared variant spelling in `domain`.
    UnknownIdentifierName {
        /// Closed domain owning the target identifier or form-descriptor set.
        domain: OperatorEscalationDomain,
        /// Unrecognized boundary spelling supplied by the caller.
        unrecognized_name: String,
    },
    /// Boundary `u8` wire code was `0_u8` or matched no declared variant in `domain`.
    UnknownWireCode {
        /// Closed domain owning the target identifier or form-descriptor set.
        domain: OperatorEscalationDomain,
        /// Rejected zero or out-of-range `u8` wire code.
        wire_code: u8,
    },
    /// Member declaration supplied an empty `accepted_incident_alert_forms` set.
    EmptyAcceptedAlertForms,
    /// Member declaration requested cross-slot relations on a single-slot family.
    CrossSlotRelationUnsupportedForSingleSlotFamily,
    /// Member declaration declared inner-family selections on a leaf driven port.
    InnerFamilySelectionsForbiddenOnLeafPort,
    /// Member declaration omitted irreversible side-effect custody (`performs_irreversible_side_effect == false`).
    IrreversibleSideEffectRequired,
    /// Member declaration requested a finality mode other than [`OperatorEscalationFinalityMode::Resumable`].
    NonResumableFinalityMode {
        /// Rejected finality mode (`Compensable` or `Terminal`).
        attempted_mode: OperatorEscalationFinalityMode,
    },
    /// Member declaration set `refusal_can_follow_own_effect == true` under `Resumable` finality.
    RefusalAfterOwnEffectForbiddenForResumableFinality,
    /// Declared [`OperatorEscalationAlertFormDescriptor`] disagreed with [`super::OperatorEscalationAlertView::form_descriptor`] on `try_new`.
    AlertFormViewMismatch {
        /// Declared target alert form descriptor.
        declared_form: OperatorEscalationAlertFormDescriptor,
        /// Actual alert form descriptor projected from the supplied view variant.
        view_form: OperatorEscalationAlertFormDescriptor,
    },
    /// Accepted alert form descriptor disagreed with [`super::OperatorEscalationAlertProduct::form_descriptor`] or wire form tag on `decode_receipt`.
    AlertReceiptFormMismatch {
        /// Alert form descriptor expected by the consumer.
        accepted_form: OperatorEscalationAlertFormDescriptor,
        /// Actual alert form descriptor carried by the wrapper or frame.
        actual_form: OperatorEscalationAlertFormDescriptor,
    },
    /// Accepted receipt form descriptor disagreed with [`super::OperatorEscalationReceiptProduct::form_descriptor`] or wire form tag on `decode_receipt`.
    AcknowledgementReceiptFormMismatch {
        /// Receipt form descriptor expected by the consumer.
        accepted_form: OperatorEscalationReceiptFormDescriptor,
        /// Actual receipt form descriptor carried by the wrapper or frame.
        actual_form: OperatorEscalationReceiptFormDescriptor,
    },
    /// Supplied [`IdempotencyScopeKind`] is not admitted for `incident_kind`.
    IncompatibleIdempotencyScopeForIncident {
        /// Incident kind declared by the alert or receipt form descriptor.
        incident_kind: OperatorEscalationIncidentKind,
        /// Incompatible idempotency key scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// Escalation or acknowledgement timestamp causally preceded the idempotency key's `issued_at_unix_millis`.
    EscalationTimestampPrecedesIssueTime {
        /// Key issue timestamp in Unix milliseconds.
        issued_at_unix_millis: u64,
        /// Rejected earlier escalation or acknowledgement timestamp in Unix milliseconds.
        actual_unix_millis: u64,
    },
    /// `attempt_count` fell outside `MIN_ESCALATION_ATTEMPT_COUNT..=MAX_ESCALATION_ATTEMPT_COUNT`.
    AttemptCountOutOfBounds {
        /// Rejected attempt counter value.
        attempt_count: u32,
        /// Minimum permitted attempt count (`1`).
        min_attempts: u32,
        /// Maximum permitted attempt count (`65_535`).
        max_attempts: u32,
    },
    /// [`EscalatedDurableJobState`] is incompatible with `incident_kind`.
    IncompatibleDurableJobStateForIncident {
        /// Incident kind declared by the alert or receipt form descriptor.
        incident_kind: OperatorEscalationIncidentKind,
        /// Rejected cross-incident durable job state.
        durable_job_state: EscalatedDurableJobState,
    },
    /// [`super::CustodiedMaterialSummary`] referenced a [`boundary_wrappers::secret_wrapper::SecretCustodyClass::MemoryOnly`] secret (`XA-04`).
    MemoryOnlyCustodySecretForbidden {
        /// Closed memory-only secret material kind refused from persistent diagnostics.
        material_kind: SecretMaterialKind,
    },
    /// Custodied [`boundary_wrappers::secret_wrapper::SecretFormDescriptor`] declared a byte length outside `MIN_SECRET_BYTE_LENGTH..=MAX_SECRET_BYTE_LENGTH`.
    CustodiedSecretByteLengthOutOfBounds {
        /// Rejected declared secret byte length.
        declared_byte_length: usize,
        /// Minimum permitted secret byte length.
        min_bytes: usize,
        /// Maximum permitted secret byte length.
        max_bytes: usize,
    },
    /// Custodied [`boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor`] declared a byte length outside `MIN_SINGLE_USE_BYTE_LENGTH..=MAX_SINGLE_USE_BYTE_LENGTH`.
    CustodiedSingleUseByteLengthOutOfBounds {
        /// Rejected declared single-use byte length.
        declared_byte_length: usize,
        /// Minimum permitted single-use byte length.
        min_bytes: usize,
        /// Maximum permitted single-use byte length.
        max_bytes: usize,
    },
    /// Protocol anchor [`Caip2ChainNamespace`] disagreed with the alert form's [`super::EscalationProtocolProfile`].
    ProtocolChainNamespaceMismatch {
        /// Chain namespace required by the alert form's protocol profile.
        expected_namespace: Caip2ChainNamespace,
        /// Actual chain namespace carried on `caip2_chain_id`.
        actual_namespace: Caip2ChainNamespace,
    },
    /// Protocol anchor [`PrincipalIdFormDescriptor`] disagreed with the alert form's [`super::EscalationProtocolProfile`].
    ProtocolPrincipalFormMismatch {
        /// Principal form descriptor required by the alert form's protocol profile.
        expected_form: PrincipalIdFormDescriptor,
        /// Actual principal form descriptor carried on `principal_id`.
        actual_form: PrincipalIdFormDescriptor,
    },
    /// Protocol anchor [`EntitlementIdFormDescriptor`] disagreed with the alert form's [`super::EscalationProtocolProfile`].
    ProtocolEntitlementFormMismatch {
        /// Entitlement form descriptor required by the alert form's protocol profile.
        expected_form: EntitlementIdFormDescriptor,
        /// Actual entitlement form descriptor carried on `entitlement_id`.
        actual_form: EntitlementIdFormDescriptor,
    },
    /// `AnchorKeyRotation` replay witness carried a non-`RotationCounter` replay mode or zero counter.
    InvalidRotationReplayWitness {
        /// Replay-keying mode supplied on `AnchorKeyRotation`.
        replay_mode: ReplayKeyingModeIdentifier,
        /// Rotation counter supplied on `AnchorKeyRotation`.
        rotation_counter: u64,
    },
    /// Compensation-failure alert carried zero compensation steps.
    EmptyCompensationTrail,
    /// Compensation-failure alert exceeded `MAX_COMPENSATION_TRAIL_STEPS` (`32`).
    CompensationTrailExceedsMaximum {
        /// Rejected compensation-step count.
        actual_steps: usize,
        /// Maximum permitted compensation-step count (`32`).
        max_steps: usize,
    },
    /// Compensation step key carried a scope other than [`IdempotencyScopeKind::SagaCompensation`].
    InvalidCompensationStepScope {
        /// Rejected non-compensation idempotency scope kind.
        scope_kind: IdempotencyScopeKind,
    },
    /// Compensation step key `correlation_id` disagreed with the alert diagnostic key's `correlation_id`.
    CompensationStepCorrelationMismatch,
    /// Product wrapper carried an empty `0`-byte encoding lacking the leading version byte.
    EmptyProductEncoding,
    /// Product encoding length exceeded the product's pre-parse maximum byte ceiling.
    ProductEncodingExceedsMaximum {
        /// Actual encoded byte length.
        actual_bytes: usize,
        /// Maximum permitted encoded byte length.
        max_bytes: usize,
    },
    /// Leading encoding-version wire byte matched no supported [`super::OperatorEscalationEncodingVersion`].
    UnsupportedEncodingVersion {
        /// Unrecognized or zero encoding-version wire code.
        wire_code: u8,
    },
    /// Canonical byte frame ended prematurely before `expected_min_bytes` could be read.
    TruncatedCanonicalFrame {
        /// Minimum bytes required at the current read cursor.
        expected_min_bytes: usize,
        /// Remaining unread bytes in the canonical frame.
        remaining_bytes: usize,
    },
    /// Canonical option discriminant tag was neither `0_u8` (`None`) nor `1_u8` (`Some`).
    MalformedCanonicalOptionTag {
        /// Rejected non-boolean option discriminant byte.
        tag_value: u8,
    },
    /// Canonical [`SecretMaterialKind`] tag matched no declared variant (`1_u8..=16_u8`).
    MalformedSecretMaterialTag {
        /// Rejected secret-material framing tag.
        tag_value: u8,
    },
    /// Canonical [`boundary_wrappers::single_use_wrapper::SingleUseFormDescriptor`] discriminant matched no declared variant (`1_u8..=4_u8`).
    MalformedSingleUseFormTag {
        /// Rejected single-use form framing tag.
        tag_value: u8,
    },
    /// Canonical [`boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind`] tag matched no declared variant (`1_u8..=5_u8`).
    MalformedPublicSingleUseMaterialTag {
        /// Rejected public single-use material framing tag.
        tag_value: u8,
    },
    /// Canonical [`protocol_products::merkle_commitment::MerkleObjectRole`] wire code matched no declared variant (`1_u8..=4_u8`).
    MalformedMerkleObjectRoleWireCode {
        /// Rejected Merkle object-role wire code.
        wire_code: u8,
    },
    /// Canonical [`super::EscalationReplayWitness`] discriminant matched no declared variant (`1_u8..=3_u8`).
    MalformedReplayWitnessTag {
        /// Rejected replay-witness framing tag.
        tag_value: u8,
    },
    /// Canonical length-prefixed text slice was not valid UTF-8.
    MalformedCanonicalUtf8 {
        /// Byte length of the invalid UTF-8 slice.
        byte_length: usize,
    },
    /// Canonical frame carried unconsumed trailing bytes past exact EOF.
    TrailingCanonicalBytes {
        /// Count of unconsumed trailing bytes.
        trailing_bytes: usize,
    },
    /// Checked canonical byte-length conversion or addition overflowed.
    CanonicalLengthArithmeticOverflow,
    /// Caller `context` supplied to `keyed_digest` exceeded `MAX_PRODUCT_DIGEST_CONTEXT_BYTES` (`32_768`).
    DigestContextExceedsMaximum {
        /// Actual caller context byte length.
        actual_bytes: usize,
        /// Maximum permitted caller context byte length (`32_768`).
        max_bytes: usize,
    },
    /// Checked `keyed_digest` transcript dimension conversion or addition overflowed.
    DigestTranscriptLengthOverflow {
        /// Caller context byte length.
        context_bytes: usize,
        /// Product canonical encoding byte length.
        encoding_bytes: usize,
    },
}
