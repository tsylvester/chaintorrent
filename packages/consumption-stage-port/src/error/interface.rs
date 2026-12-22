//! Public concrete-independent domain, disposition, capability, recovery, refusal-kind, and rejection-subset identifiers for [`super`], re-exporting retry-ceiling, refusal-detail, family-error, validation, and build-error types from [`super::interface_error`].

pub(super) use super::interface_error::ConsumptionStageErrorCause;
pub use super::interface_error::{
    ConsumptionStageError, ConsumptionStageErrorBuildError, ConsumptionStageErrorBuildErrorParts,
    ConsumptionStageErrorBuildReturn, ConsumptionStageErrorValidationError,
    ConsumptionStageMemberErrorParams, ConsumptionStageRefusalDetail,
    ConsumptionStageRefusalErrorParams, PendingSettlementCeilingFromBoundsParams,
    PendingSettlementCeilingReport, PendingSettlementCeilingReportParams,
    PendingSettlementCeilingReportReturn,
};

/// Closed identifier domain classifier typing unknown-spelling refusals in [`ConsumptionStageErrorValidationError::UnknownIdentifierName`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionStageErrorDomain {
    /// Domain classifier itself ([`ConsumptionStageErrorDomain`]).
    Domain,
    /// Failure disposition classifier ([`ConsumptionStageDisposition`]).
    Disposition,
    /// Concrete-independent failed capability classifier ([`ConsumptionFailedCapability`]).
    FailedCapability,
    /// Concrete-independent safe recovery action ([`ConsumptionRecoveryAction`]).
    RecoveryAction,
    /// Family refusal-detail discriminant ([`ConsumptionStageRefusalDetailKind`]).
    RefusalDetailKind,
    /// Narrowed quorum rejection reason ([`QuorumRejectionReason`]).
    QuorumRejectionReason,
    /// Narrowed device rejection reason ([`DeviceRejectionReason`]).
    DeviceRejectionReason,
    /// Narrowed interval stop reason ([`IntervalStopReason`]).
    IntervalStopReason,
}

/// Two-arm boundary admission return type for [`ConsumptionStageErrorDomain`].
pub type ConsumptionStageErrorDomainAdmissionReturn =
    Result<ConsumptionStageErrorDomain, ConsumptionStageErrorValidationError>;

/// Closed concrete-independent failure disposition gating move recovery of unconsumed single-use decrypt inputs (`CR-07`, `EC-08`).
///
/// # Examples
///
/// ```
/// // Covers: CR-07, EC-08, XA-04, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-DISPOSITION-PERMITS-SINGLE-USE-RECOVERY, BRANCH-DISPOSITION-FORBIDS-SINGLE-USE-RECOVERY, BRANCH-RECOVERY-ACTION-SAFE-GUIDANCE
/// // Contract: ConsumptionStageDisposition admits canonical spellings, permits single-use move recovery solely on ValueRefusal and PreEffectFailure, and ConsumptionRecoveryAction emits secret-free safe guidance.
/// // Arrange: canonical spelling "pre_effect_failure", SettledPostEffectFailure, and ConsumptionRecoveryAction::RefreshQuorumStateView.
/// // Act: admit the disposition from spelling, query permits_single_use_recovery, and query guidance_message.
/// // Assert: admitted disposition matches PreEffectFailure with name "pre_effect_failure", permits recovery on pre-effect, forbids recovery on settled post-effect, and guidance is non-empty.
/// use consumption_stage_port::error::{
///     ConsumptionRecoveryAction, ConsumptionStageDisposition,
///     ConsumptionStageErrorValidationError,
/// };
///
/// // Arrange
/// let spelling = "pre_effect_failure";
///
/// // Act
/// let disposition = ConsumptionStageDisposition::try_from_name(spelling)?;
/// let pre_effect_permits = disposition.permits_single_use_recovery();
/// let settled_permits =
///     ConsumptionStageDisposition::SettledPostEffectFailure.permits_single_use_recovery();
/// let guidance = ConsumptionRecoveryAction::RefreshQuorumStateView.guidance_message();
///
/// // Assert
/// assert_eq!(disposition, ConsumptionStageDisposition::PreEffectFailure);
/// assert_eq!(disposition.name(), "pre_effect_failure");
/// assert!(pre_effect_permits);
/// assert!(!settled_permits);
/// assert!(!guidance.is_empty());
/// Ok::<(), ConsumptionStageErrorValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionStageDisposition {
    /// Payload or service refusal with no irreversible effect performed (`"value_refusal"`).
    ValueRefusal,
    /// Failure before any irreversible effect enters in-flight custody (`"pre_effect_failure"`).
    PreEffectFailure,
    /// Observed failure after an inner irreversible effect settled (`"settled_post_effect_failure"`).
    SettledPostEffectFailure,
    /// Failure while an inner irreversible effect is in flight and unsettled (`"ambiguous_in_flight_failure"`).
    AmbiguousInFlightFailure,
}

/// Two-arm boundary admission return type for [`ConsumptionStageDisposition`].
pub type ConsumptionStageDispositionAdmissionReturn =
    Result<ConsumptionStageDisposition, ConsumptionStageErrorValidationError>;

/// Closed concrete-independent consumption capability identifier diagnosing which read-path capability failed without naming any concrete or adapter (`XA-04`, `EC-03`..`EC-08`, `XA-06`, `XA-10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionFailedCapability {
    /// Family dispatch and member-selection verification (`"family_dispatch"`).
    FamilyDispatch,
    /// Pre-decapsulation or acquisition receipt validation (`"receipt_validation"`).
    ReceiptValidation,
    /// Per-attempt 2-of-3 quorum authorization and device freshness check (`"quorum_authorization"`).
    QuorumAuthorization,
    /// Recipient credential-envelope unwrap (`"envelope_unwrap"`).
    EnvelopeUnwrap,
    /// Credential-KEM `checkCredential` verification (`"credential_check"`).
    CredentialCheck,
    /// Credential-KEM `checkCapsule` and decapsulation (`"capsule_decapsulation"`).
    CapsuleDecapsulation,
    /// Piece-group key unwrap and streaming `AES-256-CTR` decryption (`"streaming_decryption"`).
    StreamingDecryption,
    /// Option C1 plaintext root and verified-streaming integrity check (`"plaintext_verification"`).
    PlaintextVerification,
    /// Interval-end attempt stop, `HARD`-tier zeroization, and revoked-device purge (`"interval_zeroization"`).
    IntervalZeroization,
    /// Persistent custody read and recipient key binding lookup (`"custody_access"`).
    CustodyAccess,
}

/// Two-arm boundary admission return type for [`ConsumptionFailedCapability`].
pub type ConsumptionFailedCapabilityAdmissionReturn =
    Result<ConsumptionFailedCapability, ConsumptionStageErrorValidationError>;

/// Closed concrete-independent safe recovery action projecting secret-free actionable guidance (`XA-04`, `CR-07`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionRecoveryAction {
    /// Align plan parameters and declarations with admitted compatibility forms, then retry (`"align_plan_declaration_and_retry"`).
    AlignPlanDeclarationAndRetry,
    /// Retry under bounded exponential backoff with jitter within the declared deadline (`"retry_with_bounded_backoff"`).
    RetryWithBoundedBackoff,
    /// Refresh the 2-of-3 quorum state view from fresh agreeing nodes within `τ_soft` (`"refresh_quorum_state_view"`).
    RefreshQuorumStateView,
    /// Refresh the device-key wallet-control assertion within `τ_wallet` (`"refresh_device_wallet_assertion"`).
    RefreshDeviceWalletAssertion,
    /// Purge local envelopes and envelope secrets for the revoked device and re-enroll (`"purge_local_envelopes_and_re_enroll_device"`).
    PurgeLocalEnvelopesAndReEnrollDevice,
    /// Acquire a valid entitlement separately through the write path (`"acquire_valid_entitlement_separately"`).
    AcquireValidEntitlementSeparately,
    /// Re-fetch the authenticated object, sidecar, and Merkle proof material from compatible locators (`"re_fetch_authenticated_object_and_sidecar"`).
    ReFetchAuthenticatedObjectAndSidecar,
    /// Verify recipient custody binding, interval alignment, and envelope key integrity (`"verify_recipient_custody_binding"`).
    VerifyRecipientCustodyBinding,
    /// Reconcile the inner effect status before initiating another attempt (`"reconcile_inner_effect_status"`).
    ReconcileInnerEffectStatus,
    /// Inspect structured concrete member diagnostics and escalate to operations (`"inspect_member_diagnostics_and_escalate"`).
    InspectMemberDiagnosticsAndEscalate,
}

/// Two-arm boundary admission return type for [`ConsumptionRecoveryAction`].
pub type ConsumptionRecoveryActionAdmissionReturn =
    Result<ConsumptionRecoveryAction, ConsumptionStageErrorValidationError>;

/// Closed discriminant classifying every [`ConsumptionStageRefusalDetail`] variant without carrying heap-owned refusal payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ConsumptionStageRefusalDetailKind {
    /// Receipt form refusal on an input slot (`"receipt_form_refusal"`).
    ReceiptFormRefusal,
    /// Unselected family member identifier (`"unselected_identifier"`).
    UnselectedIdentifier,
    /// Replayed settled-failure outcome record (`"replayed_failure"`).
    ReplayedFailure,
    /// Live idempotency lease conflict (`"live_lease_conflict"`).
    LiveLeaseConflict,
    /// Idempotency key payload mismatch (`"key_payload_mismatch"`).
    KeyPayloadMismatch,
    /// Already-claimed single-use output (`"already_claimed_single_use_output"`).
    AlreadyClaimedSingleUseOutput,
    /// Cross-slot security invariant violation (`"cross_slot_relation_violation"`).
    CrossSlotRelationViolation,
    /// 2-of-3 quorum view rejection (`"quorum_view_rejection"`).
    QuorumViewRejection,
    /// Device authorization rejection (`"device_authorization_rejection"`).
    DeviceAuthorizationRejection,
    /// Terminal attempt denial (`"attempt_denied"`).
    AttemptDenied,
    /// Bounded `PENDING_SETTLEMENT` retry exhaustion (`"pending_settlement_retry_exhausted"`).
    PendingSettlementRetryExhausted,
    /// Interval transfer or revocation stop observed (`"interval_transfer_observed"`).
    IntervalTransferObserved,
    /// Pre-decapsulation check failure on an input slot (`"pre_decapsulation_check_failure"`).
    PreDecapsulationCheckFailure,
    /// Option C1 plaintext integrity mismatch (`"plaintext_integrity_mismatch"`).
    PlaintextIntegrityMismatch,
}

/// Two-arm boundary admission return type for [`ConsumptionStageRefusalDetailKind`].
pub type ConsumptionStageRefusalDetailKindAdmissionReturn =
    Result<ConsumptionStageRefusalDetailKind, ConsumptionStageErrorValidationError>;

/// Closed narrowed 2-of-3 quorum rejection subset making admitted quorum views unrepresentable in refusal details (`EC-04`, `XA-06`).
///
/// # Examples
///
/// ```
/// // Covers: EC-04, EC-08, XA-06, BRANCH-QUORUM-REJECTION-WIDEN, BRANCH-QUORUM-REJECTION-NARROW-REJECTED, BRANCH-QUORUM-REJECTION-REFUSE-AGREED, BRANCH-DEVICE-REJECTION-NARROW-REJECTED, BRANCH-DEVICE-REJECTION-PURGE-REQUIRED, BRANCH-INTERVAL-STOP-NARROW-STOPPED
/// // Contract: QuorumRejectionReason, DeviceRejectionReason, and IntervalStopReason narrow rejected/stopped declaration outcomes and refuse admitted/continuing states.
/// // Arrange: QuorumAgreementOutcome::StaleViewExceedsTauSoft, QuorumAgreementOutcome::QuorumAgreed, DeviceAuthorizationStatus::RevokedPurgeRequired, and IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody.
/// // Act: narrow each value and widen the narrowed quorum rejection back to QuorumAgreementOutcome.
/// // Assert: rejected/stopped states narrow cleanly, narrowed quorum rejection widens back to StaleViewExceedsTauSoft, QuorumAgreed is refused with AdmittedQuorumOutcomeNotARejection, and revoked device flags mandatory purge.
/// use consumption_stage_port::declaration::{
///     DeviceAuthorizationStatus, IntervalZeroizationAction, QuorumAgreementOutcome,
/// };
/// use consumption_stage_port::error::{
///     ConsumptionStageErrorValidationError, DeviceRejectionReason, IntervalStopReason,
///     QuorumRejectionReason,
/// };
///
/// // Arrange
/// let stale = QuorumAgreementOutcome::StaleViewExceedsTauSoft;
/// let agreed = QuorumAgreementOutcome::QuorumAgreed;
/// let revoked = DeviceAuthorizationStatus::RevokedPurgeRequired;
/// let destroy = IntervalZeroizationAction::DestroyDecryptMaterialRetainPersistentCustody;
///
/// // Act
/// let quorum_reason = QuorumRejectionReason::try_from_quorum_outcome(stale)?;
/// let widened = quorum_reason.into_quorum_outcome();
/// let agreed_err = QuorumRejectionReason::try_from_quorum_outcome(agreed);
/// let device_reason = DeviceRejectionReason::try_from_device_status(revoked)?;
/// let stop_reason = IntervalStopReason::try_from_zeroization_action(destroy)?;
///
/// // Assert
/// assert_eq!(quorum_reason, QuorumRejectionReason::StaleViewExceedsTauSoft);
/// assert_eq!(widened, QuorumAgreementOutcome::StaleViewExceedsTauSoft);
/// assert_eq!(
///     agreed_err,
///     Err(ConsumptionStageErrorValidationError::AdmittedQuorumOutcomeNotARejection)
/// );
/// assert!(device_reason.requires_local_envelope_purge());
/// assert_eq!(
///     stop_reason,
///     IntervalStopReason::DestroyDecryptMaterialRetainPersistentCustody
/// );
/// Ok::<(), ConsumptionStageErrorValidationError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum QuorumRejectionReason {
    /// Divergent state reported at one common settlement reference (`"divergent_state_at_common_reference"`).
    DivergentStateAtCommonReference,
    /// Fewer than required fresh reachable nodes agreed (`"insufficient_fresh_reachable_nodes"`).
    InsufficientFreshReachableNodes,
    /// Quorum state view age exceeded `τ_soft` (`"stale_view_exceeds_tau_soft"`).
    StaleViewExceedsTauSoft,
    /// `Chain_PQ` state or receipt proof verification failed (`"invalid_chain_pq_proof"`).
    InvalidChainPqProof,
}

/// Two-arm boundary admission return type for [`QuorumRejectionReason`].
pub type QuorumRejectionReasonAdmissionReturn =
    Result<QuorumRejectionReason, ConsumptionStageErrorValidationError>;

/// Two-arm narrowing return type for [`QuorumRejectionReason::try_from_quorum_outcome`].
pub type QuorumRejectionReasonReturn =
    Result<QuorumRejectionReason, ConsumptionStageErrorValidationError>;

/// Closed narrowed device-authorization rejection subset making admitted device statuses unrepresentable in refusal details (`EC-04`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeviceRejectionReason {
    /// Device-key wallet-control assertion exceeded `τ_wallet` (`"assertion_exceeds_tau_wallet"`).
    AssertionExceedsTauWallet,
    /// Device-key wallet-control assertion was absent (`"assertion_missing"`).
    AssertionMissing,
    /// Device key was revoked in the quorum state view and requires immediate local envelope purge (`"revoked_purge_required"`).
    RevokedPurgeRequired,
}

/// Two-arm boundary admission return type for [`DeviceRejectionReason`].
pub type DeviceRejectionReasonAdmissionReturn =
    Result<DeviceRejectionReason, ConsumptionStageErrorValidationError>;

/// Two-arm narrowing return type for [`DeviceRejectionReason::try_from_device_status`].
pub type DeviceRejectionReasonReturn =
    Result<DeviceRejectionReason, ConsumptionStageErrorValidationError>;

/// Closed narrowed interval-stop and revocation zeroization subset making continuing attempts unrepresentable in refusal details (`EC-04`, `EC-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IntervalStopReason {
    /// Stop new attempts at the declared minimum tier while retaining decrypt state until `HARD` (`"stop_new_attempts_retain_decrypt_state"`).
    StopNewAttemptsRetainDecryptState,
    /// Destroy all memory-only decrypt material at `HARD` while retaining persistent custody (`"destroy_decrypt_material_retain_persistent_custody"`).
    DestroyDecryptMaterialRetainPersistentCustody,
    /// Immediately purge local envelopes, envelope secrets, and decrypt state for a revoked device (`"purge_envelopes_and_decrypt_material_for_revoked_device"`).
    PurgeEnvelopesAndDecryptMaterialForRevokedDevice,
}

/// Two-arm boundary admission return type for [`IntervalStopReason`].
pub type IntervalStopReasonAdmissionReturn =
    Result<IntervalStopReason, ConsumptionStageErrorValidationError>;

/// Two-arm narrowing return type for [`IntervalStopReason::try_from_zeroization_action`].
pub type IntervalStopReasonReturn =
    Result<IntervalStopReason, ConsumptionStageErrorValidationError>;
