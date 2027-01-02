//! Closed-set identifiers, named admission return aliases, and boundary admission error for [`super`].

/// Closed identifier domain typing unknown-spelling and invalid-wire-code refusals in [`super`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageReconcileDomain {
    /// Domain of [`DeliveryStageReconcileDomain`] itself (`"domain"`, wire code `1_u8`).
    Domain,
    /// Domain of [`DeliveryStageReconcileOutcomeKind`] (`"outcome_kind"`, wire code `2_u8`).
    OutcomeKind,
    /// Domain of [`DeliveryStageEscalationReason`] (`"escalation_reason"`, wire code `3_u8`).
    EscalationReason,
    /// Domain of [`DeliveryStageReconcileErrorKind`] (`"error_kind"`, wire code `4_u8`).
    ErrorKind,
    /// Domain of [`DeliveryStageReconcilePortDefect`] (`"port_defect"`, wire code `5_u8`).
    PortDefect,
}

/// Two-arm boundary admission return alias for [`DeliveryStageReconcileDomain`].
pub type DeliveryStageReconcileDomainAdmissionReturn =
    Result<DeliveryStageReconcileDomain, DeliveryStageReconcileIdentifierError>;

/// Closed parameterless outcome classification for [`super::DeliveryStageReconcileOutcome`] (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v4, BRANCH-CLOSED-SET-ORDER@v2, BRANCH-RECONCILE-IDENTIFIER-SPELLING-AND-WIRE-CODE@v2, BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-RECONCILE-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2, BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2, BRANCH-RECONCILE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2, BRANCH-RECONCILE-OUTCOME-KIND-PROJECTIONS
/// // Contract: DeliveryStageReconcileOutcomeKind orders canonically in ALL, round-trips spellings and nonzero wire codes, refuses unknown names and 0_u8, and projects terminal/escalation booleans.
/// // Arrange: DeliveryStageReconcileOutcomeKind::ALL plus an unknown spelling and reserved wire code 0_u8.
/// // Act: verify ascending Ord, round-trip every spelling and wire code, probe invalid inputs, and query is_terminal_for_key and requires_operator_escalation.
/// // Assert: ALL is strictly ascending, valid names/codes round-trip, unknown name and 0_u8 fail closed, six arms are terminal, and EscalationRequired alone requires escalation.
/// use delivery_stage_port::reconcile::{
///     DeliveryStageReconcileDomain, DeliveryStageReconcileIdentifierError,
///     DeliveryStageReconcileOutcomeKind,
/// };
///
/// // Arrange
/// let all = DeliveryStageReconcileOutcomeKind::ALL;
///
/// // Act
/// let ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let names_round_trip = all
///     .iter()
///     .all(|&kind| DeliveryStageReconcileOutcomeKind::try_from_name(kind.name()) == Ok(kind));
/// let codes_round_trip = all.iter().all(|&kind| {
///     DeliveryStageReconcileOutcomeKind::try_from_wire_code(kind.wire_code()) == Ok(kind)
/// });
/// let unknown_name = DeliveryStageReconcileOutcomeKind::try_from_name("unknown_outcome");
/// let zero_code = DeliveryStageReconcileOutcomeKind::try_from_wire_code(0_u8);
/// let terminal_count = all.iter().filter(|kind| kind.is_terminal_for_key()).count();
/// let escalation_kinds: Vec<_> = all
///     .iter()
///     .copied()
///     .filter(|kind| kind.requires_operator_escalation())
///     .collect();
///
/// // Assert
/// assert!(ascending);
/// assert!(names_round_trip);
/// assert!(codes_round_trip);
/// assert_eq!(
///     unknown_name,
///     Err(DeliveryStageReconcileIdentifierError::UnrecognizedName {
///         domain: DeliveryStageReconcileDomain::OutcomeKind,
///         unrecognized_name: String::from("unknown_outcome"),
///     })
/// );
/// assert_eq!(
///     zero_code,
///     Err(DeliveryStageReconcileIdentifierError::InvalidWireCode {
///         domain: DeliveryStageReconcileDomain::OutcomeKind,
///         wire_code: 0_u8,
///     })
/// );
/// assert_eq!(terminal_count, 6);
/// assert_eq!(
///     escalation_kinds,
///     vec![DeliveryStageReconcileOutcomeKind::EscalationRequired]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageReconcileOutcomeKind {
    /// Durable store already holds a settled `OutputProducts` record (`"already_settled_outputs"`, wire code `1_u8`).
    AlreadySettledOutputs,
    /// Durable store already holds a settled data-only `ObservedServiceSettlement` record (`"already_settled_observed_refusal"`, wire code `2_u8`).
    AlreadySettledObservedRefusal,
    /// Active non-lapsed lease is currently held by another caller (`"live_lease_held"`, wire code `3_u8`).
    LiveLeaseHeld,
    /// Target stage idempotency key does not exist in durable store custody (`"record_absent_in_store"`, wire code `4_u8`).
    RecordAbsentInStore,
    /// External read-only settlement observation was durably committed (`"settled_from_external_observation"`, wire code `5_u8`).
    SettledFromExternalObservation,
    /// Key-only delivery stage rerun settled and was durably committed (`"settled_after_rerun"`, wire code `6_u8`).
    SettledAfterRerun,
    /// Definitive external or no-effect refusal fact was durably committed (`"settled_observed_refusal"`, wire code `7_u8`).
    SettledObservedRefusal,
    /// External delivery submission remains pending confirmation and its lease was renewed (`"still_pending"`, wire code `8_u8`).
    StillPending,
    /// Unresolvable lapsed-lease delivery record requires operator escalation (`"escalation_required"`, wire code `9_u8`).
    EscalationRequired,
}

/// Two-arm boundary admission return alias for [`DeliveryStageReconcileOutcomeKind`].
pub type DeliveryStageReconcileOutcomeKindAdmissionReturn =
    Result<DeliveryStageReconcileOutcomeKind, DeliveryStageReconcileIdentifierError>;

/// Closed escalation reason classifying unresolvable lapsed-lease delivery records handed to `plan-orchestrator/completer` (`XA-03`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v4, BRANCH-CLOSED-SET-ORDER@v2, BRANCH-RECONCILE-IDENTIFIER-SPELLING-AND-WIRE-CODE@v2, BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-NAME@v2, BRANCH-RECONCILE-IDENTIFIER-REFUSE-UNKNOWN-NAME@v2, BRANCH-RECONCILE-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE@v2, BRANCH-RECONCILE-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE@v2
/// // Contract: DeliveryStageEscalationReason orders canonically across all four variants in ALL, round-trips spellings and nonzero wire codes 1_u8..=4_u8, and refuses unknown names, 0_u8, and 5_u8.
/// // Arrange: DeliveryStageEscalationReason::ALL plus an unknown spelling and invalid wire codes 0_u8 and 5_u8.
/// // Act: verify ascending Ord, round-trip every spelling and wire code including SettledPostEffectRerunFailure ("settled_post_effect_rerun_failure", 4_u8), and probe invalid inputs.
/// // Assert: ALL has 4 strictly ascending variants, valid names/codes round-trip, SettledPostEffectRerunFailure maps to "settled_post_effect_rerun_failure" and 4_u8, and unknown name, 0_u8, and 5_u8 fail closed.
/// use delivery_stage_port::reconcile::{
///     DeliveryStageEscalationReason, DeliveryStageReconcileDomain,
///     DeliveryStageReconcileIdentifierError,
/// };
///
/// // Arrange
/// let all = DeliveryStageEscalationReason::ALL;
///
/// // Act
/// let ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
/// let names_round_trip = all
///     .iter()
///     .all(|&reason| DeliveryStageEscalationReason::try_from_name(reason.name()) == Ok(reason));
/// let codes_round_trip = all.iter().all(|&reason| {
///     DeliveryStageEscalationReason::try_from_wire_code(reason.wire_code()) == Ok(reason)
/// });
/// let settled_post_effect_code = DeliveryStageEscalationReason::try_from_wire_code(4_u8);
/// let unknown_name = DeliveryStageEscalationReason::try_from_name("unknown_reason");
/// let zero_code = DeliveryStageEscalationReason::try_from_wire_code(0_u8);
/// let five_code = DeliveryStageEscalationReason::try_from_wire_code(5_u8);
///
/// // Assert
/// assert_eq!(all.len(), 4);
/// assert!(ascending);
/// assert!(names_round_trip);
/// assert!(codes_round_trip);
/// assert_eq!(
///     DeliveryStageEscalationReason::SettledPostEffectRerunFailure.name(),
///     "settled_post_effect_rerun_failure"
/// );
/// assert_eq!(
///     settled_post_effect_code,
///     Ok(DeliveryStageEscalationReason::SettledPostEffectRerunFailure)
/// );
/// assert_eq!(
///     unknown_name,
///     Err(DeliveryStageReconcileIdentifierError::UnrecognizedName {
///         domain: DeliveryStageReconcileDomain::EscalationReason,
///         unrecognized_name: String::from("unknown_reason"),
///     })
/// );
/// assert_eq!(
///     zero_code,
///     Err(DeliveryStageReconcileIdentifierError::InvalidWireCode {
///         domain: DeliveryStageReconcileDomain::EscalationReason,
///         wire_code: 0_u8,
///     })
/// );
/// assert_eq!(
///     five_code,
///     Err(DeliveryStageReconcileIdentifierError::InvalidWireCode {
///         domain: DeliveryStageReconcileDomain::EscalationReason,
///         wire_code: 5_u8,
///     })
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageEscalationReason {
    /// Deduplication-dependent `ReconcileLapsedLease` stage lacks a persisted `ServiceDeduplicationIdentity` (`"missing_deduplication_identity"`, wire code `1_u8`).
    MissingDeduplicationIdentity,
    /// Read-only settled snapshot cannot fabricate a live move-only single-use claim-once output (`"single_use_output_custody_unavailable"`, wire code `2_u8`).
    SingleUseOutputCustodyUnavailable,
    /// Key-only rerun resolved to an unsettled ambiguous in-flight failure without a data-only outcome (`"ambiguous_rerun_outcome"`, wire code `3_u8`).
    AmbiguousRerunOutcome,
    /// Key-only rerun resolved to a settled post-effect failure without a data-only outcome (`"settled_post_effect_rerun_failure"`, wire code `4_u8`).
    SettledPostEffectRerunFailure,
}

/// Two-arm boundary admission return alias for [`DeliveryStageEscalationReason`].
pub type DeliveryStageEscalationReasonAdmissionReturn =
    Result<DeliveryStageEscalationReason, DeliveryStageReconcileIdentifierError>;

/// Closed parameterless error classification for [`super::DeliveryStageReconcileError`] (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageReconcileErrorKind {
    /// Selected delivery member identifier is absent from `DeliveryStageReconcileDeps::delivery_members` (`"unselected_delivery_member"`, wire code `1_u8`).
    UnselectedDeliveryMember,
    /// Caller clock timestamp `call_started_at_unix_millis` is below `MIN_ISSUED_AT_UNIX_MILLIS` (`"zero_reconcile_start_timestamp"`, wire code `2_u8`).
    ZeroReconcileStartTimestamp,
    /// Supplied `DeliveryStageOutputForms` fails internal consistency validation (`"admitted_output_forms_inconsistent"`, wire code `3_u8`).
    AdmittedOutputFormsInconsistent,
    /// Mandatory delivery-only ownership transition guard is disabled on an ownership-mutating form (`"delivery_only_ownership_guard_missing"`, wire code `4_u8`).
    DeliveryOnlyOwnershipGuardMissing,
    /// Stage idempotency key scope is disallowed for the declared finality declaration (`"execution_scope_disallowed"`, wire code `5_u8`).
    ExecutionScopeDisallowed,
    /// Expected settlement outcome form disagrees with `OutputProducts` or single-use claim-once custody rules (`"expected_outcome_form_invalid"`, wire code `6_u8`).
    ExpectedOutcomeFormInvalid,
    /// Holder's `IdempotencyStorePlanParams` omits a store operation required for reconciliation (`"store_plan_missing_required_operation"`, wire code `7_u8`).
    StorePlanMissingRequiredOperation,
    /// Durable idempotency-store call returned an unabsorbed error (`"idempotency_store"`, wire code `8_u8`).
    IdempotencyStore,
    /// Read-only `IDeliveryStagePort::inspect_settlement` call failed (`"delivery_stage_inspection"`, wire code `9_u8`).
    DeliveryStageInspection,
    /// Key-only `IDeliveryStagePort::invoke(ResumeByKey)` rerun failed with a retryable pre-effect error (`"delivery_stage_rerun"`, wire code `10_u8`).
    DeliveryStageRerun,
    /// Delivery port snapshot or rerun output violated reconciliation conformance checks (`"non_conformant_port_output"`, wire code `11_u8`).
    NonConformantPortOutput,
}

/// Two-arm boundary admission return alias for [`DeliveryStageReconcileErrorKind`].
pub type DeliveryStageReconcileErrorKindAdmissionReturn =
    Result<DeliveryStageReconcileErrorKind, DeliveryStageReconcileIdentifierError>;

/// Closed port-conformance defect classification raised fail-closed ahead of store renewal or settlement (`XA-03`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeliveryStageReconcilePortDefect {
    /// Observed snapshot operation kind disagrees with `admitted_output_forms.admitted_form.operation_kind()` (`"snapshot_operation_mismatch"`, wire code `1_u8`).
    SnapshotOperationMismatch,
    /// Settled snapshot carried an `ObservedSettlement` envelope instead of `OutputProducts` (`"settled_snapshot_carries_observed_refusal"`, wire code `2_u8`).
    SettledSnapshotCarriesObservedRefusal,
    /// Observed or settled timestamp precedes `idempotency_key.issued_at_unix_millis()` (`"settlement_timestamp_precedes_key_issue"`, wire code `3_u8`).
    SettlementTimestampPrecedesKeyIssue,
    /// Re-framed `OutputProducts` outcome record failed construction or `matches_form(&expected_outcome_form)` (`"outcome_envelope_disagrees_with_form"`, wire code `4_u8`).
    OutcomeEnvelopeDisagreesWithForm,
    /// Key-only rerun emitted a `DeliveryStageOutput` arm or channel/mode disagreeing with scope or admitted form (`"rerun_output_arm_mismatch"`, wire code `5_u8`).
    RerunOutputArmMismatch,
    /// Key-only rerun reported an observed tier below `minimum_settlement_tier` (`"rerun_tier_below_minimum"`, wire code `6_u8`).
    RerunTierBelowMinimum,
    /// Handed-over issuance secret product form descriptor disagreed with `admitted_output_forms` (`"handover_secret_form_mismatch"`, wire code `7_u8`).
    HandoverSecretFormMismatch,
    /// Key-only rerun `Ok` output carried an `ObservedSettlement` envelope instead of `OutputProducts` (`"rerun_output_carries_observed_refusal"`, wire code `8_u8`).
    RerunOutputCarriesObservedRefusal,
}

/// Two-arm boundary admission return alias for [`DeliveryStageReconcilePortDefect`].
pub type DeliveryStageReconcilePortDefectAdmissionReturn =
    Result<DeliveryStageReconcilePortDefect, DeliveryStageReconcileIdentifierError>;

/// Secret-free boundary admission error returned when text or wire-code decoding fails for a closed identifier in [`super`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeliveryStageReconcileIdentifierError {
    /// Input text spelling did not match any closed variant in `domain`.
    UnrecognizedName {
        /// Identifier domain whose boundary parser rejected `unrecognized_name`.
        domain: DeliveryStageReconcileDomain,
        /// Rejected input text spelling.
        unrecognized_name: String,
    },
    /// Input wire code (`0_u8` or out of range) did not match any closed variant in `domain`.
    InvalidWireCode {
        /// Identifier domain whose wire-code decoder rejected `wire_code`.
        domain: DeliveryStageReconcileDomain,
        /// Rejected wire code byte.
        wire_code: u8,
    },
}
