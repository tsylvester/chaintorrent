//! Bounded scan-batch constants and closed reconciliation classification, filter-refusal, and output-mismatch enums for [`super`].

use idempotency_store_port::declaration::{MAX_SCAN_BATCH_RECORDS, ServiceDeduplicationForm};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{IdentityStageOperationKind, IdentityStageOutputFormDescriptor};

/// Minimum reconciled record batch size per pass (`1`), refusing zero-record no-op scans.
pub const MIN_RECONCILE_BATCH_RECORDS: u16 = 1;

/// Maximum reconciled record batch size per pass (`1_024`), aligned with [`MAX_SCAN_BATCH_RECORDS`].
pub const MAX_RECONCILE_BATCH_RECORDS: u16 = MAX_SCAN_BATCH_RECORDS;

/// Closed per-entry reconciliation outcome classification in strictly ascending derived `Ord` order.
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v4, BRANCH-RECONCILE-CLOSED-SET-ORDER@v2, BRANCH-RECONCILE-IDENTIFIER-SPELLING@v2
/// // Contract: IdentityStageReconcileEntryKind::ALL is strictly ascending under Ord matching BTreeSet iteration and maps every variant to its canonical snake-case spelling.
/// // Arrange: IdentityStageReconcileEntryKind::ALL in reversed order.
/// // Act: collect into a BTreeSet and project name() on every variant.
/// // Assert: BTreeSet iteration matches ALL identically and SettledOutput maps to "settled_output".
/// use std::collections::BTreeSet;
///
/// use identity_stage_port::reconcile::IdentityStageReconcileEntryKind;
///
/// // Arrange
/// let reversed: Vec<_> = IdentityStageReconcileEntryKind::ALL.into_iter().rev().collect();
///
/// // Act
/// let sorted: Vec<_> = reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
///
/// // Assert
/// assert_eq!(sorted, IdentityStageReconcileEntryKind::ALL);
/// assert_eq!(IdentityStageReconcileEntryKind::SettledOutput.name(), "settled_output");
/// assert_eq!(
///     IdentityStageReconcileEntryKind::DeferredPreEffectRetry.name(),
///     "deferred_pre_effect_retry"
/// );
/// assert_eq!(
///     IdentityStageReconcileEntryKind::EscalationRequired.name(),
///     "escalation_required"
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageReconcileEntryKind {
    /// Resumed stage settled or replayed a form-conformant [`crate::declaration::IdentityStageOutput`] (`"settled_output"`).
    SettledOutput,
    /// Resumed stage replayed a data-only [`boundary_wrappers::idempotency_primitives::ObservedSettlementOutcome`] (`"settled_observed_failure"`).
    SettledObservedFailure,
    /// Resumed stage confirmed its single-use output was already claimed (`"settled_already_claimed"`).
    SettledAlreadyClaimed,
    /// Concurrent holder holds a live lease under a newer monotonic fencing token (`"deferred_live_lease_conflict"`).
    DeferredLiveLeaseConflict,
    /// Resumed stage failed before any irreversible effect entered in-flight store custody and is deferred for retry (`"deferred_pre_effect_retry"`).
    DeferredPreEffectRetry,
    /// Entry could not be resolved cleanly and requires operator escalation (`"escalation_required"`).
    EscalationRequired,
}

/// Closed escalation reason classifying every unresolvable lapsed-lease entry in strictly ascending derived `Ord` order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageEscalationReason {
    /// Store scan returned a `SagaRun` entry inside a stage-lease scan (`"unexpected_saga_run_record"`).
    UnexpectedSagaRunRecord,
    /// Stage-lease summary carried a `SagaRun`-scoped idempotency key (`"invalid_stage_key_scope"`).
    InvalidStageKeyScope,
    /// Stage-lease summary carried a forbidden `MemoryOnly` custodied slot (`"memory_only_custody_violation"`).
    MemoryOnlyCustodyViolation,
    /// Stage-lease deduplication summary violated operation, chain, or principal invariants (`"deduplication_metadata_mismatch"`).
    DeduplicationMetadataMismatch,
    /// `RotatePqKeyCommitment` deduplication summary violated `X33` `ML-DSA-87` rotation authority (`"pq_rotation_authority_violation"`).
    PqRotationAuthorityViolation,
    /// Resumed stage emitted an output violating expected operation or principal form parity (`"output_conformance_mismatch"`).
    OutputConformanceMismatch,
    /// Stage member returned an unresolvable `ValueRefusal` error during key-only resume (`"stage_value_refusal"`).
    StageValueRefusal,
    /// Stage member returned a `SettledPostEffectFailure` error during key-only resume (`"settled_post_effect_member_failure"`).
    SettledPostEffectMemberFailure,
    /// Stage member returned an `AmbiguousInFlightFailure` error during key-only resume (`"ambiguous_in_flight_member_failure"`).
    AmbiguousInFlightMemberFailure,
}

/// Closed batch-level reconciliation error classification in strictly ascending derived `Ord` order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageReconcileErrorKind {
    /// Selected [`crate::declaration::IdentityStageIdentifier`] is absent from `deps.identity_stage_members` (`"unselected_identity_stage_member"`).
    UnselectedIdentityStageMember,
    /// Registered member's static declaration identifier disagrees with its map key (`"member_declaration_identifier_mismatch"`).
    MemberDeclarationIdentifierMismatch,
    /// Pre-reconciliation `admit_identity_stage_composition` refused the stage declaration and plan (`"stage_composition_refused"`).
    StageCompositionRefused,
    /// Selected operation declares a non-irreversible side effect (`"operation_not_irreversible"`).
    OperationNotIrreversible,
    /// Requested `max_lapsed_records_per_pass` lies outside `MIN_RECONCILE_BATCH_RECORDS..=MAX_RECONCILE_BATCH_RECORDS` (`"invalid_scan_batch_limit"`).
    InvalidScanBatchLimit,
    /// Caller-supplied `LapsedRecordFilter` conflicts with stage operation, chain, custody, or `X33`/`LC-13` policy (`"invalid_record_filter"`).
    InvalidRecordFilter,
    /// Caller-supplied `resume_after_key` carries a `SagaRun` scope disallowed on `StageLeasesAndOutcomes` (`"resume_cursor_scope_invalid"`).
    ResumeCursorScopeInvalid,
    /// Execution context carried a zero start timestamp (`"execution_timestamp_zero"`).
    ExecutionTimestampZero,
    /// Underlying `call_idempotency_store` (`ListLapsedRecords`) call returned an error (`"store_list_failed"`).
    StoreListFailed,
    /// Store returned an output variant other than `LapsedRecordsListed` (`"unexpected_store_output_variant"`).
    UnexpectedStoreOutputVariant,
    /// Store returned a `LapsedRecordsListed` batch from a table other than `StageLeasesAndOutcomes` (`"store_output_table_mismatch"`).
    StoreOutputTableMismatch,
    /// Store returned more entries than `params.max_lapsed_records_per_pass` (`"store_batch_limit_exceeded"`).
    StoreBatchLimitExceeded,
    /// Store returned lapsed entries that failed strict ascending `StageIdempotencyKey` order (`"non_ascending_lapsed_record_order"`).
    NonAscendingLapsedRecordOrder,
}

/// Closed refusal detail identifying why a caller-supplied [`idempotency_store_port::port::LapsedRecordFilter`] violated stage reconciliation policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageReconcileFilterRefusal {
    /// Filter requested `SecretCustodyClass::MemoryOnly` (`IW-04`).
    MemoryOnlyCustodyClassForbidden,
    /// Filter `principal_form` conflicted with the chain-forms expected principal width.
    PrincipalFormConflict {
        /// Expected [`PrincipalIdFormDescriptor`] derived from `identity_stage_plan_params`.
        expected_form: PrincipalIdFormDescriptor,
        /// Conflicting [`PrincipalIdFormDescriptor`] requested by caller.
        requested_form: PrincipalIdFormDescriptor,
    },
    /// Filter `caip2_namespace` conflicted with the chain-intent plan's `CAIP-2` namespace (`LC-13`).
    Caip2NamespaceConflict {
        /// Expected [`Caip2ChainNamespace`] derived from `identity_stage_plan_params`.
        expected_namespace: Caip2ChainNamespace,
        /// Conflicting [`Caip2ChainNamespace`] requested by caller.
        requested_namespace: Caip2ChainNamespace,
    },
    /// Filter specified a `caip2_namespace` predicate on `RotatePqKeyCommitment` (`X33`).
    KeyRotationNamespaceUnsupported {
        /// Disallowed [`Caip2ChainNamespace`] requested on key rotation.
        requested_namespace: Caip2ChainNamespace,
    },
    /// Filter `replay_keying_mode` conflicted with the operation's required replay keying mode (`LC-13`, `X33`).
    ReplayKeyingModeConflict {
        /// Expected [`ReplayKeyingModeIdentifier`] for the operation.
        expected_mode: ReplayKeyingModeIdentifier,
        /// Conflicting [`ReplayKeyingModeIdentifier`] requested by caller.
        requested_mode: ReplayKeyingModeIdentifier,
    },
    /// Filter `deduplication_form` conflicted with the operation's mandatory [`ServiceDeduplicationForm`] (`LC-13`, `X33`).
    DeduplicationFormConflict {
        /// Expected [`ServiceDeduplicationForm`] for the operation.
        expected_form: ServiceDeduplicationForm,
        /// Conflicting [`ServiceDeduplicationForm`] requested by caller.
        requested_form: ServiceDeduplicationForm,
    },
    /// Filter `rotation_signer_scheme` on `RotatePqKeyCommitment` was not `SignatureSchemeId::MlDsa87` (`X33`).
    NonMlDsa87RotationSignerScheme {
        /// Non-`MlDsa87` [`SignatureSchemeId`] requested by caller.
        requested_scheme: SignatureSchemeId,
    },
    /// Filter `pq_commitment_form` on `RotatePqKeyCommitment` was not `PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87` (`X33`).
    InvalidRotationPqCommitmentForm {
        /// Non-rotation-guarded [`PqKeyCommitmentFormDescriptor`] requested by caller.
        requested_form: PqKeyCommitmentFormDescriptor,
    },
}

/// Closed mismatch detail classifying an emitted [`crate::declaration::IdentityStageOutput`] violating expected output-form parity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IdentityStageReconcileOutputMismatch {
    /// Emitted `output.form_descriptor()` disagreed with `expected_output_form_bundle.output_form()`.
    DescriptorOperation {
        /// Expected [`IdentityStageOutputFormDescriptor`].
        expected_output_form: IdentityStageOutputFormDescriptor,
        /// Actual [`IdentityStageOutputFormDescriptor`] reported by `output.form_descriptor()`.
        actual_output_form: IdentityStageOutputFormDescriptor,
    },
    /// Emitted `output.output_form_bundle()` disagreed on operation kind or output form descriptor.
    BundleOperation {
        /// Expected [`IdentityStageOperationKind`].
        expected_operation: IdentityStageOperationKind,
        /// Actual [`IdentityStageOperationKind`] carried on `output.output_form_bundle()`.
        actual_bundle_operation: IdentityStageOperationKind,
        /// Expected [`IdentityStageOutputFormDescriptor`].
        expected_output_form: IdentityStageOutputFormDescriptor,
        /// Actual [`IdentityStageOutputFormDescriptor`] carried on `output.output_form_bundle()`.
        actual_bundle_output_form: IdentityStageOutputFormDescriptor,
    },
    /// Emitted `output.output_form_bundle().principal_form()` disagreed with `expected_output_form_bundle.principal_form()`.
    PrincipalForm {
        /// Expected [`PrincipalIdFormDescriptor`].
        expected_principal_form: PrincipalIdFormDescriptor,
        /// Actual [`PrincipalIdFormDescriptor`] carried on `output.output_form_bundle()`.
        actual_principal_form: PrincipalIdFormDescriptor,
    },
}
