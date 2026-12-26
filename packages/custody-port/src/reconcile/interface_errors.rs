//! Closed escalation-reason identifier, reconciliation success outcomes, and secret-free move-only error records for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, IdempotencyPrimitiveError, IdempotencyScopeKind,
    ObservedSettlementFactKind, SettlementOutcomeRecordVersion, StageIdempotencyKey,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
    SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{IdempotencyStoreError, RecoveredSingleUseInputs};
use idempotency_store_port::port::SettledOutputSlotClaimEntry;
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalId};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::key_commitment::KeyCommitmentError;

use crate::acceptance::CustodyCompositionRefusal;
use crate::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyIdentifier, CustodyOperationKind,
    CustodyOutputFormDescriptor, CustodyRecoveryMode,
};
use crate::error::{CustodyError, CustodyRefusalDetail};
use crate::port::CustodyFamilyOutput;

/// Closed operator-escalation reason classifying why lapsed-lease reconciliation left durable custody unsettled (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
///
/// # Examples
///
/// ```
/// // Covers: XA-03@v3, IW-02@v3, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-CLOSED-SET-AND-PARAMS-ORDER
/// // Contract: CustodyEscalationReason::ALL orders all five closed variants in strictly ascending Ord order with distinct canonical snake-case names.
/// // Arrange: reversed CustodyEscalationReason::ALL variants.
/// // Act: insert into a BTreeSet and project name() across ALL.
/// // Assert: BTreeSet iteration equals CustodyEscalationReason::ALL and names match the five canonical snake-case strings.
/// use std::collections::BTreeSet;
/// use custody_port::reconcile::CustodyEscalationReason;
///
/// // Arrange
/// let reversed: Vec<CustodyEscalationReason> =
///     CustodyEscalationReason::ALL.into_iter().rev().collect();
///
/// // Act
/// let ordered: Vec<CustodyEscalationReason> =
///     reversed.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
/// let names: Vec<&'static str> =
///     ordered.iter().copied().map(CustodyEscalationReason::name).collect();
///
/// // Assert
/// assert_eq!(ordered.as_slice(), CustodyEscalationReason::ALL.as_slice());
/// assert_eq!(
///     names,
///     vec![
///         "ambiguous_port_failure",
///         "emitted_output_form_rejected",
///         "output_receipt_decode_failed",
///         "upgrade_binding_or_envelope_mismatch",
///         "recovery_principal_or_anchor_mismatch",
///     ]
/// );
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyEscalationReason {
    /// `ICustodyPort::invoke` returned an [`crate::error::CustodyDisposition::AmbiguousInFlightFailure`] error.
    AmbiguousPortFailure,
    /// `CustodyFamilyOutput::project_output_form` failed or disagreed with the accepted [`CustodyOutputFormDescriptor`].
    EmittedOutputFormRejected,
    /// Emitted [`crate::declaration::CustodyBlobHeader`] or boundary product failed canonical wire or receipt decoding.
    OutputReceiptDecodeFailed,
    /// Emitted `IW-02` / `IW-04` upgrade staging or finalization output violated verification expectations.
    UpgradeBindingOrEnvelopeMismatch,
    /// Emitted `IW-05` fresh-profile `Root` recovery output violated principal, mode, anchor, or algebra expectations.
    RecoveryPrincipalOrAnchorMismatch,
}

/// Settled `OutputProducts` replay summary returned when `ResumeStageByKey` observes an already-settled record (`XA-03`, `IW-02`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodySettledReplayOutcome {
    /// Stage [`StageIdempotencyKey`] whose settled outcome was replayed.
    pub stage_key: StageIdempotencyKey,
    /// Retained strictly data-only settled [`IdempotencyOutcomeRecord`].
    pub outcome_record: IdempotencyOutcomeRecord,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Per-slot claim statuses ordered by strictly ascending `declaration.slot_index` aligned element-for-element with `outcome_record.output_slot_declarations()` with zero repeated entries.
    pub output_slot_statuses: Vec<SettledOutputSlotClaimEntry>,
}

/// Move-only (`!Clone`, `!Copy`) committed reconciliation outcome returned after `ICustodyPort` verification and fenced `SettleStageOutcome` commit (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyReconciledCommitOutcome {
    /// Stage [`StageIdempotencyKey`] settled under `settled_fencing_token`.
    pub stage_key: StageIdempotencyKey,
    /// Verified move-only [`CustodyFamilyOutput`] emitted by [`crate::port::ICustodyPort::invoke`].
    pub custody_output: CustodyFamilyOutput,
    /// Authoritative [`FencingToken`] under which `SettleStageOutcome` committed.
    pub settled_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded during reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
}

/// Closed move-only (`!Clone`, `!Copy`) reconciliation success sum distinguishing an already-settled replay from a newly committed reconciliation (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CustodyReconcileSuccessReturn {
    /// Store already held a settled `OutputProducts` record; [`crate::port::ICustodyPort`] was not re-invoked.
    AlreadySettledReplay(Box<CustodySettledReplayOutcome>),
    /// Lapsed lease was reclaimed, [`crate::port::ICustodyPort`] output passed conformance and expectation checks, and `SettleStageOutcome` committed.
    ReconciledCommit(Box<CustodyReconciledCommitOutcome>),
}

/// Pre-reclamation refusal explaining why a declared `custodied_input_slots` entry violates custody-slot bounds, eligibility, or operation-slot parity (`IW-04`, `IW-05`, `XA-03`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyReconcileSlotRefusal {
    /// Declared `custodied_input_slots` length exceeds [`idempotency_store_port::declaration::MAX_SINGLE_USE_CUSTODY_SLOTS`].
    SlotCountExceedsMaximum {
        /// Actual declared slot count.
        actual_count: usize,
        /// Inclusive maximum allowed slot count (`16`).
        max_count: usize,
    },
    /// Supplied custody slot form is forbidden or absent for `operation`.
    ForbiddenForOperation {
        /// Planned irreversible custody operation.
        operation: CustodyOperationKind,
        /// Disallowed or missing [`SingleUseCustodySlotForm`].
        slot_form: SingleUseCustodySlotForm,
    },
    /// Leading `StoreErasedRzIssuanceSecret` issuance-secret custody slot form disagrees with `expected_input_form`.
    IssuanceFormMismatch {
        /// Expected [`IssuanceSecretFormDescriptor`] declared by `expected_input_form`.
        expected_form: IssuanceSecretFormDescriptor,
        /// Actual [`IssuanceSecretFormDescriptor`] declared at slot `0`.
        actual_form: IssuanceSecretFormDescriptor,
    },
    /// More than one `PresenceConfirmationNonce` custody slot was declared for the same operation.
    DuplicatePresenceNonceSlot,
    /// Callee custody-eligibility validation failed inside [`idempotency_store_port::declaration`].
    IdempotencyDeclaration(Box<IdempotencyStoreDeclarationError>),
}

/// Secret-free thread-safe conformance or verification expectation failure preventing premature settlement commit (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
#[derive(Debug, PartialEq, Eq)]
pub enum CustodyOutputConformanceViolation {
    /// [`CustodyFamilyOutput::project_output_form`] returned a family refusal detail.
    ProjectedForm(Box<CustodyRefusalDetail>),
    /// Projected output form disagreed with the [`CustodyOutputFormDescriptor`] admitted by [`crate::acceptance::accept_custody`].
    ExpectedFormMismatch {
        /// Output form descriptor admitted by [`crate::acceptance::accept_custody`].
        expected_form: Box<CustodyOutputFormDescriptor>,
        /// Output form descriptor projected from the emitted [`CustodyFamilyOutput`].
        actual_form: Box<CustodyOutputFormDescriptor>,
    },
    /// Emitted [`crate::declaration::CustodyBlobHeader`] failed canonical wire round-trip validation.
    BlobHeader(CustodyDeclarationError),
    /// Emitted deployment-identity product failed [`protocol_products::deployment_identity`] `decode_receipt`.
    DeploymentIdentity(Box<DeploymentIdentityError>),
    /// Emitted key-commitment product failed [`protocol_products::key_commitment`] `decode_receipt`.
    KeyCommitment(Box<KeyCommitmentError>),
    /// Emitted recipient envelope public-key product failed [`protocol_products::envelope_and_pop_forms`] `decode_receipt`.
    EnvelopeForms(Box<EnvelopeFormsError>),
    /// Emitted `VerifyAndStageInPlaceUpgradeResponse` violated `IW-02` / `IW-04` commitments, envelope keys, held suites, or verified envelope count expectations.
    UpgradeExpectationMismatch {
        /// Expected account [`PrincipalId`].
        expected_principal: PrincipalId,
        /// Emitted [`PrincipalId`] from `VerifyAndStageInPlaceUpgradeResponse`.
        actual_principal: PrincipalId,
        /// Actual count of held entitlement envelopes verified transiently in memory.
        verified_held_envelope_count: u32,
        /// Minimum required verified held-envelope count.
        min_expected_count: u32,
    },
    /// Emitted `FinalizeVerifiedUpgradeResponse` violated `IW-02` / `IW-04` principal, active blob version, or retired wrapping-key generation expectations.
    FinalizeExpectationMismatch {
        /// Expected account [`PrincipalId`].
        expected_principal: PrincipalId,
        /// Emitted [`PrincipalId`] from `FinalizeVerifiedUpgradeResponse`.
        actual_principal: PrincipalId,
        /// Expected finalized [`CustodyBlobVersion`].
        expected_active_version: CustodyBlobVersion,
        /// Emitted finalized [`CustodyBlobVersion`].
        actual_active_version: CustodyBlobVersion,
        /// Emitted retired wrapping-key generation counter.
        retired_wrapping_key_generation: u64,
    },
    /// Emitted `RecoverRootFromHolderSeedResponse` violated `IW-05` recovery mode, principal, commitments, or envelope algebra expectations.
    RootRecoveryExpectationMismatch {
        /// Expected account [`PrincipalId`].
        expected_principal: PrincipalId,
        /// Emitted [`PrincipalId`] from `RecoverRootFromHolderSeedResponse`.
        actual_principal: PrincipalId,
        /// Expected [`CustodyRecoveryMode`].
        expected_mode: CustodyRecoveryMode,
        /// Emitted [`CustodyRecoveryMode`].
        actual_mode: CustodyRecoveryMode,
    },
}

/// Consuming decomposition returned by [`CustodyDefinitiveRefusalError::into_parts`] (`IW-04`, `XA-03`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyDefinitiveRefusalParts {
    /// Stage [`StageIdempotencyKey`] settled as `NoEffectObserved`.
    pub stage_key: StageIdempotencyKey,
    /// Authoritative [`FencingToken`] under which `NoEffectObserved` settled.
    pub settled_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded during reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Unconsumed single-use inputs released once by move from durable store custody.
    pub released_single_use_inputs: RecoveredSingleUseInputs,
    /// Unchanged concrete-independent [`CustodyError`] returned by [`crate::port::ICustodyPort::invoke`].
    pub custody_error: CustodyError,
}

/// Move-only (`!Clone`, `!Copy`) definitive no-effect refusal settled as `ObservedSettlementFactKind::NoEffectObserved` with single-use inputs released once by move (`IW-02`, `IW-04`, `IW-05`, `XA-03`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyDefinitiveRefusalError {
    /// Stage [`StageIdempotencyKey`] settled as `NoEffectObserved`.
    pub stage_key: StageIdempotencyKey,
    /// Authoritative [`FencingToken`] under which `NoEffectObserved` settled.
    pub settled_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded during reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Unconsumed single-use inputs released once by move from durable store custody.
    pub released_single_use_inputs: RecoveredSingleUseInputs,
    /// Unchanged concrete-independent [`CustodyError`] returned by [`crate::port::ICustodyPort::invoke`].
    pub custody_error: CustodyError,
}

/// Move-only (`!Clone`, `!Copy`) settled post-effect custody failure recorded as `ObservedSettlementFactKind::RevertedOnServiceState` without releasing consumed single-use inputs (`IW-02`, `IW-04`, `IW-05`, `XA-03`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodySettledPostEffectError {
    /// Stage [`StageIdempotencyKey`] settled as `RevertedOnServiceState`.
    pub stage_key: StageIdempotencyKey,
    /// Authoritative [`FencingToken`] under which `RevertedOnServiceState` settled.
    pub settled_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded during reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Store settlement Unix timestamp in milliseconds.
    pub settled_at_unix_millis: u64,
    /// Durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: u64,
    /// Unchanged concrete-independent [`CustodyError`] returned by [`crate::port::ICustodyPort::invoke`].
    pub custody_error: CustodyError,
}

/// Move-only (`!Clone`, `!Copy`) compound failure preserving both [`CustodyError`] and [`IdempotencyStoreError`] when `SettleStageOutcome` fails after a custody error (`XA-03`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodySettlementStoreFailure {
    /// Stage [`StageIdempotencyKey`] whose settlement failed.
    pub stage_key: StageIdempotencyKey,
    /// Reclaimed [`FencingToken`] presented to `SettleStageOutcome`.
    pub reclaimed_fencing_token: FencingToken,
    /// Data-only [`ObservedSettlementFactKind`] whose settlement was attempted.
    pub attempted_fact_kind: ObservedSettlementFactKind,
    /// Unchanged [`CustodyError`] returned by [`crate::port::ICustodyPort::invoke`].
    pub custody_error: CustodyError,
    /// Unchanged [`IdempotencyStoreError`] returned by [`idempotency_store_port::call::call_idempotency_store`].
    pub store_error: IdempotencyStoreError,
}

/// Move-only (`!Clone`, `!Copy`) closed cause sum explaining why reconciliation left durable store custody unsettled for operator escalation (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CustodyUnresolvableCause {
    /// [`crate::port::ICustodyPort::invoke`] returned an ambiguous in-flight error.
    PortAmbiguous(CustodyError),
    /// Emitted [`CustodyFamilyOutput`] violated form projection, receipt decoding, or upgrade/recovery verification expectations.
    OutputConformance(Box<CustodyOutputConformanceViolation>),
}

/// Move-only (`!Clone`, `!Copy`) unresolvable in-flight reconciliation failure keeping durable at-rest custody persisted for `plan-orchestrator` escalation (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub struct CustodyUnresolvableReconcileError {
    /// Stage [`StageIdempotencyKey`] remaining unsettled in durable custody.
    pub stage_key: StageIdempotencyKey,
    /// Reclaimed [`FencingToken`] held when the unresolvable condition occurred.
    pub reclaimed_fencing_token: FencingToken,
    /// Prior lapsed [`FencingToken`] superseded during reclamation.
    pub previous_lapsed_token: FencingToken,
    /// Reclaimed lease expiry deadline in Unix milliseconds.
    pub lease_expires_at_unix_millis: u64,
    /// Closed unresolvable port or output-conformance cause.
    pub cause: CustodyUnresolvableCause,
}

/// Move-only (`!Clone`, `!Copy`), uniquely owned, thread-safe (`Send + Sync + 'static`), secret-free failure sum returned by [`super::reconcile_custody`] (`XA-03`, `IW-02`, `IW-04`, `IW-05`).
#[derive(Debug)]
#[cfg_attr(any(test, feature = "test-support"), derive(PartialEq, Eq))]
pub enum CustodyReconcileError {
    /// Caller supplied uninitialized zero `reconcile_started_at_unix_millis`.
    ZeroStartTimestamp,
    /// Requested [`CustodyIdentifier`] is unregistered or miskeyed in [`super::CustodyReconcileDeps::custody_members`].
    UnselectedCustodyMember {
        /// Unregistered or miskeyed custody member identifier.
        identifier: CustodyIdentifier,
    },
    /// Planned operation is non-irreversible read-only (`ReadCustodiedMaterial`) or lacks an execution scope.
    ReadOnlyOperationUnsupported {
        /// Unsupported read-only custody operation.
        operation: CustodyOperationKind,
    },
    /// `stage_key.scope_kind()` disagrees with the stage's planned execution scope.
    ExecutionKeyScopeMismatch {
        /// Execution scope required by `custody_plan_params`.
        expected_scope: ExecutionIdempotencyScopeKind,
        /// Actual [`IdempotencyScopeKind`] carried on `stage_key`.
        actual_scope: IdempotencyScopeKind,
    },
    /// Operation-specific `verification_expectation` variant disagrees with the planned [`CustodyOperationKind`].
    VerificationExpectationOperationMismatch {
        /// Planned irreversible custody operation.
        operation: CustodyOperationKind,
    },
    /// Pre-reclamation family acceptance failed inside [`crate::acceptance::accept_custody`].
    CustodyAcceptance(Box<CustodyCompositionRefusal>),
    /// Declared `custodied_input_slots` entry violated slot bounds, custody eligibility, or operation-slot parity.
    IneligibleCustodiedSlot {
        /// Zero-based offending slot index (or `MAX_SINGLE_USE_CUSTODY_SLOTS` when count exceeds ceiling).
        slot_index: usize,
        /// Specific slot refusal reason.
        reason: Box<CustodyReconcileSlotRefusal>,
    },
    /// Expected settlement outcome schema is incompatible with irreversible custody responses (`ObservedSettlement` or non-`PublicMultiUse` output slot).
    IncompatibleExpectedOutcomeForm {
        /// Stage [`StageIdempotencyKey`] whose expected outcome form was refused.
        stage_key: Box<StageIdempotencyKey>,
    },
    /// Expected or retained [`SettlementOutcomeRecordVersion`] is unsupported by the selected custody member declaration.
    UnsupportedOutcomeRecordVersion {
        /// Unsupported outcome record version tag.
        record_version: SettlementOutcomeRecordVersion,
        /// Selected custody member identifier.
        identifier: CustodyIdentifier,
    },
    /// [`idempotency_store_port::call::call_idempotency_store`] returned a response variant for a different [`IdempotencyStoreOperationKind`].
    UnexpectedStoreOutputVariant {
        /// Expected store operation kind (`ResumeStageByKey` or `SettleStageOutcome`).
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual store operation kind emitted by the port.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Reclaimed `recorded_deduplication` disagreed with `expected_deduplication` or lacked `ML-DSA-87` rotation authority.
    DeduplicationIdentityMismatch {
        /// Stage [`StageIdempotencyKey`] whose deduplication identity failed verification.
        stage_key: Box<StageIdempotencyKey>,
    },
    /// Settlement primitive construction failed inside [`boundary_wrappers::idempotency_primitives`].
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Outcome-record assembly failed inside [`idempotency_store_port::declaration`].
    IdempotencyDeclaration(Box<IdempotencyStoreDeclarationError>),
    /// Store call failed inside [`idempotency_store_port::call::call_idempotency_store`].
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Custody port reported an active adapter-side `LiveLeaseConflict`; zero settlement record was written.
    CustodyLiveLeaseConflict(CustodyError),
    /// Definitive no-effect custody failure settled as `NoEffectObserved`, releasing unconsumed single-use inputs once by move.
    DefinitiveNoEffectSettled(Box<CustodyDefinitiveRefusalError>),
    /// Settled post-effect custody failure recorded as `RevertedOnServiceState` without releasing consumed single-use inputs.
    SettledPostEffectObserved(Box<CustodySettledPostEffectError>),
    /// `SettleStageOutcome` failed after an [`crate::port::ICustodyPort`] error; both errors are preserved unchanged.
    SettlementStoreAfterCustodyFailure(Box<CustodySettlementStoreFailure>),
    /// Ambiguous custody port error or output-conformance/expectation violation left durable custody unsettled for operator escalation.
    UnresolvableInFlight(Box<CustodyUnresolvableReconcileError>),
}
