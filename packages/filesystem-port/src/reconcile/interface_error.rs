//! Secret-free [`FilesystemReconcileContextError`] and move-only thread-safe [`FilesystemReconcileError`] surfaces for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, IdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitError;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind, SingleUseCustodySlotForm,
};
use idempotency_store_port::error::IdempotencyStoreError;
use protocol_products::deployment_identity::{
    DeploymentIdentityError, SingleUseDeploymentIdCommitError,
};
use protocol_products::merkle_commitment::MerkleCommitmentError;

use crate::acceptance::FilesystemCompositionRefusal;
use crate::declaration::{
    AtomicWriteFormDescriptor, FilesystemDeclarationError, FilesystemHolderScope,
    FilesystemIdentifier, FilesystemOperationKind, FilesystemOutputFormDescriptor,
};
use crate::error::FilesystemError;
use crate::port::FilesystemPortError;

use super::interface_identifiers::FilesystemReconcileDomain;

/// Secret-free validation and identifier-boundary error returned by reconcile context checks and closed identifier admissions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilesystemReconcileContextError {
    /// Boundary text matched no closed identifier spelling in `domain`.
    UnknownIdentifierName {
        /// Identifier domain rejecting `unrecognized_name`.
        domain: FilesystemReconcileDomain,
        /// Unrecognized boundary spelling.
        unrecognized_name: String,
    },
    /// Boundary wire code matched no closed identifier code in `domain`.
    UnknownWireCode {
        /// Identifier domain rejecting `wire_code`.
        domain: FilesystemReconcileDomain,
        /// Unrecognized zero or out-of-range `u8` wire code.
        wire_code: u8,
    },
    /// Caller `reconcile_started_at_unix_millis` was `0_u64`, below `MIN_ISSUED_AT_UNIX_MILLIS`.
    ZeroReconcileStartTimestamp,
    /// Top-level `IdempotencyScopeKind::SagaRun` key was presented where an execution-stage key is required.
    SagaRunKeyDisallowed,
    /// Read-only `FilesystemOperationKind::ReadCommittedEntry` stage cannot be reconciled.
    ReadOnlyStageNotReconcilable {
        /// Rejected read-only operation kind.
        operation_kind: FilesystemOperationKind,
    },
    /// `FilesystemReconcileDirective::operation_kind` disagreed with `stage_plan_params.operation_kind()`.
    DirectiveOperationMismatch {
        /// Operation kind declared on `stage_plan_params`.
        plan_operation: FilesystemOperationKind,
        /// Operation kind projected from `payload.directive`.
        directive_operation: FilesystemOperationKind,
    },
    /// `payload.target_path.holder_scope()` disagreed with `stage_plan_params.holder_scope()`.
    TargetHolderScopeMismatch {
        /// Holder scope declared on `stage_plan_params`.
        plan_scope: FilesystemHolderScope,
        /// Holder scope carried by `payload.target_path`.
        target_scope: FilesystemHolderScope,
    },
    /// `SettleObservedNoEffectOnValueRefusal` was requested on a `SagaFinalizer` or `SagaCompensation` leg.
    NoEffectSettlementForbiddenOnSagaLeg {
        /// Saga leg execution scope forbidding no-effect settlement.
        execution_scope: IdempotencyScopeKind,
    },
    /// `FilesystemReconcileDirective::AtomicWrite` disagreed with `stage_plan_params`'s `AtomicWriteFormDescriptor` or byte/scope bounds.
    AtomicWriteDirectivePlanMismatch {
        /// Governing `AtomicWriteFormDescriptor` declared on `stage_plan_params`.
        plan_write_form: AtomicWriteFormDescriptor,
    },
    /// Caller completer fencing-token pin `optional_expected_lapsed_token` disagreed with `resumed_stage.previous_lapsed_token`.
    ExpectedLapsedTokenMismatch {
        /// Lapsed fencing token pinned by the caller.
        expected_token: FencingToken,
        /// Actual superseded fencing token reported by `ResumeStageByKey`.
        actual_lapsed_token: FencingToken,
    },
    /// Optional pre-resume target-probe plan violated `ReadCommittedEntry`, matching `holder_scope`, or matching `target_path_form`.
    InvalidTargetProbePlan {
        /// Actual operation kind on `optional_target_probe_plan_params`.
        actual_operation: FilesystemOperationKind,
        /// Actual holder scope on `optional_target_probe_plan_params`.
        actual_scope: FilesystemHolderScope,
    },
    /// Optional superseded-staging cleanup plan violated `RemoveScopedEntry`, matching `holder_scope`, or `SameVolumeStagingTemp` path form.
    InvalidStagingCleanupPlan {
        /// Actual operation kind on `optional_staging_cleanup_plan_params`.
        actual_operation: FilesystemOperationKind,
        /// Actual holder scope on `optional_staging_cleanup_plan_params`.
        actual_scope: FilesystemHolderScope,
    },
    /// Custody slot carried a non-filesystem or mismatched [`SingleUseCustodySlotForm`].
    UnsupportedFilesystemCustodySlotForm {
        /// Zero-based positional slot index rejecting `slot_form`.
        slot_index: usize,
        /// Rejected custody slot form descriptor.
        slot_form: SingleUseCustodySlotForm,
    },
    /// `expected_outcome_form` disagreed with `(finality.outcome_record_version(), OutputProducts)` or single-slot custody alignment.
    OutcomeFormVersionOrArmInvalid {
        /// Expected additive record version from `stage_plan_params`'s finality declaration.
        expected_version: SettlementOutcomeRecordVersion,
        /// Actual `minimum_record_version` carried by `expected_outcome_form`.
        actual_version: SettlementOutcomeRecordVersion,
    },
    /// `payload.custodied_input_slots.len()` disagreed with the single-use input count declared on `stage_plan_params`.
    SingleUseCustodySlotMismatch {
        /// Expected single-use custody slot count (`0` or `1`).
        expected_single_use_slots: usize,
        /// Actual count supplied in `payload.custodied_input_slots`.
        actual_custody_slots: usize,
    },
}

/// Uniquely owned, thread-safe, secret-free reconciliation error preserving every callee error intact via [`std::error::Error::source`] (`!Clone`, `!Copy`, `Send + Sync + 'static`, zero `Arc` or `Rc`).
pub enum FilesystemReconcileError {
    /// Requested [`FilesystemIdentifier`] was absent from `deps.filesystem_members` or miskeyed against `declaration.identifier()`.
    UnselectedFilesystemIdentifier {
        /// Requested filesystem member identifier.
        identifier: FilesystemIdentifier,
    },
    /// Execution-context, companion-plan, custody-slot, outcome-form, or fencing-pin validation refusal.
    ExecutionContext(FilesystemReconcileContextError),
    /// Underlying [`FilesystemDeclarationError`] carried unchanged.
    Declaration(FilesystemDeclarationError),
    /// Underlying [`FilesystemPortError`] carried unchanged.
    FilesystemPortConstruction(FilesystemPortError),
    /// Underlying [`DeploymentIdentityError`] from borrow-only `decode_receipt` carried unchanged.
    DeploymentIdentityReceipt(DeploymentIdentityError),
    /// Underlying [`MerkleCommitmentError`] from borrow-only `decode_receipt` carried unchanged.
    MerkleCommitmentReceipt(MerkleCommitmentError),
    /// Underlying [`IdempotencyPrimitiveError`] carried unchanged.
    IdempotencyPrimitive(IdempotencyPrimitiveError),
    /// Underlying [`IdempotencyStoreDeclarationError`] carried unchanged.
    IdempotencyDeclaration(IdempotencyStoreDeclarationError),
    /// Pre-reclamation `accept_filesystem_stage` refusal on the primary stage plan.
    StageAcceptance(Box<FilesystemCompositionRefusal>),
    /// Pre-reclamation `accept_filesystem_stage` refusal on `optional_target_probe_plan_params`.
    TargetProbeAcceptance(Box<FilesystemCompositionRefusal>),
    /// Pre-reclamation `accept_filesystem_stage` refusal on `optional_staging_cleanup_plan_params`.
    StagingCleanupAcceptance(Box<FilesystemCompositionRefusal>),
    /// Underlying [`IdempotencyStoreError`] from `call_idempotency_store` carried unchanged.
    IdempotencyStore(Box<IdempotencyStoreError>),
    /// Underlying [`FilesystemError`] from optional pre-resume target probing carried unchanged.
    TargetProbePort(Box<FilesystemError>),
    /// Underlying [`FilesystemError`] from `ResumeByKey` filesystem execution carried unchanged.
    FilesystemPort(Box<FilesystemError>),
    /// Underlying [`FilesystemError`] from superseded `.tmp` staging cleanup carried unchanged.
    SupersededStagingCleanupPort(Box<FilesystemError>),
    /// Underlying move-only [`SingleUseCommitError`] from committing a consumed [`boundary_wrappers::single_use_wrapper::SingleUseWrapper`] carried unchanged.
    SingleUseWrapperCommit(Box<SingleUseCommitError>),
    /// Underlying move-only [`SingleUseDeploymentIdCommitError`] from committing a consumed [`protocol_products::deployment_identity::SingleUseDeploymentId`] carried unchanged.
    SingleUseDeploymentCommit(Box<SingleUseDeploymentIdCommitError>),
    /// `call_idempotency_store` emitted an unexpected [`idempotency_store_port::port::IdempotencyStoreOutput`] variant for `expected_operation`.
    UnexpectedStoreOutput {
        /// Store operation expected by reconciliation.
        expected_operation: IdempotencyStoreOperationKind,
        /// Actual operation projected from the emitted store output.
        actual_operation: IdempotencyStoreOperationKind,
    },
    /// Pre-resume target probe observed committed disk state conflicting irreconcilably with `CreateOrIdempotentMatch` `AtomicWrite` or `EnsureDirectory`.
    TargetStateConflict {
        /// Least-authority holder scope where target conflict occurred.
        holder_scope: FilesystemHolderScope,
        /// Stage operation kind observing the conflict.
        operation_kind: FilesystemOperationKind,
    },
    /// `IFilesystemPort::invoke` emitted a [`crate::port::FilesystemOutput`] whose `output_form()` disagreed with the accepted [`FilesystemOutputFormDescriptor`].
    EmittedFilesystemOutputMismatch {
        /// Accepted expected output form descriptor.
        expected_form: Box<FilesystemOutputFormDescriptor>,
        /// Actual output form descriptor emitted by the filesystem port.
        actual_form: Box<FilesystemOutputFormDescriptor>,
    },
}
