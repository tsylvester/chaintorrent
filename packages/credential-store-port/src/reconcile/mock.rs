//! Reusable `test-support` `*Overrides` structs, valid-object `build_*` builders, and standalone [`mock_reconcile_credential_store`] function mock for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, FencingToken, InputFingerprint, ObservedSettlementOutcome,
    SettlementOutcomeRecordVersion, build_execution_stage_idempotency_key, build_fencing_token,
    build_observed_settlement_outcome,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDeps, IdempotencyStoreCallParams, IdempotencyStoreCallParamsOverrides,
    build_idempotency_store_call_deps, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, build_idempotency_namespace, build_retention_and_lease_policy,
};
use protocol_products::deployment_identity::{PrincipalId, build_principal_id};

use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreIdentifier, CredentialStoreOperationKind,
    CredentialStoreStagePlanParams, SlotTransitionStagePlanParamsOverrides, WrappingKeySlotId,
    WrappingKeySlotLifecycleState, WrappingKeyWidthClass, build_credential_store_declaration,
    build_slot_transition_stage_plan_params, build_wrapping_key_slot_id,
};
use crate::error::{CredentialStoreError, build_pre_effect_member_credential_store_error};
use crate::port::{
    CredentialStoreObservedSlot, CredentialStoreOutput, CredentialStoreSlotObservation,
    SingleSlotIrreversibleReceiptParams, SlotTransitionReceiptParams,
    build_credential_store_observed_slot, build_credential_store_output,
    build_single_slot_irreversible_receipt_params, build_slot_transition_receipt_params,
};

use super::interface::{
    CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX, CredentialStoreCustodiedSlotViolation,
    CredentialStoreEmittedOutputViolation, CredentialStoreObservedConflictReason,
    CredentialStoreReconcileDeps, CredentialStoreReconcileFuture, CredentialStoreReconcileMember,
    CredentialStoreReconcileMemberMap, CredentialStoreReconcileOutcome,
    CredentialStoreReconcileParams, CredentialStoreReconcilePayload,
    CredentialStoreReconcileResolution, CustodiedWrapperConformanceContext,
    EmittedOutputVerificationContext, FencedCredentialStoreError, FencedCredentialStoreErrorParams,
    IncompatibleSettledOutcomeContext, ObservedSlotFencingConflictContext,
    SettledObservedConflictContext, SharedCredentialStorePort, SingleSlotReconcileOutcomeParams,
    SlotInspectionMismatchContext, SlotTransitionReconcileOutcomeParams,
    VerifiedOutputReconcileOutcomeParams,
};

const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_086_400_000;

/// Optional field overrides for [`build_credential_store_reconcile_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CredentialStoreReconcileMemberOverrides {
    /// Optional replacement validated [`CredentialStoreDeclaration`].
    pub declaration: Option<CredentialStoreDeclaration>,
}

/// Builds a valid [`CredentialStoreReconcileMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_credential_store_reconcile_member(
    port: SharedCredentialStorePort,
    overrides: CredentialStoreReconcileMemberOverrides,
) -> CredentialStoreReconcileMember {
    CredentialStoreReconcileMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_credential_store_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_credential_store_reconcile_deps`].
#[derive(Clone, Debug, Default)]
pub struct CredentialStoreReconcileDepsOverrides {
    /// Optional replacement [`CredentialStoreReconcileMemberMap`].
    pub credential_store_members: Option<CredentialStoreReconcileMemberMap>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store_deps: Option<IdempotencyStoreCallDeps>,
}

/// Builds a valid [`CredentialStoreReconcileDeps`] defaulting to empty member maps.
#[must_use]
pub fn build_credential_store_reconcile_deps(
    overrides: CredentialStoreReconcileDepsOverrides,
) -> CredentialStoreReconcileDeps {
    CredentialStoreReconcileDeps {
        credential_store_members: overrides.credential_store_members.unwrap_or_default(),
        idempotency_store_deps: overrides
            .idempotency_store_deps
            .unwrap_or_else(|| build_idempotency_store_call_deps(Default::default())),
    }
}

/// Optional field overrides for [`build_credential_store_reconcile_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreReconcileParamsOverrides {
    /// Optional replacement operating-system native keystore member identifier.
    pub credential_store_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement admitted irreversible [`CredentialStoreStagePlanParams`].
    pub stage_plan_params: Option<CredentialStoreStagePlanParams>,
    /// Optional replacement [`IdempotencyStoreCallParams`].
    pub idempotency_store_params: Option<IdempotencyStoreCallParams>,
    /// Optional replacement durable [`SettlementOutcomeRecordVersion`].
    pub outcome_record_version: Option<SettlementOutcomeRecordVersion>,
}

/// Builds valid [`CredentialStoreReconcileParams`] defaulting to an admitted `RotateWrappingKey` transition stage plan with `saga_wiring_present: true`, `admits_crash_repetition: true`, and `StageLeasesAndOutcomes` `ResumeStageByKey` + `SettleStageOutcome` store permissions.
#[must_use]
pub fn build_credential_store_reconcile_params(
    overrides: CredentialStoreReconcileParamsOverrides,
) -> CredentialStoreReconcileParams {
    let stage_plan_params = overrides.stage_plan_params.unwrap_or_else(|| {
        CredentialStoreStagePlanParams::new_slot_transition(
            build_slot_transition_stage_plan_params(SlotTransitionStagePlanParamsOverrides {
                admits_crash_repetition: Some(true),
                ..Default::default()
            }),
        )
    });
    let idempotency_store_params = overrides.idempotency_store_params.unwrap_or_else(|| {
        let plan_params = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
            namespace: build_idempotency_namespace(Default::default()),
            timing_policy: build_retention_and_lease_policy(Default::default()),
            primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
            additional_tables: BTreeSet::new(),
            primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            additional_operations: BTreeSet::from([
                IdempotencyStoreOperationKind::SettleStageOutcome,
            ]),
        });
        build_idempotency_store_call_params(IdempotencyStoreCallParamsOverrides {
            identifier: None,
            plan_params: Some(plan_params),
        })
    });
    CredentialStoreReconcileParams {
        credential_store_identifier: overrides
            .credential_store_identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        stage_plan_params,
        idempotency_store_params,
        outcome_record_version: overrides
            .outcome_record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
    }
}

/// Optional field overrides for [`build_credential_store_reconcile_payload`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialStoreReconcilePayloadOverrides {
    /// Optional replacement narrowed [`ExecutionStageIdempotencyKey`].
    pub stage_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement causal caller clock start timestamp in Unix milliseconds.
    pub call_started_at_unix_millis: Option<u64>,
    /// Optional replacement expected composite [`InputFingerprint`] (`Some(None)` clears it).
    pub expected_fingerprint: Option<Option<InputFingerprint>>,
}

/// Builds a valid [`CredentialStoreReconcilePayload`] with causal `call_started_at_unix_millis >= stage_key.issued_at_unix_millis()`.
#[must_use]
pub fn build_credential_store_reconcile_payload(
    overrides: CredentialStoreReconcilePayloadOverrides,
) -> CredentialStoreReconcilePayload {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_execution_stage_idempotency_key(Default::default()));
    let call_started_at_unix_millis = overrides
        .call_started_at_unix_millis
        .unwrap_or_else(|| stage_key.issued_at_unix_millis().saturating_add(1_000));
    CredentialStoreReconcilePayload {
        stage_key,
        call_started_at_unix_millis,
        expected_fingerprint: overrides.expected_fingerprint.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_single_slot_reconcile_outcome_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SingleSlotReconcileOutcomeParamsOverrides {
    /// Optional replacement [`CredentialStoreReconcileResolution`].
    pub resolution: Option<CredentialStoreReconcileResolution>,
    /// Optional replacement [`SingleSlotIrreversibleReceiptParams`].
    pub receipt_params: Option<SingleSlotIrreversibleReceiptParams>,
    /// Optional replacement durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement observed slot attributes (`Some(None)` clears it).
    pub observed_slot: Option<Option<CredentialStoreObservedSlot>>,
}

/// Builds valid [`SingleSlotReconcileOutcomeParams`].
#[must_use]
pub fn build_single_slot_reconcile_outcome_params(
    overrides: SingleSlotReconcileOutcomeParamsOverrides,
) -> SingleSlotReconcileOutcomeParams {
    SingleSlotReconcileOutcomeParams {
        resolution: overrides
            .resolution
            .unwrap_or(CredentialStoreReconcileResolution::ReexecutedOnKeystore),
        receipt_params: overrides
            .receipt_params
            .unwrap_or_else(|| build_single_slot_irreversible_receipt_params(Default::default())),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        observed_slot: overrides.observed_slot.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_slot_transition_reconcile_outcome_params`] and [`build_credential_store_reconcile_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotTransitionReconcileOutcomeParamsOverrides {
    /// Optional replacement [`CredentialStoreReconcileResolution`].
    pub resolution: Option<CredentialStoreReconcileResolution>,
    /// Optional replacement [`SlotTransitionReceiptParams`].
    pub receipt_params: Option<SlotTransitionReceiptParams>,
    /// Optional replacement durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement observed slot attributes (`Some(None)` clears it).
    pub observed_slot: Option<Option<CredentialStoreObservedSlot>>,
}

/// Alias for [`SlotTransitionReconcileOutcomeParamsOverrides`] used by [`build_credential_store_reconcile_outcome`].
pub type CredentialStoreReconcileOutcomeOverrides = SlotTransitionReconcileOutcomeParamsOverrides;

/// Builds valid [`SlotTransitionReconcileOutcomeParams`].
#[must_use]
pub fn build_slot_transition_reconcile_outcome_params(
    overrides: SlotTransitionReconcileOutcomeParamsOverrides,
) -> SlotTransitionReconcileOutcomeParams {
    SlotTransitionReconcileOutcomeParams {
        resolution: overrides
            .resolution
            .unwrap_or(CredentialStoreReconcileResolution::ReexecutedOnKeystore),
        receipt_params: overrides
            .receipt_params
            .unwrap_or_else(|| build_slot_transition_receipt_params(Default::default())),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        observed_slot: overrides.observed_slot.unwrap_or(None),
    }
}

/// Builds a valid [`CredentialStoreReconcileOutcome`] via infallible [`CredentialStoreReconcileOutcome::new_slot_transition`].
#[must_use]
pub fn build_credential_store_reconcile_outcome(
    overrides: CredentialStoreReconcileOutcomeOverrides,
) -> CredentialStoreReconcileOutcome {
    CredentialStoreReconcileOutcome::new_slot_transition(
        build_slot_transition_reconcile_outcome_params(overrides),
    )
}

/// Optional field overrides for [`build_verified_output_reconcile_outcome_params`].
#[derive(Clone, Default)]
pub struct VerifiedOutputReconcileOutcomeParamsOverrides {
    /// Optional replacement [`CredentialStoreReconcileResolution`].
    pub resolution: Option<CredentialStoreReconcileResolution>,
    /// Optional replacement verified [`CredentialStoreOutput`].
    pub output: Option<CredentialStoreOutput>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement observed slot attributes (`Some(None)` clears it).
    pub observed_slot: Option<Option<CredentialStoreObservedSlot>>,
}

/// Builds valid [`VerifiedOutputReconcileOutcomeParams`] aligned with `output.slot_receipt().settled_fencing_token()`.
#[must_use]
pub fn build_verified_output_reconcile_outcome_params(
    overrides: VerifiedOutputReconcileOutcomeParamsOverrides,
) -> VerifiedOutputReconcileOutcomeParams {
    let output = overrides
        .output
        .unwrap_or_else(|| build_credential_store_output(Default::default()));
    let settled_fencing_token = overrides.settled_fencing_token.unwrap_or_else(|| {
        output
            .slot_receipt()
            .settled_fencing_token()
            .unwrap_or_else(|| build_fencing_token(Default::default()))
    });
    VerifiedOutputReconcileOutcomeParams {
        resolution: overrides
            .resolution
            .unwrap_or(CredentialStoreReconcileResolution::ReexecutedOnKeystore),
        output,
        settled_fencing_token,
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        observed_slot: overrides.observed_slot.unwrap_or(None),
    }
}

/// Standalone function mock matching [`super::CredentialStoreReconcileFn`] with zero extra parameters and zero call-recording state.
pub fn mock_reconcile_credential_store<'a>(
    _deps: &'a CredentialStoreReconcileDeps,
    _params: CredentialStoreReconcileParams,
    _payload: CredentialStoreReconcilePayload,
) -> CredentialStoreReconcileFuture<'a> {
    Box::pin(std::future::ready(Ok(
        build_credential_store_reconcile_outcome(Default::default()),
    )))
}

/// Optional field overrides for [`build_incompatible_settled_outcome_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IncompatibleSettledOutcomeContextOverrides {
    /// Optional replacement [`SettlementOutcomeRecordVersion`].
    pub record_version: Option<SettlementOutcomeRecordVersion>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
}

/// Builds a valid [`IncompatibleSettledOutcomeContext`].
#[must_use]
pub fn build_incompatible_settled_outcome_context(
    overrides: IncompatibleSettledOutcomeContextOverrides,
) -> IncompatibleSettledOutcomeContext {
    IncompatibleSettledOutcomeContext {
        record_version: overrides
            .record_version
            .unwrap_or(SettlementOutcomeRecordVersion::V1),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
    }
}

/// Optional field overrides for [`build_slot_inspection_mismatch_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotInspectionMismatchContextOverrides {
    /// Optional replacement expected member identifier.
    pub expected_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement actual member identifier.
    pub actual_identifier: Option<CredentialStoreIdentifier>,
    /// Optional replacement expected holder principal.
    pub expected_holder_principal: Option<PrincipalId>,
    /// Optional replacement actual holder principal.
    pub actual_holder_principal: Option<PrincipalId>,
    /// Optional replacement expected primary target slot identifier.
    pub expected_target_slot_id: Option<WrappingKeySlotId>,
    /// Optional replacement actual primary target slot identifier.
    pub actual_target_slot_id: Option<WrappingKeySlotId>,
    /// Optional replacement expected active fencing token.
    pub expected_fencing_token: Option<FencingToken>,
    /// Optional replacement actual fencing token.
    pub actual_fencing_token: Option<FencingToken>,
}

/// Builds a valid [`SlotInspectionMismatchContext`] defaulting to a member-identifier disagreement between `MacosKeychain` and `WindowsDpapi`.
#[must_use]
pub fn build_slot_inspection_mismatch_context(
    overrides: SlotInspectionMismatchContextOverrides,
) -> SlotInspectionMismatchContext {
    let default_principal = build_principal_id(Default::default());
    let default_slot = build_wrapping_key_slot_id(Default::default());
    let default_token = build_fencing_token(Default::default());
    SlotInspectionMismatchContext {
        expected_identifier: overrides
            .expected_identifier
            .unwrap_or(CredentialStoreIdentifier::MacosKeychain),
        actual_identifier: overrides
            .actual_identifier
            .unwrap_or(CredentialStoreIdentifier::WindowsDpapi),
        expected_holder_principal: overrides
            .expected_holder_principal
            .unwrap_or_else(|| default_principal.clone()),
        actual_holder_principal: overrides
            .actual_holder_principal
            .unwrap_or(default_principal),
        expected_target_slot_id: overrides.expected_target_slot_id.unwrap_or(default_slot),
        actual_target_slot_id: overrides.actual_target_slot_id.unwrap_or(default_slot),
        expected_fencing_token: overrides.expected_fencing_token.unwrap_or(default_token),
        actual_fencing_token: overrides.actual_fencing_token.unwrap_or(default_token),
    }
}

/// Optional field overrides for [`build_observed_slot_fencing_conflict_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObservedSlotFencingConflictContextOverrides {
    /// Optional replacement planned irreversible operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement inspected target slot identifier.
    pub target_slot_id: Option<WrappingKeySlotId>,
    /// Optional replacement active reclaimed fencing token.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement higher observed fencing token.
    pub observed_fencing_token: Option<FencingToken>,
    /// Optional replacement observed lifecycle state.
    pub observed_lifecycle_state: Option<WrappingKeySlotLifecycleState>,
}

/// Builds a valid [`ObservedSlotFencingConflictContext`] with `observed_fencing_token > active_fencing_token`.
#[must_use]
pub fn build_observed_slot_fencing_conflict_context(
    overrides: ObservedSlotFencingConflictContextOverrides,
) -> ObservedSlotFencingConflictContext {
    let active_fencing_token = overrides
        .active_fencing_token
        .unwrap_or_else(FencingToken::initial);
    let observed_fencing_token = overrides.observed_fencing_token.unwrap_or_else(|| {
        active_fencing_token
            .advance()
            .unwrap_or(active_fencing_token)
    });
    ObservedSlotFencingConflictContext {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::RotateWrappingKey),
        target_slot_id: overrides
            .target_slot_id
            .unwrap_or_else(|| build_wrapping_key_slot_id(Default::default())),
        active_fencing_token,
        observed_fencing_token,
        observed_lifecycle_state: overrides
            .observed_lifecycle_state
            .unwrap_or(WrappingKeySlotLifecycleState::Active),
    }
}

/// Optional field overrides for [`build_settled_observed_conflict_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettledObservedConflictContextOverrides {
    /// Optional replacement [`CredentialStoreObservedConflictReason`].
    pub conflict_reason: Option<CredentialStoreObservedConflictReason>,
    /// Optional replacement inspected target slot identifier.
    pub target_slot_id: Option<WrappingKeySlotId>,
    /// Optional replacement [`CredentialStoreSlotObservation`].
    pub observation: Option<CredentialStoreSlotObservation>,
    /// Optional replacement settled [`ObservedSettlementOutcome`].
    pub observed_outcome: Option<ObservedSettlementOutcome>,
    /// Optional replacement settled [`FencingToken`].
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement durable retention expiry deadline in Unix milliseconds.
    pub retention_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`SettledObservedConflictContext`].
#[must_use]
pub fn build_settled_observed_conflict_context(
    overrides: SettledObservedConflictContextOverrides,
) -> SettledObservedConflictContext {
    let observed_outcome = overrides
        .observed_outcome
        .unwrap_or_else(|| build_observed_settlement_outcome(Default::default()));
    let settled_fencing_token = overrides
        .settled_fencing_token
        .unwrap_or_else(|| observed_outcome.fencing_token());
    SettledObservedConflictContext {
        conflict_reason: overrides.conflict_reason.unwrap_or(
            CredentialStoreObservedConflictReason::IncompatibleLifecycleState {
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                observed_state: WrappingKeySlotLifecycleState::Active,
            },
        ),
        target_slot_id: overrides
            .target_slot_id
            .unwrap_or_else(|| build_wrapping_key_slot_id(Default::default())),
        observation: overrides.observation.unwrap_or_else(|| {
            CredentialStoreSlotObservation::Occupied(build_credential_store_observed_slot(
                Default::default(),
            ))
        }),
        observed_outcome,
        settled_fencing_token,
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_custodied_wrapper_conformance_context`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CustodiedWrapperConformanceContextOverrides {
    /// Optional replacement planned key-consuming operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement expected wrapping-key width class.
    pub expected_width: Option<WrappingKeyWidthClass>,
    /// Optional replacement [`CredentialStoreCustodiedSlotViolation`].
    pub violation: Option<CredentialStoreCustodiedSlotViolation>,
}

/// Builds a valid [`CustodiedWrapperConformanceContext`].
#[must_use]
pub fn build_custodied_wrapper_conformance_context(
    overrides: CustodiedWrapperConformanceContextOverrides,
) -> CustodiedWrapperConformanceContext {
    CustodiedWrapperConformanceContext {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::RotateWrappingKey),
        expected_width: overrides
            .expected_width
            .unwrap_or(WrappingKeyWidthClass::Bits256),
        violation: overrides.violation.unwrap_or(
            CredentialStoreCustodiedSlotViolation::UnexpectedSlotIndex {
                expected_slot_index: CREDENTIAL_STORE_RECONCILE_OUTCOME_SLOT_INDEX,
                actual_slot_index: 1_u16,
            },
        ),
    }
}

/// Optional field overrides for [`build_emitted_output_verification_context`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmittedOutputVerificationContextOverrides {
    /// Optional replacement planned irreversible operation kind.
    pub operation_kind: Option<CredentialStoreOperationKind>,
    /// Optional replacement active reclaimed fencing token.
    pub active_fencing_token: Option<FencingToken>,
    /// Optional replacement [`CredentialStoreEmittedOutputViolation`].
    pub violation: Option<CredentialStoreEmittedOutputViolation>,
}

/// Builds a valid [`EmittedOutputVerificationContext`].
#[must_use]
pub fn build_emitted_output_verification_context(
    overrides: EmittedOutputVerificationContextOverrides,
) -> EmittedOutputVerificationContext {
    EmittedOutputVerificationContext {
        operation_kind: overrides
            .operation_kind
            .unwrap_or(CredentialStoreOperationKind::RotateWrappingKey),
        active_fencing_token: overrides
            .active_fencing_token
            .unwrap_or_else(|| build_fencing_token(Default::default())),
        violation: overrides.violation.unwrap_or(
            CredentialStoreEmittedOutputViolation::MemberIdentifierDisagreement {
                expected_identifier: CredentialStoreIdentifier::MacosKeychain,
                actual_identifier: CredentialStoreIdentifier::WindowsDpapi,
            },
        ),
    }
}

/// Optional field overrides for [`build_fenced_credential_store_error_params`] and [`build_fenced_credential_store_error`].
#[derive(Default)]
pub struct FencedCredentialStoreErrorParamsOverrides {
    /// Optional replacement inner [`CredentialStoreError`].
    pub error: Option<CredentialStoreError>,
    /// Optional replacement `unconsumed_inputs_releasable` flag.
    pub unconsumed_inputs_releasable: Option<bool>,
}

/// Alias for [`FencedCredentialStoreErrorParamsOverrides`] used by [`build_fenced_credential_store_error`].
pub type FencedCredentialStoreErrorOverrides = FencedCredentialStoreErrorParamsOverrides;

/// Builds valid [`FencedCredentialStoreErrorParams`] defaulting to an unsettled `PreEffectFailure` member error.
#[must_use]
pub fn build_fenced_credential_store_error_params(
    overrides: FencedCredentialStoreErrorParamsOverrides,
) -> FencedCredentialStoreErrorParams {
    FencedCredentialStoreErrorParams {
        error: overrides
            .error
            .unwrap_or_else(|| build_pre_effect_member_credential_store_error(Default::default())),
        unconsumed_inputs_releasable: overrides.unconsumed_inputs_releasable.unwrap_or(false),
    }
}

/// Builds a valid [`FencedCredentialStoreError`] via [`FencedCredentialStoreError::new`].
#[must_use]
pub fn build_fenced_credential_store_error(
    overrides: FencedCredentialStoreErrorOverrides,
) -> FencedCredentialStoreError {
    FencedCredentialStoreError::new(build_fenced_credential_store_error_params(overrides))
}
