//! Reusable `test-support` builders (`*Overrides` and `build_*`) and production-typed function mock [`mock_reconcile_filesystem_stage`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, InputFingerprint, OutputSlotCustodyMode,
    StageIdempotencyKey, build_fencing_token, build_stage_idempotency_key,
};
use idempotency_store_port::call::{IdempotencyStoreCallDeps, build_idempotency_store_call_deps};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordConstructorParamsOverrides,
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, IdempotencyStorePlanParams,
    ObservedSettlementOutcomeRecord, SingleUseCustodySlotForm, build_idempotency_outcome_record,
    build_idempotency_outcome_record_form, build_idempotency_store_plan_params,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    RecoveredSingleUseInputs, RecoveredSingleUseInputsOverrides, build_recovered_single_use_inputs,
};
use idempotency_store_port::port::{
    CustodyCommitConfirmation, SettledOutputSlotClaimEntry, build_custody_commit_confirmation,
    build_settled_output_slot_claim_entry,
};
use protocol_products::merkle_commitment::{MerkleRootForm, MerkleRootProduct};

use crate::declaration::{
    AtomicTargetReplacementPolicy, FilesystemDeclaration, FilesystemIdentifier,
    FilesystemOutputFormDescriptor, FilesystemStagePlanParams, PrincipalPermissionFormDescriptor,
    build_filesystem_declaration, build_filesystem_output_form_descriptor,
    build_filesystem_stage_plan_params,
};
use crate::port::{
    FilesystemEntryKind, FilesystemOutput, FilesystemTargetPath, build_filesystem_output,
    build_filesystem_target_path,
};

use super::interface::{
    FilesystemNoEffectSettlementPolicy, FilesystemReconcileDirective, FilesystemReconcileMemberMap,
    FilesystemReconcileRegisteredMember, FilesystemReconciledCommitOutcome,
    FilesystemSettledNoEffectOutcome, FilesystemSettledReplayOutcome, FilesystemTargetProbeState,
    FilesystemTargetProbeSummary, ReconcileFilesystemStageDeps, ReconcileFilesystemStageFuture,
    ReconcileFilesystemStageParams, ReconcileFilesystemStagePayload,
    ReconcileFilesystemStageSuccessReturn, SharedFilesystemPort,
};

const DEFAULT_RECONCILE_STARTED_AT_UNIX_MILLIS: u64 = 1_700_000_010_000;
const DEFAULT_SETTLED_AT_UNIX_MILLIS: u64 = 1_700_000_011_000;
const DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS: u64 = 1_700_000_071_000;

/// Optional field overrides for [`build_filesystem_reconcile_registered_member`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemReconcileRegisteredMemberOverrides {
    /// Optional replacement [`FilesystemDeclaration`].
    pub declaration: Option<FilesystemDeclaration>,
}

/// Builds a valid [`FilesystemReconcileRegisteredMember`] taking handed `port` ahead of `overrides`.
#[must_use]
pub fn build_filesystem_reconcile_registered_member(
    port: SharedFilesystemPort,
    overrides: FilesystemReconcileRegisteredMemberOverrides,
) -> FilesystemReconcileRegisteredMember {
    FilesystemReconcileRegisteredMember {
        declaration: overrides
            .declaration
            .unwrap_or_else(|| build_filesystem_declaration(Default::default())),
        port,
    }
}

/// Optional field overrides for [`build_reconcile_filesystem_stage_deps`].
#[derive(Clone, Debug, Default)]
pub struct ReconcileFilesystemStageDepsOverrides {
    /// Optional replacement [`FilesystemReconcileMemberMap`].
    pub filesystem_members: Option<FilesystemReconcileMemberMap>,
    /// Optional replacement [`IdempotencyStoreCallDeps`].
    pub idempotency_store: Option<IdempotencyStoreCallDeps>,
}

/// Builds a valid [`ReconcileFilesystemStageDeps`] with empty member maps unless overridden.
#[must_use]
pub fn build_reconcile_filesystem_stage_deps(
    overrides: ReconcileFilesystemStageDepsOverrides,
) -> ReconcileFilesystemStageDeps {
    ReconcileFilesystemStageDeps {
        filesystem_members: overrides.filesystem_members.unwrap_or_default(),
        idempotency_store: overrides
            .idempotency_store
            .unwrap_or_else(|| build_idempotency_store_call_deps(Default::default())),
    }
}

/// Optional field overrides for [`build_reconcile_filesystem_stage_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconcileFilesystemStageParamsOverrides {
    /// Optional replacement [`FilesystemIdentifier`].
    pub filesystem_identifier: Option<FilesystemIdentifier>,
    /// Optional replacement mutating [`FilesystemStagePlanParams`].
    pub stage_plan_params: Option<FilesystemStagePlanParams>,
    /// Optional replacement `optional_target_probe_plan_params`.
    pub optional_target_probe_plan_params: Option<Option<FilesystemStagePlanParams>>,
    /// Optional replacement `optional_staging_cleanup_plan_params`.
    pub optional_staging_cleanup_plan_params: Option<Option<FilesystemStagePlanParams>>,
    /// Optional replacement [`IdempotencyStoreIdentifier`].
    pub store_identifier: Option<IdempotencyStoreIdentifier>,
    /// Optional replacement [`IdempotencyStorePlanParams`].
    pub store_plan_params: Option<IdempotencyStorePlanParams>,
}

/// Builds a valid [`ReconcileFilesystemStageParams`] aligned with default `ConfigurationStore` atomic-write and `Redb` store plans.
#[must_use]
pub fn build_reconcile_filesystem_stage_params(
    overrides: ReconcileFilesystemStageParamsOverrides,
) -> ReconcileFilesystemStageParams {
    ReconcileFilesystemStageParams {
        filesystem_identifier: overrides
            .filesystem_identifier
            .unwrap_or(FilesystemIdentifier::Os),
        stage_plan_params: overrides
            .stage_plan_params
            .unwrap_or_else(|| build_filesystem_stage_plan_params(Default::default())),
        optional_target_probe_plan_params: overrides
            .optional_target_probe_plan_params
            .unwrap_or(None),
        optional_staging_cleanup_plan_params: overrides
            .optional_staging_cleanup_plan_params
            .unwrap_or(None),
        store_identifier: overrides
            .store_identifier
            .unwrap_or(IdempotencyStoreIdentifier::Redb),
        store_plan_params: overrides
            .store_plan_params
            .unwrap_or_else(|| build_idempotency_store_plan_params(Default::default())),
    }
}

/// Optional field overrides for [`build_reconcile_filesystem_stage_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconcileFilesystemStagePayloadOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `reconcile_started_at_unix_millis`.
    pub reconcile_started_at_unix_millis: Option<u64>,
    /// Optional replacement [`FilesystemReconcileDirective`].
    pub directive: Option<FilesystemReconcileDirective>,
    /// Optional replacement [`FilesystemTargetPath`].
    pub target_path: Option<FilesystemTargetPath>,
    /// Optional replacement [`PrincipalPermissionFormDescriptor`].
    pub principal_permission: Option<PrincipalPermissionFormDescriptor>,
    /// Optional replacement `optional_merkle_root`.
    pub optional_merkle_root: Option<Option<MerkleRootProduct>>,
    /// Optional replacement `optional_expected_lapsed_token`.
    pub optional_expected_lapsed_token: Option<Option<FencingToken>>,
    /// Optional replacement `optional_expected_fingerprint`.
    pub optional_expected_fingerprint: Option<Option<InputFingerprint>>,
    /// Optional replacement `custodied_input_slots`.
    pub custodied_input_slots: Option<Vec<SingleUseCustodySlotForm>>,
    /// Optional replacement `expected_outcome_form`.
    pub expected_outcome_form: Option<IdempotencyOutcomeRecordForm>,
    /// Optional replacement [`FilesystemNoEffectSettlementPolicy`].
    pub no_effect_settlement_policy: Option<FilesystemNoEffectSettlementPolicy>,
}

/// Builds a valid [`ReconcileFilesystemStagePayload`] aligned with [`build_reconcile_filesystem_stage_params`] defaults.
#[must_use]
pub fn build_reconcile_filesystem_stage_payload(
    overrides: ReconcileFilesystemStagePayloadOverrides,
) -> ReconcileFilesystemStagePayload {
    ReconcileFilesystemStagePayload {
        stage_key: overrides
            .stage_key
            .unwrap_or_else(|| build_stage_idempotency_key(Default::default())),
        reconcile_started_at_unix_millis: overrides
            .reconcile_started_at_unix_millis
            .unwrap_or(DEFAULT_RECONCILE_STARTED_AT_UNIX_MILLIS),
        directive: overrides
            .directive
            .unwrap_or(FilesystemReconcileDirective::AtomicWrite {
                replacement_policy: AtomicTargetReplacementPolicy::ProvisionalBackupSwap,
                settled_output_custody: OutputSlotCustodyMode::PublicMultiUse,
                optional_expected_byte_length: None,
                optional_override_staging_key: None,
            }),
        target_path: overrides
            .target_path
            .unwrap_or_else(|| build_filesystem_target_path(Default::default())),
        principal_permission: overrides
            .principal_permission
            .unwrap_or(PrincipalPermissionFormDescriptor::FileReadWrite),
        optional_merkle_root: overrides.optional_merkle_root.unwrap_or(None),
        optional_expected_lapsed_token: overrides.optional_expected_lapsed_token.unwrap_or(None),
        optional_expected_fingerprint: overrides.optional_expected_fingerprint.unwrap_or(None),
        custodied_input_slots: overrides.custodied_input_slots.unwrap_or_default(),
        expected_outcome_form: overrides
            .expected_outcome_form
            .unwrap_or_else(|| build_idempotency_outcome_record_form(Default::default())),
        no_effect_settlement_policy: overrides
            .no_effect_settlement_policy
            .unwrap_or(FilesystemNoEffectSettlementPolicy::RetainInFlightForRetryOrEscalation),
    }
}

/// Optional field overrides for [`build_filesystem_target_probe_summary`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FilesystemTargetProbeSummaryOverrides {
    /// Optional replacement [`FilesystemTargetProbeState`].
    pub probe_state: Option<FilesystemTargetProbeState>,
    /// Optional replacement `observed_entry_kind`.
    pub observed_entry_kind: Option<Option<FilesystemEntryKind>>,
    /// Optional replacement `observed_permission`.
    pub observed_permission: Option<Option<PrincipalPermissionFormDescriptor>>,
    /// Optional replacement `observed_byte_length`.
    pub observed_byte_length: Option<Option<u64>>,
    /// Optional replacement `observed_merkle_root_form`.
    pub observed_merkle_root_form: Option<Option<MerkleRootForm>>,
}

/// Builds a valid [`FilesystemTargetProbeSummary`] defaulting to [`FilesystemTargetProbeState::NotProbed`].
#[must_use]
pub fn build_filesystem_target_probe_summary(
    overrides: FilesystemTargetProbeSummaryOverrides,
) -> FilesystemTargetProbeSummary {
    FilesystemTargetProbeSummary {
        probe_state: overrides
            .probe_state
            .unwrap_or(FilesystemTargetProbeState::NotProbed),
        observed_entry_kind: overrides.observed_entry_kind.unwrap_or(None),
        observed_permission: overrides.observed_permission.unwrap_or(None),
        observed_byte_length: overrides.observed_byte_length.unwrap_or(None),
        observed_merkle_root_form: overrides.observed_merkle_root_form.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_filesystem_settled_replay_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemSettledReplayOutcomeOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement [`FilesystemOutputFormDescriptor`].
    pub output_form: Option<FilesystemOutputFormDescriptor>,
    /// Optional replacement [`IdempotencyOutcomeRecord`].
    pub outcome_record: Option<IdempotencyOutcomeRecord>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `output_slot_statuses`.
    pub output_slot_statuses: Option<Vec<SettledOutputSlotClaimEntry>>,
}

/// Builds a valid [`FilesystemSettledReplayOutcome`].
#[must_use]
pub fn build_filesystem_settled_replay_outcome(
    overrides: FilesystemSettledReplayOutcomeOverrides,
) -> FilesystemSettledReplayOutcome {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_stage_idempotency_key(Default::default()));
    let outcome_record = overrides.outcome_record.unwrap_or_else(|| {
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(stage_key),
            ..Default::default()
        })
    });
    FilesystemSettledReplayOutcome {
        stage_key,
        output_form: overrides
            .output_form
            .unwrap_or_else(|| build_filesystem_output_form_descriptor(Default::default())),
        outcome_record,
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        output_slot_statuses: overrides
            .output_slot_statuses
            .unwrap_or_else(|| vec![build_settled_output_slot_claim_entry(Default::default())]),
    }
}

/// Optional field overrides for [`build_filesystem_reconciled_commit_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilesystemReconciledCommitOutcomeOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `reclaimed_fencing_token`.
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement [`FilesystemTargetProbeSummary`].
    pub target_probe: Option<FilesystemTargetProbeSummary>,
    /// Optional replacement `superseded_staging_temp_removed`.
    pub superseded_staging_temp_removed: Option<bool>,
    /// Optional replacement [`FilesystemOutput`].
    pub filesystem_output: Option<FilesystemOutput>,
    /// Optional replacement [`IdempotencyOutcomeRecord`].
    pub outcome_record: Option<IdempotencyOutcomeRecord>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `output_custody_confirmations`.
    pub output_custody_confirmations: Option<Vec<CustodyCommitConfirmation>>,
}

/// Builds a valid [`FilesystemReconciledCommitOutcome`].
#[must_use]
pub fn build_filesystem_reconciled_commit_outcome(
    overrides: FilesystemReconciledCommitOutcomeOverrides,
) -> FilesystemReconciledCommitOutcome {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_stage_idempotency_key(Default::default()));
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(|| build_fencing_token(Default::default()));
    let reclaimed_fencing_token = overrides.reclaimed_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(previous_lapsed_token.sequence().saturating_add(1_u64)),
        })
    });
    let outcome_record = overrides.outcome_record.unwrap_or_else(|| {
        build_idempotency_outcome_record(IdempotencyOutcomeRecordConstructorParamsOverrides {
            stage_key: Some(stage_key),
            ..Default::default()
        })
    });
    FilesystemReconciledCommitOutcome {
        stage_key,
        reclaimed_fencing_token,
        previous_lapsed_token,
        target_probe: overrides
            .target_probe
            .unwrap_or_else(|| build_filesystem_target_probe_summary(Default::default())),
        superseded_staging_temp_removed: overrides.superseded_staging_temp_removed.unwrap_or(false),
        filesystem_output: overrides
            .filesystem_output
            .unwrap_or_else(|| build_filesystem_output(Default::default())),
        outcome_record,
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        output_custody_confirmations: overrides
            .output_custody_confirmations
            .unwrap_or_else(|| vec![build_custody_commit_confirmation(Default::default())]),
    }
}

/// Optional field overrides for [`build_filesystem_settled_no_effect_outcome`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FilesystemSettledNoEffectOutcomeOverrides {
    /// Optional replacement [`StageIdempotencyKey`].
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `reclaimed_fencing_token`.
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement [`FilesystemTargetProbeSummary`].
    pub target_probe: Option<FilesystemTargetProbeSummary>,
    /// Optional replacement `superseded_staging_temp_removed`.
    pub superseded_staging_temp_removed: Option<bool>,
    /// Optional replacement [`ObservedSettlementOutcomeRecord`].
    pub observed_outcome_record: Option<ObservedSettlementOutcomeRecord>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement move-only [`RecoveredSingleUseInputs`].
    pub released_unconsumed_inputs: Option<RecoveredSingleUseInputs>,
}

/// Builds a valid move-only [`FilesystemSettledNoEffectOutcome`].
#[must_use]
pub fn build_filesystem_settled_no_effect_outcome(
    overrides: FilesystemSettledNoEffectOutcomeOverrides,
) -> FilesystemSettledNoEffectOutcome {
    let stage_key = overrides
        .stage_key
        .unwrap_or_else(|| build_stage_idempotency_key(Default::default()));
    let previous_lapsed_token = overrides
        .previous_lapsed_token
        .unwrap_or_else(|| build_fencing_token(Default::default()));
    let reclaimed_fencing_token = overrides.reclaimed_fencing_token.unwrap_or_else(|| {
        build_fencing_token(FencingTokenConstructorParamsOverrides {
            sequence: Some(previous_lapsed_token.sequence().saturating_add(1_u64)),
        })
    });
    FilesystemSettledNoEffectOutcome {
        stage_key,
        reclaimed_fencing_token,
        previous_lapsed_token,
        target_probe: overrides
            .target_probe
            .unwrap_or_else(|| build_filesystem_target_probe_summary(Default::default())),
        superseded_staging_temp_removed: overrides.superseded_staging_temp_removed.unwrap_or(false),
        observed_outcome_record: overrides
            .observed_outcome_record
            .unwrap_or_else(|| build_observed_settlement_outcome_record(Default::default())),
        settled_at_unix_millis: overrides
            .settled_at_unix_millis
            .unwrap_or(DEFAULT_SETTLED_AT_UNIX_MILLIS),
        retention_expires_at_unix_millis: overrides
            .retention_expires_at_unix_millis
            .unwrap_or(DEFAULT_RETENTION_EXPIRES_AT_UNIX_MILLIS),
        released_unconsumed_inputs: overrides.released_unconsumed_inputs.unwrap_or_else(|| {
            build_recovered_single_use_inputs(RecoveredSingleUseInputsOverrides::default())
        }),
    }
}

/// Production-typed function mock implementing [`super::ReconcileFilesystemStageFn`] with zero extra parameters and zero call-recording state.
pub fn mock_reconcile_filesystem_stage<'a>(
    _deps: &'a ReconcileFilesystemStageDeps,
    params: ReconcileFilesystemStageParams,
    payload: ReconcileFilesystemStagePayload,
) -> ReconcileFilesystemStageFuture<'a> {
    let output_form =
        FilesystemOutputFormDescriptor::from_admitted_stage(&params.stage_plan_params);
    let replay = build_filesystem_settled_replay_outcome(FilesystemSettledReplayOutcomeOverrides {
        stage_key: Some(payload.stage_key),
        output_form: Some(output_form),
        ..Default::default()
    });
    Box::pin(std::future::ready(Ok(
        ReconcileFilesystemStageSuccessReturn::AlreadySettledReplay(Box::new(replay)),
    )))
}
