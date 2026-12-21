//! Reusable `test-support` `Option`-override builders for outcome and failure records plus standalone [`mock_reconcile_custody`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    ObservedSettlementFactKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_fencing_token, build_stage_idempotency_key,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecord, IdempotencyOutcomeRecordOverrides, build_idempotency_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorOverrides, RecoveredSingleUseInputs,
    RecoveredSingleUseInputsOverrides, build_idempotency_store_error,
    build_recovered_single_use_inputs,
};
use idempotency_store_port::port::{
    SettledOutputSlotClaimEntry, SettledOutputSlotClaimEntryOverrides,
    build_settled_output_slot_claim_entry,
};

use crate::declaration::{CustodyOperationKind, DeviceRole};
use crate::error::{CustodyError, CustodyErrorOverrides, build_custody_error};
use crate::port::{
    CustodyFamilyOutput, FinalizeVerifiedUpgradeResponseOverrides,
    PersistEntitlementEnvelopeResponseOverrides,
    ProvisionDeviceAndEnvelopeSecretsResponseOverrides, ProvisionRootAuthorityResponseOverrides,
    PurgeRevokedDeviceCustodyResponseOverrides, ReadCustodiedMaterialResponseOverrides,
    RecoverRootFromHolderSeedResponseOverrides, StoreErasedRzIssuanceSecretResponseOverrides,
    VerifyAndStageInPlaceUpgradeResponseOverrides, build_finalize_verified_upgrade_response,
    build_persist_entitlement_envelope_response,
    build_provision_device_and_envelope_secrets_response, build_provision_root_authority_response,
    build_purge_revoked_device_custody_response, build_read_custodied_material_response,
    build_recover_root_from_holder_seed_response, build_store_erased_rz_issuance_secret_response,
    build_verify_and_stage_in_place_upgrade_response,
};

use super::interface::{
    CustodyDefinitiveRefusalError, CustodyDefinitiveRefusalParts, CustodyReconcileDeps,
    CustodyReconcileFuture, CustodyReconcileParams, CustodyReconcilePayload,
    CustodyReconcileSuccessReturn, CustodyReconciledCommitOutcome, CustodySettledPostEffectError,
    CustodySettledReplayOutcome, CustodySettlementStoreFailure, CustodyUnresolvableCause,
    CustodyUnresolvableReconcileError,
};

const DEFAULT_SETTLED_OFFSET_MILLIS: u64 = 10_000_u64;
const DEFAULT_RETENTION_WINDOW_MILLIS: u64 = 60_000_u64;
const DEFAULT_LEASE_WINDOW_MILLIS: u64 = 5_000_u64;

fn default_stage_key() -> StageIdempotencyKey {
    build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    })
}

fn default_reclaimed_token() -> FencingToken {
    build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) })
}

fn build_output_for_operation(
    operation_kind: CustodyOperationKind,
    device_role: DeviceRole,
) -> CustodyFamilyOutput {
    match operation_kind {
        CustodyOperationKind::ProvisionRootAuthority => {
            CustodyFamilyOutput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_response(
                    ProvisionRootAuthorityResponseOverrides::default(),
                ),
            ))
        }
        CustodyOperationKind::ProvisionDeviceAndEnvelopeSecrets => {
            CustodyFamilyOutput::ProvisionDeviceAndEnvelopeSecrets(Box::new(
                build_provision_device_and_envelope_secrets_response(
                    ProvisionDeviceAndEnvelopeSecretsResponseOverrides {
                        device_role: Some(device_role),
                        ..Default::default()
                    },
                ),
            ))
        }
        CustodyOperationKind::StoreErasedRzIssuanceSecret => {
            CustodyFamilyOutput::StoreErasedRzIssuanceSecret(Box::new(
                build_store_erased_rz_issuance_secret_response(
                    StoreErasedRzIssuanceSecretResponseOverrides::default(),
                ),
            ))
        }
        CustodyOperationKind::PersistEntitlementEnvelope => {
            CustodyFamilyOutput::PersistEntitlementEnvelope(Box::new(
                build_persist_entitlement_envelope_response(
                    PersistEntitlementEnvelopeResponseOverrides::default(),
                ),
            ))
        }
        CustodyOperationKind::VerifyAndStageInPlaceUpgrade => {
            CustodyFamilyOutput::VerifyAndStageInPlaceUpgrade(Box::new(
                build_verify_and_stage_in_place_upgrade_response(
                    VerifyAndStageInPlaceUpgradeResponseOverrides {
                        device_role: Some(device_role),
                        ..Default::default()
                    },
                ),
            ))
        }
        CustodyOperationKind::FinalizeVerifiedUpgrade => {
            CustodyFamilyOutput::FinalizeVerifiedUpgrade(build_finalize_verified_upgrade_response(
                FinalizeVerifiedUpgradeResponseOverrides {
                    device_role: Some(device_role),
                    ..Default::default()
                },
            ))
        }
        CustodyOperationKind::RecoverRootFromHolderSeed => {
            CustodyFamilyOutput::RecoverRootFromHolderSeed(Box::new(
                build_recover_root_from_holder_seed_response(
                    RecoverRootFromHolderSeedResponseOverrides::default(),
                ),
            ))
        }
        CustodyOperationKind::PurgeRevokedDeviceCustody => {
            CustodyFamilyOutput::PurgeRevokedDeviceCustody(
                build_purge_revoked_device_custody_response(
                    PurgeRevokedDeviceCustodyResponseOverrides {
                        device_role: Some(device_role),
                        ..Default::default()
                    },
                ),
            )
        }
        CustodyOperationKind::ReadCustodiedMaterial => {
            CustodyFamilyOutput::ReadCustodiedMaterial(Box::new(
                build_read_custodied_material_response(ReadCustodiedMaterialResponseOverrides {
                    device_role: Some(device_role),
                    ..Default::default()
                }),
            ))
        }
    }
}

/// Optional field overrides for [`build_custody_settled_replay_outcome`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CustodySettledReplayOutcomeOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `outcome_record`.
    pub outcome_record: Option<IdempotencyOutcomeRecord>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `output_slot_statuses`.
    pub output_slot_statuses: Option<Vec<SettledOutputSlotClaimEntry>>,
}

/// Builds a valid [`CustodySettledReplayOutcome`].
#[must_use]
pub fn build_custody_settled_replay_outcome(
    overrides: CustodySettledReplayOutcomeOverrides,
) -> CustodySettledReplayOutcome {
    let stage_key = overrides.stage_key.unwrap_or_else(default_stage_key);
    let outcome_record = overrides.outcome_record.unwrap_or_else(|| {
        build_idempotency_outcome_record(IdempotencyOutcomeRecordOverrides {
            stage_key: Some(stage_key),
            ..Default::default()
        })
    });
    let retention_expires_at_unix_millis = overrides.retention_expires_at_unix_millis.unwrap_or(
        outcome_record
            .settled_at_unix_millis()
            .saturating_add(DEFAULT_RETENTION_WINDOW_MILLIS),
    );
    CustodySettledReplayOutcome {
        stage_key,
        outcome_record,
        retention_expires_at_unix_millis,
        output_slot_statuses: overrides.output_slot_statuses.unwrap_or_else(|| {
            vec![build_settled_output_slot_claim_entry(
                SettledOutputSlotClaimEntryOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_custody_reconciled_commit_outcome`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyReconciledCommitOutcomeOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `custody_output`.
    pub custody_output: Option<CustodyFamilyOutput>,
    /// Optional replacement `settled_fencing_token`.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
}

/// Builds a valid [`CustodyReconciledCommitOutcome`].
#[must_use]
pub fn build_custody_reconciled_commit_outcome(
    overrides: CustodyReconciledCommitOutcomeOverrides,
) -> CustodyReconciledCommitOutcome {
    let stage_key = overrides.stage_key.unwrap_or_else(default_stage_key);
    let settled_at_unix_millis = overrides.settled_at_unix_millis.unwrap_or(
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_SETTLED_OFFSET_MILLIS),
    );
    let retention_expires_at_unix_millis = overrides
        .retention_expires_at_unix_millis
        .unwrap_or(settled_at_unix_millis.saturating_add(DEFAULT_RETENTION_WINDOW_MILLIS));
    CustodyReconciledCommitOutcome {
        stage_key,
        custody_output: overrides.custody_output.unwrap_or_else(|| {
            CustodyFamilyOutput::ProvisionRootAuthority(Box::new(
                build_provision_root_authority_response(
                    ProvisionRootAuthorityResponseOverrides::default(),
                ),
            ))
        }),
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(default_reclaimed_token),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        settled_at_unix_millis,
        retention_expires_at_unix_millis,
    }
}

/// Optional field overrides for [`build_custody_definitive_refusal_parts`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyDefinitiveRefusalPartsOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `settled_fencing_token`.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `released_single_use_inputs`.
    pub released_single_use_inputs: Option<RecoveredSingleUseInputs>,
    /// Optional replacement `custody_error`.
    pub custody_error: Option<CustodyError>,
}

/// Builds a valid [`CustodyDefinitiveRefusalParts`].
#[must_use]
pub fn build_custody_definitive_refusal_parts(
    overrides: CustodyDefinitiveRefusalPartsOverrides,
) -> CustodyDefinitiveRefusalParts {
    let stage_key = overrides.stage_key.unwrap_or_else(default_stage_key);
    let settled_at_unix_millis = overrides.settled_at_unix_millis.unwrap_or(
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_SETTLED_OFFSET_MILLIS),
    );
    let retention_expires_at_unix_millis = overrides
        .retention_expires_at_unix_millis
        .unwrap_or(settled_at_unix_millis.saturating_add(DEFAULT_RETENTION_WINDOW_MILLIS));
    CustodyDefinitiveRefusalParts {
        stage_key,
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(default_reclaimed_token),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        settled_at_unix_millis,
        retention_expires_at_unix_millis,
        released_single_use_inputs: overrides.released_single_use_inputs.unwrap_or_else(|| {
            build_recovered_single_use_inputs(RecoveredSingleUseInputsOverrides::default())
        }),
        custody_error: overrides
            .custody_error
            .unwrap_or_else(|| build_custody_error(CustodyErrorOverrides::default())),
    }
}

/// Optional field overrides for [`build_custody_definitive_refusal_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyDefinitiveRefusalErrorOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `settled_fencing_token`.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `released_single_use_inputs`.
    pub released_single_use_inputs: Option<RecoveredSingleUseInputs>,
    /// Optional replacement `custody_error`.
    pub custody_error: Option<CustodyError>,
}

/// Builds a valid [`CustodyDefinitiveRefusalError`].
#[must_use]
pub fn build_custody_definitive_refusal_error(
    overrides: CustodyDefinitiveRefusalErrorOverrides,
) -> CustodyDefinitiveRefusalError {
    let parts = build_custody_definitive_refusal_parts(CustodyDefinitiveRefusalPartsOverrides {
        stage_key: overrides.stage_key,
        settled_fencing_token: overrides.settled_fencing_token,
        previous_lapsed_token: overrides.previous_lapsed_token,
        settled_at_unix_millis: overrides.settled_at_unix_millis,
        retention_expires_at_unix_millis: overrides.retention_expires_at_unix_millis,
        released_single_use_inputs: overrides.released_single_use_inputs,
        custody_error: overrides.custody_error,
    });
    CustodyDefinitiveRefusalError {
        stage_key: parts.stage_key,
        settled_fencing_token: parts.settled_fencing_token,
        previous_lapsed_token: parts.previous_lapsed_token,
        settled_at_unix_millis: parts.settled_at_unix_millis,
        retention_expires_at_unix_millis: parts.retention_expires_at_unix_millis,
        released_single_use_inputs: parts.released_single_use_inputs,
        custody_error: parts.custody_error,
    }
}

/// Optional field overrides for [`build_custody_settled_post_effect_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodySettledPostEffectErrorOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `settled_fencing_token`.
    pub settled_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `settled_at_unix_millis`.
    pub settled_at_unix_millis: Option<u64>,
    /// Optional replacement `retention_expires_at_unix_millis`.
    pub retention_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `custody_error`.
    pub custody_error: Option<CustodyError>,
}

/// Builds a valid [`CustodySettledPostEffectError`].
#[must_use]
pub fn build_custody_settled_post_effect_error(
    overrides: CustodySettledPostEffectErrorOverrides,
) -> CustodySettledPostEffectError {
    let stage_key = overrides.stage_key.unwrap_or_else(default_stage_key);
    let settled_at_unix_millis = overrides.settled_at_unix_millis.unwrap_or(
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_SETTLED_OFFSET_MILLIS),
    );
    let retention_expires_at_unix_millis = overrides
        .retention_expires_at_unix_millis
        .unwrap_or(settled_at_unix_millis.saturating_add(DEFAULT_RETENTION_WINDOW_MILLIS));
    CustodySettledPostEffectError {
        stage_key,
        settled_fencing_token: overrides
            .settled_fencing_token
            .unwrap_or_else(default_reclaimed_token),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        settled_at_unix_millis,
        retention_expires_at_unix_millis,
        custody_error: overrides
            .custody_error
            .unwrap_or_else(|| build_custody_error(CustodyErrorOverrides::default())),
    }
}

/// Optional field overrides for [`build_custody_settlement_store_failure`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodySettlementStoreFailureOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `reclaimed_fencing_token`.
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement `attempted_fact_kind`.
    pub attempted_fact_kind: Option<ObservedSettlementFactKind>,
    /// Optional replacement `custody_error`.
    pub custody_error: Option<CustodyError>,
    /// Optional replacement `store_error`.
    pub store_error: Option<IdempotencyStoreError>,
}

/// Builds a valid [`CustodySettlementStoreFailure`].
#[must_use]
pub fn build_custody_settlement_store_failure(
    overrides: CustodySettlementStoreFailureOverrides,
) -> CustodySettlementStoreFailure {
    CustodySettlementStoreFailure {
        stage_key: overrides.stage_key.unwrap_or_else(default_stage_key),
        reclaimed_fencing_token: overrides
            .reclaimed_fencing_token
            .unwrap_or_else(default_reclaimed_token),
        attempted_fact_kind: overrides
            .attempted_fact_kind
            .unwrap_or(ObservedSettlementFactKind::NoEffectObserved),
        custody_error: overrides
            .custody_error
            .unwrap_or_else(|| build_custody_error(CustodyErrorOverrides::default())),
        store_error: overrides.store_error.unwrap_or_else(|| {
            build_idempotency_store_error(IdempotencyStoreErrorOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_custody_unresolvable_reconcile_error`].
#[derive(Debug, Default, PartialEq, Eq)]
pub struct CustodyUnresolvableReconcileErrorOverrides {
    /// Optional replacement `stage_key`.
    pub stage_key: Option<StageIdempotencyKey>,
    /// Optional replacement `reclaimed_fencing_token`.
    pub reclaimed_fencing_token: Option<FencingToken>,
    /// Optional replacement `previous_lapsed_token`.
    pub previous_lapsed_token: Option<FencingToken>,
    /// Optional replacement `lease_expires_at_unix_millis`.
    pub lease_expires_at_unix_millis: Option<u64>,
    /// Optional replacement `cause`.
    pub cause: Option<CustodyUnresolvableCause>,
}

/// Builds a valid [`CustodyUnresolvableReconcileError`].
#[must_use]
pub fn build_custody_unresolvable_reconcile_error(
    overrides: CustodyUnresolvableReconcileErrorOverrides,
) -> CustodyUnresolvableReconcileError {
    let stage_key = overrides.stage_key.unwrap_or_else(default_stage_key);
    let lease_expires_at_unix_millis = overrides.lease_expires_at_unix_millis.unwrap_or(
        stage_key
            .issued_at_unix_millis()
            .saturating_add(DEFAULT_SETTLED_OFFSET_MILLIS)
            .saturating_add(DEFAULT_LEASE_WINDOW_MILLIS),
    );
    CustodyUnresolvableReconcileError {
        stage_key,
        reclaimed_fencing_token: overrides
            .reclaimed_fencing_token
            .unwrap_or_else(default_reclaimed_token),
        previous_lapsed_token: overrides
            .previous_lapsed_token
            .unwrap_or_else(FencingToken::initial),
        lease_expires_at_unix_millis,
        cause: overrides.cause.unwrap_or_else(|| {
            CustodyUnresolvableCause::PortAmbiguous(build_custody_error(
                CustodyErrorOverrides::default(),
            ))
        }),
    }
}

/// Standalone function mock implementing [`super::CustodyReconcileFn`] with identical signature, zero extra parameters, and zero call-recording state.
pub fn mock_reconcile_custody<'a>(
    _deps: &'a CustodyReconcileDeps,
    params: CustodyReconcileParams,
    payload: CustodyReconcilePayload,
) -> CustodyReconcileFuture<'a> {
    let operation_kind = params.custody_plan_params.operation_kind();
    let device_role = params.custody_plan_params.device_role();
    let stage_key = payload.stage_key;
    let settled_at_unix_millis = payload
        .reconcile_started_at_unix_millis
        .max(stage_key.issued_at_unix_millis());
    let retention_expires_at_unix_millis = settled_at_unix_millis.saturating_add(
        params
            .store_params
            .plan_params
            .timing_policy()
            .retention_duration_millis(),
    );
    Box::pin(std::future::ready(Ok(
        CustodyReconcileSuccessReturn::ReconciledCommit(Box::new(CustodyReconciledCommitOutcome {
            stage_key,
            custody_output: build_output_for_operation(operation_kind, device_role),
            settled_fencing_token: default_reclaimed_token(),
            previous_lapsed_token: FencingToken::initial(),
            settled_at_unix_millis,
            retention_expires_at_unix_millis,
        })),
    )))
}
