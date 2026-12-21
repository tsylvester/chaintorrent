//! Cross-slot/scope refusal probes and shrinking malformed `PrincipalId` / `MerkleRootProduct` probes for [`super::contract_consumer`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use protocol_products::deployment_identity::{PrincipalId, arb_malformed_principal_id};
use protocol_products::merkle_commitment::{MerkleRootProduct, arb_malformed_merkle_root_product};

use crate::declaration::{
    MAX_REDIRECT_LOOPBACK_PORT, MIN_REDIRECT_LOOPBACK_PORT, RedirectBackupPolicy,
    RedirectBackupSnapshot, RedirectBackupSnapshotConstructorParamsOverrides,
    RedirectBackupSnapshotForm, RedirectConsentInput, RedirectExecutionPayload, RedirectInput,
    RedirectInvocationEnvelope, RedirectLoopbackPort, RedirectOperationKind,
    RedirectPresentRootForm, RedirectScopeForm, RedirectSnapshotLifecycleState,
    build_redirect_backup_snapshot,
};

use super::contract_consumer_probes::{
    ConsumerRunState, assert_value_refusal_and_recovery, binding_with_custom_directory_root,
};
use super::contract_core::{
    MAX_SHRINK_STEPS, build_plan_params, build_presence_wrapper, canonical_principal,
    loopback_port, next_execution_key, scoped_binding_for_form, shrink_candidate_at_path,
};
use super::interface_contract::{RedirectContractCheck, RedirectContractViolation};

struct CrossSlotCase {
    base_form: RedirectScopeForm,
    operation: RedirectOperationKind,
    scope_kind: ExecutionIdempotencyScopeKind,
    plan_port: RedirectLoopbackPort,
    input_port: RedirectLoopbackPort,
    with_presence: bool,
    prior_snapshot: Option<RedirectBackupSnapshot>,
    fill_byte: u8,
    label: &'static str,
}

async fn dispatch_cross_slot_case(
    state: &mut ConsumerRunState<'_>,
    case: CrossSlotCase,
) -> Result<(), RedirectContractViolation> {
    let check = RedirectContractCheck::CrossSlotAndScopeRefusal;
    let member = state.declaration.identifier();
    let nonce_len = state.declaration.min_presence_nonce_bytes().get();
    let key = next_execution_key(
        state.seed,
        state.key_counter,
        case.scope_kind,
        check,
        member,
    )?;
    let plan_params = build_plan_params(
        state.declaration,
        case.operation,
        case.base_form,
        case.plan_port,
    );
    let (consent, expected) = if case.with_presence {
        let wrapper = build_presence_wrapper(nonce_len, case.fill_byte, check, member)?;
        let mirror = build_presence_wrapper(nonce_len, case.fill_byte, check, member)?;
        (
            RedirectConsentInput::PresenceConfirmed {
                presence_nonce: wrapper,
            },
            Some(mirror),
        )
    } else {
        (RedirectConsentInput::SagaGoverned, None)
    };
    let payload = RedirectExecutionPayload {
        idempotency_key: key,
        envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
            scope_form: case.base_form,
            authorizing_principal: canonical_principal(
                case.base_form.principal_form,
                case.fill_byte,
                check,
                member,
            )?,
            scoped_binding: scoped_binding_for_form(
                case.base_form.scoped_binding,
                case.fill_byte,
                check,
                member,
            )?,
            loopback_port: case.input_port,
            consent,
            prior_snapshot: case.prior_snapshot,
        })),
    };
    assert_value_refusal_and_recovery(state, check, plan_params, payload, expected, case.label)
        .await
}

pub(super) async fn probe_cross_slot_and_scope_refusals(
    state: &mut ConsumerRunState<'_>,
    base_form: RedirectScopeForm,
    port: RedirectLoopbackPort,
) -> Result<(), RedirectContractViolation> {
    let check = RedirectContractCheck::CrossSlotAndScopeRefusal;
    let member = state.declaration.identifier();

    let bad_scopes = [
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            true,
            0x41_u8,
        ),
        (
            RedirectOperationKind::BackupAndApply,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            true,
            0x42_u8,
        ),
        (
            RedirectOperationKind::CompensateRestore,
            ExecutionIdempotencyScopeKind::SagaFinalizer,
            true,
            0x43_u8,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::StageExecution,
            false,
            0x44_u8,
        ),
        (
            RedirectOperationKind::FinalizeRedirect,
            ExecutionIdempotencyScopeKind::SagaCompensation,
            false,
            0x45_u8,
        ),
    ];
    for (operation, bad_scope, with_presence, fill) in bad_scopes {
        dispatch_cross_slot_case(
            state,
            CrossSlotCase {
                base_form,
                operation,
                scope_kind: bad_scope,
                plan_port: port,
                input_port: port,
                with_presence,
                prior_snapshot: None,
                fill_byte: fill,
                label: "disallowed_execution_scope",
            },
        )
        .await?;
    }

    let snapshot_for = |lifecycle_state: RedirectSnapshotLifecycleState| {
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
            form: Some(RedirectBackupSnapshotForm {
                member: base_form.member,
                scoped_binding: base_form.scoped_binding,
                backup_policy: base_form.backup_policy,
                principal_form: base_form.principal_form,
                config_root_form: base_form.applied_config_root_form,
                lifecycle_state,
            }),
            loopback_port: Some(port),
            ..Default::default()
        })
    };
    let provisional = snapshot_for(RedirectSnapshotLifecycleState::ProvisionalApplied);
    let compensated = snapshot_for(RedirectSnapshotLifecycleState::CompensatedRestored);
    let finalized = snapshot_for(RedirectSnapshotLifecycleState::FinalizedActive);
    let mismatched_backup_policy = match base_form.backup_policy {
        RedirectBackupPolicy::FailClosedOnConfigDrift => {
            RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift
        }
        RedirectBackupPolicy::ForceRestoreFromSnapshotOnDrift => {
            RedirectBackupPolicy::FailClosedOnConfigDrift
        }
    };
    let inheritance_mismatch_snapshot =
        build_redirect_backup_snapshot(RedirectBackupSnapshotConstructorParamsOverrides {
            form: Some(RedirectBackupSnapshotForm {
                member: base_form.member,
                scoped_binding: base_form.scoped_binding,
                backup_policy: mismatched_backup_policy,
                principal_form: base_form.principal_form,
                config_root_form: base_form.applied_config_root_form,
                lifecycle_state: RedirectSnapshotLifecycleState::ProvisionalApplied,
            }),
            loopback_port: Some(port),
            ..Default::default()
        });

    let mismatched_port = if port.get() == MIN_REDIRECT_LOOPBACK_PORT {
        loopback_port(MAX_REDIRECT_LOOPBACK_PORT, check, member)?
    } else {
        loopback_port(MIN_REDIRECT_LOOPBACK_PORT, check, member)?
    };
    let cases = [
        CrossSlotCase {
            base_form,
            operation: RedirectOperationKind::BackupAndApply,
            scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            plan_port: port,
            input_port: port,
            with_presence: false,
            prior_snapshot: None,
            fill_byte: 0x46_u8,
            label: "apply_with_saga_governed_consent",
        },
        CrossSlotCase {
            base_form,
            operation: RedirectOperationKind::FinalizeRedirect,
            scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            plan_port: port,
            input_port: port,
            with_presence: true,
            prior_snapshot: Some(provisional.clone()),
            fill_byte: 0x47_u8,
            label: "finalize_with_presence_consent",
        },
        CrossSlotCase {
            base_form,
            operation: RedirectOperationKind::BackupAndApply,
            scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            plan_port: port,
            input_port: port,
            with_presence: true,
            prior_snapshot: Some(provisional),
            fill_byte: 0x48_u8,
            label: "apply_with_unexpected_prior_snapshot",
        },
        CrossSlotCase {
            base_form,
            operation: RedirectOperationKind::CompensateRestore,
            scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            plan_port: port,
            input_port: port,
            with_presence: true,
            prior_snapshot: None,
            fill_byte: 0x49_u8,
            label: "compensate_missing_prior_snapshot",
        },
        CrossSlotCase {
            base_form,
            operation: RedirectOperationKind::CompensateRestore,
            scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            plan_port: port,
            input_port: port,
            with_presence: true,
            prior_snapshot: Some(compensated.clone()),
            fill_byte: 0x4A_u8,
            label: "compensate_with_compensated_prior_snapshot",
        },
        CrossSlotCase {
            base_form,
            operation: RedirectOperationKind::FinalizeRedirect,
            scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            plan_port: port,
            input_port: port,
            with_presence: false,
            prior_snapshot: None,
            fill_byte: 0x4B_u8,
            label: "finalize_missing_prior_snapshot",
        },
        CrossSlotCase {
            base_form,
            operation: RedirectOperationKind::FinalizeRedirect,
            scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            plan_port: port,
            input_port: port,
            with_presence: false,
            prior_snapshot: Some(compensated),
            fill_byte: 0x4C_u8,
            label: "finalize_with_compensated_prior_snapshot",
        },
        CrossSlotCase {
            base_form,
            operation: RedirectOperationKind::FinalizeRedirect,
            scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            plan_port: port,
            input_port: port,
            with_presence: false,
            prior_snapshot: Some(finalized),
            fill_byte: 0x4D_u8,
            label: "finalize_with_finalized_prior_snapshot",
        },
        CrossSlotCase {
            base_form,
            operation: RedirectOperationKind::CompensateRestore,
            scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            plan_port: port,
            input_port: port,
            with_presence: true,
            prior_snapshot: Some(inheritance_mismatch_snapshot),
            fill_byte: 0x4F_u8,
            label: "compensate_prior_snapshot_inheritance_mismatch",
        },
        CrossSlotCase {
            base_form,
            operation: RedirectOperationKind::BackupAndApply,
            scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            plan_port: port,
            input_port: mismatched_port,
            with_presence: true,
            prior_snapshot: None,
            fill_byte: 0x4E_u8,
            label: "input_loopback_port_mismatch",
        },
    ];
    for case in cases {
        dispatch_cross_slot_case(state, case).await?;
    }
    Ok(())
}

pub(super) struct MalformedPrincipalBatch {
    pub(super) scope_form: RedirectScopeForm,
    pub(super) stream_tag: u64,
    pub(super) seed: [u8; 32],
    pub(super) samples: Vec<(u32, PrincipalId)>,
}

pub(super) struct MalformedMerkleBatch {
    pub(super) scope_form: RedirectScopeForm,
    pub(super) dir_root_form: RedirectPresentRootForm,
    pub(super) stream_tag: u64,
    pub(super) seed: [u8; 32],
    pub(super) samples: Vec<(u32, MerkleRootProduct)>,
}

async fn test_malformed_principal_once(
    state: &mut ConsumerRunState<'_>,
    scope_form: RedirectScopeForm,
    port: RedirectLoopbackPort,
    principal: PrincipalId,
) -> Result<(), RedirectContractViolation> {
    let check = RedirectContractCheck::MalformedProductValueRefusal;
    let member = state.declaration.identifier();
    let nonce_len = state.declaration.min_presence_nonce_bytes().get();
    let key = next_execution_key(
        state.seed,
        state.key_counter,
        ExecutionIdempotencyScopeKind::StageExecution,
        check,
        member,
    )?;
    let plan_params = build_plan_params(
        state.declaration,
        RedirectOperationKind::BackupAndApply,
        scope_form,
        port,
    );
    let wrapper = build_presence_wrapper(nonce_len, 0x51_u8, check, member)?;
    let expected = build_presence_wrapper(nonce_len, 0x51_u8, check, member)?;
    let payload = RedirectExecutionPayload {
        idempotency_key: key,
        envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
            scope_form,
            authorizing_principal: principal,
            scoped_binding: scoped_binding_for_form(
                scope_form.scoped_binding,
                0x51_u8,
                check,
                member,
            )?,
            loopback_port: port,
            consent: RedirectConsentInput::PresenceConfirmed {
                presence_nonce: wrapper,
            },
            prior_snapshot: None,
        })),
    };
    assert_value_refusal_and_recovery(
        state,
        check,
        plan_params,
        payload,
        Some(expected),
        "malformed_principal_id",
    )
    .await
}

pub(super) async fn probe_malformed_principal_batch(
    state: &mut ConsumerRunState<'_>,
    batch: MalformedPrincipalBatch,
    port: RedirectLoopbackPort,
) -> Result<(), RedirectContractViolation> {
    let principal_form = batch.scope_form.principal_form;
    for (sample_index, principal) in batch.samples {
        if let Err(mut last_err) =
            test_malformed_principal_once(state, batch.scope_form, port, principal).await
        {
            if last_err.check != RedirectContractCheck::MalformedProductValueRefusal {
                return Err(last_err);
            }
            let mut decisions = Vec::new();
            for _ in 0..MAX_SHRINK_STEPS {
                let Some(candidate) = shrink_candidate_at_path(
                    batch.seed,
                    batch.stream_tag,
                    sample_index,
                    &decisions,
                    || arb_malformed_principal_id(principal_form),
                ) else {
                    break;
                };
                match test_malformed_principal_once(state, batch.scope_form, port, candidate).await
                {
                    Err(err)
                        if err.check == RedirectContractCheck::MalformedProductValueRefusal =>
                    {
                        last_err = err;
                        decisions.push(true);
                    }
                    Ok(()) | Err(_) => {
                        decisions.push(false);
                    }
                }
            }
            return Err(last_err);
        }
    }
    Ok(())
}

async fn test_malformed_merkle_once(
    state: &mut ConsumerRunState<'_>,
    scope_form: RedirectScopeForm,
    port: RedirectLoopbackPort,
    root_product: MerkleRootProduct,
) -> Result<(), RedirectContractViolation> {
    let check = RedirectContractCheck::MalformedProductValueRefusal;
    let member = state.declaration.identifier();
    let Some(scoped_binding) =
        binding_with_custom_directory_root(scope_form.scoped_binding, root_product)
    else {
        return Ok(());
    };
    let nonce_len = state.declaration.min_presence_nonce_bytes().get();
    let key = next_execution_key(
        state.seed,
        state.key_counter,
        ExecutionIdempotencyScopeKind::StageExecution,
        check,
        member,
    )?;
    let plan_params = build_plan_params(
        state.declaration,
        RedirectOperationKind::BackupAndApply,
        scope_form,
        port,
    );
    let wrapper = build_presence_wrapper(nonce_len, 0x52_u8, check, member)?;
    let expected = build_presence_wrapper(nonce_len, 0x52_u8, check, member)?;
    let payload = RedirectExecutionPayload {
        idempotency_key: key,
        envelope: RedirectInvocationEnvelope::Fresh(Box::new(RedirectInput {
            scope_form,
            authorizing_principal: canonical_principal(
                scope_form.principal_form,
                0x52_u8,
                check,
                member,
            )?,
            scoped_binding,
            loopback_port: port,
            consent: RedirectConsentInput::PresenceConfirmed {
                presence_nonce: wrapper,
            },
            prior_snapshot: None,
        })),
    };
    assert_value_refusal_and_recovery(
        state,
        check,
        plan_params,
        payload,
        Some(expected),
        "malformed_merkle_root_product",
    )
    .await
}

pub(super) async fn probe_malformed_merkle_batch(
    state: &mut ConsumerRunState<'_>,
    batch: MalformedMerkleBatch,
    port: RedirectLoopbackPort,
) -> Result<(), RedirectContractViolation> {
    let target_form = batch.dir_root_form.into_merkle_root_form();
    for (sample_index, root_product) in batch.samples {
        if let Err(mut last_err) =
            test_malformed_merkle_once(state, batch.scope_form, port, root_product).await
        {
            if last_err.check != RedirectContractCheck::MalformedProductValueRefusal {
                return Err(last_err);
            }
            let mut decisions = Vec::new();
            for _ in 0..MAX_SHRINK_STEPS {
                let Some(candidate) = shrink_candidate_at_path(
                    batch.seed,
                    batch.stream_tag,
                    sample_index,
                    &decisions,
                    || arb_malformed_merkle_root_product(target_form),
                ) else {
                    break;
                };
                match test_malformed_merkle_once(state, batch.scope_form, port, candidate).await {
                    Err(err)
                        if err.check == RedirectContractCheck::MalformedProductValueRefusal =>
                    {
                        last_err = err;
                        decisions.push(true);
                    }
                    Ok(()) | Err(_) => {
                        decisions.push(false);
                    }
                }
            }
            return Err(last_err);
        }
    }
    Ok(())
}
