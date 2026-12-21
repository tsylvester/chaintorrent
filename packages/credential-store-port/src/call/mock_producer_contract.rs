//! Reusable `test-support` `Send`-future producer-contract runner [`run_credential_store_producer_contract`] over [`crate::acceptance`], [`super::call_credential_store`], [`crate::port`], [`boundary_wrappers::secret_wrapper`], and [`protocol_products::deployment_identity`].

use protocol_products::deployment_identity::PrincipalId;

use crate::declaration::{
    CredentialStoreOperationKind, CredentialStoreOperationPlanInput, WrappingKeySlotId,
    WrappingKeyWidthClass,
};

use super::interface::CredentialStoreCallDeps;
use super::interface_contract::{
    CredentialStoreProducerContractError, CredentialStoreProducerContractFuture,
    CredentialStoreProducerContractParams, CredentialStoreProducerContractPayload,
    CredentialStoreProducerContractSuccessReturn, MAX_CONTRACT_SAMPLE_COUNT,
    MIN_CONTRACT_SAMPLE_COUNT,
};
use super::mock_contract_types::{
    is_read_only_load_declaration, make_cha_cha_runner, missing_read_only_seed_width, next_slot_id,
    next_wrapping_key_bytes,
};
use super::mock_producer_step::{PlannedProducerStep, run_planned_producer_step};

struct ProducerSamplePlan {
    principal: PrincipalId,
    width: WrappingKeyWidthClass,
    sequence_base: u32,
    slot_primary: WrappingKeySlotId,
    slot_store_comp: WrappingKeySlotId,
    slot_rot_comp: WrappingKeySlotId,
    slot_rot_final: WrappingKeySlotId,
    key_primary: Vec<u8>,
    key_store_comp: Vec<u8>,
    key_rot_comp: Vec<u8>,
    key_rot_final: Vec<u8>,
}

fn generate_producer_samples(
    params: &CredentialStoreProducerContractParams,
    payload: &CredentialStoreProducerContractPayload,
) -> Vec<ProducerSamplePlan> {
    let mut runner = make_cha_cha_runner(&payload.deterministic_seed);
    let mut plans = Vec::new();
    let mut seq = 1_u32;

    for principal in params.declaration.holder_scope().authorized_principals() {
        for &width in params.declaration.accepted_wrapping_key_widths() {
            for sample_idx in 0_u32..params.sample_count_per_form {
                plans.push(ProducerSamplePlan {
                    principal: principal.clone(),
                    width,
                    sequence_base: seq,
                    slot_primary: next_slot_id(&mut runner, seq, 0x11_u8),
                    slot_store_comp: next_slot_id(&mut runner, seq, 0x22_u8),
                    slot_rot_comp: next_slot_id(&mut runner, seq, 0x33_u8),
                    slot_rot_final: next_slot_id(&mut runner, seq, 0x44_u8),
                    key_primary: next_wrapping_key_bytes(&mut runner, width, sample_idx, 0x11_u8),
                    key_store_comp: next_wrapping_key_bytes(
                        &mut runner,
                        width,
                        sample_idx,
                        0x22_u8,
                    ),
                    key_rot_comp: next_wrapping_key_bytes(&mut runner, width, sample_idx, 0x33_u8),
                    key_rot_final: next_wrapping_key_bytes(&mut runner, width, sample_idx, 0x44_u8),
                });
                seq = seq.saturating_add(16_u32);
            }
        }
    }
    plans
}

async fn execute_producer_contract(
    deps: &CredentialStoreCallDeps,
    params: CredentialStoreProducerContractParams,
    payload: CredentialStoreProducerContractPayload,
) -> Result<CredentialStoreProducerContractSuccessReturn, Box<CredentialStoreProducerContractError>>
{
    if params.sample_count_per_form < MIN_CONTRACT_SAMPLE_COUNT
        || params.sample_count_per_form > MAX_CONTRACT_SAMPLE_COUNT
    {
        return Err(Box::new(
            CredentialStoreProducerContractError::SampleCountOutOfBounds {
                sample_count_per_form: params.sample_count_per_form,
                min_samples: MIN_CONTRACT_SAMPLE_COUNT,
                max_samples: MAX_CONTRACT_SAMPLE_COUNT,
            },
        ));
    }

    let identifier = params.declaration.identifier();
    if let Some(missing_width) =
        missing_read_only_seed_width(&params.declaration, &payload.pre_seeded_active_slots)
    {
        return Err(Box::new(
            CredentialStoreProducerContractError::MissingPreSeededActiveSlotForReadOnlyLoad {
                identifier,
                wrapping_key_width: missing_width,
            },
        ));
    }

    let samples = generate_producer_samples(&params, &payload);
    let ops = params.declaration.supported_operations();
    let has_store = ops.contains(&CredentialStoreOperationKind::StoreWrappingKey);
    let has_finalize = ops.contains(&CredentialStoreOperationKind::FinalizeWrappingKey);
    let has_compensate = ops.contains(&CredentialStoreOperationKind::CompensateWrappingKey);
    let has_load = ops.contains(&CredentialStoreOperationKind::LoadWrappingKey);
    let has_rotate = ops.contains(&CredentialStoreOperationKind::RotateWrappingKey);
    let has_retire = ops.contains(&CredentialStoreOperationKind::RetireWrappingKey);
    let read_only_load = is_read_only_load_declaration(&params.declaration);
    let mut cases_verified = 0_u32;

    for sample in samples {
        let mut active_slot: Option<WrappingKeySlotId> = None;

        if has_store && has_finalize {
            run_planned_producer_step(
                PlannedProducerStep {
                    deps,
                    declaration: &params.declaration,
                    principal: &sample.principal,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    operation_input: CredentialStoreOperationPlanInput::StoreWrappingKey {
                        target_slot_id: sample.slot_primary,
                        expected_width: sample.width,
                        saga_wiring_present: true,
                    },
                    sequence: sample.sequence_base,
                    lane: 0x01_u8,
                    single_use_key_bytes: Some(&sample.key_primary),
                    expected_loaded_bytes: None,
                },
                &mut cases_verified,
            )
            .await?;
            run_planned_producer_step(
                PlannedProducerStep {
                    deps,
                    declaration: &params.declaration,
                    principal: &sample.principal,
                    operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                    operation_input: CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                        target_slot_id: sample.slot_primary,
                        expected_width: sample.width,
                    },
                    sequence: sample.sequence_base.saturating_add(1_u32),
                    lane: 0x02_u8,
                    single_use_key_bytes: None,
                    expected_loaded_bytes: None,
                },
                &mut cases_verified,
            )
            .await?;
            active_slot = Some(sample.slot_primary);
            if has_load {
                run_planned_producer_step(
                    PlannedProducerStep {
                        deps,
                        declaration: &params.declaration,
                        principal: &sample.principal,
                        operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                        operation_input: CredentialStoreOperationPlanInput::LoadWrappingKey {
                            target_slot_id: sample.slot_primary,
                            expected_width: sample.width,
                        },
                        sequence: sample.sequence_base.saturating_add(2_u32),
                        lane: 0x03_u8,
                        single_use_key_bytes: None,
                        expected_loaded_bytes: Some(&sample.key_primary),
                    },
                    &mut cases_verified,
                )
                .await?;
            }
        } else if read_only_load
            && let Some(&seeded_slot) = payload.pre_seeded_active_slots.get(&sample.width)
        {
            run_planned_producer_step(
                PlannedProducerStep {
                    deps,
                    declaration: &params.declaration,
                    principal: &sample.principal,
                    operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                    operation_input: CredentialStoreOperationPlanInput::LoadWrappingKey {
                        target_slot_id: seeded_slot,
                        expected_width: sample.width,
                    },
                    sequence: sample.sequence_base,
                    lane: 0x03_u8,
                    single_use_key_bytes: None,
                    expected_loaded_bytes: None,
                },
                &mut cases_verified,
            )
            .await?;
            active_slot = Some(seeded_slot);
        }

        if has_store && has_compensate {
            run_planned_producer_step(
                PlannedProducerStep {
                    deps,
                    declaration: &params.declaration,
                    principal: &sample.principal,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    operation_input: CredentialStoreOperationPlanInput::StoreWrappingKey {
                        target_slot_id: sample.slot_store_comp,
                        expected_width: sample.width,
                        saga_wiring_present: true,
                    },
                    sequence: sample.sequence_base.saturating_add(3_u32),
                    lane: 0x04_u8,
                    single_use_key_bytes: Some(&sample.key_store_comp),
                    expected_loaded_bytes: None,
                },
                &mut cases_verified,
            )
            .await?;
            run_planned_producer_step(
                PlannedProducerStep {
                    deps,
                    declaration: &params.declaration,
                    principal: &sample.principal,
                    operation_kind: CredentialStoreOperationKind::CompensateWrappingKey,
                    operation_input: CredentialStoreOperationPlanInput::CompensateWrappingKey {
                        target_slot_id: sample.slot_store_comp,
                        expected_width: sample.width,
                    },
                    sequence: sample.sequence_base.saturating_add(4_u32),
                    lane: 0x05_u8,
                    single_use_key_bytes: None,
                    expected_loaded_bytes: None,
                },
                &mut cases_verified,
            )
            .await?;
        }

        if let Some(origin_slot) = active_slot
            && has_rotate
            && has_compensate
            && origin_slot != sample.slot_rot_comp
        {
            run_planned_producer_step(
                PlannedProducerStep {
                    deps,
                    declaration: &params.declaration,
                    principal: &sample.principal,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    operation_input: CredentialStoreOperationPlanInput::RotateWrappingKey {
                        prior_active_slot_id: origin_slot,
                        target_slot_id: sample.slot_rot_comp,
                        expected_width: sample.width,
                        saga_wiring_present: true,
                    },
                    sequence: sample.sequence_base.saturating_add(5_u32),
                    lane: 0x06_u8,
                    single_use_key_bytes: Some(&sample.key_rot_comp),
                    expected_loaded_bytes: None,
                },
                &mut cases_verified,
            )
            .await?;
            run_planned_producer_step(
                PlannedProducerStep {
                    deps,
                    declaration: &params.declaration,
                    principal: &sample.principal,
                    operation_kind: CredentialStoreOperationKind::CompensateWrappingKey,
                    operation_input: CredentialStoreOperationPlanInput::CompensateWrappingKey {
                        target_slot_id: sample.slot_rot_comp,
                        expected_width: sample.width,
                    },
                    sequence: sample.sequence_base.saturating_add(6_u32),
                    lane: 0x07_u8,
                    single_use_key_bytes: None,
                    expected_loaded_bytes: None,
                },
                &mut cases_verified,
            )
            .await?;
        }

        if let Some(origin_slot) = active_slot
            && has_rotate
            && has_finalize
            && origin_slot != sample.slot_rot_final
        {
            run_planned_producer_step(
                PlannedProducerStep {
                    deps,
                    declaration: &params.declaration,
                    principal: &sample.principal,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    operation_input: CredentialStoreOperationPlanInput::RotateWrappingKey {
                        prior_active_slot_id: origin_slot,
                        target_slot_id: sample.slot_rot_final,
                        expected_width: sample.width,
                        saga_wiring_present: true,
                    },
                    sequence: sample.sequence_base.saturating_add(7_u32),
                    lane: 0x08_u8,
                    single_use_key_bytes: Some(&sample.key_rot_final),
                    expected_loaded_bytes: None,
                },
                &mut cases_verified,
            )
            .await?;
            run_planned_producer_step(
                PlannedProducerStep {
                    deps,
                    declaration: &params.declaration,
                    principal: &sample.principal,
                    operation_kind: CredentialStoreOperationKind::FinalizeWrappingKey,
                    operation_input: CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                        target_slot_id: sample.slot_rot_final,
                        expected_width: sample.width,
                    },
                    sequence: sample.sequence_base.saturating_add(8_u32),
                    lane: 0x09_u8,
                    single_use_key_bytes: None,
                    expected_loaded_bytes: None,
                },
                &mut cases_verified,
            )
            .await?;
            if has_load {
                run_planned_producer_step(
                    PlannedProducerStep {
                        deps,
                        declaration: &params.declaration,
                        principal: &sample.principal,
                        operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
                        operation_input: CredentialStoreOperationPlanInput::LoadWrappingKey {
                            target_slot_id: sample.slot_rot_final,
                            expected_width: sample.width,
                        },
                        sequence: sample.sequence_base.saturating_add(9_u32),
                        lane: 0x0A_u8,
                        single_use_key_bytes: None,
                        expected_loaded_bytes: Some(&sample.key_rot_final),
                    },
                    &mut cases_verified,
                )
                .await?;
            }
            if has_retire {
                run_planned_producer_step(
                    PlannedProducerStep {
                        deps,
                        declaration: &params.declaration,
                        principal: &sample.principal,
                        operation_kind: CredentialStoreOperationKind::RetireWrappingKey,
                        operation_input: CredentialStoreOperationPlanInput::RetireWrappingKey {
                            retired_slot_id: origin_slot,
                            active_replacement_slot_id: sample.slot_rot_final,
                            expected_width: sample.width,
                        },
                        sequence: sample.sequence_base.saturating_add(10_u32),
                        lane: 0x0B_u8,
                        single_use_key_bytes: None,
                        expected_loaded_bytes: None,
                    },
                    &mut cases_verified,
                )
                .await?;
            }
        }
    }

    Ok(CredentialStoreProducerContractSuccessReturn { cases_verified })
}

/// Reusable `test-support` non-blocking `Send`-future producer-contract runner verifying keystore lifecycle conformance across all authorized principals, accepted widths, and supported operations (`IW-04`, `CR-07`).
pub fn run_credential_store_producer_contract<'a>(
    deps: &'a CredentialStoreCallDeps,
    params: CredentialStoreProducerContractParams,
    payload: CredentialStoreProducerContractPayload,
) -> CredentialStoreProducerContractFuture<'a> {
    Box::pin(async move {
        execute_producer_contract(deps, params, payload)
            .await
            .map_err(|boxed| *boxed)
    })
}
