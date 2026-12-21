//! Reusable `test-support` `Send`-future consumer-contract runner [`run_credential_store_consumer_contract`] over [`crate::acceptance`], [`super::call_credential_store`], [`crate::port`], [`boundary_wrappers::single_use_wrapper`], and [`protocol_products::deployment_identity`].

use proptest::prelude::Strategy;
use proptest::strategy::ValueTree;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView, arb_malformed_principal_id, arb_principal_id_for_form,
};

use crate::acceptance::{
    CredentialStoreAcceptanceDeps, CredentialStoreAcceptanceParams,
    CredentialStoreAcceptancePayload, accept_credential_store,
};
use crate::declaration::{
    CredentialStoreDeclaration, CredentialStoreInputSlotForms, CredentialStoreOperationKind,
    CredentialStoreOperationPlanInput, CredentialStoreStagePlanParams, WrappingKeySlotId,
    WrappingKeyWidthClass,
};
use crate::port::{
    CredentialStoreInput, CredentialStoreInputParams, CredentialStoreInvocationEnvelope,
    VerifyOutputSlotFormsParams,
};

use super::dispatch::call_credential_store;
use super::interface::{
    CredentialStoreCallDeps, CredentialStoreCallParams, CredentialStoreCallPayload,
};
use super::interface_contract::{
    CredentialStoreConsumerContractCheck, CredentialStoreConsumerContractError,
    CredentialStoreConsumerContractFuture, CredentialStoreConsumerContractParams,
    CredentialStoreConsumerContractPayload, CredentialStoreConsumerContractSuccessReturn,
    MAX_CONTRACT_SAMPLE_COUNT, MIN_CONTRACT_SAMPLE_COUNT,
};
use super::mock_consumer_probes::{
    ConsumerProbeSeed, checked_consumer_inc, pick_probe_operation,
    run_principal_and_width_refusal_probes,
};
use super::mock_consumer_probes_bounds::run_bounds_principal_and_identifier_probes;
use super::mock_contract_types::{
    build_stage_plan, build_wrapping_key_single_use, default_execution_scope_for_operation,
    is_read_only_load_declaration, make_cha_cha_runner, missing_read_only_seed_width,
    next_execution_key, next_slot_id, next_wrapping_key_bytes,
};

struct ConsumerAcceptedSample {
    principal: PrincipalId,
    width: WrappingKeyWidthClass,
    sequence_base: u32,
    slot_primary: WrappingKeySlotId,
    slot_rot_target: WrappingKeySlotId,
    key_primary: Vec<u8>,
    key_rot_target: Vec<u8>,
}

fn build_fallback_unauthorized_principal(
    declaration: &CredentialStoreDeclaration,
    form: PrincipalIdFormDescriptor,
) -> Option<PrincipalId> {
    let authorized = declaration.holder_scope().authorized_principals();
    for fill in 1_u8..=u8::MAX {
        let candidate = match form {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
                    }),
                })
                .ok()
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                    }),
                })
                .ok()
            }
        };
        if let Some(principal) = candidate
            && !authorized.contains(&principal)
        {
            return Some(principal);
        }
    }
    None
}

fn generate_consumer_fixtures(
    params: &CredentialStoreConsumerContractParams,
    payload: &CredentialStoreConsumerContractPayload,
) -> Option<(Vec<ConsumerAcceptedSample>, ConsumerProbeSeed)> {
    let mut runner = make_cha_cha_runner(&payload.deterministic_seed);
    let mut accepted = Vec::new();
    let mut seq = 1_u32;

    for principal in params.declaration.holder_scope().authorized_principals() {
        for &width in params.declaration.accepted_wrapping_key_widths() {
            for sample_idx in 0_u32..params.sample_count_per_form {
                let slot_primary = next_slot_id(&mut runner, seq, 0x61_u8);
                let slot_rot_target = next_slot_id(&mut runner, seq, 0x62_u8);
                let key_primary = next_wrapping_key_bytes(&mut runner, width, sample_idx, 0x61_u8);
                let key_rot_target =
                    next_wrapping_key_bytes(&mut runner, width, sample_idx, 0x62_u8);
                accepted.push(ConsumerAcceptedSample {
                    principal: principal.clone(),
                    width,
                    sequence_base: seq,
                    slot_primary,
                    slot_rot_target,
                    key_primary,
                    key_rot_target,
                });
                seq = seq.saturating_add(16_u32);
            }
        }
    }

    let first_principal = params
        .declaration
        .holder_scope()
        .authorized_principals()
        .iter()
        .next()?
        .clone();
    let first_form = first_principal.form_descriptor();

    let mut other_form_principals = Vec::new();
    for form in PrincipalIdFormDescriptor::ALL {
        let strat = arb_principal_id_for_form(form).boxed();
        if let Ok(tree) = strat.new_tree(&mut runner) {
            other_form_principals.push((form, tree.current()));
        }
    }

    let mal_strat = arb_malformed_principal_id(first_form).boxed();
    let mut malformed_principals = Vec::new();
    for _ in 0_u32..params.sample_count_per_form {
        if let Ok(tree) = mal_strat.new_tree(&mut runner) {
            malformed_principals.push(tree.current());
        }
    }

    let unauth_strat = arb_principal_id_for_form(first_form).boxed();
    let mut unauthorized_same_form_principal = None;
    for _ in 0_u8..16_u8 {
        if let Ok(tree) = unauth_strat.new_tree(&mut runner) {
            let candidate = tree.current();
            if !params
                .declaration
                .holder_scope()
                .contains_principal(&candidate)
            {
                unauthorized_same_form_principal = Some(candidate);
                break;
            }
        }
    }
    let unauthorized_same_form_principal = unauthorized_same_form_principal
        .or_else(|| build_fallback_unauthorized_principal(&params.declaration, first_form))?;

    let probe_slot_a = next_slot_id(&mut runner, seq, 0x71_u8);
    let probe_slot_b = next_slot_id(&mut runner, seq, 0x72_u8);
    let probe_key_256 =
        next_wrapping_key_bytes(&mut runner, WrappingKeyWidthClass::Bits256, 0, 0x73_u8);
    let probe_key_512 =
        next_wrapping_key_bytes(&mut runner, WrappingKeyWidthClass::Bits512, 0, 0x74_u8);

    Some((
        accepted,
        ConsumerProbeSeed {
            other_form_principals,
            malformed_principals,
            unauthorized_same_form_principal,
            probe_slot_a,
            probe_slot_b,
            probe_key_256,
            probe_key_512,
        },
    ))
}

async fn run_accepted_step_and_optional_resume(
    deps: &CredentialStoreCallDeps,
    declaration: &CredentialStoreDeclaration,
    plan_params: CredentialStoreStagePlanParams,
    sequence: u32,
    lane: u8,
    single_use_key_bytes: Option<&[u8]>,
    cases_verified: &mut u32,
) -> Result<(), Box<CredentialStoreConsumerContractError>> {
    let identifier = declaration.identifier();
    let op = plan_params.operation_kind();
    let width = plan_params.expected_width();
    let single_use_form = if op.consumes_single_use_wrapping_key() {
        Some(width.single_use_form_descriptor())
    } else {
        None
    };

    let expected_forms = accept_credential_store(
        &CredentialStoreAcceptanceDeps {},
        CredentialStoreAcceptanceParams {
            declaration: declaration.clone(),
            plan_params: plan_params.clone(),
        },
        CredentialStoreAcceptancePayload {
            input_forms: CredentialStoreInputSlotForms {
                holder_principal_form: plan_params.holder_principal().form_descriptor(),
                single_use_wrapping_key_form: single_use_form,
            },
        },
    )
    .map_err(|source| {
        Box::new(CredentialStoreConsumerContractError::Acceptance {
            check: CredentialStoreConsumerContractCheck::AcceptedInputAndResumeExecution,
            operation_kind: op,
            source,
        })
    })?;

    let idempotency_key = next_execution_key(plan_params.execution_scope(), sequence, lane);
    let single_use_wrapping_key =
        single_use_key_bytes.and_then(|bytes| build_wrapping_key_single_use(width, bytes));

    let fresh_output = call_credential_store(
        deps,
        CredentialStoreCallParams {
            identifier,
            plan_params: plan_params.clone(),
        },
        CredentialStoreCallPayload {
            idempotency_key,
            envelope: CredentialStoreInvocationEnvelope::Fresh(CredentialStoreInput::new(
                CredentialStoreInputParams {
                    holder_principal: plan_params.holder_principal().clone(),
                    single_use_wrapping_key,
                },
            )),
        },
    )
    .await
    .map_err(|source| {
        Box::new(CredentialStoreConsumerContractError::Call {
            check: CredentialStoreConsumerContractCheck::AcceptedInputAndResumeExecution,
            operation_kind: op,
            source,
        })
    })?;

    let _verified = fresh_output
        .verify_output_slot_forms(VerifyOutputSlotFormsParams { expected_forms })
        .map_err(|source| {
            Box::new(CredentialStoreConsumerContractError::PortValidation {
                check: CredentialStoreConsumerContractCheck::AcceptedInputAndResumeExecution,
                operation_kind: op,
                source,
            })
        })?;
    checked_consumer_inc(
        cases_verified,
        CredentialStoreConsumerContractCheck::AcceptedInputAndResumeExecution,
        identifier,
        op,
    )?;

    if op.performs_irreversible_effect() {
        let resume_output = call_credential_store(
            deps,
            CredentialStoreCallParams {
                identifier,
                plan_params,
            },
            CredentialStoreCallPayload {
                idempotency_key,
                envelope: CredentialStoreInvocationEnvelope::ResumeByKey,
            },
        )
        .await
        .map_err(|source| {
            Box::new(CredentialStoreConsumerContractError::Call {
                check: CredentialStoreConsumerContractCheck::AcceptedInputAndResumeExecution,
                operation_kind: op,
                source,
            })
        })?;
        let _verified_resume = resume_output
            .verify_output_slot_forms(VerifyOutputSlotFormsParams { expected_forms })
            .map_err(|source| {
                Box::new(CredentialStoreConsumerContractError::PortValidation {
                    check: CredentialStoreConsumerContractCheck::AcceptedInputAndResumeExecution,
                    operation_kind: op,
                    source,
                })
            })?;
        checked_consumer_inc(
            cases_verified,
            CredentialStoreConsumerContractCheck::AcceptedInputAndResumeExecution,
            identifier,
            op,
        )?;
    }

    Ok(())
}

async fn execute_consumer_contract(
    deps: &CredentialStoreCallDeps,
    params: CredentialStoreConsumerContractParams,
    payload: CredentialStoreConsumerContractPayload,
) -> Result<CredentialStoreConsumerContractSuccessReturn, Box<CredentialStoreConsumerContractError>>
{
    if params.sample_count_per_form < MIN_CONTRACT_SAMPLE_COUNT
        || params.sample_count_per_form > MAX_CONTRACT_SAMPLE_COUNT
    {
        return Err(Box::new(
            CredentialStoreConsumerContractError::SampleCountOutOfBounds {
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
            CredentialStoreConsumerContractError::MissingPreSeededActiveSlotForReadOnlyLoad {
                identifier,
                wrapping_key_width: missing_width,
            },
        ));
    }

    let Some((accepted_samples, probe_seed)) = generate_consumer_fixtures(&params, &payload) else {
        return Ok(CredentialStoreConsumerContractSuccessReturn { cases_verified: 0 });
    };

    let ops = params.declaration.supported_operations();
    let has_store = ops.contains(&CredentialStoreOperationKind::StoreWrappingKey);
    let has_finalize = ops.contains(&CredentialStoreOperationKind::FinalizeWrappingKey);
    let has_load = ops.contains(&CredentialStoreOperationKind::LoadWrappingKey);
    let has_rotate = ops.contains(&CredentialStoreOperationKind::RotateWrappingKey);
    let has_retire = ops.contains(&CredentialStoreOperationKind::RetireWrappingKey);
    let read_only_load = is_read_only_load_declaration(&params.declaration);

    let mut cases_verified = 0_u32;

    // Check 1: AcceptedInputAndResumeExecution
    for sample in accepted_samples {
        let mut active_slot = None;
        if has_store && has_finalize {
            if let Some(store_plan) = build_stage_plan(
                &params.declaration,
                sample.principal.clone(),
                default_execution_scope_for_operation(
                    CredentialStoreOperationKind::StoreWrappingKey,
                ),
                CredentialStoreOperationPlanInput::StoreWrappingKey {
                    target_slot_id: sample.slot_primary,
                    expected_width: sample.width,
                    saga_wiring_present: true,
                },
            ) {
                run_accepted_step_and_optional_resume(
                    deps,
                    &params.declaration,
                    store_plan,
                    sample.sequence_base,
                    0x21_u8,
                    Some(&sample.key_primary),
                    &mut cases_verified,
                )
                .await?;
            }
            if let Some(finalize_plan) = build_stage_plan(
                &params.declaration,
                sample.principal.clone(),
                default_execution_scope_for_operation(
                    CredentialStoreOperationKind::FinalizeWrappingKey,
                ),
                CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                    target_slot_id: sample.slot_primary,
                    expected_width: sample.width,
                },
            ) {
                run_accepted_step_and_optional_resume(
                    deps,
                    &params.declaration,
                    finalize_plan,
                    sample.sequence_base.saturating_add(1_u32),
                    0x22_u8,
                    None,
                    &mut cases_verified,
                )
                .await?;
            }
            active_slot = Some(sample.slot_primary);
            if has_load
                && let Some(load_plan) = build_stage_plan(
                    &params.declaration,
                    sample.principal.clone(),
                    default_execution_scope_for_operation(
                        CredentialStoreOperationKind::LoadWrappingKey,
                    ),
                    CredentialStoreOperationPlanInput::LoadWrappingKey {
                        target_slot_id: sample.slot_primary,
                        expected_width: sample.width,
                    },
                )
            {
                run_accepted_step_and_optional_resume(
                    deps,
                    &params.declaration,
                    load_plan,
                    sample.sequence_base.saturating_add(2_u32),
                    0x23_u8,
                    None,
                    &mut cases_verified,
                )
                .await?;
            }
        } else if read_only_load
            && let Some(&seeded_slot) = payload.pre_seeded_active_slots.get(&sample.width)
            && let Some(load_plan) = build_stage_plan(
                &params.declaration,
                sample.principal.clone(),
                default_execution_scope_for_operation(
                    CredentialStoreOperationKind::LoadWrappingKey,
                ),
                CredentialStoreOperationPlanInput::LoadWrappingKey {
                    target_slot_id: seeded_slot,
                    expected_width: sample.width,
                },
            )
        {
            run_accepted_step_and_optional_resume(
                deps,
                &params.declaration,
                load_plan,
                sample.sequence_base,
                0x23_u8,
                None,
                &mut cases_verified,
            )
            .await?;
            active_slot = Some(seeded_slot);
        }

        if let Some(origin_slot) = active_slot
            && has_rotate
            && has_finalize
            && origin_slot != sample.slot_rot_target
        {
            if let Some(rot_plan) = build_stage_plan(
                &params.declaration,
                sample.principal.clone(),
                default_execution_scope_for_operation(
                    CredentialStoreOperationKind::RotateWrappingKey,
                ),
                CredentialStoreOperationPlanInput::RotateWrappingKey {
                    prior_active_slot_id: origin_slot,
                    target_slot_id: sample.slot_rot_target,
                    expected_width: sample.width,
                    saga_wiring_present: true,
                },
            ) {
                run_accepted_step_and_optional_resume(
                    deps,
                    &params.declaration,
                    rot_plan,
                    sample.sequence_base.saturating_add(3_u32),
                    0x24_u8,
                    Some(&sample.key_rot_target),
                    &mut cases_verified,
                )
                .await?;
            }
            if let Some(fin_rot_plan) = build_stage_plan(
                &params.declaration,
                sample.principal.clone(),
                default_execution_scope_for_operation(
                    CredentialStoreOperationKind::FinalizeWrappingKey,
                ),
                CredentialStoreOperationPlanInput::FinalizeWrappingKey {
                    target_slot_id: sample.slot_rot_target,
                    expected_width: sample.width,
                },
            ) {
                run_accepted_step_and_optional_resume(
                    deps,
                    &params.declaration,
                    fin_rot_plan,
                    sample.sequence_base.saturating_add(4_u32),
                    0x25_u8,
                    None,
                    &mut cases_verified,
                )
                .await?;
            }
            if has_retire
                && let Some(retire_plan) = build_stage_plan(
                    &params.declaration,
                    sample.principal,
                    default_execution_scope_for_operation(
                        CredentialStoreOperationKind::RetireWrappingKey,
                    ),
                    CredentialStoreOperationPlanInput::RetireWrappingKey {
                        retired_slot_id: origin_slot,
                        active_replacement_slot_id: sample.slot_rot_target,
                        expected_width: sample.width,
                    },
                )
            {
                run_accepted_step_and_optional_resume(
                    deps,
                    &params.declaration,
                    retire_plan,
                    sample.sequence_base.saturating_add(5_u32),
                    0x26_u8,
                    None,
                    &mut cases_verified,
                )
                .await?;
            }
        }
    }

    // Checks 2..=7: Refusal probes
    if let (Some(authorized_principal), Some(&accepted_width), Some(probe_op)) = (
        params
            .declaration
            .holder_scope()
            .authorized_principals()
            .iter()
            .next(),
        params
            .declaration
            .accepted_wrapping_key_widths()
            .iter()
            .next(),
        pick_probe_operation(&params.declaration),
    ) {
        run_principal_and_width_refusal_probes(
            deps,
            &params.declaration,
            authorized_principal,
            accepted_width,
            probe_op,
            &probe_seed,
            &mut cases_verified,
        )
        .await?;

        run_bounds_principal_and_identifier_probes(
            deps,
            &params.declaration,
            authorized_principal,
            accepted_width,
            probe_op,
            &probe_seed,
            &mut cases_verified,
        )
        .await?;
    }

    Ok(CredentialStoreConsumerContractSuccessReturn { cases_verified })
}

/// Reusable `test-support` non-blocking `Send`-future consumer-contract runner verifying accepted `Fresh` and `ResumeByKey` execution alongside all fail-closed refusal and single-use recovery probes (`IW-04`, `CR-07`).
pub fn run_credential_store_consumer_contract<'a>(
    deps: &'a CredentialStoreCallDeps,
    params: CredentialStoreConsumerContractParams,
    payload: CredentialStoreConsumerContractPayload,
) -> CredentialStoreConsumerContractFuture<'a> {
    Box::pin(async move {
        execute_consumer_contract(deps, params, payload)
            .await
            .map_err(|boxed| *boxed)
    })
}
