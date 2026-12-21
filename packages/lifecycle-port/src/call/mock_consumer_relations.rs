//! Cross-slot relational mismatch, out-of-scope execution key, and `ResumeByKey` inspection refusal verification for [`super::run_lifecycle_consumer_contract`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, FencingToken, MIN_ISSUED_AT_UNIX_MILLIS,
};

use crate::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationFormDescriptor,
    LifecycleAuthorizationReceiptParams, LifecycleAuthorizationSlotForm,
    LifecycleAuthorizationView, LifecycleCommandProductReceiptParams, LifecycleFinalityMode,
    LifecycleInvocationEnvelope, LifecycleOperationKind, LifecycleStageAuthorizationSpec,
    LifecycleTargetKind, RelatedLifecycleInputPair,
    SingleUseLifecycleAuthorizationConstructorParams, SingleUseLifecycleAuthorizationProduct,
    arb_mismatched_lifecycle_input_pair,
};
use crate::port::LifecyclePayload;

use super::call_lifecycle;
use super::interface::LifecycleCallParams;
use super::interface_contract::{
    LifecycleContractCheck, LifecycleContractError, LifecycleContractRegressionCase,
};
use super::mock_consumer_descriptors::{
    ConsumerRefusalContext, first_accepted_scope, first_admitted_op_for_target,
};
use super::mock_consumer_refusals::run_call_refusal;
use super::mock_contract_core::{
    MAX_ASYNC_SHRINK_STEPS, execution_scope_for_operation, generate_proptest_samples,
    increment_count, next_idempotency_key, next_unit_name, shrink_candidate_at_path,
    snapshot_fresh_case,
};
use super::mock_contract_verify::{RefusalExpectation, check_refusal_outcome};
use super::mock_producer_plans::{
    PlanScopeTuple, admitted_auth_specs_for_operation, admitted_primary_finality_modes,
    build_base_command_view_for_form, build_matching_authorization, build_plan_for_operation,
    encode_command_view, principal_for_form,
};

fn build_adapted_mismatch_case(
    ctx: &mut ConsumerRefusalContext<'_>,
    pair: &RelatedLifecycleInputPair,
    plan_params: crate::declaration::LifecycleStagePlanParams,
    base_scope: &PlanScopeTuple,
    base_op: LifecycleOperationKind,
    authorization_kind: crate::declaration::LifecycleAuthorizationKind,
) -> Result<LifecycleContractRegressionCase, Box<LifecycleContractError>> {
    let decoded_cmd = pair
        .command
        .decode_receipt(LifecycleCommandProductReceiptParams {
            accepted_form: pair.command.form_descriptor(),
        })
        .map_err(|err| {
            Box::new(LifecycleContractError::InvalidRegressionCase {
                check: LifecycleContractCheck::ConsumerRelationalMismatchRefused,
                declaration_error: Some(err),
            })
        })?;
    let decoded_auth = pair
        .authorization
        .decode_receipt(LifecycleAuthorizationReceiptParams {
            accepted_form: pair.authorization.form_descriptor(),
            expected_command: None,
        })
        .map_err(|err| {
            Box::new(LifecycleContractError::InvalidRegressionCase {
                check: LifecycleContractCheck::ConsumerRelationalMismatchRefused,
                declaration_error: Some(err),
            })
        })?;
    let principal_differs = decoded_cmd.owner_principal() != &decoded_auth.owner_principal;
    let unit_differs = decoded_cmd.service_unit_id() != &decoded_auth.service_unit_id;
    let cmd_unit = next_unit_name("ct-relc", *ctx.unit_counter)?;
    *ctx.unit_counter = ctx.unit_counter.wrapping_add(1);
    let auth_unit = if unit_differs {
        let u = next_unit_name("ct-rela", *ctx.unit_counter)?;
        *ctx.unit_counter = ctx.unit_counter.wrapping_add(1);
        u
    } else {
        cmd_unit.clone()
    };
    let adapted_cmd_view = build_base_command_view_for_form(
        plan_params.expected_command_form(),
        base_op,
        cmd_unit,
        decoded_cmd.fencing_token(),
        0x42_u8,
    );
    let auth_principal = if principal_differs {
        principal_for_form(base_scope.principal_id_form, 0x43_u8)
    } else {
        adapted_cmd_view.owner_principal().clone()
    };
    let min_token = if !principal_differs && !unit_differs {
        decoded_cmd
            .fencing_token()
            .advance()
            .unwrap_or(decoded_auth.minimum_fencing_token)
    } else {
        decoded_auth.minimum_fencing_token
    };
    let auth_form = LifecycleAuthorizationFormDescriptor {
        authorization_kind,
        privilege_scope: base_scope.privilege_scope,
        lock_scope: base_scope.lock_scope,
        principal_id_form: base_scope.principal_id_form,
    };
    let adapted_auth = SingleUseLifecycleAuthorizationProduct::try_new(
        SingleUseLifecycleAuthorizationConstructorParams {
            form_descriptor: auth_form,
            view: LifecycleAuthorizationView {
                authorization_kind,
                privilege_scope: base_scope.privilege_scope,
                lock_scope: base_scope.lock_scope,
                owner_principal: auth_principal,
                service_unit_id: auth_unit,
                confirmation_nonce: decoded_auth.confirmation_nonce,
                minimum_fencing_token: min_token,
                issued_at_unix_millis: decoded_auth.issued_at_unix_millis,
            },
        },
    )
    .map_err(|err| {
        Box::new(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ConsumerRelationalMismatchRefused,
            declaration_error: Some(err),
        })
    })?;
    let adapted_cmd = encode_command_view(
        adapted_cmd_view,
        LifecycleContractCheck::ConsumerRelationalMismatchRefused,
    )?;
    let key = next_idempotency_key(
        ctx.seed,
        ctx.key_counter,
        execution_scope_for_operation(base_op, false),
        decoded_auth.issued_at_unix_millis,
    )?;
    Ok(snapshot_fresh_case(
        LifecycleContractCheck::ConsumerRelationalMismatchRefused,
        plan_params,
        key,
        &adapted_cmd,
        Some(&adapted_auth),
    ))
}

pub(super) async fn verify_relational_mismatches_and_scope_refusals(
    ctx: &mut ConsumerRefusalContext<'_>,
) -> Result<(), Box<LifecycleContractError>> {
    let declaration = ctx.registered.declaration.clone();
    let base_scope = first_accepted_scope(&declaration);
    let base_finality = admitted_primary_finality_modes(&declaration)
        .first()
        .copied()
        .unwrap_or(LifecycleFinalityMode::Compensable);
    let base_op =
        first_admitted_op_for_target(&declaration, LifecycleTargetKind::DaemonService, true)
            .or_else(|| {
                first_admitted_op_for_target(
                    &declaration,
                    LifecycleTargetKind::SingleInstanceLock,
                    true,
                )
            })
            .unwrap_or(LifecycleOperationKind::InstallService);

    // 1. Deterministic try_new-valid pair whose authorization minimum_fencing_token > command fencing_token.
    if let Some(LifecycleStageAuthorizationSpec::Required {
        authorization_kind,
        slot_relation,
    }) = admitted_auth_specs_for_operation(
        &declaration,
        base_op,
        base_scope.privilege_scope,
        base_scope.lock_scope,
        base_scope.principal_id_form,
    )
    .into_iter()
    .find(|s| matches!(s, LifecycleStageAuthorizationSpec::Required { .. }))
    {
        let plan_params = build_plan_for_operation(
            &declaration,
            base_op,
            &base_scope,
            base_finality,
            LifecycleStageAuthorizationSpec::Required {
                authorization_kind,
                slot_relation,
            },
        );
        let unit = next_unit_name("ct-fence", *ctx.unit_counter)?;
        *ctx.unit_counter = ctx.unit_counter.wrapping_add(1);
        let cmd_view = build_base_command_view_for_form(
            plan_params.expected_command_form(),
            base_op,
            unit,
            FencingToken::initial(),
            0x41_u8,
        );
        let advanced_floor = FencingToken::initial()
            .advance()
            .unwrap_or_else(|_| FencingToken::initial());
        let auth = build_matching_authorization(
            &cmd_view,
            authorization_kind,
            [0x77_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
            advanced_floor,
            MIN_ISSUED_AT_UNIX_MILLIS,
        )?;
        let cmd = encode_command_view(
            cmd_view,
            LifecycleContractCheck::ConsumerRelationalMismatchRefused,
        )?;
        let key = next_idempotency_key(
            ctx.seed,
            ctx.key_counter,
            execution_scope_for_operation(base_op, false),
            MIN_ISSUED_AT_UNIX_MILLIS,
        )?;
        let case = snapshot_fresh_case(
            LifecycleContractCheck::ConsumerRelationalMismatchRefused,
            plan_params,
            key,
            &cmd,
            Some(&auth),
        );
        run_call_refusal(ctx, &case).await?;

        // 2. Seeded arb_mismatched_lifecycle_input_pair samples adapted onto accepted form with async shrinking on failure.
        let current_tag = *ctx.stream_tag;
        *ctx.stream_tag = ctx.stream_tag.wrapping_add(1);
        let pairs = generate_proptest_samples(
            ctx.seed,
            current_tag,
            ctx.cases_per_form,
            arb_mismatched_lifecycle_input_pair,
        )?;
        for (sample_index, pair) in pairs {
            let case = build_adapted_mismatch_case(
                ctx,
                &pair,
                plan_params,
                &base_scope,
                base_op,
                authorization_kind,
            )?;
            if let Err(mut best_err) = run_call_refusal(ctx, &case).await {
                let mut decisions = Vec::new();
                while decisions.len() < MAX_ASYNC_SHRINK_STEPS {
                    let Some(candidate) = shrink_candidate_at_path(
                        ctx.seed,
                        current_tag,
                        sample_index,
                        &decisions,
                        arb_mismatched_lifecycle_input_pair,
                    ) else {
                        break;
                    };
                    let Ok(shrink_case) = build_adapted_mismatch_case(
                        ctx,
                        &candidate,
                        plan_params,
                        &base_scope,
                        base_op,
                        authorization_kind,
                    ) else {
                        decisions.push(false);
                        continue;
                    };
                    match run_call_refusal(ctx, &shrink_case).await {
                        Err(smaller_err) => {
                            best_err = smaller_err;
                            decisions.push(true);
                        }
                        Ok(()) => decisions.push(false),
                    }
                }
                return Err(best_err);
            }
        }
    }

    // 3. Out-of-scope ExecutionIdempotencyScopeKind keys.
    let scope_check_ops = [
        (
            base_op,
            vec![
                ExecutionIdempotencyScopeKind::SagaCompensation,
                ExecutionIdempotencyScopeKind::SagaFinalizer,
            ],
        ),
        (
            LifecycleOperationKind::FinalizeService,
            vec![
                ExecutionIdempotencyScopeKind::StageExecution,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
                ExecutionIdempotencyScopeKind::SagaCompensation,
            ],
        ),
        (
            LifecycleOperationKind::CompensateService,
            vec![
                ExecutionIdempotencyScopeKind::StageExecution,
                ExecutionIdempotencyScopeKind::InnerFamilyCall,
                ExecutionIdempotencyScopeKind::SagaFinalizer,
            ],
        ),
    ];
    for (op, bad_scopes) in scope_check_ops {
        if !declaration.accepted_operations().contains(&op) {
            continue;
        }
        let auth_spec = admitted_auth_specs_for_operation(
            &declaration,
            op,
            base_scope.privilege_scope,
            base_scope.lock_scope,
            base_scope.principal_id_form,
        )
        .into_iter()
        .find(|s| matches!(s, LifecycleStageAuthorizationSpec::Required { .. }))
        .unwrap_or(LifecycleStageAuthorizationSpec::Absent);
        let plan_params =
            build_plan_for_operation(&declaration, op, &base_scope, base_finality, auth_spec);
        for bad_scope in bad_scopes {
            let unit = next_unit_name("ct-scope", *ctx.unit_counter)?;
            *ctx.unit_counter = ctx.unit_counter.wrapping_add(1);
            let cmd_view = build_base_command_view_for_form(
                plan_params.expected_command_form(),
                op,
                unit,
                FencingToken::initial(),
                0x51_u8,
            );
            let auth = match plan_params.authorization_slot() {
                LifecycleAuthorizationSlotForm::Required(auth_form) => {
                    Some(build_matching_authorization(
                        &cmd_view,
                        auth_form.authorization_kind,
                        [0x78_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
                        FencingToken::initial(),
                        MIN_ISSUED_AT_UNIX_MILLIS,
                    )?)
                }
                LifecycleAuthorizationSlotForm::Absent => None,
            };
            let cmd = encode_command_view(
                cmd_view,
                LifecycleContractCheck::ConsumerExecutionScopeOrResumeRefused,
            )?;
            let key = next_idempotency_key(
                ctx.seed,
                ctx.key_counter,
                bad_scope,
                MIN_ISSUED_AT_UNIX_MILLIS,
            )?;
            let case = snapshot_fresh_case(
                LifecycleContractCheck::ConsumerExecutionScopeOrResumeRefused,
                plan_params,
                key,
                &cmd,
                auth.as_ref(),
            );
            run_call_refusal(ctx, &case).await?;
        }
    }

    // 4. ResumeByKey on read-only Inspection operations.
    for inspect_op in [
        LifecycleOperationKind::InspectLock,
        LifecycleOperationKind::InspectService,
    ] {
        if !declaration.accepted_operations().contains(&inspect_op) {
            continue;
        }
        let plan_params = build_plan_for_operation(
            &declaration,
            inspect_op,
            &base_scope,
            base_finality,
            LifecycleStageAuthorizationSpec::Absent,
        );
        let key = next_idempotency_key(
            ctx.seed,
            ctx.key_counter,
            ExecutionIdempotencyScopeKind::StageExecution,
            MIN_ISSUED_AT_UNIX_MILLIS,
        )?;
        let resume_case = LifecycleContractRegressionCase {
            check: LifecycleContractCheck::ConsumerExecutionScopeOrResumeRefused,
            plan_params,
            idempotency_key: key,
            command_form: plan_params.expected_command_form(),
            raw_command_bytes: Vec::new(),
            authorization_slot: LifecycleAuthorizationSlotForm::Absent,
            raw_authorization_bytes: None,
            authorization_single_use_form: None,
            resume_by_key: true,
        };
        let payload = LifecyclePayload {
            idempotency_key: key,
            envelope: LifecycleInvocationEnvelope::ResumeByKey,
        };
        let member = declaration.identifier();
        let result = call_lifecycle(
            ctx.deps,
            LifecycleCallParams {
                identifier: member,
                plan_params,
            },
            payload,
        )
        .await;
        check_refusal_outcome(
            member,
            LifecycleContractCheck::ConsumerExecutionScopeOrResumeRefused,
            RefusalExpectation::ValueRefusal,
            result,
            &resume_case,
        )?;
        increment_count(ctx.refusal_cases_verified)?;
    }

    Ok(())
}
