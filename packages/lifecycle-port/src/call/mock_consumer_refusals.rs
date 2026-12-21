//! Out-of-bounds wire-fixture and shrinking malformed-encoding refusal verification for [`super::run_lifecycle_consumer_contract`].

use boundary_wrappers::idempotency_primitives::{FencingToken, MIN_ISSUED_AT_UNIX_MILLIS};

use crate::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationKind, LifecycleAuthorizationSlotForm,
    LifecycleAuthorizationView, LifecycleCommandFormDescriptor, LifecycleFinalityMode,
    LifecycleOperationKind, LifecycleSlotRelation, LifecycleStageAuthorizationSpec,
    LifecycleTargetKind, arb_malformed_lifecycle_command_product,
    arb_malformed_single_use_lifecycle_authorization,
    build_out_of_bounds_lifecycle_command_products,
    build_out_of_bounds_single_use_lifecycle_authorizations,
};

use super::call_lifecycle;
use super::interface::LifecycleCallParams;
use super::interface_contract::{
    LifecycleContractCheck, LifecycleContractError, LifecycleContractRegressionCase,
};
use super::mock_consumer_descriptors::{
    ConsumerRefusalContext, first_accepted_scope, first_admitted_op_for_target,
};
use super::mock_contract_core::{
    MAX_ASYNC_SHRINK_STEPS, execution_scope_for_operation, generate_proptest_samples,
    increment_count, next_idempotency_key, next_unit_name, reconstruct_regression_payload,
    shrink_candidate_at_path, snapshot_fresh_case,
};
use super::mock_contract_verify::{RefusalExpectation, check_refusal_outcome};
use super::mock_producer_plans::{
    PlanScopeTuple, admitted_auth_specs_for_operation, admitted_primary_finality_modes,
    build_base_command_view_for_form, build_matching_authorization, build_plan_for_operation,
    encode_command_view,
};

pub(super) async fn run_call_refusal(
    ctx: &mut ConsumerRefusalContext<'_>,
    case: &LifecycleContractRegressionCase,
) -> Result<(), Box<LifecycleContractError>> {
    let member = ctx.registered.declaration.identifier();
    let payload = reconstruct_regression_payload(case)?;
    let result = call_lifecycle(
        ctx.deps,
        LifecycleCallParams {
            identifier: member,
            plan_params: case.plan_params,
        },
        payload,
    )
    .await;
    check_refusal_outcome(
        member,
        case.check,
        RefusalExpectation::ValueRefusal,
        result,
        case,
    )?;
    increment_count(ctx.refusal_cases_verified)
}

pub(super) async fn verify_out_of_bounds_and_malformed(
    ctx: &mut ConsumerRefusalContext<'_>,
) -> Result<(), Box<LifecycleContractError>> {
    let declaration = ctx.registered.declaration.clone();
    let base_scope = first_accepted_scope(&declaration);
    let base_finality = admitted_primary_finality_modes(&declaration)
        .first()
        .copied()
        .unwrap_or(LifecycleFinalityMode::Compensable);

    for &cmd_form in declaration.accepted_command_forms() {
        let Some(op) = first_admitted_op_for_target(&declaration, cmd_form.target_kind(), true)
            .or_else(|| first_admitted_op_for_target(&declaration, cmd_form.target_kind(), false))
        else {
            continue;
        };
        let scope = PlanScopeTuple {
            privilege_scope: cmd_form.privilege_scope(),
            lock_scope: cmd_form.lock_scope(),
            principal_id_form: cmd_form.principal_id_form(),
            suite_id_form: cmd_form.suite_id_form().unwrap_or(base_scope.suite_id_form),
            binary_root_codec: match cmd_form {
                LifecycleCommandFormDescriptor::SingleInstanceLock { .. } => {
                    base_scope.binary_root_codec
                }
                LifecycleCommandFormDescriptor::DaemonService {
                    binary_root_codec, ..
                } => binary_root_codec,
            },
        };
        let auth_spec = admitted_auth_specs_for_operation(
            &declaration,
            op,
            scope.privilege_scope,
            scope.lock_scope,
            scope.principal_id_form,
        )
        .into_iter()
        .find(|s| matches!(s, LifecycleStageAuthorizationSpec::Required { .. }))
        .unwrap_or(LifecycleStageAuthorizationSpec::Absent);
        let plan_params =
            build_plan_for_operation(&declaration, op, &scope, base_finality, auth_spec);

        let unit = next_unit_name("ct-oob", *ctx.unit_counter)?;
        *ctx.unit_counter = ctx.unit_counter.wrapping_add(1);
        let base_view =
            build_base_command_view_for_form(cmd_form, op, unit, FencingToken::initial(), 0x31_u8);
        for oob_cmd in build_out_of_bounds_lifecycle_command_products(&base_view) {
            let auth = match plan_params.authorization_slot() {
                LifecycleAuthorizationSlotForm::Required(auth_form) => {
                    Some(build_matching_authorization(
                        &base_view,
                        auth_form.authorization_kind,
                        [0x74_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
                        FencingToken::initial(),
                        MIN_ISSUED_AT_UNIX_MILLIS,
                    )?)
                }
                LifecycleAuthorizationSlotForm::Absent => None,
            };
            let key = next_idempotency_key(
                ctx.seed,
                ctx.key_counter,
                execution_scope_for_operation(op, false),
                MIN_ISSUED_AT_UNIX_MILLIS,
            )?;
            let case = snapshot_fresh_case(
                LifecycleContractCheck::ConsumerOutOfBoundsPayloadRefused,
                plan_params,
                key,
                &oob_cmd,
                auth.as_ref(),
            );
            run_call_refusal(ctx, &case).await?;
        }

        let current_tag = *ctx.stream_tag;
        *ctx.stream_tag = ctx.stream_tag.wrapping_add(1);
        let malformed_cmds =
            generate_proptest_samples(ctx.seed, current_tag, ctx.cases_per_form, || {
                arb_malformed_lifecycle_command_product(cmd_form)
            })?;
        for (sample_index, malformed_cmd) in malformed_cmds {
            let auth = match plan_params.authorization_slot() {
                LifecycleAuthorizationSlotForm::Required(auth_form) => {
                    Some(build_matching_authorization(
                        &base_view,
                        auth_form.authorization_kind,
                        [0x75_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
                        FencingToken::initial(),
                        MIN_ISSUED_AT_UNIX_MILLIS,
                    )?)
                }
                LifecycleAuthorizationSlotForm::Absent => None,
            };
            let key = next_idempotency_key(
                ctx.seed,
                ctx.key_counter,
                execution_scope_for_operation(op, false),
                MIN_ISSUED_AT_UNIX_MILLIS,
            )?;
            let case = snapshot_fresh_case(
                LifecycleContractCheck::ConsumerMalformedEncodingRefused,
                plan_params,
                key,
                &malformed_cmd,
                auth.as_ref(),
            );
            if let Err(mut best_err) = run_call_refusal(ctx, &case).await {
                let mut decisions = Vec::new();
                while decisions.len() < MAX_ASYNC_SHRINK_STEPS {
                    let Some(candidate) = shrink_candidate_at_path(
                        ctx.seed,
                        current_tag,
                        sample_index,
                        &decisions,
                        || arb_malformed_lifecycle_command_product(cmd_form),
                    ) else {
                        break;
                    };
                    let shrink_auth = match plan_params.authorization_slot() {
                        LifecycleAuthorizationSlotForm::Required(auth_form) => {
                            Some(build_matching_authorization(
                                &base_view,
                                auth_form.authorization_kind,
                                [0x75_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
                                FencingToken::initial(),
                                MIN_ISSUED_AT_UNIX_MILLIS,
                            )?)
                        }
                        LifecycleAuthorizationSlotForm::Absent => None,
                    };
                    let shrink_key = next_idempotency_key(
                        ctx.seed,
                        ctx.key_counter,
                        execution_scope_for_operation(op, false),
                        MIN_ISSUED_AT_UNIX_MILLIS,
                    )?;
                    let shrink_case = snapshot_fresh_case(
                        LifecycleContractCheck::ConsumerMalformedEncodingRefused,
                        plan_params,
                        shrink_key,
                        &candidate,
                        shrink_auth.as_ref(),
                    );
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

    for &slot in declaration.accepted_authorization_slots() {
        let LifecycleAuthorizationSlotForm::Required(auth_form) = slot else {
            continue;
        };
        let op = match auth_form.authorization_kind {
            LifecycleAuthorizationKind::LockLeaseRelease => LifecycleOperationKind::ReleaseLock,
            LifecycleAuthorizationKind::PresenceConfirmedMutation => {
                first_admitted_op_for_target(&declaration, LifecycleTargetKind::DaemonService, true)
                    .or_else(|| {
                        first_admitted_op_for_target(
                            &declaration,
                            LifecycleTargetKind::SingleInstanceLock,
                            true,
                        )
                    })
                    .unwrap_or(LifecycleOperationKind::InstallService)
            }
        };
        if !declaration.accepted_operations().contains(&op) {
            continue;
        }
        let scope = PlanScopeTuple {
            privilege_scope: auth_form.privilege_scope,
            lock_scope: auth_form.lock_scope,
            principal_id_form: auth_form.principal_id_form,
            ..base_scope
        };
        let plan_params = build_plan_for_operation(
            &declaration,
            op,
            &scope,
            base_finality,
            LifecycleStageAuthorizationSpec::Required {
                authorization_kind: auth_form.authorization_kind,
                slot_relation: Some(LifecycleSlotRelation::MatchingPrincipalUnitAndFencingFloor),
            },
        );
        let unit = next_unit_name("ct-aoob", *ctx.unit_counter)?;
        *ctx.unit_counter = ctx.unit_counter.wrapping_add(1);
        let cmd_view = build_base_command_view_for_form(
            plan_params.expected_command_form(),
            op,
            unit.clone(),
            FencingToken::initial(),
            0x32_u8,
        );
        let auth_view = LifecycleAuthorizationView {
            authorization_kind: auth_form.authorization_kind,
            privilege_scope: auth_form.privilege_scope,
            lock_scope: auth_form.lock_scope,
            owner_principal: cmd_view.owner_principal().clone(),
            service_unit_id: unit,
            confirmation_nonce: [0x76_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
            minimum_fencing_token: FencingToken::initial(),
            issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
        };
        let valid_cmd = encode_command_view(
            cmd_view,
            LifecycleContractCheck::ConsumerOutOfBoundsPayloadRefused,
        )?;
        for oob_auth in build_out_of_bounds_single_use_lifecycle_authorizations(&auth_view) {
            let key = next_idempotency_key(
                ctx.seed,
                ctx.key_counter,
                execution_scope_for_operation(op, false),
                MIN_ISSUED_AT_UNIX_MILLIS,
            )?;
            let case = snapshot_fresh_case(
                LifecycleContractCheck::ConsumerOutOfBoundsPayloadRefused,
                plan_params,
                key,
                &valid_cmd,
                Some(&oob_auth),
            );
            run_call_refusal(ctx, &case).await?;
        }

        let current_tag = *ctx.stream_tag;
        *ctx.stream_tag = ctx.stream_tag.wrapping_add(1);
        let malformed_auths =
            generate_proptest_samples(ctx.seed, current_tag, ctx.cases_per_form, || {
                arb_malformed_single_use_lifecycle_authorization(auth_form)
            })?;
        for (sample_index, malformed_auth) in malformed_auths {
            let key = next_idempotency_key(
                ctx.seed,
                ctx.key_counter,
                execution_scope_for_operation(op, false),
                MIN_ISSUED_AT_UNIX_MILLIS,
            )?;
            let case = snapshot_fresh_case(
                LifecycleContractCheck::ConsumerMalformedEncodingRefused,
                plan_params,
                key,
                &valid_cmd,
                Some(&malformed_auth),
            );
            if let Err(mut best_err) = run_call_refusal(ctx, &case).await {
                let mut decisions = Vec::new();
                while decisions.len() < MAX_ASYNC_SHRINK_STEPS {
                    let Some(candidate) = shrink_candidate_at_path(
                        ctx.seed,
                        current_tag,
                        sample_index,
                        &decisions,
                        || arb_malformed_single_use_lifecycle_authorization(auth_form),
                    ) else {
                        break;
                    };
                    let shrink_key = next_idempotency_key(
                        ctx.seed,
                        ctx.key_counter,
                        execution_scope_for_operation(op, false),
                        MIN_ISSUED_AT_UNIX_MILLIS,
                    )?;
                    let shrink_case = snapshot_fresh_case(
                        LifecycleContractCheck::ConsumerMalformedEncodingRefused,
                        plan_params,
                        shrink_key,
                        &valid_cmd,
                        Some(&candidate),
                    );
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

    Ok(())
}
