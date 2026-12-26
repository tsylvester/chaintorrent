//! Reusable `test-support` producer contract runner [`run_lifecycle_producer_contract`] for [`super`].

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParams, MIN_ISSUED_AT_UNIX_MILLIS,
};
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationSlotForm,
    LifecycleCommandFormDescriptor, LifecycleCommandProduct, LifecycleCommandProductReceiptParams,
    LifecycleFamilyInput, LifecycleFinalityMode, LifecycleInvocationEnvelope,
    LifecycleMemberDeclaration, LifecycleOperationKind, LifecycleStagePlanParams,
    LifecycleUnitName, arb_lifecycle_command_product_for_form, arb_related_lifecycle_input_pair,
};
use crate::port::LifecyclePayload;

use super::interface::LifecycleCallDeps;
use super::interface_contract::{
    LifecycleContractCheck, LifecycleContractError, LifecycleProducerContractFuture,
    LifecycleProducerContractParams, LifecycleProducerContractPayload,
    LifecycleProducerContractSuccessReturn,
};
use super::mock_contract_core::{
    MAX_ASYNC_SHRINK_STEPS, execution_scope_for_operation, generate_proptest_samples,
    increment_count, next_idempotency_key, next_unit_name, reconstruct_regression_payload,
    rewrite_command_operation_and_unit, shrink_candidate_at_path, snapshot_fresh_case,
    validate_all_regression_cases, validate_contract_preconditions,
};
use super::mock_contract_verify::verify_producer_call;
use super::mock_producer_plans::{
    CycleSampleMeta, PlanScopeTuple, admitted_auth_specs_for_operation,
    admitted_primary_finality_modes, build_lock_sequence_plans, build_matching_authorization,
    build_service_sequence_plans, extract_meta_from_related_pair,
};

struct StepExecutionContext<'a> {
    deps: &'a LifecycleCallDeps,
    declaration: &'a LifecycleMemberDeclaration,
    seed: [u8; 32],
    key_counter: &'a mut u64,
    cases_verified: &'a mut usize,
}

async fn run_single_producer_step(
    ctx: &mut StepExecutionContext<'_>,
    plan_params: LifecycleStagePlanParams,
    command: LifecycleCommandProduct,
    meta: &CycleSampleMeta,
    fencing_token: FencingToken,
) -> Result<(), Box<LifecycleContractError>> {
    let cmd_view = command
        .decode_receipt(LifecycleCommandProductReceiptParams {
            accepted_form: command.form_descriptor(),
        })
        .map_err(|err| {
            Box::new(LifecycleContractError::InvalidRegressionCase {
                check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
                declaration_error: Some(err),
            })
        })?;
    let authorization = match plan_params.authorization_slot() {
        LifecycleAuthorizationSlotForm::Absent => None,
        LifecycleAuthorizationSlotForm::Required(auth_form) => {
            let min_token = if meta.lower_floor && fencing_token.sequence() > 1 {
                FencingToken::try_new(FencingTokenConstructorParams {
                    sequence: fencing_token.sequence().saturating_sub(1),
                })
                .unwrap_or(fencing_token)
            } else {
                fencing_token
            };
            Some(build_matching_authorization(
                &cmd_view,
                auth_form.authorization_kind,
                meta.confirmation_nonce,
                min_token,
                meta.issued_at_unix_millis,
            )?)
        }
    };
    let alternate_scope = (*ctx.key_counter & 1_u64) == 1_u64;
    let scope = execution_scope_for_operation(plan_params.operation(), alternate_scope);
    let key = next_idempotency_key(ctx.seed, ctx.key_counter, scope, meta.issued_at_unix_millis)?;
    let snapshot = snapshot_fresh_case(
        LifecycleContractCheck::ProducerAcceptedCallSucceeds,
        plan_params,
        key,
        &command,
        authorization.as_ref(),
    );
    let payload = LifecyclePayload {
        idempotency_key: key,
        envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
            command,
            authorization,
        }),
    };
    verify_producer_call(ctx.deps, ctx.declaration, plan_params, payload, snapshot).await?;
    increment_count(ctx.cases_verified)
}

struct SequenceRunSpec<'a> {
    command_form: LifecycleCommandFormDescriptor,
    stream_tag: u64,
    sample_index: u32,
    sample_cmd: LifecycleCommandProduct,
    meta: &'a CycleSampleMeta,
    plans: &'a [LifecycleStagePlanParams],
    unit_prefix: &'a str,
}

async fn run_command_sequence_with_shrink(
    ctx: &mut StepExecutionContext<'_>,
    spec: SequenceRunSpec<'_>,
    cycle_seq: &mut u64,
) -> Result<(), Box<LifecycleContractError>> {
    let command_form = spec.command_form;
    let run_once = |cmd: &LifecycleCommandProduct,
                    unit: LifecycleUnitName,
                    plans: &[LifecycleStagePlanParams]|
     -> Result<
        Vec<(
            LifecycleStagePlanParams,
            LifecycleCommandProduct,
            FencingToken,
        )>,
        Box<LifecycleContractError>,
    > {
        let base_view = cmd
            .decode_receipt(LifecycleCommandProductReceiptParams {
                accepted_form: command_form,
            })
            .map_err(|err| {
                Box::new(LifecycleContractError::InvalidRegressionCase {
                    check: LifecycleContractCheck::ProducerAcceptedCallSucceeds,
                    declaration_error: Some(err),
                })
            })?;
        let mut token = base_view.fencing_token();
        let mut built = Vec::with_capacity(plans.len());
        for &plan in plans {
            let rewritten = rewrite_command_operation_and_unit(
                &base_view,
                plan.operation(),
                unit.clone(),
                token,
            )?;
            built.push((plan, rewritten, token));
            if let Ok(next) = token.advance() {
                token = next;
            }
        }
        Ok(built)
    };

    let unit = next_unit_name(spec.unit_prefix, *cycle_seq)?;
    *cycle_seq = cycle_seq.wrapping_add(1);
    let steps = run_once(&spec.sample_cmd, unit, spec.plans)?;
    let mut first_error = None;
    for (plan, cmd, token) in steps {
        if let Err(err) = run_single_producer_step(ctx, plan, cmd, spec.meta, token).await {
            first_error = Some(err);
            break;
        }
    }
    let Some(mut best_err) = first_error else {
        return Ok(());
    };

    let mut decisions: Vec<bool> = Vec::new();
    while decisions.len() < MAX_ASYNC_SHRINK_STEPS {
        let Some(candidate) = shrink_candidate_at_path(
            ctx.seed,
            spec.stream_tag,
            spec.sample_index,
            &decisions,
            || arb_lifecycle_command_product_for_form(command_form),
        ) else {
            break;
        };
        let shrink_unit = next_unit_name(spec.unit_prefix, *cycle_seq)?;
        *cycle_seq = cycle_seq.wrapping_add(1);
        let Ok(candidate_steps) = run_once(&candidate, shrink_unit, spec.plans) else {
            decisions.push(false);
            continue;
        };
        let mut candidate_err = None;
        for (plan, cmd, token) in candidate_steps {
            if let Err(err) = run_single_producer_step(ctx, plan, cmd, spec.meta, token).await {
                candidate_err = Some(err);
                break;
            }
        }
        if let Some(smaller_err) = candidate_err {
            best_err = smaller_err;
            decisions.push(true);
        } else {
            decisions.push(false);
        }
    }
    Err(best_err)
}

struct SampledSequenceBatch<'a> {
    command_form: LifecycleCommandFormDescriptor,
    cases_per_form: u32,
    related_metas: &'a [CycleSampleMeta],
    fallback_nonce_byte: u8,
    plans: &'a [LifecycleStagePlanParams],
    unit_prefix: &'a str,
}

async fn run_sampled_sequences(
    ctx: &mut StepExecutionContext<'_>,
    batch: SampledSequenceBatch<'_>,
    stream_tag: &mut u64,
    cycle_seq: &mut u64,
) -> Result<(), Box<LifecycleContractError>> {
    if batch.plans.is_empty() {
        return Ok(());
    }
    let current_tag = *stream_tag;
    *stream_tag = stream_tag.wrapping_add(1);
    let samples = generate_proptest_samples(ctx.seed, current_tag, batch.cases_per_form, || {
        arb_lifecycle_command_product_for_form(batch.command_form)
    })?;
    let fallback_meta = CycleSampleMeta {
        confirmation_nonce: [batch.fallback_nonce_byte; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
        issued_at_unix_millis: MIN_ISSUED_AT_UNIX_MILLIS,
        lower_floor: false,
    };
    for (idx, (sample_index, sample_cmd)) in samples.into_iter().enumerate() {
        let meta = idx
            .checked_rem(batch.related_metas.len())
            .and_then(|pos| batch.related_metas.get(pos));
        run_command_sequence_with_shrink(
            ctx,
            SequenceRunSpec {
                command_form: batch.command_form,
                stream_tag: current_tag,
                sample_index,
                sample_cmd,
                meta: meta.unwrap_or(&fallback_meta),
                plans: batch.plans,
                unit_prefix: batch.unit_prefix,
            },
            cycle_seq,
        )
        .await?;
    }
    Ok(())
}

/// Verifies producer contract conformance over persisted regression fixtures and ChaCha-seeded `proptest` samples across every accepted `(operation, privilege_scope, lock_scope, principal_id_form, suite_id_form, binary_root_codec, authorization_slot, finality_mode)` combination in lifecycle prerequisite sequence (`SI-06`, `IC-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-PRODUCER-CONTRACT-PRECONDITION-REFUSAL
/// // Contract: run_lifecycle_producer_contract refuses an unregistered member identifier ahead of invoking call_lifecycle.
/// // Arrange: empty LifecycleCallDeps and default producer contract params and payload.
/// // Act: poll run_lifecycle_producer_contract to completion.
/// // Assert: returns Err(LifecycleContractError::UnregisteredContractMember { identifier: Systemd }).
/// use std::task::{Context, Poll, Waker};
///
/// use lifecycle_port::call::{
///     LifecycleCallDepsOverrides, LifecycleContractError,
///     LifecycleProducerContractParamsOverrides, LifecycleProducerContractPayloadOverrides,
///     build_lifecycle_call_deps, build_lifecycle_producer_contract_params,
///     build_lifecycle_producer_contract_payload, run_lifecycle_producer_contract,
/// };
/// use lifecycle_port::declaration::LifecycleIdentifier;
///
/// // Arrange
/// let deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides::default());
/// let params = build_lifecycle_producer_contract_params(
///     LifecycleProducerContractParamsOverrides::default(),
/// );
/// let payload = build_lifecycle_producer_contract_payload(
///     LifecycleProducerContractPayloadOverrides::default(),
/// );
///
/// // Act
/// let mut fut = run_lifecycle_producer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let result = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("precondition refusal resolves immediately"),
/// };
///
/// // Assert
/// assert_eq!(
///     result,
///     Err(LifecycleContractError::UnregisteredContractMember {
///         identifier: LifecycleIdentifier::Systemd,
///     })
/// );
/// ```
pub fn run_lifecycle_producer_contract<'a>(
    deps: &'a LifecycleCallDeps,
    params: LifecycleProducerContractParams,
    payload: LifecycleProducerContractPayload,
) -> LifecycleProducerContractFuture<'a> {
    Box::pin(async move {
        run_lifecycle_producer_contract_inner(deps, params, payload)
            .await
            .map_err(|err| *err)
    })
}

async fn run_lifecycle_producer_contract_inner(
    deps: &LifecycleCallDeps,
    params: LifecycleProducerContractParams,
    payload: LifecycleProducerContractPayload,
) -> Result<LifecycleProducerContractSuccessReturn, Box<LifecycleContractError>> {
    let registered =
        validate_contract_preconditions(deps, params.identifier, params.cases_per_form)?;
    validate_all_regression_cases(&payload.regression_cases)?;
    let declaration = &registered.declaration;
    let mut cases_verified: usize = 0;

    for regression in &payload.regression_cases {
        let replay_payload = reconstruct_regression_payload(regression)?;
        verify_producer_call(
            deps,
            declaration,
            regression.plan_params,
            replay_payload,
            regression.clone(),
        )
        .await?;
        increment_count(&mut cases_verified)?;
    }

    let primary_modes = admitted_primary_finality_modes(declaration);
    let default_suite = declaration
        .accepted_suite_id_forms()
        .iter()
        .next()
        .copied()
        .unwrap_or(CompatibilitySuiteIdFormDescriptor::CanonicalBytes64);
    let default_codec = declaration
        .accepted_binary_root_codecs()
        .iter()
        .next()
        .copied()
        .unwrap_or(MerkleCodecKind::FieldFrame);

    let mut key_counter: u64 = 1;
    let mut cycle_seq: u64 = 1;
    let mut stream_tag: u64 = 1;
    let mut ctx = StepExecutionContext {
        deps,
        declaration,
        seed: payload.seed,
        key_counter: &mut key_counter,
        cases_verified: &mut cases_verified,
    };

    let related_samples = generate_proptest_samples(
        payload.seed,
        0x00A1_u64,
        params.cases_per_form,
        arb_related_lifecycle_input_pair,
    )?;
    let related_metas: Vec<CycleSampleMeta> = related_samples
        .iter()
        .map(|(_, pair)| extract_meta_from_related_pair(pair))
        .collect();

    for &privilege_scope in declaration.accepted_privilege_scopes() {
        for &lock_scope in declaration.accepted_lock_scopes() {
            for &principal_id_form in declaration.accepted_principal_id_forms() {
                let lock_form = LifecycleCommandFormDescriptor::SingleInstanceLock {
                    host_platform: declaration.host_platform(),
                    privilege_scope,
                    lock_scope,
                    principal_id_form,
                };
                if !declaration.accepted_command_forms().contains(&lock_form) {
                    continue;
                }
                let scope = PlanScopeTuple {
                    privilege_scope,
                    lock_scope,
                    principal_id_form,
                    suite_id_form: default_suite,
                    binary_root_codec: default_codec,
                };
                for &finality_mode in &primary_modes {
                    let acquire_auths = admitted_auth_specs_for_operation(
                        declaration,
                        LifecycleOperationKind::AcquireLock,
                        privilege_scope,
                        lock_scope,
                        principal_id_form,
                    );
                    let release_auths = admitted_auth_specs_for_operation(
                        declaration,
                        LifecycleOperationKind::ReleaseLock,
                        privilege_scope,
                        lock_scope,
                        principal_id_form,
                    );
                    let cycle_count = acquire_auths.len().max(release_auths.len()).max(1);
                    for slot_idx in 0..cycle_count {
                        let acquire_auth = slot_idx
                            .checked_rem(acquire_auths.len())
                            .and_then(|pos| acquire_auths.get(pos))
                            .copied();
                        let release_auth = slot_idx
                            .checked_rem(release_auths.len())
                            .and_then(|pos| release_auths.get(pos))
                            .copied();
                        let plans = build_lock_sequence_plans(
                            declaration,
                            &scope,
                            finality_mode,
                            acquire_auth,
                            release_auth,
                        );
                        run_sampled_sequences(
                            &mut ctx,
                            SampledSequenceBatch {
                                command_form: lock_form,
                                cases_per_form: params.cases_per_form,
                                related_metas: &related_metas,
                                fallback_nonce_byte: 0x44_u8,
                                plans: &plans,
                                unit_prefix: "ct-lock",
                            },
                            &mut stream_tag,
                            &mut cycle_seq,
                        )
                        .await?;
                    }
                }
            }
        }
    }

    for &privilege_scope in declaration.accepted_privilege_scopes() {
        for &lock_scope in declaration.accepted_lock_scopes() {
            for &principal_id_form in declaration.accepted_principal_id_forms() {
                for &suite_id_form in declaration.accepted_suite_id_forms() {
                    for &binary_root_codec in declaration.accepted_binary_root_codecs() {
                        let service_form = LifecycleCommandFormDescriptor::DaemonService {
                            host_platform: declaration.host_platform(),
                            privilege_scope,
                            lock_scope,
                            principal_id_form,
                            suite_id_form,
                            binary_root_codec,
                        };
                        if !declaration.accepted_command_forms().contains(&service_form) {
                            continue;
                        }
                        let scope = PlanScopeTuple {
                            privilege_scope,
                            lock_scope,
                            principal_id_form,
                            suite_id_form,
                            binary_root_codec,
                        };
                        let service_auths = admitted_auth_specs_for_operation(
                            declaration,
                            LifecycleOperationKind::InstallService,
                            privilege_scope,
                            lock_scope,
                            principal_id_form,
                        );
                        for &finality_mode in &primary_modes {
                            for &auth in &service_auths {
                                let full_plans = build_service_sequence_plans(
                                    declaration,
                                    &scope,
                                    finality_mode,
                                    auth,
                                    false,
                                );
                                run_sampled_sequences(
                                    &mut ctx,
                                    SampledSequenceBatch {
                                        command_form: service_form,
                                        cases_per_form: params.cases_per_form,
                                        related_metas: &related_metas,
                                        fallback_nonce_byte: 0x55_u8,
                                        plans: &full_plans,
                                        unit_prefix: "ct-svc",
                                    },
                                    &mut stream_tag,
                                    &mut cycle_seq,
                                )
                                .await?;

                                if finality_mode == LifecycleFinalityMode::Compensable
                                    && declaration
                                        .accepted_operations()
                                        .contains(&LifecycleOperationKind::InstallService)
                                    && declaration
                                        .accepted_operations()
                                        .contains(&LifecycleOperationKind::CompensateService)
                                {
                                    let comp_plans = build_service_sequence_plans(
                                        declaration,
                                        &scope,
                                        finality_mode,
                                        auth,
                                        true,
                                    );
                                    run_sampled_sequences(
                                        &mut ctx,
                                        SampledSequenceBatch {
                                            command_form: service_form,
                                            cases_per_form: params.cases_per_form,
                                            related_metas: &related_metas,
                                            fallback_nonce_byte: 0x66_u8,
                                            plans: &comp_plans,
                                            unit_prefix: "ct-comp",
                                        },
                                        &mut stream_tag,
                                        &mut cycle_seq,
                                    )
                                    .await?;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(LifecycleProducerContractSuccessReturn {
        member: params.identifier,
        cases_verified,
    })
}
