//! Reusable `test-support` consumer contract runner [`run_lifecycle_consumer_contract`] for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, MIN_ISSUED_AT_UNIX_MILLIS};
use protocol_products::deployment_identity::CompatibilitySuiteIdFormDescriptor;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    LIFECYCLE_CONFIRMATION_NONCE_BYTES, LifecycleAuthorizationSlotForm,
    LifecycleCommandFormDescriptor, LifecycleCommandProduct,
    LifecycleCommandProductConstructorParams, LifecycleCommandProductReceiptParams,
    LifecycleCommandView, LifecycleFamilyInput, LifecycleInvocationEnvelope,
    LifecycleStageAuthorizationSpec, LifecycleStagePlanParams, LifecycleUnitName,
    LifecycleUnitNameConstructorParams, MAX_LIFECYCLE_DEADLINE_MILLIS,
    MAX_LIFECYCLE_LEASE_TTL_MILLIS, MAX_LIFECYCLE_UNIT_NAME_BYTES, MIN_LIFECYCLE_DEADLINE_MILLIS,
    MIN_LIFECYCLE_LEASE_TTL_MILLIS, arb_lifecycle_command_product_for_form,
};
use crate::error::LifecycleRefusalDetail;
use crate::port::LifecyclePayload;

use super::call_lifecycle;
use super::interface::{LifecycleCallDeps, LifecycleCallParams};
use super::interface_contract::{
    LifecycleConsumerContractFuture, LifecycleConsumerContractParams,
    LifecycleConsumerContractPayload, LifecycleConsumerContractSuccessReturn,
    LifecycleContractCheck, LifecycleContractError, LifecycleContractRegressionCase,
};
use super::mock_consumer_descriptors::{
    ConsumerRefusalContext, verify_unaccepted_descriptors_and_wrappers,
};
use super::mock_consumer_refusals::verify_out_of_bounds_and_malformed;
use super::mock_consumer_relations::verify_relational_mismatches_and_scope_refusals;
use super::mock_contract_core::{
    execution_scope_for_operation, generate_proptest_samples, increment_count,
    next_idempotency_key, next_unit_name, reconstruct_regression_payload,
    rewrite_command_operation_and_unit, snapshot_fresh_case, validate_all_regression_cases,
    validate_contract_preconditions,
};
use super::mock_contract_verify::{
    RefusalExpectation, check_refusal_outcome, verify_refusal_on_call_and_direct_port,
};
use super::mock_producer_plans::{
    PlanScopeTuple, admitted_auth_specs_for_operation, admitted_primary_finality_modes,
    build_base_command_view_for_form, build_matching_authorization, build_plan_for_operation,
};

async fn run_accepted_consumer_call(
    deps: &LifecycleCallDeps,
    member: crate::declaration::LifecycleIdentifier,
    plan_params: LifecycleStagePlanParams,
    payload: LifecyclePayload,
    snapshot: LifecycleContractRegressionCase,
    accepted_counter: &mut usize,
) -> Result<(), Box<LifecycleContractError>> {
    match call_lifecycle(
        deps,
        LifecycleCallParams {
            identifier: member,
            plan_params,
        },
        payload,
    )
    .await
    {
        Ok(_) => increment_count(accepted_counter),
        Err(error) => {
            let mut failing_case = snapshot;
            failing_case.check = LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed;
            Err(Box::new(
                LifecycleContractError::UnexpectedCallDisposition {
                    member,
                    check: LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed,
                    actual_disposition: Some(error.disposition()),
                    actual_refusal_kind: error.refusal_detail().map(LifecycleRefusalDetail::kind),
                    minimal_case: Some(failing_case),
                },
            ))
        }
    }
}

fn boundary_unit_name(
    length: usize,
    suffix_char: char,
) -> Result<LifecycleUnitName, Box<LifecycleContractError>> {
    let mut name = String::with_capacity(length);
    let prefix_len = length.saturating_sub(1);
    for _ in 0..prefix_len {
        name.push('a');
    }
    if length > 0 {
        name.push(suffix_char);
    }
    LifecycleUnitName::try_new(LifecycleUnitNameConstructorParams { name }).map_err(|err| {
        Box::new(LifecycleContractError::InvalidRegressionCase {
            check: LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed,
            declaration_error: Some(err),
        })
    })
}

struct AcceptedConsumerContext<'a> {
    deps: &'a LifecycleCallDeps,
    declaration: &'a crate::declaration::LifecycleMemberDeclaration,
    seed: [u8; 32],
    cases_per_form: u32,
    key_counter: &'a mut u64,
    unit_counter: &'a mut u64,
    stream_tag: &'a mut u64,
    accepted_cases_verified: &'a mut usize,
}

async fn verify_accepted_forms_and_bounds(
    ctx: &mut AcceptedConsumerContext<'_>,
) -> Result<(), Box<LifecycleContractError>> {
    let declaration = ctx.declaration;
    let member = declaration.identifier();
    let primary_modes = admitted_primary_finality_modes(declaration);
    let base_finality = primary_modes
        .first()
        .copied()
        .unwrap_or(crate::declaration::LifecycleFinalityMode::Compensable);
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

    for &cmd_form in declaration.accepted_command_forms() {
        let scope = PlanScopeTuple {
            privilege_scope: cmd_form.privilege_scope(),
            lock_scope: cmd_form.lock_scope(),
            principal_id_form: cmd_form.principal_id_form(),
            suite_id_form: cmd_form.suite_id_form().unwrap_or(default_suite),
            binary_root_codec: match cmd_form {
                LifecycleCommandFormDescriptor::SingleInstanceLock { .. } => default_codec,
                LifecycleCommandFormDescriptor::DaemonService {
                    binary_root_codec, ..
                } => binary_root_codec,
            },
        };
        let Some(op) = declaration
            .accepted_operations()
            .iter()
            .copied()
            .find(|op| op.target_kind() == cmd_form.target_kind() && op.is_irreversible_mutation())
            .or_else(|| {
                declaration
                    .accepted_operations()
                    .iter()
                    .copied()
                    .find(|op| op.target_kind() == cmd_form.target_kind())
            })
        else {
            continue;
        };
        let auth_specs = admitted_auth_specs_for_operation(
            declaration,
            op,
            scope.privilege_scope,
            scope.lock_scope,
            scope.principal_id_form,
        );

        // 1. Seeded proptest accepted single-slot and relational combinations.
        for auth_spec in auth_specs {
            let plan_params =
                build_plan_for_operation(declaration, op, &scope, base_finality, auth_spec);
            let current_tag = *ctx.stream_tag;
            *ctx.stream_tag = ctx.stream_tag.wrapping_add(1);
            let samples =
                generate_proptest_samples(ctx.seed, current_tag, ctx.cases_per_form, || {
                    arb_lifecycle_command_product_for_form(cmd_form)
                })?;
            for (_idx, sample_cmd) in samples {
                let base_view = sample_cmd
                    .decode_receipt(LifecycleCommandProductReceiptParams {
                        accepted_form: cmd_form,
                    })
                    .map_err(|err| {
                        Box::new(LifecycleContractError::InvalidRegressionCase {
                            check: LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed,
                            declaration_error: Some(err),
                        })
                    })?;
                let unit = next_unit_name("ct-acc", *ctx.unit_counter)?;
                *ctx.unit_counter = ctx.unit_counter.wrapping_add(1);
                let cmd = rewrite_command_operation_and_unit(
                    &base_view,
                    op,
                    unit,
                    base_view.fencing_token(),
                )?;
                let cmd_view = cmd
                    .decode_receipt(LifecycleCommandProductReceiptParams {
                        accepted_form: cmd_form,
                    })
                    .map_err(|err| {
                        Box::new(LifecycleContractError::InvalidRegressionCase {
                            check: LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed,
                            declaration_error: Some(err),
                        })
                    })?;
                let auth = match plan_params.authorization_slot() {
                    LifecycleAuthorizationSlotForm::Absent => None,
                    LifecycleAuthorizationSlotForm::Required(auth_form) => {
                        Some(build_matching_authorization(
                            &cmd_view,
                            auth_form.authorization_kind,
                            [0x81_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
                            cmd_view.fencing_token(),
                            MIN_ISSUED_AT_UNIX_MILLIS,
                        )?)
                    }
                };
                let key = next_idempotency_key(
                    ctx.seed,
                    ctx.key_counter,
                    execution_scope_for_operation(op, false),
                    MIN_ISSUED_AT_UNIX_MILLIS,
                )?;
                let snapshot = snapshot_fresh_case(
                    LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed,
                    plan_params,
                    key,
                    &cmd,
                    auth.as_ref(),
                );
                let payload = LifecyclePayload {
                    idempotency_key: key,
                    envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                        command: cmd,
                        authorization: auth,
                    }),
                };
                run_accepted_consumer_call(
                    ctx.deps,
                    member,
                    plan_params,
                    payload,
                    snapshot,
                    ctx.accepted_cases_verified,
                )
                .await?;
            }
        }

        // 2. Boundary extremes: 1-byte and 64-byte unit names, MIN/MAX TTL or deadline, INITIAL_FENCING_TOKEN_VALUE = 1, exact fencing-floor equality, MIN_ISSUED_AT_UNIX_MILLIS = 1.
        let boundary_auth_spec = admitted_auth_specs_for_operation(
            declaration,
            op,
            scope.privilege_scope,
            scope.lock_scope,
            scope.principal_id_form,
        )
        .into_iter()
        .find(|s| matches!(s, LifecycleStageAuthorizationSpec::Required { .. }))
        .unwrap_or(LifecycleStageAuthorizationSpec::Absent);
        let boundary_plan =
            build_plan_for_operation(declaration, op, &scope, base_finality, boundary_auth_spec);
        let extremes = [
            (boundary_unit_name(1, 'z')?, true),
            (
                boundary_unit_name(MAX_LIFECYCLE_UNIT_NAME_BYTES, '9')?,
                false,
            ),
        ];
        for (unit, is_min) in extremes {
            let mut cmd_view = build_base_command_view_for_form(
                cmd_form,
                op,
                unit,
                FencingToken::initial(),
                0x61_u8,
            );
            match &mut cmd_view {
                LifecycleCommandView::SingleInstanceLock(lock) => {
                    lock.lease_ttl_millis = if is_min {
                        MIN_LIFECYCLE_LEASE_TTL_MILLIS
                    } else {
                        MAX_LIFECYCLE_LEASE_TTL_MILLIS
                    };
                }
                LifecycleCommandView::DaemonService(svc) => {
                    svc.operation_deadline_millis = if is_min {
                        MIN_LIFECYCLE_DEADLINE_MILLIS
                    } else {
                        MAX_LIFECYCLE_DEADLINE_MILLIS
                    };
                }
            }
            let auth = match boundary_plan.authorization_slot() {
                LifecycleAuthorizationSlotForm::Absent => None,
                LifecycleAuthorizationSlotForm::Required(auth_form) => {
                    Some(build_matching_authorization(
                        &cmd_view,
                        auth_form.authorization_kind,
                        [0x82_u8; LIFECYCLE_CONFIRMATION_NONCE_BYTES],
                        FencingToken::initial(),
                        MIN_ISSUED_AT_UNIX_MILLIS,
                    )?)
                }
            };
            let cmd = LifecycleCommandProduct::try_new(LifecycleCommandProductConstructorParams {
                form_descriptor: cmd_form,
                view: cmd_view,
            })
            .map_err(|err| {
                Box::new(LifecycleContractError::InvalidRegressionCase {
                    check: LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed,
                    declaration_error: Some(err),
                })
            })?;
            let key = next_idempotency_key(
                ctx.seed,
                ctx.key_counter,
                execution_scope_for_operation(op, false),
                MIN_ISSUED_AT_UNIX_MILLIS,
            )?;
            let snapshot = snapshot_fresh_case(
                LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed,
                boundary_plan,
                key,
                &cmd,
                auth.as_ref(),
            );
            let payload = LifecyclePayload {
                idempotency_key: key,
                envelope: LifecycleInvocationEnvelope::Fresh(LifecycleFamilyInput {
                    command: cmd,
                    authorization: auth,
                }),
            };
            run_accepted_consumer_call(
                ctx.deps,
                member,
                boundary_plan,
                payload,
                snapshot,
                ctx.accepted_cases_verified,
            )
            .await?;
        }
    }

    Ok(())
}

/// Verifies consumer contract conformance across accepted single-slot/relational/boundary forms, unaccepted descriptors and single-use wrapper forms (over both `call_lifecycle` and direct `registered.port.invoke`), just-out-of-bounds wire fixtures, shrinking malformed encodings, relational mismatches, execution-scope/resume refusals, and single-use authorization recovery (`SI-06`, `IC-03`).
///
/// # Examples
///
/// ```
/// // Covers: SI-06@v2, IC-03@v2, BRANCH-CONSUMER-CONTRACT-PRECONDITION-REFUSAL
/// // Contract: run_lifecycle_consumer_contract refuses cases_per_form == 0 ahead of sample generation or port dispatch.
/// // Arrange: empty LifecycleCallDeps and consumer contract params with cases_per_form = 0.
/// // Act: poll run_lifecycle_consumer_contract to completion.
/// // Assert: returns Err(LifecycleContractError::CasesPerFormOutOfBounds { cases_per_form: 0, max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM }).
/// use std::task::{Context, Poll, Waker};
///
/// use lifecycle_port::call::{
///     LifecycleCallDepsOverrides, LifecycleConsumerContractParamsOverrides,
///     LifecycleConsumerContractPayloadOverrides, LifecycleContractError,
///     MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM, build_lifecycle_call_deps,
///     build_lifecycle_consumer_contract_params, build_lifecycle_consumer_contract_payload,
///     run_lifecycle_consumer_contract,
/// };
///
/// // Arrange
/// let deps = build_lifecycle_call_deps(LifecycleCallDepsOverrides::default());
/// let params = build_lifecycle_consumer_contract_params(
///     LifecycleConsumerContractParamsOverrides {
///         cases_per_form: Some(0),
///         ..Default::default()
///     },
/// );
/// let payload = build_lifecycle_consumer_contract_payload(
///     LifecycleConsumerContractPayloadOverrides::default(),
/// );
///
/// // Act
/// let mut fut = run_lifecycle_consumer_contract(&deps, params, payload);
/// let mut cx = Context::from_waker(Waker::noop());
/// let result = match fut.as_mut().poll(&mut cx) {
///     Poll::Ready(res) => res,
///     Poll::Pending => panic!("precondition refusal resolves immediately"),
/// };
///
/// // Assert
/// assert_eq!(
///     result,
///     Err(LifecycleContractError::CasesPerFormOutOfBounds {
///         cases_per_form: 0,
///         max_cases_per_form: MAX_LIFECYCLE_CONTRACT_CASES_PER_FORM,
///     })
/// );
/// ```
pub fn run_lifecycle_consumer_contract<'a>(
    deps: &'a LifecycleCallDeps,
    params: LifecycleConsumerContractParams,
    payload: LifecycleConsumerContractPayload,
) -> LifecycleConsumerContractFuture<'a> {
    Box::pin(async move {
        run_lifecycle_consumer_contract_inner(deps, params, payload)
            .await
            .map_err(|err| *err)
    })
}

async fn run_lifecycle_consumer_contract_inner(
    deps: &LifecycleCallDeps,
    params: LifecycleConsumerContractParams,
    payload: LifecycleConsumerContractPayload,
) -> Result<LifecycleConsumerContractSuccessReturn, Box<LifecycleContractError>> {
    let registered =
        validate_contract_preconditions(deps, params.identifier, params.cases_per_form)?;
    validate_all_regression_cases(&payload.regression_cases)?;
    let member = registered.declaration.identifier();
    let mut accepted_cases_verified: usize = 0;
    let mut refusal_cases_verified: usize = 0;

    for regression in &payload.regression_cases {
        match regression.check {
            LifecycleContractCheck::ProducerAcceptedCallSucceeds
            | LifecycleContractCheck::ProducerOutcomeFormAndInheritance
            | LifecycleContractCheck::ProducerSettledSlotRoundTrip
            | LifecycleContractCheck::ConsumerAcceptedFormsAndBoundsSucceed => {
                let replay_payload = reconstruct_regression_payload(regression)?;
                run_accepted_consumer_call(
                    deps,
                    member,
                    regression.plan_params,
                    replay_payload,
                    regression.clone(),
                    &mut accepted_cases_verified,
                )
                .await?;
            }
            LifecycleContractCheck::ConsumerUnacceptedDescriptorRefused => {
                verify_refusal_on_call_and_direct_port(
                    deps,
                    registered,
                    RefusalExpectation::ReceiptFormRefusalAnySlot,
                    regression,
                )
                .await?;
                increment_count(&mut refusal_cases_verified)?;
            }
            LifecycleContractCheck::RegisteredMemberLookup
            | LifecycleContractCheck::CasesPerFormBounds
            | LifecycleContractCheck::ConsumerOutOfBoundsPayloadRefused
            | LifecycleContractCheck::ConsumerMalformedEncodingRefused
            | LifecycleContractCheck::ConsumerRelationalMismatchRefused
            | LifecycleContractCheck::ConsumerExecutionScopeOrResumeRefused
            | LifecycleContractCheck::ConsumerSingleUseRecoveryPreserved => {
                let replay_payload = reconstruct_regression_payload(regression)?;
                let result = call_lifecycle(
                    deps,
                    LifecycleCallParams {
                        identifier: member,
                        plan_params: regression.plan_params,
                    },
                    replay_payload,
                )
                .await;
                check_refusal_outcome(
                    member,
                    regression.check,
                    RefusalExpectation::ValueRefusal,
                    result,
                    regression,
                )?;
                increment_count(&mut refusal_cases_verified)?;
            }
        }
    }

    let mut key_counter: u64 = 1;
    let mut unit_counter: u64 = 1;
    let mut stream_tag: u64 = 1;

    let mut accepted_ctx = AcceptedConsumerContext {
        deps,
        declaration: &registered.declaration,
        seed: payload.seed,
        cases_per_form: params.cases_per_form,
        key_counter: &mut key_counter,
        unit_counter: &mut unit_counter,
        stream_tag: &mut stream_tag,
        accepted_cases_verified: &mut accepted_cases_verified,
    };
    verify_accepted_forms_and_bounds(&mut accepted_ctx).await?;

    let mut refusal_ctx = ConsumerRefusalContext {
        deps,
        registered,
        seed: payload.seed,
        cases_per_form: params.cases_per_form,
        key_counter: &mut key_counter,
        unit_counter: &mut unit_counter,
        stream_tag: &mut stream_tag,
        refusal_cases_verified: &mut refusal_cases_verified,
    };
    verify_unaccepted_descriptors_and_wrappers(&mut refusal_ctx).await?;
    verify_out_of_bounds_and_malformed(&mut refusal_ctx).await?;
    verify_relational_mismatches_and_scope_refusals(&mut refusal_ctx).await?;

    Ok(LifecycleConsumerContractSuccessReturn {
        member,
        accepted_cases_verified,
        refusal_cases_verified,
    })
}
