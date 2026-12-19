//! Reusable `test-support` consumer contract test runner (`run_operator_escalation_consumer_contract`) for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretMaterialKind};
use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};

use crate::acceptance::{
    EscalationFinalityOrderContext, OperatorEscalationAcceptanceDeps,
    OperatorEscalationAcceptanceParams, OperatorEscalationAcceptancePayload,
    accept_operator_escalation,
};
use crate::declaration::{
    EscalationRecordDisposition, MAX_COMPENSATION_TRAIL_STEPS, MAX_ESCALATION_ATTEMPT_COUNT,
    MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES, MAX_SECRET_BYTE_LENGTH,
    MAX_SINGLE_USE_BYTE_LENGTH, MIN_COMPENSATION_TRAIL_STEPS, MIN_ESCALATION_ATTEMPT_COUNT,
    MIN_SECRET_BYTE_LENGTH, MIN_SINGLE_USE_BYTE_LENGTH, OperatorEscalationAlertFormDescriptor,
    OperatorEscalationAlertProduct, OperatorEscalationEncodingVersion,
    OperatorEscalationFinalityMode, OperatorEscalationIdentifier, OperatorEscalationIncidentKind,
    OperatorEscalationInputSlot, OperatorEscalationPlanParams,
    OperatorEscalationReceiptFormDescriptor, build_raw_operator_escalation_alert_product,
};
use crate::error::{OperatorEscalationDisposition, OperatorEscalationRefusalDetail};
use crate::port::{OperatorEscalationInput, OperatorEscalationInvocationEnvelope};

use super::call_operator_escalation;
use super::interface::{
    ContractCaseKind, InternalContractCheckReturn, InternalU32CountReturn,
    OperatorEscalationCallDeps, OperatorEscalationCallParams, OperatorEscalationCallPayload,
    OperatorEscalationConsumerContractFuture, OperatorEscalationConsumerContractPayload,
    OperatorEscalationConsumerContractSuccessReturn, OperatorEscalationContractError,
    OperatorEscalationContractRunnerParams,
};
use super::mock_contract_fixtures::{
    RawAlertMutationSpec, RawSingleUseSpec, ValidAlertFixtureSpec, allocate_distinct_stage_key,
    build_raw_boundary_alert, build_valid_alert_for_form, generate_distinct_valid_samples,
    generate_malformed_samples,
};
use super::mock_contract_runners::{
    repetition_policy_for_declaration, validate_runner_preconditions, verify_emitted_receipt,
};

struct RefusalInvocationContext {
    call_params: OperatorEscalationCallParams,
    idempotency_key: StageIdempotencyKey,
    alert_product: OperatorEscalationAlertProduct,
    alert_form: OperatorEscalationAlertFormDescriptor,
    case_kind: ContractCaseKind,
}

async fn verify_refusal_outcome(
    deps: &OperatorEscalationCallDeps,
    ctx: RefusalInvocationContext,
    expected_detail: Option<OperatorEscalationRefusalDetail>,
) -> InternalContractCheckReturn {
    let outcome = call_operator_escalation(
        deps,
        ctx.call_params,
        OperatorEscalationCallPayload {
            idempotency_key: ctx.idempotency_key,
            envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                incident_alert: ctx.alert_product,
            }),
        },
    )
    .await;
    match outcome {
        Ok(_) => Err(Box::new(
            OperatorEscalationContractError::UnexpectedCallAcceptance {
                alert_form: ctx.alert_form,
                case_kind: ctx.case_kind,
            },
        )),
        Err(err) => {
            if err.disposition() != OperatorEscalationDisposition::ValueRefusal {
                return Err(Box::new(
                    OperatorEscalationContractError::UnexpectedErrorDisposition {
                        alert_form: ctx.alert_form,
                        expected_disposition: OperatorEscalationDisposition::ValueRefusal,
                        actual_disposition: err.disposition(),
                    },
                ));
            }
            match expected_detail {
                Some(detail) if err.refusal_detail() != Some(&detail) => Err(Box::new(
                    OperatorEscalationContractError::UnexpectedRefusalDetail {
                        expected_slot: OperatorEscalationInputSlot::IncidentAlert,
                        expected_received_form: ctx.alert_form,
                        actual_error: err,
                    },
                )),
                Some(_) | None => Ok(()),
            }
        }
    }
}

async fn verify_slot_form_refusal(
    deps: &OperatorEscalationCallDeps,
    ctx: RefusalInvocationContext,
) -> InternalContractCheckReturn {
    let received_form = ctx.alert_form;
    verify_refusal_outcome(
        deps,
        ctx,
        Some(OperatorEscalationRefusalDetail::ReceiptFormRefusal {
            expected_slot: OperatorEscalationInputSlot::IncidentAlert,
            received_form,
        }),
    )
    .await
}

async fn verify_value_refusal(
    deps: &OperatorEscalationCallDeps,
    ctx: RefusalInvocationContext,
) -> InternalContractCheckReturn {
    verify_refusal_outcome(deps, ctx, None).await
}

struct FormBoundaryVerifyState<'a> {
    deps: &'a OperatorEscalationCallDeps,
    identifier: OperatorEscalationIdentifier,
    accepted_form: OperatorEscalationAlertFormDescriptor,
    expected_receipt_form: OperatorEscalationReceiptFormDescriptor,
    key_counter: &'a mut u64,
    used_keys: &'a mut BTreeSet<StageIdempotencyKey>,
}

async fn verify_form_boundary_cases(
    state: &mut FormBoundaryVerifyState<'_>,
) -> InternalU32CountReturn {
    let accepted_form = state.accepted_form;
    let incident_kind = accepted_form.incident_kind();
    let call_params = OperatorEscalationCallParams {
        identifier: state.identifier,
        plan_params: OperatorEscalationPlanParams {
            expected_incident_kind: incident_kind,
            expected_protocol_profile: accepted_form.protocol_profile(),
        },
    };
    let mut boundary_count: u32 = 0;

    for other_form in OperatorEscalationAlertFormDescriptor::ALL {
        if other_form == accepted_form {
            continue;
        }
        let key = allocate_distinct_stage_key(
            other_form.incident_kind(),
            state.key_counter,
            state.used_keys,
        )?;
        let alert_product = build_valid_alert_for_form(
            other_form,
            key,
            ValidAlertFixtureSpec {
                attempt_count: MIN_ESCALATION_ATTEMPT_COUNT,
                custodied_secret_form: None,
                custodied_single_use_form: None,
                include_content_commitment: false,
                compensation_step_count: MIN_COMPENSATION_TRAIL_STEPS,
            },
        )?;
        verify_slot_form_refusal(
            state.deps,
            RefusalInvocationContext {
                call_params,
                idempotency_key: key,
                alert_product,
                alert_form: other_form,
                case_kind: ContractCaseKind::PlanDisagreeingSlotForm,
            },
        )
        .await?;
        boundary_count = boundary_count.saturating_add(1_u32);
    }

    let base_positive = ValidAlertFixtureSpec {
        attempt_count: MIN_ESCALATION_ATTEMPT_COUNT,
        custodied_secret_form: None,
        custodied_single_use_form: None,
        include_content_commitment: true,
        compensation_step_count: MIN_COMPENSATION_TRAIL_STEPS,
    };
    let mut positive_specs = vec![
        ValidAlertFixtureSpec {
            custodied_secret_form: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: MIN_SECRET_BYTE_LENGTH,
            }),
            ..base_positive
        },
        ValidAlertFixtureSpec {
            custodied_secret_form: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: MAX_SECRET_BYTE_LENGTH,
            }),
            ..base_positive
        },
        ValidAlertFixtureSpec {
            custodied_single_use_form: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: MIN_SINGLE_USE_BYTE_LENGTH,
            }),
            ..base_positive
        },
        ValidAlertFixtureSpec {
            custodied_single_use_form: Some(SingleUseFormDescriptor::AssetScoped {
                secret_form: SecretFormDescriptor::IssuanceSecret {
                    declared_byte_length: MAX_SINGLE_USE_BYTE_LENGTH,
                },
            }),
            ..base_positive
        },
        ValidAlertFixtureSpec {
            attempt_count: MAX_ESCALATION_ATTEMPT_COUNT,
            ..base_positive
        },
    ];
    match incident_kind {
        OperatorEscalationIncidentKind::UnresolvableLease => {}
        OperatorEscalationIncidentKind::CompensationFailure => {
            positive_specs.push(ValidAlertFixtureSpec {
                compensation_step_count: MAX_COMPENSATION_TRAIL_STEPS,
                ..base_positive
            });
        }
    }

    for spec in positive_specs {
        let key = allocate_distinct_stage_key(incident_kind, state.key_counter, state.used_keys)?;
        let alert_product = build_valid_alert_for_form(accepted_form, key, spec)?;
        let output = call_operator_escalation(
            state.deps,
            call_params,
            OperatorEscalationCallPayload {
                idempotency_key: key,
                envelope: OperatorEscalationInvocationEnvelope::Fresh(OperatorEscalationInput {
                    incident_alert: alert_product,
                }),
            },
        )
        .await
        .map_err(|error| {
            Box::new(OperatorEscalationContractError::UnexpectedCallFailure {
                alert_form: accepted_form,
                error,
            })
        })?;
        verify_emitted_receipt(
            &output,
            state.expected_receipt_form,
            EscalationRecordDisposition::NewlyRecorded,
        )?;
        boundary_count = boundary_count.saturating_add(1_u32);
    }

    let max_secret_plus_one = u64::try_from(MAX_SECRET_BYTE_LENGTH)
        .unwrap_or(8_388_608_u64)
        .saturating_add(1_u64);
    let max_single_use_plus_one = u64::try_from(MAX_SINGLE_USE_BYTE_LENGTH)
        .unwrap_or(8_388_608_u64)
        .saturating_add(1_u64);
    let valid_steps = u32::try_from(MIN_COMPENSATION_TRAIL_STEPS).unwrap_or(1_u32);
    let base_raw = RawAlertMutationSpec {
        attempt_count: MIN_ESCALATION_ATTEMPT_COUNT,
        secret_spec: None,
        single_use_spec: RawSingleUseSpec::Absent,
        compensation_steps: valid_steps,
    };
    let mut raw_refusal_cases = vec![
        (
            ContractCaseKind::OutOfBoundsSecretLength,
            RawAlertMutationSpec {
                secret_spec: Some((SecretMaterialKind::WrappingKey, 0_u64)),
                ..base_raw
            },
        ),
        (
            ContractCaseKind::OutOfBoundsSecretLength,
            RawAlertMutationSpec {
                secret_spec: Some((SecretMaterialKind::WrappingKey, max_secret_plus_one)),
                ..base_raw
            },
        ),
        (
            ContractCaseKind::MemoryOnlySecretCustody,
            RawAlertMutationSpec {
                secret_spec: Some((SecretMaterialKind::DecryptedCredential, 32_u64)),
                ..base_raw
            },
        ),
        (
            ContractCaseKind::OutOfBoundsSingleUseLength,
            RawAlertMutationSpec {
                single_use_spec: RawSingleUseSpec::PublicLength(0_u64),
                ..base_raw
            },
        ),
        (
            ContractCaseKind::OutOfBoundsSingleUseLength,
            RawAlertMutationSpec {
                single_use_spec: RawSingleUseSpec::PublicLength(max_single_use_plus_one),
                ..base_raw
            },
        ),
        (
            ContractCaseKind::MemoryOnlySingleUseCustody,
            RawAlertMutationSpec {
                single_use_spec: RawSingleUseSpec::SecretBacked(
                    SecretMaterialKind::PieceGroupKey,
                    32_u64,
                ),
                ..base_raw
            },
        ),
        (
            ContractCaseKind::OutOfBoundsAttemptCount,
            RawAlertMutationSpec {
                attempt_count: 0_u32,
                ..base_raw
            },
        ),
        (
            ContractCaseKind::OutOfBoundsAttemptCount,
            RawAlertMutationSpec {
                attempt_count: MAX_ESCALATION_ATTEMPT_COUNT.saturating_add(1_u32),
                ..base_raw
            },
        ),
    ];
    match incident_kind {
        OperatorEscalationIncidentKind::UnresolvableLease => {}
        OperatorEscalationIncidentKind::CompensationFailure => {
            let max_steps_plus_one = u32::try_from(MAX_COMPENSATION_TRAIL_STEPS)
                .unwrap_or(32_u32)
                .saturating_add(1_u32);
            raw_refusal_cases.push((
                ContractCaseKind::OutOfBoundsCompensationTrail,
                RawAlertMutationSpec {
                    compensation_steps: 0_u32,
                    ..base_raw
                },
            ));
            raw_refusal_cases.push((
                ContractCaseKind::OutOfBoundsCompensationTrail,
                RawAlertMutationSpec {
                    compensation_steps: max_steps_plus_one,
                    ..base_raw
                },
            ));
        }
    }

    for (case_kind, mutation) in raw_refusal_cases {
        let key = allocate_distinct_stage_key(incident_kind, state.key_counter, state.used_keys)?;
        let alert_product = build_raw_boundary_alert(accepted_form, key, mutation);
        verify_value_refusal(
            state.deps,
            RefusalInvocationContext {
                call_params,
                idempotency_key: key,
                alert_product,
                alert_form: accepted_form,
                case_kind,
            },
        )
        .await?;
        boundary_count = boundary_count.saturating_add(1_u32);
    }

    let oversized_key =
        allocate_distinct_stage_key(incident_kind, state.key_counter, state.used_keys)?;
    let oversized_bytes = vec![
        OperatorEscalationEncodingVersion::V1.wire_code();
        MAX_OPERATOR_ESCALATION_ALERT_ENCODED_BYTES.saturating_add(1)
    ];
    let oversized_alert =
        build_raw_operator_escalation_alert_product(accepted_form, oversized_bytes);
    verify_value_refusal(
        state.deps,
        RefusalInvocationContext {
            call_params,
            idempotency_key: oversized_key,
            alert_product: oversized_alert,
            alert_form: accepted_form,
            case_kind: ContractCaseKind::OversizedAlertEncoding,
        },
    )
    .await?;
    Ok(boundary_count.saturating_add(1_u32))
}

/// Verifies accepted and unaccepted alert forms, plan-disagreeing descriptors, at-bound acceptance, out-of-bounds and `MemoryOnly` refusals, oversized payload refusals, and shrinking malformed-encoding refusals across [`super::call_operator_escalation`].
pub fn run_operator_escalation_consumer_contract<'a>(
    deps: &'a OperatorEscalationCallDeps,
    params: OperatorEscalationContractRunnerParams,
    payload: OperatorEscalationConsumerContractPayload,
) -> OperatorEscalationConsumerContractFuture<'a> {
    let OperatorEscalationConsumerContractPayload = payload;
    Box::pin(async move {
        validate_runner_preconditions(deps, &params).map_err(|err| *err)?;
        let identifier = params.declaration.identifier();
        let repetition_policy = repetition_policy_for_declaration(&params.declaration);
        let mut used_keys = BTreeSet::new();
        let mut key_counter: u64 = 0;
        let mut verified_accepted_forms = BTreeSet::new();
        let mut verified_refused_forms = BTreeSet::new();
        let mut accepted_samples_verified: u32 = 0;
        let mut boundary_cases_verified: u32 = 0;
        let mut malformed_cases_verified: u32 = 0;

        for candidate_form in OperatorEscalationAlertFormDescriptor::ALL {
            if !params.declaration.accepts_alert_form(candidate_form) {
                let key = allocate_distinct_stage_key(
                    candidate_form.incident_kind(),
                    &mut key_counter,
                    &mut used_keys,
                )
                .map_err(|err| *err)?;
                let alert_product = build_valid_alert_for_form(
                    candidate_form,
                    key,
                    ValidAlertFixtureSpec {
                        attempt_count: MIN_ESCALATION_ATTEMPT_COUNT,
                        custodied_secret_form: None,
                        custodied_single_use_form: None,
                        include_content_commitment: false,
                        compensation_step_count: MIN_COMPENSATION_TRAIL_STEPS,
                    },
                )
                .map_err(|err| *err)?;
                let call_params = OperatorEscalationCallParams {
                    identifier,
                    plan_params: OperatorEscalationPlanParams {
                        expected_incident_kind: candidate_form.incident_kind(),
                        expected_protocol_profile: candidate_form.protocol_profile(),
                    },
                };
                verify_slot_form_refusal(
                    deps,
                    RefusalInvocationContext {
                        call_params,
                        idempotency_key: key,
                        alert_product,
                        alert_form: candidate_form,
                        case_kind: ContractCaseKind::UnacceptedMemberForm,
                    },
                )
                .await
                .map_err(|err| *err)?;
                let _ = verified_refused_forms.insert(candidate_form);
            }
        }

        let accepted_forms: Vec<OperatorEscalationAlertFormDescriptor> = params
            .declaration
            .accepted_incident_alert_forms()
            .iter()
            .copied()
            .collect();

        for accepted_form in accepted_forms {
            let plan_params = OperatorEscalationPlanParams {
                expected_incident_kind: accepted_form.incident_kind(),
                expected_protocol_profile: accepted_form.protocol_profile(),
            };
            let accepted = accept_operator_escalation(
                &OperatorEscalationAcceptanceDeps,
                OperatorEscalationAcceptanceParams {
                    declaration: params.declaration.clone(),
                    plan_params,
                    stage_expected_finality: OperatorEscalationFinalityMode::Resumable,
                    finality_order_context: EscalationFinalityOrderContext::StrictlyDownstream,
                    repetition_policy,
                },
                OperatorEscalationAcceptancePayload {
                    incident_alert_form: accepted_form,
                    upstream_descriptors: None,
                },
            )
            .map_err(OperatorEscalationContractError::Acceptance)?;

            let valid_samples = generate_distinct_valid_samples(
                accepted_form,
                params.sample_count_per_form,
                params.deterministic_seed,
                0x33_u8,
                &mut used_keys,
            )
            .map_err(|err| *err)?;
            let call_params = OperatorEscalationCallParams {
                identifier,
                plan_params,
            };
            for sample in valid_samples {
                let output = call_operator_escalation(
                    deps,
                    call_params,
                    OperatorEscalationCallPayload {
                        idempotency_key: sample.idempotency_key,
                        envelope: OperatorEscalationInvocationEnvelope::Fresh(
                            OperatorEscalationInput {
                                incident_alert: sample.alert_product,
                            },
                        ),
                    },
                )
                .await
                .map_err(|error| {
                    OperatorEscalationContractError::UnexpectedCallFailure {
                        alert_form: accepted_form,
                        error,
                    }
                })?;
                verify_emitted_receipt(
                    &output,
                    accepted.emitted_receipt_form,
                    EscalationRecordDisposition::NewlyRecorded,
                )
                .map_err(|err| *err)?;
                accepted_samples_verified = accepted_samples_verified.saturating_add(1_u32);
            }

            let added_bounds = verify_form_boundary_cases(&mut FormBoundaryVerifyState {
                deps,
                identifier,
                accepted_form,
                expected_receipt_form: accepted.emitted_receipt_form,
                key_counter: &mut key_counter,
                used_keys: &mut used_keys,
            })
            .await
            .map_err(|err| *err)?;
            boundary_cases_verified = boundary_cases_verified.saturating_add(added_bounds);

            let malformed_samples = generate_malformed_samples(
                accepted_form,
                params.sample_count_per_form,
                params.deterministic_seed,
            )
            .map_err(|err| *err)?;
            for malformed_alert in malformed_samples {
                let key = allocate_distinct_stage_key(
                    accepted_form.incident_kind(),
                    &mut key_counter,
                    &mut used_keys,
                )
                .map_err(|err| *err)?;
                verify_value_refusal(
                    deps,
                    RefusalInvocationContext {
                        call_params,
                        idempotency_key: key,
                        alert_product: malformed_alert,
                        alert_form: accepted_form,
                        case_kind: ContractCaseKind::MalformedAlertEncoding,
                    },
                )
                .await
                .map_err(|err| *err)?;
                malformed_cases_verified = malformed_cases_verified.saturating_add(1_u32);
            }
            let _ = verified_accepted_forms.insert(accepted_form);
        }

        Ok(OperatorEscalationConsumerContractSuccessReturn {
            identifier,
            verified_accepted_forms,
            verified_refused_forms,
            accepted_samples_verified,
            boundary_cases_verified,
            malformed_cases_verified,
        })
    })
}
