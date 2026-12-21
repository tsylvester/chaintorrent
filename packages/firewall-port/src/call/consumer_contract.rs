//! Reusable four-slot `Send`-future consumer-contract verification runner [`run_firewall_consumer_contract`].

use crate::declaration::FirewallMemberDeclaration;
use crate::error::FirewallDisposition;
use crate::port::{FirewallInput, FirewallInputParts, FirewallInvocationEnvelope};

use super::consumer_boundary_probes::build_boundary_probe_cases;
use super::consumer_probes::build_unaccepted_and_key_refusal_cases;
use super::contract_malformed::{build_provisional_seed_case, generate_malformed_principal_cases};
use super::contract_samples::{
    build_admitted_port_range, build_plan_params_for_rule_form, enumerate_accepted_combinations,
    generate_producer_sample_batches, make_stage_key_for_operation,
};
use super::dispatch::invoke_firewall;
use super::interface::{FirewallCallDeps, FirewallCallParams, FirewallCallPayload};
use super::interface_contract::{
    FirewallBoundaryProbeKind, FirewallConsumerContractCheck, FirewallConsumerContractDeps,
    FirewallConsumerContractError, FirewallConsumerContractFailureDetail,
    FirewallConsumerContractFuture, FirewallConsumerContractParams,
    FirewallConsumerContractPayload, FirewallConsumerContractSuccessReturn,
    FirewallConsumerRegressionCase, FirewallConsumerRegressionSubject, FirewallPresenceNonceSample,
    FirewallProducerRegressionCase, InternalConsumerCaseExecuteReturn,
    InternalConsumerNonceRebuildReturn, InternalConsumerPrevalidateReturn,
    InternalConsumerReadOnlyResumeReturn, MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
    MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
};

fn rebuild_optional_nonce(
    sample: Option<&FirewallPresenceNonceSample>,
) -> InternalConsumerNonceRebuildReturn {
    match sample {
        None => Ok(None),
        Some(sample) => sample.rebuild_nonce().map(Some).map_err(|err| {
            FirewallConsumerContractError::SampleGenerationFailed {
                detail: format!("failed to rebuild presence nonce fixture: {err}"),
            }
        }),
    }
}

fn prevalidate_regression_case(
    case: &FirewallConsumerRegressionCase,
) -> InternalConsumerPrevalidateReturn {
    let sample = match &case.subject {
        FirewallConsumerRegressionSubject::AcceptedFresh {
            presence_sample, ..
        }
        | FirewallConsumerRegressionSubject::MalformedPrincipalFresh {
            presence_sample, ..
        }
        | FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
            presence_sample, ..
        } => presence_sample.as_ref(),
    };
    let _ = rebuild_optional_nonce(sample)?;
    Ok(())
}

async fn execute_consumer_case(
    call_deps: &FirewallCallDeps,
    declaration: &FirewallMemberDeclaration,
    case: &FirewallConsumerRegressionCase,
    boundary_probe: Option<FirewallBoundaryProbeKind>,
    seed_sequence: u64,
) -> InternalConsumerCaseExecuteReturn {
    let identifier = declaration.identifier();
    match &case.subject {
        FirewallConsumerRegressionSubject::AcceptedFresh {
            plan_params,
            rule_spec,
            presence_sample,
            idempotency_key,
        } => {
            let as_producer = FirewallProducerRegressionCase {
                plan_params: *plan_params,
                rule_spec: rule_spec.clone(),
                presence_sample: presence_sample.clone(),
                idempotency_key: *idempotency_key,
            };
            if let Some(seed_case) =
                build_provisional_seed_case(declaration, &as_producer, seed_sequence)
            {
                let seed_nonce = rebuild_optional_nonce(seed_case.presence_sample.as_ref())?;
                if let Err(err) = invoke_firewall(
                    call_deps,
                    FirewallCallParams {
                        identifier,
                        plan_params: seed_case.plan_params,
                    },
                    FirewallCallPayload {
                        idempotency_key: seed_case.idempotency_key,
                        envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                            FirewallInputParts {
                                rule_spec: seed_case.rule_spec,
                                presence_authorization: seed_nonce,
                            },
                        )),
                    },
                )
                .await
                {
                    return Ok(Err(Box::new(FirewallConsumerContractFailureDetail {
                        check: case.check,
                        boundary_probe,
                        regression_case: case.clone(),
                        diagnostic: format!("provisional seeding failed: {err}"),
                    })));
                }
            }

            let nonce = rebuild_optional_nonce(presence_sample.as_ref())?;
            match invoke_firewall(
                call_deps,
                FirewallCallParams {
                    identifier,
                    plan_params: *plan_params,
                },
                FirewallCallPayload {
                    idempotency_key: *idempotency_key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: rule_spec.clone(),
                            presence_authorization: nonce,
                        },
                    )),
                },
            )
            .await
            {
                Ok(_) => Ok(Ok(())),
                Err(err) => Ok(Err(Box::new(FirewallConsumerContractFailureDetail {
                    check: case.check,
                    boundary_probe,
                    regression_case: case.clone(),
                    diagnostic: format!("accepted invocation unexpectedly refused: {err}"),
                }))),
            }
        }
        FirewallConsumerRegressionSubject::MalformedPrincipalFresh {
            plan_params,
            rule_spec,
            presence_sample,
            idempotency_key,
        } => {
            let nonce = rebuild_optional_nonce(presence_sample.as_ref())?;
            let expected_nonce = rebuild_optional_nonce(presence_sample.as_ref())?;
            match invoke_firewall(
                call_deps,
                FirewallCallParams {
                    identifier,
                    plan_params: *plan_params,
                },
                FirewallCallPayload {
                    idempotency_key: *idempotency_key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: rule_spec.clone(),
                            presence_authorization: nonce,
                        },
                    )),
                },
            )
            .await
            {
                Ok(_) => Ok(Err(Box::new(FirewallConsumerContractFailureDetail {
                    check: case.check,
                    boundary_probe,
                    regression_case: case.clone(),
                    diagnostic: "malformed PrincipalId wire encoding was unexpectedly accepted"
                        .to_owned(),
                }))),
                Err(err) => {
                    if err.disposition() != FirewallDisposition::ValueRefusal {
                        return Ok(Err(Box::new(FirewallConsumerContractFailureDetail {
                            check: case.check,
                            boundary_probe,
                            regression_case: case.clone(),
                            diagnostic: format!(
                                "expected ValueRefusal for malformed PrincipalId, observed {}",
                                err.disposition().name()
                            ),
                        })));
                    }
                    let recovered = err.into_unconsumed_presence_nonce();
                    if recovered != expected_nonce {
                        return Ok(Err(Box::new(FirewallConsumerContractFailureDetail {
                            check: case.check,
                            boundary_probe,
                            regression_case: case.clone(),
                            diagnostic: "malformed PrincipalId refusal failed to recover exact unconsumed FirewallPresenceNonce".to_owned(),
                        })));
                    }
                    Ok(Ok(()))
                }
            }
        }
        FirewallConsumerRegressionSubject::ExpectedRefusalFresh {
            target_identifier,
            plan_params,
            rule_spec,
            presence_sample,
            idempotency_key,
            expected_disposition,
        } => {
            let nonce = rebuild_optional_nonce(presence_sample.as_ref())?;
            let expected_nonce = rebuild_optional_nonce(presence_sample.as_ref())?;
            match invoke_firewall(
                call_deps,
                FirewallCallParams {
                    identifier: *target_identifier,
                    plan_params: *plan_params,
                },
                FirewallCallPayload {
                    idempotency_key: *idempotency_key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: rule_spec.clone(),
                            presence_authorization: nonce,
                        },
                    )),
                },
            )
            .await
            {
                Ok(_) => Ok(Err(Box::new(FirewallConsumerContractFailureDetail {
                    check: case.check,
                    boundary_probe,
                    regression_case: case.clone(),
                    diagnostic: format!(
                        "expected {} refusal but invocation succeeded",
                        expected_disposition.name()
                    ),
                }))),
                Err(err) => {
                    if err.disposition() != *expected_disposition {
                        return Ok(Err(Box::new(FirewallConsumerContractFailureDetail {
                            check: case.check,
                            boundary_probe,
                            regression_case: case.clone(),
                            diagnostic: format!(
                                "expected disposition {}, observed {}",
                                expected_disposition.name(),
                                err.disposition().name()
                            ),
                        })));
                    }
                    let recovered = err.into_unconsumed_presence_nonce();
                    if recovered != expected_nonce {
                        return Ok(Err(Box::new(FirewallConsumerContractFailureDetail {
                            check: case.check,
                            boundary_probe,
                            regression_case: case.clone(),
                            diagnostic:
                                "refusal failed to recover exact unconsumed FirewallPresenceNonce"
                                    .to_owned(),
                        })));
                    }
                    Ok(Ok(()))
                }
            }
        }
    }
}

async fn verify_read_only_resume_refusal(
    call_deps: &FirewallCallDeps,
    declaration: &FirewallMemberDeclaration,
    accepted_sample: Option<&FirewallConsumerRegressionCase>,
) -> InternalConsumerReadOnlyResumeReturn {
    let accepted = enumerate_accepted_combinations(declaration);
    let Some(query_combo) = accepted
        .iter()
        .copied()
        .find(|c| !c.rule_form.performs_irreversible_effect())
    else {
        return Ok(Ok(0_usize));
    };
    let Some(range) = build_admitted_port_range(
        declaration,
        query_combo.rule_form.base().privilege_scope,
        query_combo.rule_form.base().port_selection_mode,
        0_u16,
    ) else {
        return Ok(Ok(0_usize));
    };
    let plan_params =
        build_plan_params_for_rule_form(query_combo.rule_form, query_combo.effect_mode, range)
            .map_err(|detail| FirewallConsumerContractError::SampleGenerationFailed { detail })?;
    let key = make_stage_key_for_operation(query_combo.rule_form.operation_kind(), 0x59_u8, 8_001)
        .map_err(|detail| FirewallConsumerContractError::SampleGenerationFailed { detail })?;
    match invoke_firewall(
        call_deps,
        FirewallCallParams {
            identifier: declaration.identifier(),
            plan_params,
        },
        FirewallCallPayload {
            idempotency_key: key,
            envelope: FirewallInvocationEnvelope::ResumeByKey,
        },
    )
    .await
    {
        Ok(_) => {
            let fallback = accepted_sample.cloned().ok_or_else(|| {
                FirewallConsumerContractError::SampleGenerationFailed {
                    detail: "missing fallback regression case for read-only ResumeByKey failure"
                        .to_owned(),
                }
            })?;
            Ok(Err(Box::new(FirewallConsumerContractFailureDetail {
                check: FirewallConsumerContractCheck::InvalidKeyOrEnvelopeRefused,
                boundary_probe: None,
                regression_case: fallback,
                diagnostic: "ResumeByKey on read-only QueryRule unexpectedly succeeded".to_owned(),
            })))
        }
        Err(err) if err.disposition() == FirewallDisposition::ValueRefusal => Ok(Ok(1_usize)),
        Err(err) => {
            let fallback = accepted_sample.cloned().ok_or_else(|| {
                FirewallConsumerContractError::SampleGenerationFailed {
                    detail: "missing fallback regression case for read-only ResumeByKey failure"
                        .to_owned(),
                }
            })?;
            Ok(Err(Box::new(FirewallConsumerContractFailureDetail {
                check: FirewallConsumerContractCheck::InvalidKeyOrEnvelopeRefused,
                boundary_probe: None,
                regression_case: fallback,
                diagnostic: format!(
                    "expected ValueRefusal for read-only ResumeByKey, observed {}",
                    err.disposition().name()
                ),
            })))
        }
    }
}

/// Reusable `Send`-future consumer-contract verification runner exercising accepted combinations, unselected identifiers, unaccepted descriptors, cross-slot violations, declared bounds, malformed `PrincipalId` encodings, and invalid keys/envelopes with intact single-use nonce recovery (`SI-19`, `ST-06`).
pub fn run_firewall_consumer_contract<'a>(
    deps: &'a FirewallConsumerContractDeps,
    params: FirewallConsumerContractParams,
    payload: FirewallConsumerContractPayload,
) -> FirewallConsumerContractFuture<'a> {
    Box::pin(async move {
        if params.samples_per_form < MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM
            || params.samples_per_form > MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM
        {
            return Err(FirewallConsumerContractError::SampleCountOutOfBounds {
                actual: params.samples_per_form,
                min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
                max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            });
        }
        let Some(registered) = deps.call_deps.member(params.identifier) else {
            return Err(
                FirewallConsumerContractError::UnregisteredTargetIdentifier {
                    identifier: params.identifier,
                },
            );
        };
        let declaration = registered.declaration().clone();

        for case in &payload.regression_cases {
            prevalidate_regression_case(case)?;
        }

        let accepted_combos = enumerate_accepted_combinations(&declaration);
        let accepted_batches = generate_producer_sample_batches(
            &declaration,
            params.samples_per_form,
            params.rng_seed,
        )
        .map_err(|detail| FirewallConsumerContractError::SampleGenerationFailed { detail })?;
        let refusal_cases =
            build_unaccepted_and_key_refusal_cases(&deps.call_deps, &declaration, &accepted_combos)
                .map_err(
                    |detail| FirewallConsumerContractError::SampleGenerationFailed { detail },
                )?;
        let boundary_probes = build_boundary_probe_cases(&declaration, &accepted_combos)
            .map_err(|detail| FirewallConsumerContractError::SampleGenerationFailed { detail })?;
        let malformed_cases = generate_malformed_principal_cases(
            &declaration,
            params.samples_per_form,
            params.rng_seed,
        )
        .map_err(|detail| FirewallConsumerContractError::SampleGenerationFailed { detail })?;

        let mut replayed_regression_cases = 0_usize;
        let mut verified_accepted_cases = 0_usize;
        let mut verified_unaccepted_descriptor_refusals = 0_usize;
        let mut verified_boundary_probes = 0_usize;
        let mut verified_malformed_value_refusals = 0_usize;
        let mut seed_seq = 20_000_u64;

        // 1) Replay persisted regression cases first
        for case in &payload.regression_cases {
            seed_seq = seed_seq.saturating_add(1);
            if let Err(failure) =
                execute_consumer_case(&deps.call_deps, &declaration, case, None, seed_seq).await?
            {
                return Err(FirewallConsumerContractError::CheckFailed(failure));
            }
            replayed_regression_cases = replayed_regression_cases.saturating_add(1);
        }

        let mut first_accepted_case: Option<FirewallConsumerRegressionCase> = None;

        // 2) Accepted combinations succeed
        for batch in &accepted_batches {
            let _ = batch.combination;
            for prod_case in &batch.cases {
                seed_seq = seed_seq.saturating_add(1);
                let cons_case = FirewallConsumerRegressionCase {
                    check: FirewallConsumerContractCheck::AcceptedCombinationSucceeds,
                    subject: FirewallConsumerRegressionSubject::AcceptedFresh {
                        plan_params: prod_case.plan_params,
                        rule_spec: prod_case.rule_spec.clone(),
                        presence_sample: prod_case.presence_sample.clone(),
                        idempotency_key: prod_case.idempotency_key,
                    },
                };
                if first_accepted_case.is_none() {
                    first_accepted_case = Some(cons_case.clone());
                }
                if let Err(failure) =
                    execute_consumer_case(&deps.call_deps, &declaration, &cons_case, None, seed_seq)
                        .await?
                {
                    return Err(FirewallConsumerContractError::CheckFailed(failure));
                }
                verified_accepted_cases = verified_accepted_cases.saturating_add(1);
            }
        }

        // 3) Unselected identifiers, unaccepted descriptors, cross-slot violations, and invalid fresh keys
        for case in &refusal_cases {
            seed_seq = seed_seq.saturating_add(1);
            if let Err(failure) =
                execute_consumer_case(&deps.call_deps, &declaration, case, None, seed_seq).await?
            {
                return Err(FirewallConsumerContractError::CheckFailed(failure));
            }
            verified_unaccepted_descriptor_refusals =
                verified_unaccepted_descriptor_refusals.saturating_add(1);
        }

        // 4) Read-only ResumeByKey refusal
        match verify_read_only_resume_refusal(
            &deps.call_deps,
            &declaration,
            first_accepted_case.as_ref(),
        )
        .await?
        {
            Ok(count) => {
                verified_unaccepted_descriptor_refusals =
                    verified_unaccepted_descriptor_refusals.saturating_add(count);
            }
            Err(failure) => return Err(FirewallConsumerContractError::CheckFailed(failure)),
        }

        // 5) Boundary probes (at-bound and outside-bound)
        for entry in &boundary_probes {
            seed_seq = seed_seq.saturating_add(1);
            if let Err(failure) = execute_consumer_case(
                &deps.call_deps,
                &declaration,
                &entry.regression_case,
                Some(entry.probe_kind),
                seed_seq,
            )
            .await?
            {
                return Err(FirewallConsumerContractError::CheckFailed(failure));
            }
            verified_boundary_probes = verified_boundary_probes.saturating_add(1);
        }

        // 6) Malformed PrincipalId value refusals (with pre-collected ValueTree shrink reduction)
        for probe in &malformed_cases {
            seed_seq = seed_seq.saturating_add(1);
            if let Err(mut failure) = execute_consumer_case(
                &deps.call_deps,
                &declaration,
                &probe.primary_case,
                None,
                seed_seq,
            )
            .await?
            {
                for shrunk in &probe.shrinks {
                    seed_seq = seed_seq.saturating_add(1);
                    if let Ok(Err(shrunk_failure)) =
                        execute_consumer_case(&deps.call_deps, &declaration, shrunk, None, seed_seq)
                            .await
                    {
                        failure = shrunk_failure;
                    }
                }
                return Err(FirewallConsumerContractError::CheckFailed(failure));
            }
            verified_malformed_value_refusals = verified_malformed_value_refusals.saturating_add(1);
        }

        Ok(FirewallConsumerContractSuccessReturn {
            identifier: params.identifier,
            replayed_regression_cases,
            verified_accepted_cases,
            verified_unaccepted_descriptor_refusals,
            verified_boundary_probes,
            verified_malformed_value_refusals,
        })
    })
}
