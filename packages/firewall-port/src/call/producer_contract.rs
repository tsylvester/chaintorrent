//! Reusable four-slot `Send`-future producer-contract verification runner [`run_firewall_producer_contract`].

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::deployment_identity::PrincipalIdReceiptParams;

use crate::acceptance::{
    FirewallAcceptanceDeps, FirewallAcceptanceMode, FirewallAcceptanceParams,
    FirewallAcceptancePayload, admit_firewall_composition,
};
use crate::declaration::{FirewallInterfaceTargetKind, FirewallMemberDeclaration};
use crate::port::{
    FirewallInput, FirewallInputParts, FirewallInvocationEnvelope, FirewallOutputDigestParams,
    FirewallOutputVerifyParams,
};

use super::contract_malformed::{build_provisional_seed_case, minimize_producer_candidates};
use super::contract_samples::generate_producer_sample_batches;
use super::dispatch::invoke_firewall;
use super::interface::{FirewallCallDeps, FirewallCallParams, FirewallCallPayload};
use super::interface_contract::{
    FIREWALL_CONTRACT_DIGEST_KEY, FirewallProducerContractCheck, FirewallProducerContractDeps,
    FirewallProducerContractError, FirewallProducerContractFailureDetail,
    FirewallProducerContractFuture, FirewallProducerContractParams,
    FirewallProducerContractPayload, FirewallProducerContractSuccessReturn,
    FirewallProducerRegressionCase, InternalProducerCaseVerifyReturn,
    InternalProducerDigestSecretReturn, InternalProducerNonceRebuildReturn,
    MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM, MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
};

const DIGEST_CONTEXT_PRIMARY: &[u8] = b"firewall-producer-contract-digest-v1";
const DIGEST_CONTEXT_SECONDARY: &[u8] = b"firewall-producer-contract-digest-v1-alt";

fn rebuild_case_nonce(case: &FirewallProducerRegressionCase) -> InternalProducerNonceRebuildReturn {
    match &case.presence_sample {
        None => Ok(None),
        Some(sample) => sample.rebuild_nonce().map(Some).map_err(|err| {
            FirewallProducerContractError::SampleGenerationFailed {
                detail: format!("failed to rebuild presence nonce fixture: {err}"),
            }
        }),
    }
}

fn build_digest_secret() -> InternalProducerDigestSecretReturn {
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: FIREWALL_CONTRACT_DIGEST_KEY.len(),
        },
        secret_bytes: FIREWALL_CONTRACT_DIGEST_KEY.to_vec(),
    })
    .map_err(
        |err| FirewallProducerContractError::SampleGenerationFailed {
            detail: format!("failed to build KMAC256 verification secret: {err}"),
        },
    )
}

async fn verify_single_producer_case(
    call_deps: &FirewallCallDeps,
    declaration: &FirewallMemberDeclaration,
    case: &FirewallProducerRegressionCase,
    digest_secret: &SecretWrapper,
    verify_settled_resume_by_key: bool,
    seed_sequence: u64,
) -> InternalProducerCaseVerifyReturn {
    let identifier = declaration.identifier();

    if let Some(seed_case) = build_provisional_seed_case(declaration, case, seed_sequence) {
        let seed_nonce = rebuild_case_nonce(&seed_case)?;
        let seed_payload = FirewallCallPayload {
            idempotency_key: seed_case.idempotency_key,
            envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                FirewallInputParts {
                    rule_spec: seed_case.rule_spec.clone(),
                    presence_authorization: seed_nonce,
                },
            )),
        };
        if let Err(err) = invoke_firewall(
            call_deps,
            FirewallCallParams {
                identifier,
                plan_params: seed_case.plan_params,
            },
            seed_payload,
        )
        .await
        {
            return Ok(Err(Box::new(FirewallProducerContractFailureDetail {
                check: FirewallProducerContractCheck::AcceptedFreshConformity,
                regression_case: case.clone(),
                diagnostic: format!(
                    "provisional companion ApplyConsentedRule seeding failed: {err}"
                ),
            })));
        }
    }

    let fresh_nonce = rebuild_case_nonce(case)?;
    let input = FirewallInput::from_parts(FirewallInputParts {
        rule_spec: case.rule_spec.clone(),
        presence_authorization: fresh_nonce,
    });
    let required_reachability = match case.rule_spec.interface_target().kind() {
        FirewallInterfaceTargetKind::SpecificIpv4(endpoint) => Some(endpoint.reachability()),
        FirewallInterfaceTargetKind::SpecificIpv6(endpoint) => Some(endpoint.reachability()),
        FirewallInterfaceTargetKind::AllInterfaces
        | FirewallInterfaceTargetKind::LoopbackOnly
        | FirewallInterfaceTargetKind::LocalNetworkOnly
        | FirewallInterfaceTargetKind::GlobalUnicastOnly => None,
    };
    let accepted_forms = admit_firewall_composition(
        &FirewallAcceptanceDeps,
        FirewallAcceptanceParams {
            declaration: declaration.clone(),
            plan_params: case.plan_params,
            check_mode: FirewallAcceptanceMode::ReceiptCheck,
            required_reachability,
        },
        FirewallAcceptancePayload {
            input_forms: input.input_forms(),
            expected_principal_form: Some(case.rule_spec.authorizing_principal().form_descriptor()),
            presence_single_use_form: input.presence_single_use_form_descriptor(),
            execution_scope: None,
        },
    )
    .map_err(
        |refusal| FirewallProducerContractError::SampleGenerationFailed {
            detail: format!("producer case failed ReceiptCheck admission: {refusal}"),
        },
    )?;

    let fresh_output = match invoke_firewall(
        call_deps,
        FirewallCallParams {
            identifier,
            plan_params: case.plan_params,
        },
        FirewallCallPayload {
            idempotency_key: case.idempotency_key,
            envelope: FirewallInvocationEnvelope::Fresh(input),
        },
    )
    .await
    {
        Ok(output) => output,
        Err(err) => {
            return Ok(Err(Box::new(FirewallProducerContractFailureDetail {
                check: FirewallProducerContractCheck::AcceptedFreshConformity,
                regression_case: case.clone(),
                diagnostic: format!("accepted fresh invocation returned error: {err}"),
            })));
        }
    };

    if fresh_output.output_form() != accepted_forms.rule_outcome_form {
        return Ok(Err(Box::new(FirewallProducerContractFailureDetail {
            check: FirewallProducerContractCheck::AcceptedFreshConformity,
            regression_case: case.clone(),
            diagnostic: "emitted FirewallOutput output_form disagreed with admit_firewall_composition rule_outcome_form".to_owned(),
        })));
    }

    if let Err(err) =
        fresh_output
            .authorizing_principal()
            .decode_receipt(PrincipalIdReceiptParams {
                accepted_form: accepted_forms.inherited_principal_form,
            })
    {
        return Ok(Err(Box::new(FirewallProducerContractFailureDetail {
            check: FirewallProducerContractCheck::OutputPrincipalReceiptDecode,
            regression_case: case.clone(),
            diagnostic: format!("output PrincipalId::decode_receipt failed: {err}"),
        })));
    }

    if let Err(err) = fresh_output.verify_against_input_spec(FirewallOutputVerifyParams {
        rule_spec: &case.rule_spec,
        effect_mode: case.plan_params.effect_mode(),
    }) {
        return Ok(Err(Box::new(FirewallProducerContractFailureDetail {
            check: FirewallProducerContractCheck::AcceptedFreshConformity,
            regression_case: case.clone(),
            diagnostic: format!("FirewallOutput::verify_against_input_spec failed: {err}"),
        })));
    }

    let digest_a = fresh_output.keyed_digest(FirewallOutputDigestParams {
        secret: digest_secret,
        digest_key: &FIREWALL_CONTRACT_DIGEST_KEY,
        context: DIGEST_CONTEXT_PRIMARY,
    });
    let digest_b = fresh_output.keyed_digest(FirewallOutputDigestParams {
        secret: digest_secret,
        digest_key: &FIREWALL_CONTRACT_DIGEST_KEY,
        context: DIGEST_CONTEXT_PRIMARY,
    });
    let digest_alt = fresh_output.keyed_digest(FirewallOutputDigestParams {
        secret: digest_secret,
        digest_key: &FIREWALL_CONTRACT_DIGEST_KEY,
        context: DIGEST_CONTEXT_SECONDARY,
    });
    match (digest_a, digest_b, digest_alt) {
        (Ok(first), Ok(second), Ok(alt)) if first == second && first != alt => {}
        (Ok(_), Ok(_), Ok(_)) => {
            return Ok(Err(Box::new(FirewallProducerContractFailureDetail {
                check: FirewallProducerContractCheck::OutputKeyedDigestDeterminism,
                regression_case: case.clone(),
                diagnostic:
                    "FirewallOutput::keyed_digest violated determinism or context separation"
                        .to_owned(),
            })));
        }
        (Err(err), _, _) | (_, Err(err), _) | (_, _, Err(err)) => {
            return Ok(Err(Box::new(FirewallProducerContractFailureDetail {
                check: FirewallProducerContractCheck::OutputKeyedDigestDeterminism,
                regression_case: case.clone(),
                diagnostic: format!("FirewallOutput::keyed_digest failed: {err}"),
            })));
        }
    }

    let mut resume_replays = 0_usize;
    if verify_settled_resume_by_key
        && case
            .plan_params
            .effect_mode()
            .performs_irreversible_effect()
    {
        match invoke_firewall(
            call_deps,
            FirewallCallParams {
                identifier,
                plan_params: case.plan_params,
            },
            FirewallCallPayload {
                idempotency_key: case.idempotency_key,
                envelope: FirewallInvocationEnvelope::ResumeByKey,
            },
        )
        .await
        {
            Ok(replayed) if replayed == fresh_output => {
                resume_replays = 1_usize;
            }
            Ok(_) => {
                return Ok(Err(Box::new(FirewallProducerContractFailureDetail {
                    check: FirewallProducerContractCheck::SettledResumeByKeyReplay,
                    regression_case: case.clone(),
                    diagnostic:
                        "settled ResumeByKey replay returned FirewallOutput differing from fresh outcome"
                            .to_owned(),
                })));
            }
            Err(err) => {
                return Ok(Err(Box::new(FirewallProducerContractFailureDetail {
                    check: FirewallProducerContractCheck::SettledResumeByKeyReplay,
                    regression_case: case.clone(),
                    diagnostic: format!("settled ResumeByKey replay returned error: {err}"),
                })));
            }
        }
    }

    Ok(Ok(resume_replays))
}

/// Reusable `Send`-future producer-contract verification runner verifying output conformity, `PrincipalId::decode_receipt`, `FirewallOutput::keyed_digest` determinism, and optional settled `ResumeByKey` replay (`SI-19`, `ST-06`).
pub fn run_firewall_producer_contract<'a>(
    deps: &'a FirewallProducerContractDeps,
    params: FirewallProducerContractParams,
    payload: FirewallProducerContractPayload,
) -> FirewallProducerContractFuture<'a> {
    Box::pin(async move {
        if params.samples_per_form < MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM
            || params.samples_per_form > MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM
        {
            return Err(FirewallProducerContractError::SampleCountOutOfBounds {
                actual: params.samples_per_form,
                min: MIN_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
                max: MAX_FIREWALL_CONTRACT_SAMPLES_PER_FORM,
            });
        }
        let Some(registered) = deps.call_deps.member(params.identifier) else {
            return Err(
                FirewallProducerContractError::UnregisteredTargetIdentifier {
                    identifier: params.identifier,
                },
            );
        };
        let declaration = registered.declaration().clone();
        let digest_secret = build_digest_secret()?;

        for case in &payload.regression_cases {
            let _ = rebuild_case_nonce(case)?;
        }

        let sample_batches = generate_producer_sample_batches(
            &declaration,
            params.samples_per_form,
            params.rng_seed,
        )
        .map_err(|detail| FirewallProducerContractError::SampleGenerationFailed { detail })?;

        let mut replayed_regression_cases = 0_usize;
        let mut verified_accepted_combinations = 0_usize;
        let mut verified_fresh_invocations = 0_usize;
        let mut verified_resume_replays = 0_usize;
        let mut seed_seq = 10_000_u64;

        for case in &payload.regression_cases {
            seed_seq = seed_seq.saturating_add(1);
            match verify_single_producer_case(
                &deps.call_deps,
                &declaration,
                case,
                &digest_secret,
                params.verify_settled_resume_by_key,
                seed_seq,
            )
            .await?
            {
                Ok(replays) => {
                    replayed_regression_cases = replayed_regression_cases.saturating_add(1);
                    verified_fresh_invocations = verified_fresh_invocations.saturating_add(1);
                    verified_resume_replays = verified_resume_replays.saturating_add(replays);
                }
                Err(failure) => return Err(FirewallProducerContractError::CheckFailed(failure)),
            }
        }

        for batch in &sample_batches {
            let _ = batch.combination;
            for case in &batch.cases {
                seed_seq = seed_seq.saturating_add(1);
                match verify_single_producer_case(
                    &deps.call_deps,
                    &declaration,
                    case,
                    &digest_secret,
                    params.verify_settled_resume_by_key,
                    seed_seq,
                )
                .await?
                {
                    Ok(replays) => {
                        verified_fresh_invocations = verified_fresh_invocations.saturating_add(1);
                        verified_resume_replays = verified_resume_replays.saturating_add(replays);
                    }
                    Err(mut failure) => {
                        let expected_check = failure.check;
                        for candidate in minimize_producer_candidates(case) {
                            seed_seq = seed_seq.saturating_add(1);
                            if let Ok(Err(shrunk_failure)) = verify_single_producer_case(
                                &deps.call_deps,
                                &declaration,
                                &candidate,
                                &digest_secret,
                                params.verify_settled_resume_by_key,
                                seed_seq,
                            )
                            .await
                                && shrunk_failure.check == expected_check
                            {
                                failure = shrunk_failure;
                                break;
                            }
                        }
                        return Err(FirewallProducerContractError::CheckFailed(failure));
                    }
                }
            }
            verified_accepted_combinations = verified_accepted_combinations.saturating_add(1);
        }

        Ok(FirewallProducerContractSuccessReturn {
            identifier: params.identifier,
            replayed_regression_cases,
            verified_accepted_combinations,
            verified_fresh_invocations,
            verified_resume_replays,
        })
    })
}
