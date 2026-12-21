//! Reusable `test-support` producer contract runner [`run_redirect_producer_contract`] for [`super`].

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;
use proptest::prelude::{BoxedStrategy, Just, Strategy};
use protocol_products::deployment_identity::arb_principal_id_for_form;
use protocol_products::merkle_commitment::{MerkleRootProduct, arb_merkle_root_product};

use crate::acceptance::{RedirectAcceptanceDeps, RedirectAcceptanceParams, accept_redirect};
use crate::declaration::{
    MAX_REDIRECT_LOOPBACK_PORT, MIN_REDIRECT_LOOPBACK_PORT, RedirectConsentSlotForm,
    RedirectExecutionPayload, RedirectIdentifier, RedirectInputSlotForms,
    RedirectInvocationEnvelope, RedirectLoopbackPort, RedirectMemberDeclaration,
    RedirectOperationKind, RedirectPresenceNonceLength, RedirectPresenceNonceLengthParams,
    RedirectScopeForm,
};

use super::call_impl::call_redirect;
use super::contract_core::{
    DEFAULT_LOOPBACK_PORT_U16, FreshPayloadSpec, SampledRedirectProducts, boundary_loopback_ports,
    boundary_nonce_lengths, build_fresh_payload, build_plan_params, enumerate_accepted_scope_forms,
    generate_seeded_samples, increment_verified, isolated_call_deps, loopback_port,
    next_execution_key, violation,
};
use super::interface::RedirectCallParams;
use super::interface_contract::{
    RedirectContractCheck, RedirectContractRunnerDeps, RedirectContractRunnerFuture,
    RedirectContractRunnerParams, RedirectContractRunnerPayload, RedirectContractSuccessReturn,
    RedirectContractViolation,
};

const STREAM_PRODUCER_SAMPLES: u64 = 0x5052_4F44_0001_u64;
const STREAM_PRODUCER_REGRESSION: u64 = 0x5052_4F44_0002_u64;

#[derive(Clone, Debug)]
struct ProducerSampleSpec {
    scope_form: RedirectScopeForm,
    port_raw: u16,
    sampled: SampledRedirectProducts,
}

fn arb_producer_sample_spec(
    accepted_forms: &[RedirectScopeForm],
    fallback_form: RedirectScopeForm,
    min_nonce: usize,
    max_nonce: usize,
) -> BoxedStrategy<ProducerSampleSpec> {
    let forms = accepted_forms.to_vec();
    let max_idx = forms.len().saturating_sub(1);
    (
        0_usize..=max_idx,
        MIN_REDIRECT_LOOPBACK_PORT..=MAX_REDIRECT_LOOPBACK_PORT,
        proptest::collection::vec(1_u8..=u8::MAX, min_nonce..=max_nonce),
    )
        .prop_flat_map(move |(scope_index, port_raw, nonce_bytes)| {
            let scope_form = forms.get(scope_index).copied().unwrap_or(fallback_form);
            let principal_strat = arb_principal_id_for_form(scope_form.principal_form);
            let dir_strat: BoxedStrategy<Option<MerkleRootProduct>> =
                match scope_form.scoped_binding.directory_root_form() {
                    Some(dir_form) => arb_merkle_root_product(dir_form.into_merkle_root_form())
                        .prop_map(Some)
                        .boxed(),
                    None => Just(None).boxed(),
                };
            (principal_strat, dir_strat).prop_map(move |(authorizing_principal, directory_root)| {
                ProducerSampleSpec {
                    scope_form,
                    port_raw,
                    sampled: SampledRedirectProducts {
                        authorizing_principal,
                        directory_root,
                        nonce_bytes: nonce_bytes.clone(),
                    },
                }
            })
        })
        .boxed()
}

struct ProducerScenario {
    scope_form: RedirectScopeForm,
    port: RedirectLoopbackPort,
    nonce_length: RedirectPresenceNonceLength,
    fill_byte: u8,
    sampled: Option<SampledRedirectProducts>,
    seed: [u8; 32],
}

fn compute_expected_output_forms(
    declaration: &RedirectMemberDeclaration,
    plan_params: crate::declaration::RedirectStagePlanParams,
    execution_scope: ExecutionIdempotencyScopeKind,
    input_forms: RedirectInputSlotForms,
    label: &str,
) -> Result<crate::declaration::RedirectOutputSlotForms, RedirectContractViolation> {
    accept_redirect(
        &RedirectAcceptanceDeps,
        RedirectAcceptanceParams {
            declaration,
            plan_params,
            execution_scope: Some(execution_scope),
        },
        input_forms,
    )
    .map_err(|refusal| {
        violation(
            RedirectContractCheck::AcceptedFormComputation,
            declaration.identifier(),
            format!("accept_redirect refused declared {label} form: {refusal}"),
        )
    })
}

struct TransitionParams<'a> {
    member: RedirectIdentifier,
    scenario: &'a ProducerScenario,
    plan_params: crate::declaration::RedirectStagePlanParams,
    scope_kind: ExecutionIdempotencyScopeKind,
    consent_form: RedirectConsentSlotForm,
    prior_snapshot: Option<&'a crate::declaration::RedirectBackupSnapshot>,
    expected_forms: &'a crate::declaration::RedirectOutputSlotForms,
    check: RedirectContractCheck,
    label: &'static str,
}

async fn invoke_transition(
    call_deps: &super::interface::RedirectCallDeps,
    params: TransitionParams<'_>,
    key_counter: &mut u64,
    cases_verified: &mut usize,
) -> Result<
    (
        boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
        crate::declaration::RedirectOutput,
    ),
    RedirectContractViolation,
> {
    let key = next_execution_key(
        params.scenario.seed,
        key_counter,
        params.scope_kind,
        params.check,
        params.member,
    )?;
    let payload = build_fresh_payload(
        FreshPayloadSpec {
            scope_form: params.scenario.scope_form,
            port: params.scenario.port,
            key,
            consent_form: params.consent_form,
            prior_snapshot: params.prior_snapshot,
            fill_byte: params.scenario.fill_byte,
            sampled: params.scenario.sampled.as_ref(),
        },
        params.check,
        params.member,
    )?;
    let output = call_redirect(
        call_deps,
        RedirectCallParams {
            identifier: params.member,
            plan_params: params.plan_params,
        },
        payload,
    )
    .await
    .map_err(|err| {
        violation(
            params.check,
            params.member,
            format!("{} call failed: {err}", params.label),
        )
    })?;
    let _ = output
        .verify_receipt(params.expected_forms)
        .map_err(|err| {
            violation(
                params.check,
                params.member,
                format!("{} verify_receipt failed: {err}", params.label),
            )
        })?;
    increment_verified(cases_verified, params.check, params.member)?;
    Ok((key, output))
}

async fn apply_on_isolated_instance(
    deps: &RedirectContractRunnerDeps,
    member: RedirectIdentifier,
    scenario: &ProducerScenario,
    apply_plan: crate::declaration::RedirectStagePlanParams,
    expected_apply: &crate::declaration::RedirectOutputSlotForms,
    key_counter: &mut u64,
    cases_verified: &mut usize,
) -> Result<
    (
        super::interface::RedirectCallDeps,
        boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey,
        crate::declaration::RedirectOutput,
    ),
    RedirectContractViolation,
> {
    let call_deps = isolated_call_deps(deps, member);
    let (apply_key, output) = invoke_transition(
        &call_deps,
        TransitionParams {
            member,
            scenario,
            plan_params: apply_plan,
            scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            consent_form: RedirectConsentSlotForm::PresenceConfirmed {
                nonce_length: scenario.nonce_length,
            },
            prior_snapshot: None,
            expected_forms: expected_apply,
            check: RedirectContractCheck::ForwardApplyEmission,
            label: "BackupAndApply",
        },
        key_counter,
        cases_verified,
    )
    .await?;
    Ok((call_deps, apply_key, output))
}

async fn verify_producer_scenario(
    deps: &RedirectContractRunnerDeps,
    declaration: &RedirectMemberDeclaration,
    scenario: ProducerScenario,
    key_counter: &mut u64,
    cases_verified: &mut usize,
) -> Result<(), RedirectContractViolation> {
    let member = declaration.identifier();
    let apply_plan = build_plan_params(
        declaration,
        RedirectOperationKind::BackupAndApply,
        scenario.scope_form,
        scenario.port,
    );
    let comp_plan = build_plan_params(
        declaration,
        RedirectOperationKind::CompensateRestore,
        scenario.scope_form,
        scenario.port,
    );
    let finalize_plan = build_plan_params(
        declaration,
        RedirectOperationKind::FinalizeRedirect,
        scenario.scope_form,
        scenario.port,
    );
    let presence_consent = RedirectConsentSlotForm::PresenceConfirmed {
        nonce_length: scenario.nonce_length,
    };

    let expected_apply = compute_expected_output_forms(
        declaration,
        apply_plan,
        ExecutionIdempotencyScopeKind::StageExecution,
        RedirectInputSlotForms {
            scope_target: scenario.scope_form,
            consent_nonce: presence_consent,
            prior_snapshot: None,
        },
        "BackupAndApply",
    )?;
    let expected_comp_saga = compute_expected_output_forms(
        declaration,
        comp_plan,
        ExecutionIdempotencyScopeKind::SagaCompensation,
        RedirectInputSlotForms {
            scope_target: scenario.scope_form,
            consent_nonce: RedirectConsentSlotForm::SagaGoverned,
            prior_snapshot: Some(expected_apply.backup_snapshot_form),
        },
        "SagaGoverned CompensateRestore",
    )?;
    let expected_comp_presence = compute_expected_output_forms(
        declaration,
        comp_plan,
        ExecutionIdempotencyScopeKind::StageExecution,
        RedirectInputSlotForms {
            scope_target: scenario.scope_form,
            consent_nonce: presence_consent,
            prior_snapshot: Some(expected_apply.backup_snapshot_form),
        },
        "PresenceConfirmed CompensateRestore",
    )?;
    let expected_finalize = compute_expected_output_forms(
        declaration,
        finalize_plan,
        ExecutionIdempotencyScopeKind::SagaFinalizer,
        RedirectInputSlotForms {
            scope_target: scenario.scope_form,
            consent_nonce: RedirectConsentSlotForm::SagaGoverned,
            prior_snapshot: Some(expected_apply.backup_snapshot_form),
        },
        "FinalizeRedirect",
    )?;
    let expected_revert = compute_expected_output_forms(
        declaration,
        comp_plan,
        ExecutionIdempotencyScopeKind::SagaCompensation,
        RedirectInputSlotForms {
            scope_target: scenario.scope_form,
            consent_nonce: RedirectConsentSlotForm::SagaGoverned,
            prior_snapshot: Some(expected_finalize.backup_snapshot_form),
        },
        "post-finalize CompensateRestore",
    )?;

    // Instance 1: BackupAndApply -> ResumeByKey replay -> SagaGoverned CompensateRestore.
    let (call_deps_one, apply_key_one, apply_out_one) = apply_on_isolated_instance(
        deps,
        member,
        &scenario,
        apply_plan,
        &expected_apply,
        key_counter,
        cases_verified,
    )
    .await?;

    let replayed_out = call_redirect(
        &call_deps_one,
        RedirectCallParams {
            identifier: member,
            plan_params: apply_plan,
        },
        RedirectExecutionPayload {
            idempotency_key: apply_key_one,
            envelope: RedirectInvocationEnvelope::ResumeByKey,
        },
    )
    .await
    .map_err(|err| {
        violation(
            RedirectContractCheck::ResumeByKeyReplay,
            member,
            format!("ResumeByKey replay failed: {err}"),
        )
    })?;
    let _ = replayed_out
        .verify_receipt(&expected_apply)
        .map_err(|err| {
            violation(
                RedirectContractCheck::ResumeByKeyReplay,
                member,
                format!("ResumeByKey verify_receipt failed: {err}"),
            )
        })?;
    if replayed_out != apply_out_one {
        return Err(violation(
            RedirectContractCheck::ResumeByKeyReplay,
            member,
            "ResumeByKey output diverged from initial BackupAndApply output".to_owned(),
        ));
    }
    increment_verified(
        cases_verified,
        RedirectContractCheck::ResumeByKeyReplay,
        member,
    )?;

    let _ = invoke_transition(
        &call_deps_one,
        TransitionParams {
            member,
            scenario: &scenario,
            plan_params: comp_plan,
            scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
            consent_form: RedirectConsentSlotForm::SagaGoverned,
            prior_snapshot: Some(&apply_out_one.backup_snapshot),
            expected_forms: &expected_comp_saga,
            check: RedirectContractCheck::ProvisionalCompensateEmission,
            label: "SagaGoverned CompensateRestore",
        },
        key_counter,
        cases_verified,
    )
    .await?;

    // Instance 2: BackupAndApply -> PresenceConfirmed CompensateRestore.
    let (call_deps_two, _, apply_out_two) = apply_on_isolated_instance(
        deps,
        member,
        &scenario,
        apply_plan,
        &expected_apply,
        key_counter,
        cases_verified,
    )
    .await?;
    let _ = invoke_transition(
        &call_deps_two,
        TransitionParams {
            member,
            scenario: &scenario,
            plan_params: comp_plan,
            scope_kind: ExecutionIdempotencyScopeKind::StageExecution,
            consent_form: presence_consent,
            prior_snapshot: Some(&apply_out_two.backup_snapshot),
            expected_forms: &expected_comp_presence,
            check: RedirectContractCheck::ProvisionalCompensateEmission,
            label: "PresenceConfirmed CompensateRestore",
        },
        key_counter,
        cases_verified,
    )
    .await?;

    // Instance 3: BackupAndApply -> FinalizeRedirect -> CompensateRestore revert.
    let (call_deps_three, _, apply_out_three) = apply_on_isolated_instance(
        deps,
        member,
        &scenario,
        apply_plan,
        &expected_apply,
        key_counter,
        cases_verified,
    )
    .await?;
    let (_, finalize_out) = invoke_transition(
        &call_deps_three,
        TransitionParams {
            member,
            scenario: &scenario,
            plan_params: finalize_plan,
            scope_kind: ExecutionIdempotencyScopeKind::SagaFinalizer,
            consent_form: RedirectConsentSlotForm::SagaGoverned,
            prior_snapshot: Some(&apply_out_three.backup_snapshot),
            expected_forms: &expected_finalize,
            check: RedirectContractCheck::FinalizerAndRevertEmission,
            label: "FinalizeRedirect",
        },
        key_counter,
        cases_verified,
    )
    .await?;
    let _ = invoke_transition(
        &call_deps_three,
        TransitionParams {
            member,
            scenario: &scenario,
            plan_params: comp_plan,
            scope_kind: ExecutionIdempotencyScopeKind::SagaCompensation,
            consent_form: RedirectConsentSlotForm::SagaGoverned,
            prior_snapshot: Some(&finalize_out.backup_snapshot),
            expected_forms: &expected_revert,
            check: RedirectContractCheck::FinalizerAndRevertEmission,
            label: "post-finalize CompensateRestore",
        },
        key_counter,
        cases_verified,
    )
    .await?;
    Ok(())
}

fn materialize_sample_scenario(
    sample: ProducerSampleSpec,
    seed: [u8; 32],
    member: RedirectIdentifier,
) -> Result<ProducerScenario, RedirectContractViolation> {
    let port = loopback_port(
        sample.port_raw,
        RedirectContractCheck::AcceptedFormComputation,
        member,
    )?;
    let nonce_length = RedirectPresenceNonceLength::try_new(RedirectPresenceNonceLengthParams {
        declared_byte_length: sample.sampled.nonce_bytes.len(),
    })
    .map_err(|err| {
        violation(
            RedirectContractCheck::AcceptedFormComputation,
            member,
            format!("generated nonce length invalid: {err}"),
        )
    })?;
    Ok(ProducerScenario {
        scope_form: sample.scope_form,
        port,
        nonce_length,
        fill_byte: 0x2F_u8,
        sampled: Some(sample.sampled),
        seed,
    })
}

/// Runs the reusable producer contract over `params.declaration` via [`super::call_redirect`], generating deterministic seeded `proptest` batches synchronously before `.await` (`SI-07`, `IC-06`).
pub fn run_redirect_producer_contract<'a>(
    deps: &'a RedirectContractRunnerDeps,
    params: RedirectContractRunnerParams<'a>,
    payload: RedirectContractRunnerPayload,
) -> RedirectContractRunnerFuture<'a> {
    let declaration = params.declaration;
    let member = declaration.identifier();
    let accepted_forms = enumerate_accepted_scope_forms(declaration);

    let prebuilt: Result<Vec<ProducerScenario>, RedirectContractViolation> = (|| {
        let Some(&first_form) = accepted_forms.first() else {
            return Err(violation(
                RedirectContractCheck::AcceptedFormComputation,
                member,
                "declaration yielded zero accepted scope forms".to_owned(),
            ));
        };
        let min_nonce = declaration.min_presence_nonce_bytes().get();
        let max_nonce = declaration.max_presence_nonce_bytes().get();
        let mut scenarios = Vec::new();

        for (idx, case) in payload.regression_cases.iter().enumerate() {
            let stream_tag =
                STREAM_PRODUCER_REGRESSION.wrapping_add(u64::try_from(idx).unwrap_or(0));
            let mut samples =
                generate_seeded_samples(case.seed, stream_tag, 1, case.check, member, || {
                    arb_producer_sample_spec(&accepted_forms, first_form, min_nonce, max_nonce)
                })?;
            if let Some((_, sample)) = samples.pop() {
                scenarios.push(materialize_sample_scenario(sample, case.seed, member)?);
            }
        }

        let default_port = loopback_port(
            DEFAULT_LOOPBACK_PORT_U16,
            RedirectContractCheck::AcceptedFormComputation,
            member,
        )?;
        let default_nonce = declaration.min_presence_nonce_bytes();
        for (idx, &scope_form) in accepted_forms.iter().enumerate() {
            let fill =
                u8::try_from(idx.checked_rem(254).unwrap_or(0).saturating_add(1)).unwrap_or(1_u8);
            scenarios.push(ProducerScenario {
                scope_form,
                port: default_port,
                nonce_length: default_nonce,
                fill_byte: fill,
                sampled: None,
                seed: params.seed,
            });
        }

        let ports =
            boundary_loopback_ports(RedirectContractCheck::AcceptedFormComputation, member)?;
        let nonce_bounds = boundary_nonce_lengths(declaration);
        for port in ports {
            for &nonce_length in &nonce_bounds {
                scenarios.push(ProducerScenario {
                    scope_form: first_form,
                    port,
                    nonce_length,
                    fill_byte: 0x3A_u8,
                    sampled: None,
                    seed: params.seed,
                });
            }
        }

        let seeded = generate_seeded_samples(
            params.seed,
            STREAM_PRODUCER_SAMPLES,
            params.sample_count,
            RedirectContractCheck::AcceptedFormComputation,
            member,
            || arb_producer_sample_spec(&accepted_forms, first_form, min_nonce, max_nonce),
        )?;
        for (_, sample) in seeded {
            scenarios.push(materialize_sample_scenario(sample, params.seed, member)?);
        }
        Ok(scenarios)
    })();

    Box::pin(async move {
        let scenarios = prebuilt?;
        let mut key_counter: u64 = 1;
        let mut cases_verified: usize = 0;
        for scenario in scenarios {
            verify_producer_scenario(
                deps,
                declaration,
                scenario,
                &mut key_counter,
                &mut cases_verified,
            )
            .await?;
        }
        Ok(RedirectContractSuccessReturn { cases_verified })
    })
}
