//! Private `#[cfg(any(test, feature = "test-support"))]` unaccepted-descriptor, disallowed-scope, and out-of-bounds checks invoked by [`super::contract_consumer::run_ingest_consumer_contract`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKey, StageIdempotencyKeyConstructorParams,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    EscrowProvenanceFormDescriptor, EscrowProvenanceProductConstructorParamsOverrides,
    IngestAttestationSchemePolicy, IngestCallBudget, IngestCallBudgetConstructorParams,
    IngestDeclarationError, IngestMemberDeclaration, IngestOperationKind, IngestStagePlanParams,
    MIN_INGEST_RETRY_BACKOFF_MILLIS, ReleaseAttestationFormDescriptor,
    ReleaseAttestationProductConstructorParamsOverrides, UpstreamTarballFormDescriptor,
    UpstreamTarballProductConstructorParamsOverrides, UpstreamTarballSizeCeiling,
    UpstreamTarballSizeCeilingConstructorParams, build_escrow_provenance_product,
    build_release_attestation_product, build_upstream_tarball_product,
};
use crate::port::{IngestInput, IngestInvocationEnvelope, IngestPortParams, IngestPortPayload};

use super::contract_producer::{build_plan_for_declaration, encode_corpus_sample};
use super::interface::{
    IngestConsumerContractDeps, IngestConsumerContractError, IngestContractSeedCorpus,
};

pub(super) fn default_base_budget(
    declaration: &IngestMemberDeclaration,
) -> Result<IngestCallBudget, IngestConsumerContractError> {
    IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: declaration.min_deadline_millis(),
        max_attempts: 1,
        base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
    })
    .map_err(IngestConsumerContractError::CorpusEncoding)
}

async fn check_unaccepted_case(
    deps: &IngestConsumerContractDeps,
    port_params: IngestPortParams,
    execution_key: StageIdempotencyKey,
    input: IngestInput,
    refusal_cases_verified: &mut usize,
) -> Result<(), IngestConsumerContractError> {
    let presented_form = input.form_descriptor();
    let operation_kind = port_params.operation_kind();
    let outcome = deps
        .member
        .invoke(
            port_params,
            IngestPortPayload {
                stage_idempotency_key: execution_key,
                envelope: IngestInvocationEnvelope::Fresh(input),
            },
        )
        .await;
    if outcome.is_ok() {
        return Err(IngestConsumerContractError::UnacceptedDescriptorAdmitted {
            operation_kind,
            presented_form,
        });
    }
    *refusal_cases_verified = refusal_cases_verified.saturating_add(1);
    Ok(())
}

pub(super) async fn run_unaccepted_descriptors_and_scopes(
    deps: &IngestConsumerContractDeps,
    declaration: &IngestMemberDeclaration,
    corpus: &IngestContractSeedCorpus,
    refusal_cases_verified: &mut usize,
) -> Result<(), IngestConsumerContractError> {
    let Some(&admitted_policy) = declaration.admitted_scheme_policies().iter().next() else {
        return Ok(());
    };
    let budget = default_base_budget(declaration)?;
    let ceiling = declaration.min_tarball_ceiling();
    let key = corpus.stage_execution_key;

    let fetch_plan = build_plan_for_declaration(
        declaration,
        IngestOperationKind::FetchUpstreamTarball,
        admitted_policy,
        ceiling,
        budget,
    );
    let attest_plan = build_plan_for_declaration(
        declaration,
        IngestOperationKind::VerifyReleaseAttestation,
        admitted_policy,
        ceiling,
        budget,
    );
    let escrow_plan = build_plan_for_declaration(
        declaration,
        IngestOperationKind::BindEscrowProvenance,
        admitted_policy,
        ceiling,
        budget,
    );

    let output_arm_inputs = [
        (
            fetch_plan,
            IngestInput::TarballFetchRequest(build_upstream_tarball_product(
                UpstreamTarballProductConstructorParamsOverrides {
                    form_descriptor: Some(UpstreamTarballFormDescriptor::VerifiedTarball {
                        source_id: declaration.identifier(),
                        namespace: declaration.namespace(),
                        tarball_ceiling: ceiling,
                        mutability_posture: declaration.mutability_posture(),
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    }),
                    view: None,
                },
            )),
        ),
        (
            attest_plan,
            IngestInput::AttestationVerificationQuery(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides {
                    form_descriptor: Some(ReleaseAttestationFormDescriptor::ValidatedAttestation {
                        source_id: declaration.identifier(),
                        namespace: declaration.namespace(),
                        scheme_policy: admitted_policy,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                    }),
                    view: None,
                },
            )),
        ),
        (
            escrow_plan,
            IngestInput::EscrowProvenanceBindingInput(build_escrow_provenance_product(
                EscrowProvenanceProductConstructorParamsOverrides {
                    form_descriptor: Some(EscrowProvenanceFormDescriptor::EscrowRecord {
                        source_id: declaration.identifier(),
                        namespace: declaration.namespace(),
                        scheme_policy: admitted_policy,
                        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
                        deployment_id_form: escrow_plan.deployment_id_form,
                        parameter_set_form: escrow_plan.parameter_set_form,
                        authority_posture: escrow_plan.authority_posture,
                    }),
                    view: None,
                },
            )),
        ),
    ];
    for (plan_params, bad_input) in output_arm_inputs {
        check_unaccepted_case(
            deps,
            IngestPortParams { plan_params },
            key,
            bad_input,
            refusal_cases_verified,
        )
        .await?;
    }

    let valid_fetch = encode_corpus_sample(
        IngestPortParams {
            plan_params: fetch_plan,
        },
        corpus,
        admitted_policy,
        0,
    )
    .map_err(IngestConsumerContractError::CorpusEncoding)?
    .input;
    let valid_attest = encode_corpus_sample(
        IngestPortParams {
            plan_params: attest_plan,
        },
        corpus,
        admitted_policy,
        0,
    )
    .map_err(IngestConsumerContractError::CorpusEncoding)?
    .input;
    let valid_escrow = encode_corpus_sample(
        IngestPortParams {
            plan_params: escrow_plan,
        },
        corpus,
        admitted_policy,
        0,
    )
    .map_err(IngestConsumerContractError::CorpusEncoding)?
    .input;

    let cross_wired_and_protocol = [
        (fetch_plan, valid_attest.clone()),
        (attest_plan, valid_escrow),
        (escrow_plan, valid_fetch.clone()),
        (
            IngestStagePlanParams {
                tls_profile_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                ..fetch_plan
            },
            valid_fetch.clone(),
        ),
        (
            IngestStagePlanParams {
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
                ..attest_plan
            },
            valid_attest.clone(),
        ),
    ];
    for (plan_params, input) in cross_wired_and_protocol {
        check_unaccepted_case(
            deps,
            IngestPortParams { plan_params },
            key,
            input,
            refusal_cases_verified,
        )
        .await?;
    }

    for unconfigured in IngestAttestationSchemePolicy::ALL {
        if !declaration
            .admitted_scheme_policies()
            .contains(&unconfigured)
        {
            let unconfigured_plan = IngestStagePlanParams {
                scheme_policy: unconfigured,
                ..attest_plan
            };
            check_unaccepted_case(
                deps,
                IngestPortParams {
                    plan_params: unconfigured_plan,
                },
                key,
                valid_attest.clone(),
                refusal_cases_verified,
            )
            .await?;
        }
    }

    let disallowed_scopes = [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];
    for scope_kind in disallowed_scopes {
        let disallowed_key = StageIdempotencyKey::try_new(StageIdempotencyKeyConstructorParams {
            scope_kind,
            correlation_id: *corpus.stage_execution_key.correlation_id(),
            stage_identity_digest: *corpus.stage_execution_key.stage_identity_digest(),
            issued_at_unix_millis: corpus.stage_execution_key.issued_at_unix_millis(),
        })
        .map_err(|err| {
            IngestConsumerContractError::CorpusEncoding(
                IngestDeclarationError::IdempotencyPrimitive(err),
            )
        })?;
        let outcome = deps
            .member
            .invoke(
                IngestPortParams {
                    plan_params: fetch_plan,
                },
                IngestPortPayload {
                    stage_idempotency_key: disallowed_key,
                    envelope: IngestInvocationEnvelope::Fresh(valid_fetch.clone()),
                },
            )
            .await;
        if outcome.is_ok() {
            return Err(IngestConsumerContractError::DisallowedScopeAdmitted { scope_kind });
        }
        *refusal_cases_verified = refusal_cases_verified.saturating_add(1);
    }

    Ok(())
}

async fn check_oob_fetch_plan(
    deps: &IngestConsumerContractDeps,
    plan_params: IngestStagePlanParams,
    corpus: &IngestContractSeedCorpus,
    policy: IngestAttestationSchemePolicy,
    refusal_cases_verified: &mut usize,
) -> Result<(), IngestConsumerContractError> {
    let port_params = IngestPortParams { plan_params };
    let input = encode_corpus_sample(port_params, corpus, policy, 0)
        .map_err(IngestConsumerContractError::CorpusEncoding)?
        .input;
    let outcome = deps
        .member
        .invoke(
            port_params,
            IngestPortPayload {
                stage_idempotency_key: corpus.stage_execution_key,
                envelope: IngestInvocationEnvelope::Fresh(input),
            },
        )
        .await;
    if outcome.is_ok() {
        return Err(IngestConsumerContractError::OutOfBoundsPlanAdmitted {
            operation_kind: plan_params.operation_kind,
        });
    }
    *refusal_cases_verified = refusal_cases_verified.saturating_add(1);
    Ok(())
}

pub(super) async fn run_outside_declared_bounds(
    deps: &IngestConsumerContractDeps,
    declaration: &IngestMemberDeclaration,
    corpus: &IngestContractSeedCorpus,
    refusal_cases_verified: &mut usize,
) -> Result<(), IngestConsumerContractError> {
    let Some(&admitted_policy) = declaration.admitted_scheme_policies().iter().next() else {
        return Ok(());
    };
    let valid_budget = default_base_budget(declaration)?;
    let valid_ceiling = declaration.min_tarball_ceiling();

    let mut oob_plans: Vec<IngestStagePlanParams> = Vec::new();
    if let Some(below_bytes) = declaration.min_tarball_ceiling().max_bytes().checked_sub(1)
        && let Ok(below_ceiling) =
            UpstreamTarballSizeCeiling::try_new(UpstreamTarballSizeCeilingConstructorParams {
                max_bytes: below_bytes,
            })
    {
        oob_plans.push(build_plan_for_declaration(
            declaration,
            IngestOperationKind::FetchUpstreamTarball,
            admitted_policy,
            below_ceiling,
            valid_budget,
        ));
    }
    if let Some(above_bytes) = declaration.max_tarball_ceiling().max_bytes().checked_add(1)
        && let Ok(above_ceiling) =
            UpstreamTarballSizeCeiling::try_new(UpstreamTarballSizeCeilingConstructorParams {
                max_bytes: above_bytes,
            })
    {
        oob_plans.push(build_plan_for_declaration(
            declaration,
            IngestOperationKind::FetchUpstreamTarball,
            admitted_policy,
            above_ceiling,
            valid_budget,
        ));
    }
    if let Some(below_deadline) = declaration.min_deadline_millis().checked_sub(1)
        && let Ok(below_budget) = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
            deadline_millis: below_deadline,
            max_attempts: 1,
            base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
        })
    {
        oob_plans.push(build_plan_for_declaration(
            declaration,
            IngestOperationKind::FetchUpstreamTarball,
            admitted_policy,
            valid_ceiling,
            below_budget,
        ));
    }
    if let Some(above_deadline) = declaration.max_deadline_millis().checked_add(1)
        && let Ok(above_budget) = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
            deadline_millis: above_deadline,
            max_attempts: 1,
            base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
        })
    {
        oob_plans.push(build_plan_for_declaration(
            declaration,
            IngestOperationKind::FetchUpstreamTarball,
            admitted_policy,
            valid_ceiling,
            above_budget,
        ));
    }
    if let Some(above_attempts) = declaration.max_retry_attempts().checked_add(1)
        && let Ok(above_budget) = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
            deadline_millis: declaration.max_deadline_millis(),
            max_attempts: above_attempts,
            base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
        })
    {
        oob_plans.push(build_plan_for_declaration(
            declaration,
            IngestOperationKind::FetchUpstreamTarball,
            admitted_policy,
            valid_ceiling,
            above_budget,
        ));
    }

    for plan in oob_plans {
        check_oob_fetch_plan(deps, plan, corpus, admitted_policy, refusal_cases_verified).await?;
    }
    Ok(())
}
