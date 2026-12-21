//! Reusable `test-support` four-slot producer-contract runner [`run_ingest_producer_contract`] and shared contract-corpus helpers for [`super`].

use std::collections::{BTreeMap, BTreeSet};

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::acceptance::{
    IngestAcceptanceDeps, IngestAcceptanceInputForms, IngestAcceptanceParams,
    IngestAcceptancePayload, admit_ingest_composition,
};
use crate::declaration::{
    DecodeEscrowProvenanceParams, DecodeReleaseAttestationParams, DecodeUpstreamTarballParams,
    EscrowProvenanceProduct, EscrowProvenanceProductConstructorParams, EscrowProvenanceView,
    IngestAttestationSchemePolicy, IngestCallBudget, IngestCallBudgetConstructorParams,
    IngestDeclarationError, IngestMemberDeclaration, IngestOperationKind, IngestStagePlanParams,
    MAX_INGEST_RETRY_BACKOFF_MILLIS, MIN_INGEST_RETRY_BACKOFF_MILLIS, ReleaseAttestationProduct,
    ReleaseAttestationProductConstructorParams, ReleaseAttestationView, UpstreamTarballProduct,
    UpstreamTarballProductConstructorParams, UpstreamTarballSizeCeiling,
    UpstreamTarballSizeCeilingConstructorParams, UpstreamTarballView,
};
use crate::port::{
    IngestInput, IngestInputFormDescriptor, IngestInvocationEnvelope, IngestOutput,
    IngestOutputFormDescriptor, IngestPortParams, IngestPortPayload,
};

use super::dispatch::to_received_slot_form;
use super::interface::{
    IngestContractSeedCorpus, IngestProducerContractCheck, IngestProducerContractDeps,
    IngestProducerContractError, IngestProducerContractFuture, IngestProducerContractParams,
    IngestProducerContractPayload, IngestProducerContractSuccess,
};
use super::interface_contract::{
    ContractPlanCase, ContractPlanCasesReturn, CorpusCoverageCheckReturn, CorpusSeedView,
    EncodedCorpusSample, EncodedCorpusSampleReturn, MissingCorpusCoverage,
};

pub(super) fn check_corpus_coverage(
    declaration: &IngestMemberDeclaration,
    corpus: &IngestContractSeedCorpus,
) -> CorpusCoverageCheckReturn {
    for &policy in declaration.admitted_scheme_policies() {
        for operation_kind in IngestOperationKind::ALL {
            let covered = match operation_kind {
                IngestOperationKind::FetchUpstreamTarball => !corpus.tarball_requests.is_empty(),
                IngestOperationKind::VerifyReleaseAttestation => corpus
                    .attestation_queries
                    .get(&policy)
                    .is_some_and(|entries| !entries.is_empty()),
                IngestOperationKind::BindEscrowProvenance => corpus
                    .escrow_inputs
                    .get(&policy)
                    .is_some_and(|entries| !entries.is_empty()),
            };
            if !covered {
                return Err(MissingCorpusCoverage {
                    missing_operation: operation_kind,
                    missing_policy: policy,
                });
            }
        }
    }
    Ok(())
}

pub(super) fn build_plan_for_declaration(
    declaration: &IngestMemberDeclaration,
    operation_kind: IngestOperationKind,
    scheme_policy: IngestAttestationSchemePolicy,
    tarball_ceiling: UpstreamTarballSizeCeiling,
    call_budget: IngestCallBudget,
) -> IngestStagePlanParams {
    let tls_profile_form = declaration
        .accepted_tls_profile_forms()
        .iter()
        .next()
        .copied()
        .unwrap_or(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint);
    let commitment_scheme = declaration
        .accepted_commitment_schemes()
        .iter()
        .next()
        .copied()
        .unwrap_or(CommitmentSchemeId::CtMerkle512_4kV1);
    let deployment_id_form = declaration
        .accepted_deployment_id_forms()
        .iter()
        .next()
        .copied()
        .unwrap_or(DeploymentIdFormDescriptor::CanonicalBytes64);
    let parameter_set_form = declaration
        .accepted_parameter_set_forms()
        .iter()
        .next()
        .copied()
        .unwrap_or(ParameterSetDigestFormDescriptor::CanonicalBytes64);
    IngestStagePlanParams {
        operation_kind,
        source_id: declaration.identifier(),
        namespace: declaration.namespace(),
        scheme_policy,
        tarball_ceiling,
        call_budget,
        mutability_posture: declaration.mutability_posture(),
        tls_profile_form,
        commitment_scheme,
        deployment_id_form,
        parameter_set_form,
        authority_posture: declaration.authority_posture(),
    }
}

pub(super) fn boundary_plans_for(
    declaration: &IngestMemberDeclaration,
    operation_kind: IngestOperationKind,
    policy: IngestAttestationSchemePolicy,
    corpus: &IngestContractSeedCorpus,
) -> ContractPlanCasesReturn {
    let min_ceiling = declaration.min_tarball_ceiling();
    let max_ceiling = declaration.max_tarball_ceiling();
    let min_deadline = declaration.min_deadline_millis();
    let max_deadline = declaration.max_deadline_millis();
    let max_retries = declaration.max_retry_attempts();

    let min_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: min_deadline,
        max_attempts: 1,
        base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
    })?;
    let max_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: max_deadline,
        max_attempts: max_retries,
        base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
    })?;

    let mut out = vec![
        ContractPlanCase {
            plan_params: build_plan_for_declaration(
                declaration,
                operation_kind,
                policy,
                min_ceiling,
                min_budget,
            ),
            execution_key: corpus.stage_execution_key,
        },
        ContractPlanCase {
            plan_params: build_plan_for_declaration(
                declaration,
                operation_kind,
                policy,
                max_ceiling,
                max_budget,
            ),
            execution_key: corpus.inner_call_key,
        },
    ];
    if min_ceiling != max_ceiling || min_deadline != max_deadline || max_retries > 1 {
        out.push(ContractPlanCase {
            plan_params: build_plan_for_declaration(
                declaration,
                operation_kind,
                policy,
                min_ceiling,
                max_budget,
            ),
            execution_key: corpus.stage_execution_key,
        });
        out.push(ContractPlanCase {
            plan_params: build_plan_for_declaration(
                declaration,
                operation_kind,
                policy,
                max_ceiling,
                min_budget,
            ),
            execution_key: corpus.inner_call_key,
        });
    }
    Ok(out)
}

pub(super) fn encode_corpus_sample<'a>(
    port_params: IngestPortParams,
    corpus: &'a IngestContractSeedCorpus,
    policy: IngestAttestationSchemePolicy,
    sample_index: usize,
) -> EncodedCorpusSampleReturn<'a> {
    match port_params.expected_input_form() {
        IngestInputFormDescriptor::TarballFetch(form_descriptor) => {
            let len = corpus.tarball_requests.len();
            let idx = sample_index.checked_rem(len).unwrap_or(0);
            let Some(view) = corpus.tarball_requests.get(idx) else {
                return Err(IngestDeclarationError::IncompleteMemberDeclaration);
            };
            let product =
                UpstreamTarballProduct::try_new(UpstreamTarballProductConstructorParams {
                    form_descriptor,
                    view: UpstreamTarballView::FetchRequest(view.clone()),
                })?;
            Ok(EncodedCorpusSample {
                input: IngestInput::TarballFetchRequest(product),
                seed_view: CorpusSeedView::Tarball(view),
            })
        }
        IngestInputFormDescriptor::AttestationQuery(form_descriptor) => {
            let Some(entries) = corpus.attestation_queries.get(&policy) else {
                return Err(IngestDeclarationError::IncompleteMemberDeclaration);
            };
            let idx = sample_index.checked_rem(entries.len()).unwrap_or(0);
            let Some(view) = entries.get(idx) else {
                return Err(IngestDeclarationError::IncompleteMemberDeclaration);
            };
            let product =
                ReleaseAttestationProduct::try_new(ReleaseAttestationProductConstructorParams {
                    form_descriptor,
                    view: ReleaseAttestationView::VerificationQuery(view.clone()),
                })?;
            Ok(EncodedCorpusSample {
                input: IngestInput::AttestationVerificationQuery(product),
                seed_view: CorpusSeedView::Attestation(view),
            })
        }
        IngestInputFormDescriptor::EscrowBinding(form_descriptor) => {
            let Some(entries) = corpus.escrow_inputs.get(&policy) else {
                return Err(IngestDeclarationError::IncompleteMemberDeclaration);
            };
            let idx = sample_index.checked_rem(entries.len()).unwrap_or(0);
            let Some(view) = entries.get(idx) else {
                return Err(IngestDeclarationError::IncompleteMemberDeclaration);
            };
            let product =
                EscrowProvenanceProduct::try_new(EscrowProvenanceProductConstructorParams {
                    form_descriptor,
                    view: EscrowProvenanceView::BindingInput(view.clone()),
                })?;
            Ok(EncodedCorpusSample {
                input: IngestInput::EscrowProvenanceBindingInput(product),
                seed_view: CorpusSeedView::Escrow(view),
            })
        }
    }
}

fn draw_seeded_interior_plans(
    declaration: &IngestMemberDeclaration,
    operation_kind: IngestOperationKind,
    policy: IngestAttestationSchemePolicy,
    corpus: &IngestContractSeedCorpus,
    cases_per_form: u32,
    runner: &mut TestRunner,
) -> ContractPlanCasesReturn {
    let min_bytes = declaration.min_tarball_ceiling().max_bytes();
    let max_bytes = declaration.max_tarball_ceiling().max_bytes();
    let min_deadline = declaration.min_deadline_millis();
    let max_deadline = declaration.max_deadline_millis();
    let max_attempts = declaration.max_retry_attempts();

    let mut out = Vec::new();
    for _ in 0..cases_per_form {
        let drawn_bytes = (min_bytes..=max_bytes)
            .new_tree(runner)
            .map(|t| t.current())
            .unwrap_or(min_bytes);
        let drawn_deadline = (min_deadline..=max_deadline)
            .new_tree(runner)
            .map(|t| t.current())
            .unwrap_or(min_deadline);
        let drawn_attempts = (1_u8..=max_attempts)
            .new_tree(runner)
            .map(|t| t.current())
            .unwrap_or(1_u8);
        let max_backoff = MAX_INGEST_RETRY_BACKOFF_MILLIS.min(drawn_deadline);
        let drawn_backoff = (MIN_INGEST_RETRY_BACKOFF_MILLIS..=max_backoff)
            .new_tree(runner)
            .map(|t| t.current())
            .unwrap_or(MIN_INGEST_RETRY_BACKOFF_MILLIS);
        let use_inner_key = (0_u8..=1_u8)
            .new_tree(runner)
            .map(|t| t.current() == 1_u8)
            .unwrap_or(false);

        let ceiling =
            UpstreamTarballSizeCeiling::try_new(UpstreamTarballSizeCeilingConstructorParams {
                max_bytes: drawn_bytes,
            })?;
        let budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
            deadline_millis: drawn_deadline,
            max_attempts: drawn_attempts,
            base_backoff_millis: drawn_backoff,
        })?;
        let execution_key = if use_inner_key {
            corpus.inner_call_key
        } else {
            corpus.stage_execution_key
        };
        out.push(ContractPlanCase {
            plan_params: build_plan_for_declaration(
                declaration,
                operation_kind,
                policy,
                ceiling,
                budget,
            ),
            execution_key,
        });
    }
    Ok(out)
}

fn verify_output_conformance_and_provenance(
    port_params: IngestPortParams,
    seed: CorpusSeedView<'_>,
    output: &IngestOutput,
) -> Result<(), IngestProducerContractError> {
    let expected_form = port_params.expected_output_form();
    let actual_form = output.form_descriptor();
    if let Err(validation_error) = output.verify_for_port_params(port_params) {
        return Err(IngestProducerContractError::EmittedFormMismatch {
            expected_form,
            actual_form,
            validation_error,
        });
    }

    let operation_kind = port_params.operation_kind();
    let expected_output_slot = port_params.expected_output_slot();

    match (output, expected_form, seed) {
        (
            IngestOutput::VerifiedUpstreamTarball(product),
            IngestOutputFormDescriptor::VerifiedTarball(accepted_form),
            CorpusSeedView::Tarball(request),
        ) => {
            let decoded = product
                .decode_receipt(DecodeUpstreamTarballParams { accepted_form })
                .map_err(|error| IngestProducerContractError::OutputDecodeFailed {
                    expected_form,
                    error,
                })?;
            let UpstreamTarballView::VerifiedTarball(verified) = decoded else {
                return Err(IngestProducerContractError::OutputRelationViolated {
                    operation_kind,
                    expected_output_slot,
                });
            };
            let integrity_ok = match request.expected_lockfile_integrity {
                Some(expected) => verified.integrity == expected,
                None => true,
            };
            if verified.alias_key != request.alias_key
                || verified.canonical_tarball_url != request.canonical_tarball_url
                || !integrity_ok
            {
                return Err(IngestProducerContractError::OutputRelationViolated {
                    operation_kind,
                    expected_output_slot,
                });
            }
            Ok(())
        }
        (
            IngestOutput::ValidatedReleaseAttestation(product),
            IngestOutputFormDescriptor::ValidatedAttestation(accepted_form),
            CorpusSeedView::Attestation(query),
        ) => {
            let decoded = product
                .decode_receipt(DecodeReleaseAttestationParams { accepted_form })
                .map_err(|error| IngestProducerContractError::OutputDecodeFailed {
                    expected_form,
                    error,
                })?;
            let ReleaseAttestationView::ValidatedAttestation(validated) = decoded else {
                return Err(IngestProducerContractError::OutputRelationViolated {
                    operation_kind,
                    expected_output_slot,
                });
            };
            if validated.alias_key != query.alias_key
                || validated.asset_root != query.asset_root
                || validated.tarball_integrity != query.tarball_integrity
            {
                return Err(IngestProducerContractError::OutputRelationViolated {
                    operation_kind,
                    expected_output_slot,
                });
            }
            Ok(())
        }
        (
            IngestOutput::EscrowProvenanceRecord(product),
            IngestOutputFormDescriptor::EscrowRecord(accepted_form),
            CorpusSeedView::Escrow(input_view),
        ) => {
            let decoded = product
                .decode_receipt(DecodeEscrowProvenanceParams { accepted_form })
                .map_err(|error| IngestProducerContractError::OutputDecodeFailed {
                    expected_form,
                    error,
                })?;
            let EscrowProvenanceView::EscrowRecord(record) = decoded else {
                return Err(IngestProducerContractError::OutputRelationViolated {
                    operation_kind,
                    expected_output_slot,
                });
            };
            let attested = input_view
                .validated_attestation
                .decode_receipt(DecodeReleaseAttestationParams {
                    accepted_form: input_view.validated_attestation.form_descriptor(),
                })
                .map_err(IngestProducerContractError::CorpusEncoding)?;
            let ReleaseAttestationView::ValidatedAttestation(att_view) = attested else {
                return Err(IngestProducerContractError::OutputRelationViolated {
                    operation_kind,
                    expected_output_slot,
                });
            };
            if record.deployment_id != input_view.deployment_id
                || record.escrow_parameter_set != input_view.escrow_parameter_set
                || record.canonical_tarball_url != input_view.canonical_tarball_url
                || record.alias_key != att_view.alias_key
                || record.asset_root != att_view.asset_root
                || record.tarball_integrity != att_view.tarball_integrity
                || record.superseded_dead_roots.contains(&record.asset_root)
            {
                return Err(IngestProducerContractError::OutputRelationViolated {
                    operation_kind,
                    expected_output_slot,
                });
            }
            Ok(())
        }
        (
            IngestOutput::VerifiedUpstreamTarball(_)
            | IngestOutput::ValidatedReleaseAttestation(_)
            | IngestOutput::EscrowProvenanceRecord(_),
            IngestOutputFormDescriptor::VerifiedTarball(_)
            | IngestOutputFormDescriptor::ValidatedAttestation(_)
            | IngestOutputFormDescriptor::EscrowRecord(_),
            CorpusSeedView::Tarball(_) | CorpusSeedView::Attestation(_) | CorpusSeedView::Escrow(_),
        ) => Err(IngestProducerContractError::OutputRelationViolated {
            operation_kind,
            expected_output_slot,
        }),
    }
}

/// Reusable `test-support` four-slot producer-contract runner verifying pre-run composition admission, member invocation success, emitted output form alignment, and `decode_receipt` + provenance conformance across all accepted forms, declared boundaries, and seeded interior samples (`FF-01`, `PC-02`, `LC08`, `S30`).
pub fn run_ingest_producer_contract<'a>(
    deps: &'a IngestProducerContractDeps,
    params: IngestProducerContractParams,
    payload: IngestProducerContractPayload,
) -> IngestProducerContractFuture<'a> {
    Box::pin(async move {
        if let Err(MissingCorpusCoverage {
            missing_operation,
            missing_policy,
        }) = check_corpus_coverage(&params.declaration, &payload.corpus)
        {
            return Err(IngestProducerContractError::EmptyCorpusCoverage {
                missing_operation,
                missing_policy,
            });
        }

        let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &params.proptest_seed);
        let mut runner = TestRunner::new_with_rng(Config::default(), rng);
        let mut cases_verified: usize = 0;

        for &policy in params.declaration.admitted_scheme_policies() {
            for operation_kind in IngestOperationKind::ALL {
                let mut plan_cases = boundary_plans_for(
                    &params.declaration,
                    operation_kind,
                    policy,
                    &payload.corpus,
                )
                .map_err(IngestProducerContractError::CorpusEncoding)?;
                let interior = draw_seeded_interior_plans(
                    &params.declaration,
                    operation_kind,
                    policy,
                    &payload.corpus,
                    params.cases_per_form,
                    &mut runner,
                )
                .map_err(IngestProducerContractError::CorpusEncoding)?;
                plan_cases.extend(interior);

                for (
                    sample_index,
                    ContractPlanCase {
                        plan_params,
                        execution_key,
                    },
                ) in plan_cases.into_iter().enumerate()
                {
                    let port_params = IngestPortParams { plan_params };
                    let EncodedCorpusSample { input, seed_view } =
                        encode_corpus_sample(port_params, &payload.corpus, policy, sample_index)
                            .map_err(IngestProducerContractError::CorpusEncoding)?;

                    let _accepted = admit_ingest_composition(
                        &IngestAcceptanceDeps {},
                        IngestAcceptanceParams {
                            declaration: params.declaration.clone(),
                            plan_params,
                        },
                        IngestAcceptancePayload {
                            input_forms: IngestAcceptanceInputForms::ActiveSlot(
                                to_received_slot_form(input.form_descriptor()),
                            ),
                            plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
                            presented_single_use_slots: BTreeMap::new(),
                            presented_secret_slots: BTreeMap::new(),
                            execution_key: Some(execution_key),
                            required_attestation_schemes: BTreeSet::new(),
                        },
                    )
                    .map_err(IngestProducerContractError::DeclarationComposition)?;

                    let output = deps
                        .member
                        .invoke(
                            port_params,
                            IngestPortPayload {
                                stage_idempotency_key: execution_key,
                                envelope: IngestInvocationEnvelope::Fresh(input),
                            },
                        )
                        .await
                        .map_err(|error| IngestProducerContractError::MemberReturnedFailure {
                            check: IngestProducerContractCheck::MemberInvocationSuccess,
                            operation_kind,
                            error: Box::new(error),
                        })?;

                    verify_output_conformance_and_provenance(port_params, seed_view, &output)?;
                    cases_verified = cases_verified.saturating_add(1);
                }
            }
        }

        Ok(IngestProducerContractSuccess {
            cases_verified,
            verified_checks: IngestProducerContractCheck::ALL.into_iter().collect(),
        })
    })
}
