//! Private fixture-encoding and output-conformance verification helpers invoked by [`super::contract`] and [`super::contract_scenarios`].

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AttestationVerificationQueryView, CandidateUpstreamAttestation, DecodeEscrowProvenanceParams,
    DecodeReleaseAttestationParams, DecodeUpstreamTarballParams, EscrowProvenanceFormDescriptor,
    EscrowProvenanceInputView, EscrowProvenanceProduct, EscrowProvenanceProductConstructorParams,
    EscrowProvenanceView, IngestAttestationSchemePolicy, IngestCallBudget,
    IngestCallBudgetConstructorParams, IngestDeclarationError, IngestMemberDeclaration,
    IngestOperationKind, IngestStagePlanParams, MIN_INGEST_RETRY_BACKOFF_MILLIS,
    ReleaseAttestationFormDescriptor, ReleaseAttestationProduct,
    ReleaseAttestationProductConstructorParams, ReleaseAttestationView, TarballFetchRequestView,
    UpstreamReleaseAttestation, UpstreamTarballFormDescriptor, UpstreamTarballProduct,
    UpstreamTarballProductConstructorParams, UpstreamTarballView,
};
use crate::error::IngestDisposition;
use crate::port::{
    IIngestPort, IngestInput, IngestInvocationEnvelope, IngestOutput, IngestOutputFormDescriptor,
    IngestPortParams, IngestPortPayload,
};

use super::interface::{
    IngestPortContractCheck, IngestPortContractDeps, IngestPortContractError,
    IngestPortContractPayload, IngestUpstreamFaultScenario,
};

pub(super) struct EncodedContractFixtures {
    pub(super) base_policy: IngestAttestationSchemePolicy,
    pub(super) base_tarball_plan: IngestStagePlanParams,
    pub(super) retry_tarball_plan: IngestStagePlanParams,
    pub(super) escrow_plan: IngestStagePlanParams,
    pub(super) primary_tarball_view: TarballFetchRequestView,
    pub(super) primary_tarball_base: UpstreamTarballProduct,
    pub(super) primary_tarball_retry: UpstreamTarballProduct,
    pub(super) unhosted_tarball: UpstreamTarballProduct,
    pub(super) mismatched_integrity_tarball: UpstreamTarballProduct,
    pub(super) policy_attestations: Vec<(
        IngestAttestationSchemePolicy,
        AttestationVerificationQueryView,
        ReleaseAttestationProduct,
    )>,
    pub(super) recorded_absence_att: ReleaseAttestationProduct,
    pub(super) disallowed_scheme_att: ReleaseAttestationProduct,
    pub(super) untrusted_key_att: ReleaseAttestationProduct,
    pub(super) forged_sig_att: ReleaseAttestationProduct,
    pub(super) coexisting_escrow: EscrowProvenanceProduct,
    pub(super) recovery_escrow: EscrowProvenanceProduct,
    pub(super) conflict_escrow: EscrowProvenanceProduct,
}

pub(super) struct ExpectedRefusalProbe<'a> {
    pub(super) member: &'a dyn IIngestPort,
    pub(super) check: IngestPortContractCheck,
    pub(super) port_params: IngestPortParams,
    pub(super) stage_idempotency_key: StageIdempotencyKey,
    pub(super) input: IngestInput,
    pub(super) expected_disposition: IngestDisposition,
    pub(super) require_member_source: bool,
}

pub(super) fn build_plan_for_declaration(
    declaration: &IngestMemberDeclaration,
    operation_kind: IngestOperationKind,
    scheme_policy: IngestAttestationSchemePolicy,
    call_budget: IngestCallBudget,
) -> Result<IngestStagePlanParams, IngestPortContractError> {
    let tls_profile_form = declaration
        .accepted_tls_profile_forms()
        .iter()
        .next()
        .copied()
        .ok_or(IngestPortContractError::CorpusProductConstruction(
            IngestDeclarationError::IncompleteMemberDeclaration,
        ))?;
    let commitment_scheme = declaration
        .accepted_commitment_schemes()
        .iter()
        .next()
        .copied()
        .ok_or(IngestPortContractError::CorpusProductConstruction(
            IngestDeclarationError::IncompleteMemberDeclaration,
        ))?;
    let deployment_id_form = declaration
        .accepted_deployment_id_forms()
        .iter()
        .next()
        .copied()
        .ok_or(IngestPortContractError::CorpusProductConstruction(
            IngestDeclarationError::IncompleteMemberDeclaration,
        ))?;
    let parameter_set_form = declaration
        .accepted_parameter_set_forms()
        .iter()
        .next()
        .copied()
        .ok_or(IngestPortContractError::CorpusProductConstruction(
            IngestDeclarationError::IncompleteMemberDeclaration,
        ))?;
    Ok(IngestStagePlanParams {
        operation_kind,
        source_id: declaration.identifier(),
        namespace: declaration.namespace(),
        scheme_policy,
        tarball_ceiling: declaration.min_tarball_ceiling(),
        call_budget,
        mutability_posture: declaration.mutability_posture(),
        tls_profile_form,
        commitment_scheme,
        deployment_id_form,
        parameter_set_form,
        authority_posture: declaration.authority_posture(),
    })
}

fn encode_tarball_request(
    plan: IngestStagePlanParams,
    view: &TarballFetchRequestView,
) -> Result<UpstreamTarballProduct, IngestPortContractError> {
    UpstreamTarballProduct::try_new(UpstreamTarballProductConstructorParams {
        form_descriptor: UpstreamTarballFormDescriptor::FetchRequest {
            source_id: plan.source_id,
            namespace: plan.namespace,
            tarball_ceiling: plan.tarball_ceiling,
            call_budget: plan.call_budget,
            mutability_posture: plan.mutability_posture,
            tls_profile_form: plan.tls_profile_form,
        },
        view: UpstreamTarballView::FetchRequest(view.clone()),
    })
    .map_err(IngestPortContractError::CorpusProductConstruction)
}

fn encode_attestation_query(
    declaration: &IngestMemberDeclaration,
    scheme_policy: IngestAttestationSchemePolicy,
    view: &AttestationVerificationQueryView,
) -> Result<ReleaseAttestationProduct, IngestPortContractError> {
    ReleaseAttestationProduct::try_new(ReleaseAttestationProductConstructorParams {
        form_descriptor: ReleaseAttestationFormDescriptor::VerificationQuery {
            source_id: declaration.identifier(),
            namespace: declaration.namespace(),
            scheme_policy,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        },
        view: ReleaseAttestationView::VerificationQuery(view.clone()),
    })
    .map_err(IngestPortContractError::CorpusProductConstruction)
}

fn encode_escrow_input(
    plan: IngestStagePlanParams,
    view: &EscrowProvenanceInputView,
) -> Result<EscrowProvenanceProduct, IngestPortContractError> {
    EscrowProvenanceProduct::try_new(EscrowProvenanceProductConstructorParams {
        form_descriptor: EscrowProvenanceFormDescriptor::BindingInput {
            source_id: plan.source_id,
            namespace: plan.namespace,
            scheme_policy: plan.scheme_policy,
            commitment_scheme: plan.commitment_scheme,
            deployment_id_form: plan.deployment_id_form,
            parameter_set_form: plan.parameter_set_form,
            authority_posture: plan.authority_posture,
        },
        view: EscrowProvenanceView::BindingInput(view.clone()),
    })
    .map_err(IngestPortContractError::CorpusProductConstruction)
}

pub(super) fn validate_and_encode_fixtures(
    deps: &IngestPortContractDeps,
    declaration: &IngestMemberDeclaration,
    payload: &IngestPortContractPayload,
) -> Result<EncodedContractFixtures, IngestPortContractError> {
    for scenario in IngestUpstreamFaultScenario::ALL {
        if !deps.fault_members.contains_key(&scenario) {
            return Err(IngestPortContractError::MissingFaultScenarioMember { scenario });
        }
    }
    let Some(primary_tarball_view) = payload.corpus.tarball_requests.first().cloned() else {
        return Err(IngestPortContractError::EmptyVerificationCorpus {
            missing_operation: IngestOperationKind::FetchUpstreamTarball,
        });
    };
    let Some(&base_policy) = declaration.admitted_scheme_policies().iter().next() else {
        return Err(IngestPortContractError::CorpusProductConstruction(
            IngestDeclarationError::IncompleteMemberDeclaration,
        ));
    };
    for &policy in declaration.admitted_scheme_policies() {
        if payload
            .corpus
            .attestation_queries
            .get(&policy)
            .is_none_or(Vec::is_empty)
        {
            return Err(IngestPortContractError::EmptyVerificationCorpus {
                missing_operation: IngestOperationKind::VerifyReleaseAttestation,
            });
        }
        if payload
            .corpus
            .escrow_inputs
            .get(&policy)
            .is_none_or(Vec::is_empty)
        {
            return Err(IngestPortContractError::EmptyVerificationCorpus {
                missing_operation: IngestOperationKind::BindEscrowProvenance,
            });
        }
    }

    let base_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: declaration.min_deadline_millis(),
        max_attempts: 1,
        base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
    })
    .map_err(IngestPortContractError::CorpusProductConstruction)?;
    let retry_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: declaration.max_deadline_millis(),
        max_attempts: declaration.max_retry_attempts(),
        base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
    })
    .map_err(IngestPortContractError::CorpusProductConstruction)?;

    let base_tarball_plan = build_plan_for_declaration(
        declaration,
        IngestOperationKind::FetchUpstreamTarball,
        base_policy,
        base_budget,
    )?;
    let retry_tarball_plan = build_plan_for_declaration(
        declaration,
        IngestOperationKind::FetchUpstreamTarball,
        base_policy,
        retry_budget,
    )?;
    let escrow_plan = build_plan_for_declaration(
        declaration,
        IngestOperationKind::BindEscrowProvenance,
        base_policy,
        base_budget,
    )?;

    let primary_tarball_base = encode_tarball_request(base_tarball_plan, &primary_tarball_view)?;
    let primary_tarball_retry = encode_tarball_request(retry_tarball_plan, &primary_tarball_view)?;
    let unhosted_tarball =
        encode_tarball_request(base_tarball_plan, &payload.unhosted_tarball_request)?;
    let mismatched_integrity_tarball =
        encode_tarball_request(base_tarball_plan, &payload.mismatched_integrity_request)?;

    let mut policy_attestations = Vec::new();
    for &policy in declaration.admitted_scheme_policies() {
        if let Some(queries) = payload.corpus.attestation_queries.get(&policy) {
            for query in queries {
                let encoded = encode_attestation_query(declaration, policy, query)?;
                policy_attestations.push((policy, query.clone(), encoded));
            }
        }
    }
    let recorded_absence_att =
        encode_attestation_query(declaration, base_policy, &payload.recorded_absence_query)?;
    let disallowed_scheme_att = encode_attestation_query(
        declaration,
        IngestAttestationSchemePolicy::EcdsaP256OrP384,
        &payload.disallowed_scheme_query,
    )?;
    let untrusted_key_att = encode_attestation_query(
        declaration,
        base_policy,
        &payload.untrusted_or_revoked_key_query,
    )?;
    let forged_sig_att = encode_attestation_query(
        declaration,
        base_policy,
        &payload.forged_or_mismatched_signature_query,
    )?;

    let coexisting_escrow = encode_escrow_input(escrow_plan, &payload.coexisting_escrow_input)?;
    let recovery_escrow =
        encode_escrow_input(escrow_plan, &payload.dead_root_recovery_escrow_input)?;
    let conflict_escrow =
        encode_escrow_input(escrow_plan, &payload.dead_root_conflict_escrow_input)?;

    Ok(EncodedContractFixtures {
        base_policy,
        base_tarball_plan,
        retry_tarball_plan,
        escrow_plan,
        primary_tarball_view,
        primary_tarball_base,
        primary_tarball_retry,
        unhosted_tarball,
        mismatched_integrity_tarball,
        policy_attestations,
        recorded_absence_att,
        disallowed_scheme_att,
        untrusted_key_att,
        forged_sig_att,
        coexisting_escrow,
        recovery_escrow,
        conflict_escrow,
    })
}

pub(super) fn verify_tarball_output(
    check: IngestPortContractCheck,
    port_params: IngestPortParams,
    output: &IngestOutput,
    request_view: &TarballFetchRequestView,
) -> Result<(), IngestPortContractError> {
    let Ok(IngestOutputFormDescriptor::VerifiedTarball(accepted_form)) =
        output.verify_for_port_params(port_params)
    else {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
        });
    };
    let IngestOutput::VerifiedUpstreamTarball(product) = output else {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
        });
    };
    let Ok(UpstreamTarballView::VerifiedTarball(verified)) =
        product.decode_receipt(DecodeUpstreamTarballParams { accepted_form })
    else {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
        });
    };
    let ceiling_bytes = u64::from(port_params.plan_params.tarball_ceiling.max_bytes());
    let actual_bytes = u64::try_from(verified.tarball_bytes.len()).unwrap_or(u64::MAX);
    let integrity_ok = request_view
        .expected_lockfile_integrity
        .is_none_or(|expected| verified.integrity == expected);
    if verified.alias_key != request_view.alias_key
        || verified.canonical_tarball_url != request_view.canonical_tarball_url
        || verified.tarball_bytes.is_empty()
        || actual_bytes > ceiling_bytes
        || !integrity_ok
    {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
        });
    }
    Ok(())
}

pub(super) fn verify_attestation_output(
    check: IngestPortContractCheck,
    port_params: IngestPortParams,
    output: &IngestOutput,
    query_view: &AttestationVerificationQueryView,
) -> Result<(), IngestPortContractError> {
    let Ok(IngestOutputFormDescriptor::ValidatedAttestation(accepted_form)) =
        output.verify_for_port_params(port_params)
    else {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::VerifyReleaseAttestation,
        });
    };
    let IngestOutput::ValidatedReleaseAttestation(product) = output else {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::VerifyReleaseAttestation,
        });
    };
    let Ok(ReleaseAttestationView::ValidatedAttestation(validated)) =
        product.decode_receipt(DecodeReleaseAttestationParams { accepted_form })
    else {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::VerifyReleaseAttestation,
        });
    };
    let posture_matches = match (&query_view.candidate_attestation, &validated.attestation) {
        (CandidateUpstreamAttestation::Absent, UpstreamReleaseAttestation::RecordedAbsence) => {
            validated.verifying_key_commitment.is_none()
        }
        (
            CandidateUpstreamAttestation::Signed { scheme_id, .. },
            UpstreamReleaseAttestation::VerifiedSignature {
                scheme_id: out_scheme,
                ..
            },
        ) => out_scheme == scheme_id && validated.verifying_key_commitment.is_some(),
        (
            CandidateUpstreamAttestation::Absent,
            UpstreamReleaseAttestation::VerifiedSignature { .. },
        )
        | (
            CandidateUpstreamAttestation::Signed { .. },
            UpstreamReleaseAttestation::RecordedAbsence,
        ) => false,
    };
    if validated.alias_key != query_view.alias_key
        || validated.asset_root != query_view.asset_root
        || validated.tarball_integrity != query_view.tarball_integrity
        || !posture_matches
    {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::VerifyReleaseAttestation,
        });
    }
    Ok(())
}

pub(super) fn verify_escrow_output(
    check: IngestPortContractCheck,
    port_params: IngestPortParams,
    output: &IngestOutput,
    input_view: &EscrowProvenanceInputView,
    require_non_empty_dead_roots: bool,
) -> Result<(), IngestPortContractError> {
    let Ok(IngestOutputFormDescriptor::EscrowRecord(accepted_form)) =
        output.verify_for_port_params(port_params)
    else {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::BindEscrowProvenance,
        });
    };
    let IngestOutput::EscrowProvenanceRecord(product) = output else {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::BindEscrowProvenance,
        });
    };
    let Ok(EscrowProvenanceView::EscrowRecord(record)) =
        product.decode_receipt(DecodeEscrowProvenanceParams { accepted_form })
    else {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::BindEscrowProvenance,
        });
    };
    if record.deployment_id != input_view.deployment_id
        || record.canonical_tarball_url != input_view.canonical_tarball_url
        || record.escrow_parameter_set != input_view.escrow_parameter_set
        || record.superseded_dead_roots != input_view.superseded_dead_roots
        || record.superseded_dead_roots.contains(&record.asset_root)
        || (require_non_empty_dead_roots && record.superseded_dead_roots.is_empty())
    {
        return Err(IngestPortContractError::OutputConformanceViolation {
            check,
            operation_kind: IngestOperationKind::BindEscrowProvenance,
        });
    }
    Ok(())
}

pub(super) async fn invoke_expect_refusal(
    probe: ExpectedRefusalProbe<'_>,
    scenario_cases_verified: &mut usize,
) -> Result<(), IngestPortContractError> {
    let operation_kind = probe.port_params.operation_kind();
    let outcome = probe
        .member
        .invoke(
            probe.port_params,
            IngestPortPayload {
                stage_idempotency_key: probe.stage_idempotency_key,
                envelope: IngestInvocationEnvelope::Fresh(probe.input),
            },
        )
        .await;
    match outcome {
        Ok(output) => Err(IngestPortContractError::ExpectedRefusalAdmitted {
            check: probe.check,
            operation_kind,
            output_slot: output.output_slot(),
        }),
        Err(error) => {
            let disposition_ok = error.disposition() == probe.expected_disposition;
            let source_ok = !probe.require_member_source || error.member_source().is_some();
            if !disposition_ok || !source_ok {
                return Err(IngestPortContractError::WrongFailureClassification {
                    check: probe.check,
                    expected_disposition: probe.expected_disposition,
                    actual_disposition: error.disposition(),
                    error: Box::new(error),
                });
            }
            *scenario_cases_verified = scenario_cases_verified.saturating_add(1);
            Ok(())
        }
    }
}
