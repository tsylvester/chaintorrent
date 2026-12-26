//! Unit tests covering [`super::run_ingest_producer_contract`] success across all forms/bounds and every corpus, declaration, invocation, form-alignment, decode, and provenance violation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::acceptance::IngestCompositionRefusal;
use crate::declaration::{
    AttestationVerificationQueryViewOverrides, DecodeUpstreamTarballParams,
    IngestAttestationSchemePolicy, IngestCallBudget, IngestCallBudgetConstructorParams,
    IngestDeclarationError, IngestInnerSelection,
    IngestMemberDeclarationConstructorParamsOverrides, IngestOperationKind, IngestOutputSlot,
    MIN_INGEST_RETRY_BACKOFF_MILLIS, build_attestation_verification_query_view,
    build_ingest_member_declaration,
};
use crate::error::{
    IngestBoundarySlot, IngestError, IngestFailedCapability, IngestRecoveryAction,
    PreEffectIngestDisposition, PreEffectMemberIngestErrorParams, SyntheticIngestMemberError,
};
use crate::port::{
    IngestOutput, IngestOutputFormDescriptor, IngestPortParams, IngestPortValidationError,
};

use super::contract_producer::build_plan_for_declaration;
use super::interface::{
    IngestProducerContractCheck, IngestProducerContractError, RunIngestProducerContractFn,
};
use super::mock::{
    IngestContractSeedCorpusOverrides, IngestProducerContractDepsOverrides,
    IngestProducerContractParamsOverrides, IngestProducerContractPayloadOverrides,
    build_ingest_contract_seed_corpus, build_ingest_producer_contract_deps,
    build_ingest_producer_contract_params, build_ingest_producer_contract_payload,
};
use super::run_ingest_producer_contract;
use super::test_harness::{TestIngestPort, TestPortFault, poll_send_future};
use super::test_harness_outputs::{build_corrupt_output, build_wrong_form_output};

/// Covers: FF-01@v2, PC-02@v2, LC08@v2, S30@v2, BRANCH-PRODUCER-CONTRACT-ALL-FORMS-AND-BOUNDS-VERIFIED
/// Contract: run_ingest_producer_contract verifies a conformant IIngestPort across every accepted form variant, declared boundary, execution scope, and seeded interior sample, reporting all IngestProducerContractCheck::ALL variants.
/// Arrange: conformant TestIngestPort, default producer contract params (covering both EcdsaP256Only and EcdsaP256OrP384), and complete seed corpus.
/// Act: invoke run_ingest_producer_contract via RunIngestProducerContractFn.
/// Assert: returns Ok(summary) with cases_verified >= 24 and verified_checks == BTreeSet::from(IngestProducerContractCheck::ALL).
#[test]
fn producer_contract_verifies_all_forms_bounds_and_seeded_samples() -> Result<(), String> {
    // Arrange
    let runner: RunIngestProducerContractFn = run_ingest_producer_contract;
    let port: Arc<dyn crate::port::IIngestPort> = Arc::new(TestIngestPort::default_conformant());
    let deps =
        build_ingest_producer_contract_deps(port, IngestProducerContractDepsOverrides::default());
    let params = build_ingest_producer_contract_params(IngestProducerContractParamsOverrides {
        cases_per_form: Some(2),
        ..Default::default()
    });
    let payload =
        build_ingest_producer_contract_payload(IngestProducerContractPayloadOverrides::default());

    // Act
    let summary = poll_send_future(runner(&deps, params, payload))?.map_err(|e| format!("{e}"))?;

    // Assert
    assert!(summary.cases_verified >= 24);
    assert_eq!(
        summary.verified_checks,
        IngestProducerContractCheck::ALL.into_iter().collect()
    );
    Ok(())
} // producer_contract_verifies_all_forms_bounds_and_seeded_samples

/// Covers: FF-01@v2, PC-02@v2, LC08@v2, S30@v2, BRANCH-PRODUCER-CONTRACT-CORPUS-OR-MEMBER-VIOLATION
/// Contract: run_ingest_producer_contract fails closed with EmptyCorpusCoverage, DeclarationComposition, or CorpusEncoding when corpus coverage, declaration policy, or seed view encoding is invalid.
/// Arrange: conformant TestIngestPort paired with (1) empty tarball_requests, (2) missing attestation policy, (3) missing escrow policy, (4) declaration omitting required inner selections, and (5) attestation query with zero observation timestamp.
/// Act: invoke run_ingest_producer_contract for each invalid input.
/// Assert: each case returns the exact expected whole IngestProducerContractError value.
#[test]
fn producer_contract_rejects_incomplete_corpus_bad_declaration_and_encoding() -> Result<(), String>
{
    // Arrange
    let port: Arc<dyn crate::port::IIngestPort> = Arc::new(TestIngestPort::default_conformant());
    let deps =
        build_ingest_producer_contract_deps(port, IngestProducerContractDepsOverrides::default());
    let default_params =
        build_ingest_producer_contract_params(IngestProducerContractParamsOverrides::default());
    let empty_tarballs =
        build_ingest_producer_contract_payload(IngestProducerContractPayloadOverrides {
            corpus: Some(build_ingest_contract_seed_corpus(
                IngestContractSeedCorpusOverrides {
                    tarball_requests: Some(Vec::new()),
                    ..Default::default()
                },
            )),
        });
    let missing_attest =
        build_ingest_producer_contract_payload(IngestProducerContractPayloadOverrides {
            corpus: Some(build_ingest_contract_seed_corpus(
                IngestContractSeedCorpusOverrides {
                    attestation_queries: Some(BTreeMap::new()),
                    ..Default::default()
                },
            )),
        });
    let missing_escrow =
        build_ingest_producer_contract_payload(IngestProducerContractPayloadOverrides {
            corpus: Some(build_ingest_contract_seed_corpus(
                IngestContractSeedCorpusOverrides {
                    escrow_inputs: Some(BTreeMap::new()),
                    ..Default::default()
                },
            )),
        });
    let bad_decl_params =
        build_ingest_producer_contract_params(IngestProducerContractParamsOverrides {
            declaration: Some(build_ingest_member_declaration(
                IngestMemberDeclarationConstructorParamsOverrides {
                    fixed_inner_selections: Some(BTreeSet::new()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let bad_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            observed_at_unix_millis: Some(0),
            ..Default::default()
        });
    let mut bad_queries = BTreeMap::new();
    for policy in IngestAttestationSchemePolicy::ALL {
        bad_queries.insert(policy, vec![bad_query.clone()]);
    }
    let bad_enc_payload =
        build_ingest_producer_contract_payload(IngestProducerContractPayloadOverrides {
            corpus: Some(build_ingest_contract_seed_corpus(
                IngestContractSeedCorpusOverrides {
                    attestation_queries: Some(bad_queries),
                    ..Default::default()
                },
            )),
        });

    // Act
    let err1 = poll_send_future(run_ingest_producer_contract(
        &deps,
        default_params.clone(),
        empty_tarballs,
    ))?;
    let err2 = poll_send_future(run_ingest_producer_contract(
        &deps,
        default_params.clone(),
        missing_attest,
    ))?;
    let err3 = poll_send_future(run_ingest_producer_contract(
        &deps,
        default_params.clone(),
        missing_escrow,
    ))?;
    let err4 = poll_send_future(run_ingest_producer_contract(
        &deps,
        bad_decl_params,
        build_ingest_producer_contract_payload(IngestProducerContractPayloadOverrides::default()),
    ))?;
    let err5 = poll_send_future(run_ingest_producer_contract(
        &deps,
        default_params,
        bad_enc_payload,
    ))?;

    // Assert
    assert_eq!(
        err1,
        Err(IngestProducerContractError::EmptyCorpusCoverage {
            missing_operation: IngestOperationKind::FetchUpstreamTarball,
            missing_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
        })
    );
    assert_eq!(
        err2,
        Err(IngestProducerContractError::EmptyCorpusCoverage {
            missing_operation: IngestOperationKind::VerifyReleaseAttestation,
            missing_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
        })
    );
    assert_eq!(
        err3,
        Err(IngestProducerContractError::EmptyCorpusCoverage {
            missing_operation: IngestOperationKind::BindEscrowProvenance,
            missing_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
        })
    );
    assert_eq!(
        err4,
        Err(IngestProducerContractError::DeclarationComposition(
            IngestCompositionRefusal::MissingRequiredInnerSelection {
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                missing_selection: IngestInnerSelection::Hashing,
            }
        ))
    );
    assert_eq!(
        err5,
        Err(IngestProducerContractError::CorpusEncoding(
            IngestDeclarationError::ZeroObservationTimestamp
        ))
    );
    Ok(())
} // producer_contract_rejects_incomplete_corpus_bad_declaration_and_encoding

/// Covers: FF-01@v2, PC-02@v2, LC08@v2, S30@v2, BRANCH-PRODUCER-CONTRACT-CORPUS-OR-MEMBER-VIOLATION
/// Contract: run_ingest_producer_contract surfaces MemberReturnedFailure (preserving opaque member error downcasting), EmittedFormMismatch, OutputDecodeFailed, and OutputRelationViolated on faulty members.
/// Arrange: TestIngestPort instances configured with ReturnOpaqueMemberError, EmitWrongOutputForm, EmitCorruptOutputBytes, and EmitProvenanceMismatch.
/// Act: invoke run_ingest_producer_contract against each faulty member.
/// Assert: each faulty member yields its exact whole IngestProducerContractError value and preserves opaque member error downcasting intact.
#[test]
fn producer_contract_detects_member_failure_form_decode_and_provenance_violations()
-> Result<(), String> {
    // Arrange
    let declaration = build_ingest_member_declaration(
        IngestMemberDeclarationConstructorParamsOverrides::default(),
    );
    let params = build_ingest_producer_contract_params(IngestProducerContractParamsOverrides {
        declaration: Some(declaration.clone()),
        cases_per_form: Some(1),
        ..Default::default()
    });
    let payload =
        build_ingest_producer_contract_payload(IngestProducerContractPayloadOverrides::default());
    let first_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: declaration.min_deadline_millis(),
        max_attempts: 1,
        base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
    })
    .map_err(|e| format!("{e}"))?;
    let first_port_params = IngestPortParams {
        plan_params: build_plan_for_declaration(
            &declaration,
            IngestOperationKind::FetchUpstreamTarball,
            IngestAttestationSchemePolicy::EcdsaP256Only,
            declaration.min_tarball_ceiling(),
            first_budget,
        ),
    };
    let expected_first_form = first_port_params.expected_output_form();
    let expected_member_err =
        IngestError::from_pre_effect_member_source(PreEffectMemberIngestErrorParams {
            source_id: first_port_params.source_id(),
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            stage_idempotency_key: Some(payload.corpus.stage_execution_key),
            disposition: PreEffectIngestDisposition::PreEffectFailure,
            failed_capability: IngestFailedCapability::UpstreamTransport,
            recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
            member_source: Box::new(SyntheticIngestMemberError {
                failed_operation: IngestOperationKind::FetchUpstreamTarball,
                detail_code: 777,
            }),
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
    let actual_wrong_form = build_wrong_form_output(first_port_params).form_descriptor();
    let IngestOutputFormDescriptor::VerifiedTarball(accepted_tarball_form) = expected_first_form
    else {
        return Err("expected VerifiedTarball output form on first producer case".to_owned());
    };
    let IngestOutput::VerifiedUpstreamTarball(corrupt_tarball) =
        build_corrupt_output(first_port_params)
    else {
        return Err("expected VerifiedUpstreamTarball corrupt fixture".to_owned());
    };
    let Err(expected_decode_err) = corrupt_tarball.decode_receipt(DecodeUpstreamTarballParams {
        accepted_form: accepted_tarball_form,
    }) else {
        return Err("corrupt tarball fixture unexpectedly passed decode_receipt".to_owned());
    };
    let failing_deps = build_ingest_producer_contract_deps(
        Arc::new(TestIngestPort::new(
            declaration.clone(),
            TestPortFault::ReturnOpaqueMemberError {
                detail_code: 777,
                include_single_use: false,
            },
        )),
        IngestProducerContractDepsOverrides::default(),
    );
    let wrong_form_deps = build_ingest_producer_contract_deps(
        Arc::new(TestIngestPort::new(
            declaration.clone(),
            TestPortFault::EmitWrongOutputForm,
        )),
        IngestProducerContractDepsOverrides::default(),
    );
    let corrupt_deps = build_ingest_producer_contract_deps(
        Arc::new(TestIngestPort::new(
            declaration.clone(),
            TestPortFault::EmitCorruptOutputBytes,
        )),
        IngestProducerContractDepsOverrides::default(),
    );
    let provenance_deps = build_ingest_producer_contract_deps(
        Arc::new(TestIngestPort::new(
            declaration,
            TestPortFault::EmitProvenanceMismatch,
        )),
        IngestProducerContractDepsOverrides::default(),
    );

    // Act
    let res1 = poll_send_future(run_ingest_producer_contract(
        &failing_deps,
        params.clone(),
        payload.clone(),
    ))?;
    let res2 = poll_send_future(run_ingest_producer_contract(
        &wrong_form_deps,
        params.clone(),
        payload.clone(),
    ))?;
    let res3 = poll_send_future(run_ingest_producer_contract(
        &corrupt_deps,
        params.clone(),
        payload.clone(),
    ))?;
    let res4 = poll_send_future(run_ingest_producer_contract(
        &provenance_deps,
        params,
        payload,
    ))?;

    // Assert
    let Err(err1) = res1 else {
        return Err("expected MemberReturnedFailure".to_owned());
    };
    assert_eq!(
        err1,
        IngestProducerContractError::MemberReturnedFailure {
            check: IngestProducerContractCheck::MemberInvocationSuccess,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            error: Box::new(expected_member_err),
        }
    );
    let IngestProducerContractError::MemberReturnedFailure { error, .. } = &err1 else {
        return Err("expected MemberReturnedFailure arm".to_owned());
    };
    assert_eq!(
        error.downcast_member_source::<SyntheticIngestMemberError>(),
        Some(&SyntheticIngestMemberError {
            failed_operation: IngestOperationKind::FetchUpstreamTarball,
            detail_code: 777,
        })
    );
    assert_eq!(
        res2,
        Err(IngestProducerContractError::EmittedFormMismatch {
            expected_form: expected_first_form,
            actual_form: actual_wrong_form,
            validation_error: IngestPortValidationError::ReceiptFormMismatch {
                slot: IngestBoundarySlot::Output(IngestOutputSlot::ValidatedReleaseAttestation),
            },
        })
    );
    assert_eq!(
        res3,
        Err(IngestProducerContractError::OutputDecodeFailed {
            expected_form: expected_first_form,
            error: expected_decode_err,
        })
    );
    assert_eq!(
        res4,
        Err(IngestProducerContractError::OutputRelationViolated {
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            expected_output_slot: IngestOutputSlot::VerifiedUpstreamTarball,
        })
    );
    Ok(())
} // producer_contract_detects_member_failure_form_decode_and_provenance_violations
