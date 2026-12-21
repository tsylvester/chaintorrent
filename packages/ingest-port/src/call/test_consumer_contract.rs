//! Unit tests covering [`super::run_ingest_consumer_contract`] verification across all five checks and every consumer-obligation violation arm.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IngestAttestationSchemePolicy, IngestCallBudget, IngestCallBudgetConstructorParams,
    IngestMemberDeclarationConstructorParamsOverrides, IngestOperationKind,
    MIN_INGEST_RETRY_BACKOFF_MILLIS, UpstreamTarballFormDescriptor,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_member_declaration,
    build_upstream_tarball_size_ceiling,
};
use crate::error::{
    IngestDisposition, IngestError, IngestFailedCapability, IngestRecoveryAction,
    PreEffectIngestDisposition, PreEffectMemberIngestErrorParams, SyntheticIngestMemberError,
};
use crate::port::{IngestInputFormDescriptor, IngestPortParams};

use super::contract_producer::build_plan_for_declaration;
use super::interface::{
    IngestConsumerContractCheck, IngestConsumerContractError, RunIngestConsumerContractFn,
};
use super::mock::{
    IngestConsumerContractDepsOverrides, IngestConsumerContractParamsOverrides,
    IngestConsumerContractPayloadOverrides, IngestContractSeedCorpusOverrides,
    build_ingest_consumer_contract_deps, build_ingest_consumer_contract_params,
    build_ingest_consumer_contract_payload, build_ingest_contract_seed_corpus,
};
use super::run_ingest_consumer_contract;
use super::test_harness::{TestIngestPort, TestPortFault};
use super::test_telemetry_harness::poll_send_future;

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CONSUMER-CONTRACT-ALL-CHECKS-VERIFIED
/// Contract: run_ingest_consumer_contract replays persisted regressions first, verifies accepted forms and declared bounds, refuses unaccepted descriptors, disallowed scopes, and just-outside-declared-bound plans, and proves ValueRefusal on seeded malformed encodings.
/// Arrange: conformant TestIngestPort over a narrowed declaration (exposing representable checked_sub(1)/checked_add(1) bounds and an unconfigured policy) plus persisted regression fixtures.
/// Act: invoke run_ingest_consumer_contract via RunIngestConsumerContractFn.
/// Assert: returns Ok(summary) with accepted_cases_verified > 0, refusal_cases_verified > 0, and verified_checks == BTreeSet::from(IngestConsumerContractCheck::ALL).
#[test]
fn consumer_contract_verifies_all_five_checks_on_conformant_member() -> Result<(), String> {
    // Arrange
    let runner: RunIngestConsumerContractFn = run_ingest_consumer_contract;
    let decl = build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
        admitted_scheme_policies: Some(BTreeSet::from([
            IngestAttestationSchemePolicy::EcdsaP256Only,
        ])),
        min_tarball_ceiling: Some(build_upstream_tarball_size_ceiling(
            UpstreamTarballSizeCeilingConstructorParamsOverrides {
                max_bytes: Some(4_096),
            },
        )),
        max_tarball_ceiling: Some(build_upstream_tarball_size_ceiling(
            UpstreamTarballSizeCeilingConstructorParamsOverrides {
                max_bytes: Some(131_072),
            },
        )),
        min_deadline_millis: Some(500),
        max_deadline_millis: Some(30_000),
        max_retry_attempts: Some(3),
        ..Default::default()
    });
    let port: Arc<dyn crate::port::IIngestPort> =
        Arc::new(TestIngestPort::new(decl.clone(), TestPortFault::None));
    let deps =
        build_ingest_consumer_contract_deps(port, IngestConsumerContractDepsOverrides::default());
    let params = build_ingest_consumer_contract_params(IngestConsumerContractParamsOverrides {
        declaration: Some(decl),
        malformed_cases_per_form: Some(2),
        ..Default::default()
    });
    let payload =
        build_ingest_consumer_contract_payload(IngestConsumerContractPayloadOverrides::default());

    // Act
    let summary = poll_send_future(runner(&deps, params, payload))?.map_err(|e| format!("{e}"))?;

    // Assert
    assert!(summary.accepted_cases_verified > 0);
    assert!(summary.refusal_cases_verified >= 15);
    assert_eq!(
        summary.verified_checks,
        IngestConsumerContractCheck::ALL.into_iter().collect()
    );
    Ok(())
} // consumer_contract_verifies_all_five_checks_on_conformant_member

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CONSUMER-CONTRACT-VIOLATION
/// Contract: run_ingest_consumer_contract fails closed with EmptyCorpusCoverage, AcceptedCaseRejected, UnacceptedDescriptorAdmitted, DisallowedScopeAdmitted, OutOfBoundsPlanAdmitted, MalformedInputAdmitted, and WrongMalformedDisposition when any obligation fails.
/// Arrange: narrowed declaration paired with incomplete corpus and faulty TestIngestPort instances for every consumer violation arm (including persisted regression replay ahead of proptest sampling).
/// Act: invoke run_ingest_consumer_contract against each faulty configuration.
/// Assert: every faulty configuration returns its exact whole IngestConsumerContractError value naming the violated check and preserving opaque member sources.
#[test]
fn consumer_contract_detects_every_consumer_violation_arm() -> Result<(), String> {
    // Arrange
    let decl = build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
        admitted_scheme_policies: Some(BTreeSet::from([
            IngestAttestationSchemePolicy::EcdsaP256Only,
        ])),
        min_tarball_ceiling: Some(build_upstream_tarball_size_ceiling(
            UpstreamTarballSizeCeilingConstructorParamsOverrides {
                max_bytes: Some(4_096),
            },
        )),
        max_tarball_ceiling: Some(build_upstream_tarball_size_ceiling(
            UpstreamTarballSizeCeilingConstructorParamsOverrides {
                max_bytes: Some(131_072),
            },
        )),
        min_deadline_millis: Some(500),
        max_deadline_millis: Some(30_000),
        max_retry_attempts: Some(3),
        ..Default::default()
    });
    let base_params =
        build_ingest_consumer_contract_params(IngestConsumerContractParamsOverrides {
            declaration: Some(decl.clone()),
            malformed_cases_per_form: Some(1),
            ..Default::default()
        });
    let base_payload =
        build_ingest_consumer_contract_payload(IngestConsumerContractPayloadOverrides::default());
    let no_reg_payload =
        build_ingest_consumer_contract_payload(IngestConsumerContractPayloadOverrides {
            persisted_regressions: Some(Vec::new()),
            ..Default::default()
        });
    let regression_case = base_payload
        .persisted_regressions
        .first()
        .ok_or_else(|| "default consumer payload must carry one regression case".to_owned())?;
    let regression_accepted_form = regression_case.malformed_input.form_descriptor();
    let regression_key = regression_case.stage_idempotency_key;
    let min_budget = IngestCallBudget::try_new(IngestCallBudgetConstructorParams {
        deadline_millis: decl.min_deadline_millis(),
        max_attempts: 1,
        base_backoff_millis: MIN_INGEST_RETRY_BACKOFF_MILLIS,
    })
    .map_err(|e| format!("{e}"))?;
    let min_fetch_accepted_form = IngestPortParams {
        plan_params: build_plan_for_declaration(
            &decl,
            IngestOperationKind::FetchUpstreamTarball,
            IngestAttestationSchemePolicy::EcdsaP256Only,
            decl.min_tarball_ceiling(),
            min_budget,
        ),
    }
    .expected_input_form();
    let expected_unaccepted_output_arm_form =
        IngestInputFormDescriptor::TarballFetch(UpstreamTarballFormDescriptor::VerifiedTarball {
            source_id: decl.identifier(),
            namespace: decl.namespace(),
            tarball_ceiling: decl.min_tarball_ceiling(),
            mutability_posture: decl.mutability_posture(),
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        });
    let expected_wrong_reg_member_err =
        IngestError::from_pre_effect_member_source(PreEffectMemberIngestErrorParams {
            source_id: decl.identifier(),
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            stage_idempotency_key: Some(regression_key),
            disposition: PreEffectIngestDisposition::PreEffectFailure,
            failed_capability: IngestFailedCapability::ReceiptValidation,
            recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
            member_source: Box::new(SyntheticIngestMemberError {
                failed_operation: IngestOperationKind::FetchUpstreamTarball,
                detail_code: 901,
            }),
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
    let expected_wrong_prop_member_err =
        IngestError::from_pre_effect_member_source(PreEffectMemberIngestErrorParams {
            source_id: decl.identifier(),
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            stage_idempotency_key: Some(no_reg_payload.corpus.stage_execution_key),
            disposition: PreEffectIngestDisposition::PreEffectFailure,
            failed_capability: IngestFailedCapability::ReceiptValidation,
            recovery_action: IngestRecoveryAction::CorrectAdmittedPlanSelection,
            member_source: Box::new(SyntheticIngestMemberError {
                failed_operation: IngestOperationKind::FetchUpstreamTarball,
                detail_code: 901,
            }),
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
    let expected_accepted_rejected_member_err =
        IngestError::from_pre_effect_member_source(PreEffectMemberIngestErrorParams {
            source_id: decl.identifier(),
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            stage_idempotency_key: Some(no_reg_payload.corpus.stage_execution_key),
            disposition: PreEffectIngestDisposition::PreEffectFailure,
            failed_capability: IngestFailedCapability::UpstreamTransport,
            recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
            member_source: Box::new(SyntheticIngestMemberError {
                failed_operation: IngestOperationKind::FetchUpstreamTarball,
                detail_code: 505,
            }),
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
    let ok_deps = build_ingest_consumer_contract_deps(
        Arc::new(TestIngestPort::new(decl.clone(), TestPortFault::None)),
        IngestConsumerContractDepsOverrides::default(),
    );
    let empty_corpus_payload =
        build_ingest_consumer_contract_payload(IngestConsumerContractPayloadOverrides {
            corpus: Some(build_ingest_contract_seed_corpus(
                IngestContractSeedCorpusOverrides {
                    tarball_requests: Some(Vec::new()),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });
    let admit_malformed_deps = build_ingest_consumer_contract_deps(
        Arc::new(TestIngestPort::new(
            decl.clone(),
            TestPortFault::AdmitMalformedInput,
        )),
        IngestConsumerContractDepsOverrides::default(),
    );
    let wrong_disp_deps = build_ingest_consumer_contract_deps(
        Arc::new(TestIngestPort::new(
            decl.clone(),
            TestPortFault::WrongMalformedDisposition,
        )),
        IngestConsumerContractDepsOverrides::default(),
    );
    let reject_accepted_deps = build_ingest_consumer_contract_deps(
        Arc::new(TestIngestPort::new(
            decl.clone(),
            TestPortFault::ReturnOpaqueMemberError {
                detail_code: 505,
                include_single_use: false,
            },
        )),
        IngestConsumerContractDepsOverrides::default(),
    );
    let unaccepted_deps = build_ingest_consumer_contract_deps(
        Arc::new(TestIngestPort::new(
            decl.clone(),
            TestPortFault::AdmitUnacceptedDescriptor,
        )),
        IngestConsumerContractDepsOverrides::default(),
    );
    let bad_scope_deps = build_ingest_consumer_contract_deps(
        Arc::new(TestIngestPort::new(
            decl.clone(),
            TestPortFault::AdmitDisallowedScope(IdempotencyScopeKind::SagaRun),
        )),
        IngestConsumerContractDepsOverrides::default(),
    );
    let oob_deps = build_ingest_consumer_contract_deps(
        Arc::new(TestIngestPort::new(
            decl,
            TestPortFault::AdmitOutOfBoundsPlan,
        )),
        IngestConsumerContractDepsOverrides::default(),
    );

    // Act
    let err_empty = poll_send_future(run_ingest_consumer_contract(
        &ok_deps,
        base_params.clone(),
        empty_corpus_payload,
    ))?;
    let err_reg_admitted = poll_send_future(run_ingest_consumer_contract(
        &admit_malformed_deps,
        base_params.clone(),
        base_payload.clone(),
    ))?;
    let err_prop_admitted = poll_send_future(run_ingest_consumer_contract(
        &admit_malformed_deps,
        base_params.clone(),
        no_reg_payload.clone(),
    ))?;
    let err_wrong_reg = poll_send_future(run_ingest_consumer_contract(
        &wrong_disp_deps,
        base_params.clone(),
        base_payload,
    ))?;
    let err_wrong_prop = poll_send_future(run_ingest_consumer_contract(
        &wrong_disp_deps,
        base_params.clone(),
        no_reg_payload.clone(),
    ))?;
    let err_accepted = poll_send_future(run_ingest_consumer_contract(
        &reject_accepted_deps,
        base_params.clone(),
        no_reg_payload.clone(),
    ))?;
    let err_unaccepted = poll_send_future(run_ingest_consumer_contract(
        &unaccepted_deps,
        base_params.clone(),
        no_reg_payload.clone(),
    ))?;
    let err_scope = poll_send_future(run_ingest_consumer_contract(
        &bad_scope_deps,
        base_params.clone(),
        no_reg_payload.clone(),
    ))?;
    let err_oob = poll_send_future(run_ingest_consumer_contract(
        &oob_deps,
        base_params,
        no_reg_payload,
    ))?;

    // Assert
    assert_eq!(
        err_empty,
        Err(IngestConsumerContractError::EmptyCorpusCoverage {
            missing_operation: IngestOperationKind::FetchUpstreamTarball,
            missing_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
        })
    );
    assert_eq!(
        err_reg_admitted,
        Err(IngestConsumerContractError::MalformedInputAdmitted {
            check: IngestConsumerContractCheck::RegressionFixtureReplay,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            accepted_form: regression_accepted_form,
        })
    );
    assert_eq!(
        err_prop_admitted,
        Err(IngestConsumerContractError::MalformedInputAdmitted {
            check: IngestConsumerContractCheck::MalformedEncodingValueDisposition,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            accepted_form: min_fetch_accepted_form,
        })
    );
    let Err(wrong_reg) = err_wrong_reg else {
        return Err("expected WrongMalformedDisposition on regression replay".to_owned());
    };
    assert_eq!(
        wrong_reg,
        IngestConsumerContractError::WrongMalformedDisposition {
            check: IngestConsumerContractCheck::RegressionFixtureReplay,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            actual_disposition: IngestDisposition::PreEffectFailure,
            error: Box::new(expected_wrong_reg_member_err),
        }
    );
    let IngestConsumerContractError::WrongMalformedDisposition { error: reg_err, .. } = &wrong_reg
    else {
        return Err("expected WrongMalformedDisposition arm".to_owned());
    };
    assert_eq!(
        reg_err.downcast_member_source::<SyntheticIngestMemberError>(),
        Some(&SyntheticIngestMemberError {
            failed_operation: IngestOperationKind::FetchUpstreamTarball,
            detail_code: 901,
        })
    );
    let Err(wrong_prop) = err_wrong_prop else {
        return Err("expected WrongMalformedDisposition on proptest sample".to_owned());
    };
    assert_eq!(
        wrong_prop,
        IngestConsumerContractError::WrongMalformedDisposition {
            check: IngestConsumerContractCheck::MalformedEncodingValueDisposition,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            actual_disposition: IngestDisposition::PreEffectFailure,
            error: Box::new(expected_wrong_prop_member_err),
        }
    );
    let IngestConsumerContractError::WrongMalformedDisposition {
        error: prop_err, ..
    } = &wrong_prop
    else {
        return Err("expected WrongMalformedDisposition arm".to_owned());
    };
    assert_eq!(
        prop_err.downcast_member_source::<SyntheticIngestMemberError>(),
        Some(&SyntheticIngestMemberError {
            failed_operation: IngestOperationKind::FetchUpstreamTarball,
            detail_code: 901,
        })
    );
    let Err(accepted_rejected) = err_accepted else {
        return Err("expected AcceptedCaseRejected".to_owned());
    };
    assert_eq!(
        accepted_rejected,
        IngestConsumerContractError::AcceptedCaseRejected {
            check: IngestConsumerContractCheck::AcceptedFormsAndDeclaredBounds,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            error: Box::new(expected_accepted_rejected_member_err),
        }
    );
    let IngestConsumerContractError::AcceptedCaseRejected { error: acc_err, .. } =
        &accepted_rejected
    else {
        return Err("expected AcceptedCaseRejected arm".to_owned());
    };
    assert_eq!(
        acc_err.downcast_member_source::<SyntheticIngestMemberError>(),
        Some(&SyntheticIngestMemberError {
            failed_operation: IngestOperationKind::FetchUpstreamTarball,
            detail_code: 505,
        })
    );
    assert_eq!(
        err_unaccepted,
        Err(IngestConsumerContractError::UnacceptedDescriptorAdmitted {
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            presented_form: expected_unaccepted_output_arm_form,
        })
    );
    assert_eq!(
        err_scope,
        Err(IngestConsumerContractError::DisallowedScopeAdmitted {
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    assert_eq!(
        err_oob,
        Err(IngestConsumerContractError::OutOfBoundsPlanAdmitted {
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
        })
    );
    Ok(())
} // consumer_contract_detects_every_consumer_violation_arm
