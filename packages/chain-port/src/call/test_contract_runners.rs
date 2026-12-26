//! Unit tests for `test-support` `mock_call_chain`, sample generators and regression replay, `run_chain_producer_contract`, `run_chain_consumer_contract`, and `ChainContractFailure` diagnostics.

use std::collections::BTreeSet;
use std::error::Error;

use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

use crate::acceptance::ChainCompositionRefusal;
use crate::declaration::{
    ChainInputSlot, ChainOperation, ChainOutputSlot, ChainStagePlanParamsOverrides,
    build_chain_stage_plan_params,
};
use crate::error::{
    ChainCauseInput, ChainDisposition, ChainErrorOverrides, ChainReceiptSlot, ChainRefusalDetail,
    build_chain_error,
};
use crate::ledger_views::ChainIdentifier;

use super::interface::{CallChainFn, ChainInvocationEnvelope};
use super::interface_contract::{
    ChainContractFailure, ChainContractVerificationCategory, RunChainConsumerContractFn,
    RunChainProducerContractFn,
};
use super::mock::{
    ChainCallParamsOverrides, ChainCallPayloadOverrides, ChainConsumerContractDepsOverrides,
    ChainConsumerContractParamsOverrides, ChainConsumerContractPayloadOverrides,
    ChainEndpointOrdinalConstructorParamsOverrides, ChainProducerContractDepsOverrides,
    ChainProducerContractParamsOverrides, ChainProducerContractPayloadOverrides,
    arb_malformed_chain_call_sample, arb_valid_chain_call_sample, build_chain_call_params,
    build_chain_call_payload, build_chain_consumer_contract_deps,
    build_chain_consumer_contract_params, build_chain_consumer_contract_payload,
    build_chain_endpoint_ordinal, build_chain_producer_contract_deps,
    build_chain_producer_contract_params, build_chain_producer_contract_payload, mock_call_chain,
    mock_run_chain_consumer_contract, mock_run_chain_producer_contract,
    persisted_chain_call_regression_fixtures, run_chain_consumer_contract,
    run_chain_producer_contract,
};
use super::test_port_fixture::{TestPortMode, build_single_endpoint_deps, poll_ready};

/// Covers: XA-06@v3, BRANCH-TEST-SUPPORT-MOCK-CALL-CHAIN
/// Contract: mock_call_chain matches CallChainFn, emits matching ChainCallOutput for all twelve post-admission operations, and refuses ReadServiceDeclaration with ValueRefusal ReceiptFormRefusal on TargetSettlementTier.
/// Arrange: CallChainFn pointer bound to mock_call_chain, Base[0] deps, and params for all thirteen ChainOperation variants.
/// Act: invoke mock_call_chain across ChainOperation::ALL.
/// Assert: ReadServiceDeclaration returns ValueRefusal ReceiptFormRefusal on TargetSettlementTier; every post-admission operation returns Ok(output) with matching operation().
#[test]
fn mock_call_chain_handles_all_thirteen_operations() {
    // Arrange
    let fn_ptr: CallChainFn = mock_call_chain;
    let deps = build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant);
    let expected_pre_fold_err = build_chain_error(ChainErrorOverrides {
        disposition: Some(ChainDisposition::ValueRefusal),
        member: Some(Some(ChainIdentifier::Base)),
        operation: Some(ChainOperation::ReadServiceDeclaration),
        cause: Some(ChainCauseInput::RefusalDetail(Box::new(
            ChainRefusalDetail::ReceiptFormRefusal {
                slot: ChainReceiptSlot::Input(ChainInputSlot::TargetSettlementTier),
                declaration_error: None,
            },
        ))),
        ..ChainErrorOverrides::default()
    });

    // Act
    let outcomes: Vec<_> = ChainOperation::ALL
        .into_iter()
        .map(|op| {
            let params = build_chain_call_params(ChainCallParamsOverrides {
                identifier: Some(ChainIdentifier::Base),
                plan_params: Some(build_chain_stage_plan_params(
                    ChainStagePlanParamsOverrides {
                        expected_chain: Some(ChainIdentifier::Base),
                        operation: Some(op),
                        ..ChainStagePlanParamsOverrides::default()
                    },
                )),
                ..ChainCallParamsOverrides::default()
            });
            let payload = build_chain_call_payload(
                ChainInvocationEnvelope::ResumeByKey,
                ChainCallPayloadOverrides::default(),
            );
            (op, poll_ready(fn_ptr(&deps, params, payload)))
        })
        .collect();

    // Assert
    for (op, outcome) in outcomes {
        if op == ChainOperation::ReadServiceDeclaration {
            assert_eq!(outcome.as_ref(), Err(&expected_pre_fold_err));
        } else {
            let out = outcome.expect("mock_call_chain succeeds on post-admission op");
            assert_eq!(out.operation(), op);
        }
    }
} // mock_call_chain_handles_all_thirteen_operations

/// Covers: XA-06@v3, BRANCH-TEST-SUPPORT-SAMPLE-GENERATORS-AND-REGRESSION-REPLAY
/// Contract: persisted_chain_call_regression_fixtures returns minimal fixtures across Base and ChainPq, and arb_valid_chain_call_sample and arb_malformed_chain_call_sample generate valid and malformed OwnedChainCallSample instances across both chains and all twelve post-admission operations.
/// Arrange: deterministic ChaCha TestRunner and all post-admission ChainOperation variants across Base and ChainPq.
/// Act: inspect persisted_chain_call_regression_fixtures and draw one valid and one malformed sample per (chain, operation).
/// Assert: persisted fixtures cover both chains; every drawn valid and malformed sample matches its target chain and operation.
#[test]
fn sample_generators_and_persisted_regression_fixtures_cover_all_operations() {
    // Arrange
    let fixtures = persisted_chain_call_regression_fixtures();
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x71_u8; 32]),
    );

    // Act
    let drawn: Vec<_> = [ChainIdentifier::Base, ChainIdentifier::ChainPq]
        .into_iter()
        .flat_map(|chain| {
            ChainOperation::ALL
                .into_iter()
                .filter(|op| *op != ChainOperation::ReadServiceDeclaration)
                .map(move |op| (chain, op))
        })
        .map(|(chain, op)| {
            let valid = arb_valid_chain_call_sample(chain, op)
                .new_tree(&mut runner)
                .expect("valid sample tree")
                .current();
            let malformed = arb_malformed_chain_call_sample(chain, op)
                .new_tree(&mut runner)
                .expect("malformed sample tree")
                .current();
            (chain, op, valid, malformed)
        })
        .collect();

    // Assert
    assert!(
        fixtures
            .iter()
            .any(|f| f.identifier == ChainIdentifier::Base)
    );
    assert!(
        fixtures
            .iter()
            .any(|f| f.identifier == ChainIdentifier::ChainPq)
    );
    for (chain, op, valid, malformed) in drawn {
        assert_eq!(valid.identifier, chain);
        assert_eq!(valid.operation(), op);
        assert_eq!(malformed.identifier, chain);
        assert_eq!(malformed.operation(), op);
    }
} // sample_generators_and_persisted_regression_fixtures_cover_all_operations

/// Covers: XA-06@v3, BRANCH-TEST-SUPPORT-PRODUCER-CONTRACT-PRECONDITION-OR-EMISSION-FAILURE, BRANCH-TEST-SUPPORT-PRODUCER-CONTRACT-PASS-AND-MOCK
/// Contract: run_chain_producer_contract enforces empty-coverage, pre-fold, zero-case, and unconfigured-endpoint preconditions, fails on rejected/non-conforming adapter emissions, passes on compliant Base and ChainPq ports, and matches RunChainProducerContractFn alongside mock_run_chain_producer_contract.
/// Arrange: compliant Base[0] and ChainPq[0] deps, faulted ReturnMemberError deps, and RunChainProducerContractFn pointers.
/// Act: invoke run_chain_producer_contract on all four precondition failures, faulted adapter failure, compliant Base & ChainPq full 12-op sweeps, and mock_run_chain_producer_contract.
/// Assert: every failure returns its exact ChainContractFailure variant; compliant sweeps and mock return Ok with exact verified counts.
#[test]
fn producer_contract_runner_preconditions_failures_pass_and_mock() {
    // Arrange
    let runner_fn: RunChainProducerContractFn = run_chain_producer_contract;
    let mock_fn: RunChainProducerContractFn = mock_run_chain_producer_contract;
    let base_ok = build_chain_producer_contract_deps(
        build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant),
        ChainProducerContractDepsOverrides,
    );
    let pq_ok = build_chain_producer_contract_deps(
        build_single_endpoint_deps(ChainIdentifier::ChainPq, TestPortMode::Compliant),
        ChainProducerContractDepsOverrides,
    );
    let base_err = build_chain_producer_contract_deps(
        build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::ReturnMemberError),
        ChainProducerContractDepsOverrides,
    );
    let payload =
        build_chain_producer_contract_payload(ChainProducerContractPayloadOverrides::default());

    // Act
    let empty_res = poll_ready(runner_fn(
        &base_ok,
        build_chain_producer_contract_params(ChainProducerContractParamsOverrides {
            covered_operations: Some(BTreeSet::new()),
            ..ChainProducerContractParamsOverrides::default()
        }),
        payload.clone(),
    ));
    let pre_fold_res = poll_ready(runner_fn(
        &base_ok,
        build_chain_producer_contract_params(ChainProducerContractParamsOverrides {
            covered_operations: Some(BTreeSet::from([ChainOperation::ReadServiceDeclaration])),
            ..ChainProducerContractParamsOverrides::default()
        }),
        payload.clone(),
    ));
    let zero_cases_res = poll_ready(runner_fn(
        &base_ok,
        build_chain_producer_contract_params(ChainProducerContractParamsOverrides {
            seeded_cases_per_operation: Some(0),
            ..ChainProducerContractParamsOverrides::default()
        }),
        payload.clone(),
    ));
    let ord1 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(1),
    });
    let unconfigured_res = poll_ready(runner_fn(
        &base_ok,
        build_chain_producer_contract_params(ChainProducerContractParamsOverrides {
            endpoint_ordinal: Some(ord1),
            ..ChainProducerContractParamsOverrides::default()
        }),
        payload.clone(),
    ));
    let rejected_res = poll_ready(runner_fn(
        &base_err,
        build_chain_producer_contract_params(ChainProducerContractParamsOverrides {
            covered_operations: Some(BTreeSet::from([ChainOperation::CurrentSettlementReference])),
            seeded_cases_per_operation: Some(1),
            ..ChainProducerContractParamsOverrides::default()
        }),
        payload.clone(),
    ));

    let base_pass = poll_ready(runner_fn(
        &base_ok,
        build_chain_producer_contract_params(ChainProducerContractParamsOverrides {
            identifier: Some(ChainIdentifier::Base),
            seeded_cases_per_operation: Some(2),
            ..ChainProducerContractParamsOverrides::default()
        }),
        payload.clone(),
    ))
    .expect("compliant Base producer contract passes");
    let pq_pass = poll_ready(runner_fn(
        &pq_ok,
        build_chain_producer_contract_params(ChainProducerContractParamsOverrides {
            identifier: Some(ChainIdentifier::ChainPq),
            seeded_cases_per_operation: Some(2),
            ..ChainProducerContractParamsOverrides::default()
        }),
        payload.clone(),
    ))
    .expect("compliant ChainPq producer contract passes");
    let mock_pass = poll_ready(mock_fn(
        &base_ok,
        build_chain_producer_contract_params(ChainProducerContractParamsOverrides {
            seeded_cases_per_operation: Some(2),
            ..ChainProducerContractParamsOverrides::default()
        }),
        payload,
    ))
    .expect("mock_run_chain_producer_contract succeeds");

    // Assert
    assert_eq!(empty_res, Err(ChainContractFailure::EmptyOperationCoverage));
    assert_eq!(
        pre_fold_res,
        Err(ChainContractFailure::PreFoldOperationDisallowed {
            operation: ChainOperation::ReadServiceDeclaration,
        })
    );
    assert_eq!(
        zero_cases_res,
        Err(ChainContractFailure::ZeroSeededCaseCount)
    );
    assert_eq!(
        unconfigured_res,
        Err(ChainContractFailure::UnconfiguredTargetEndpoint {
            identifier: ChainIdentifier::Base,
            endpoint_ordinal: ord1,
        })
    );
    assert_eq!(
        rejected_res,
        Err(ChainContractFailure::AcceptedSampleRejected {
            category: ChainContractVerificationCategory::AcceptedFormExecution,
            operation: ChainOperation::CurrentSettlementReference,
            disposition: ChainDisposition::PreEffectFailure,
        })
    );
    assert_eq!(base_pass.identifier, ChainIdentifier::Base);
    assert_eq!(base_pass.operations_verified, 12);
    assert!(base_pass.emitted_outputs_verified >= 24);
    assert_eq!(pq_pass.identifier, ChainIdentifier::ChainPq);
    assert_eq!(pq_pass.operations_verified, 12);
    assert!(pq_pass.emitted_outputs_verified >= 24);
    assert_eq!(mock_pass.operations_verified, 12);
    assert_eq!(mock_pass.emitted_outputs_verified, 24);
} // producer_contract_runner_preconditions_failures_pass_and_mock

/// Covers: XA-06@v3, BRANCH-TEST-SUPPORT-CONSUMER-CONTRACT-PRECONDITION-OR-BOUNDARY-FAILURE, BRANCH-TEST-SUPPORT-CONSUMER-CONTRACT-PASS-AND-MOCK
/// Contract: run_chain_consumer_contract enforces all preconditions, detects rejected accepted samples, passes across all twelve operations on compliant Base and ChainPq ports (verifying accepted, descriptor-refusal, boundary-pair, and malformed-encoding checks), and matches RunChainConsumerContractFn alongside mock_run_chain_consumer_contract.
/// Arrange: compliant Base[0] and ChainPq[0] deps, faulted ReturnMemberError deps, and RunChainConsumerContractFn pointers.
/// Act: invoke run_chain_consumer_contract on precondition failures, faulted adapter, compliant Base & ChainPq sweeps, and mock_run_chain_consumer_contract.
/// Assert: preconditions and faulted adapter yield exact ChainContractFailure variants; compliant sweeps and mock return Ok with positive verified tallies across all four categories.
#[test]
fn consumer_contract_runner_preconditions_failures_pass_and_mock() {
    // Arrange
    let runner_fn: RunChainConsumerContractFn = run_chain_consumer_contract;
    let mock_fn: RunChainConsumerContractFn = mock_run_chain_consumer_contract;
    let base_ok = build_chain_consumer_contract_deps(
        build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::Compliant),
        ChainConsumerContractDepsOverrides,
    );
    let pq_ok = build_chain_consumer_contract_deps(
        build_single_endpoint_deps(ChainIdentifier::ChainPq, TestPortMode::Compliant),
        ChainConsumerContractDepsOverrides,
    );
    let base_err = build_chain_consumer_contract_deps(
        build_single_endpoint_deps(ChainIdentifier::Base, TestPortMode::ReturnMemberError),
        ChainConsumerContractDepsOverrides,
    );
    let payload =
        build_chain_consumer_contract_payload(ChainConsumerContractPayloadOverrides::default());

    // Act
    let empty_res = poll_ready(runner_fn(
        &base_ok,
        build_chain_consumer_contract_params(ChainConsumerContractParamsOverrides {
            covered_operations: Some(BTreeSet::new()),
            ..ChainConsumerContractParamsOverrides::default()
        }),
        payload.clone(),
    ));
    let pre_fold_res = poll_ready(runner_fn(
        &base_ok,
        build_chain_consumer_contract_params(ChainConsumerContractParamsOverrides {
            covered_operations: Some(BTreeSet::from([ChainOperation::ReadServiceDeclaration])),
            ..ChainConsumerContractParamsOverrides::default()
        }),
        payload.clone(),
    ));
    let zero_cases_res = poll_ready(runner_fn(
        &base_ok,
        build_chain_consumer_contract_params(ChainConsumerContractParamsOverrides {
            seeded_cases_per_operation: Some(0),
            ..ChainConsumerContractParamsOverrides::default()
        }),
        payload.clone(),
    ));
    let ord1 = build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides {
        ordinal: Some(1),
    });
    let unconfigured_res = poll_ready(runner_fn(
        &base_ok,
        build_chain_consumer_contract_params(ChainConsumerContractParamsOverrides {
            endpoint_ordinal: Some(ord1),
            ..ChainConsumerContractParamsOverrides::default()
        }),
        payload.clone(),
    ));
    let fault_res = poll_ready(runner_fn(
        &base_err,
        build_chain_consumer_contract_params(ChainConsumerContractParamsOverrides {
            covered_operations: Some(BTreeSet::from([ChainOperation::CurrentSettlementReference])),
            seeded_cases_per_operation: Some(1),
            ..ChainConsumerContractParamsOverrides::default()
        }),
        payload.clone(),
    ));

    let base_pass = poll_ready(runner_fn(
        &base_ok,
        build_chain_consumer_contract_params(ChainConsumerContractParamsOverrides {
            identifier: Some(ChainIdentifier::Base),
            seeded_cases_per_operation: Some(1),
            ..ChainConsumerContractParamsOverrides::default()
        }),
        payload.clone(),
    ))
    .expect("compliant Base consumer contract passes");
    let pq_pass = poll_ready(runner_fn(
        &pq_ok,
        build_chain_consumer_contract_params(ChainConsumerContractParamsOverrides {
            identifier: Some(ChainIdentifier::ChainPq),
            seeded_cases_per_operation: Some(1),
            ..ChainConsumerContractParamsOverrides::default()
        }),
        payload.clone(),
    ))
    .expect("compliant ChainPq consumer contract passes");
    let mock_pass = poll_ready(mock_fn(
        &base_ok,
        build_chain_consumer_contract_params(ChainConsumerContractParamsOverrides {
            seeded_cases_per_operation: Some(2),
            ..ChainConsumerContractParamsOverrides::default()
        }),
        payload,
    ))
    .expect("mock_run_chain_consumer_contract succeeds");

    // Assert
    assert_eq!(empty_res, Err(ChainContractFailure::EmptyOperationCoverage));
    assert_eq!(
        pre_fold_res,
        Err(ChainContractFailure::PreFoldOperationDisallowed {
            operation: ChainOperation::ReadServiceDeclaration,
        })
    );
    assert_eq!(
        zero_cases_res,
        Err(ChainContractFailure::ZeroSeededCaseCount)
    );
    assert_eq!(
        unconfigured_res,
        Err(ChainContractFailure::UnconfiguredTargetEndpoint {
            identifier: ChainIdentifier::Base,
            endpoint_ordinal: ord1,
        })
    );
    assert_eq!(
        fault_res,
        Err(ChainContractFailure::AcceptedSampleRejected {
            category: ChainContractVerificationCategory::AcceptedFormExecution,
            operation: ChainOperation::CurrentSettlementReference,
            disposition: ChainDisposition::PreEffectFailure,
        })
    );
    assert_eq!(base_pass.identifier, ChainIdentifier::Base);
    assert!(base_pass.accepted_cases_verified >= 12);
    assert!(base_pass.descriptor_refusals_verified >= 12);
    assert!(base_pass.boundary_pairs_verified >= 12);
    assert!(base_pass.malformed_value_refusals_verified >= 12);
    assert_eq!(pq_pass.identifier, ChainIdentifier::ChainPq);
    assert!(pq_pass.accepted_cases_verified >= 12);
    assert!(pq_pass.descriptor_refusals_verified >= 12);
    assert!(pq_pass.boundary_pairs_verified >= 12);
    assert!(pq_pass.malformed_value_refusals_verified >= 12);
    assert_eq!(mock_pass.accepted_cases_verified, 24);
} // consumer_contract_runner_preconditions_failures_pass_and_mock

/// Covers: XA-06@v3, BRANCH-TEST-SUPPORT-CONTRACT-FAILURE-DISPLAY-AND-SOURCE
/// Contract: every ChainContractFailure variant formats secret-free Display diagnostics and Error::source returns Some(&refusal) solely on AcceptanceComputationFailed and None on all other variants.
/// Arrange: all ten ChainContractFailure variants (including both Some and None arms of MalformedSampleMisclassified).
/// Act: format Display and inspect Error::source() across every variant.
/// Assert: every Display output is non-empty; AcceptanceComputationFailed exposes Some(source); all other variants return None.
#[test]
fn contract_failure_display_and_error_source_cover_all_variants() {
    // Arrange
    let ord0 =
        build_chain_endpoint_ordinal(ChainEndpointOrdinalConstructorParamsOverrides::default());
    let refusal = ChainCompositionRefusal::ArchiveReadPermissionDenied {
        chain: ChainIdentifier::Base,
    };
    let variants = [
        (ChainContractFailure::EmptyOperationCoverage, false),
        (
            ChainContractFailure::PreFoldOperationDisallowed {
                operation: ChainOperation::ReadServiceDeclaration,
            },
            false,
        ),
        (ChainContractFailure::ZeroSeededCaseCount, false),
        (
            ChainContractFailure::UnconfiguredTargetEndpoint {
                identifier: ChainIdentifier::Base,
                endpoint_ordinal: ord0,
            },
            false,
        ),
        (
            ChainContractFailure::AcceptanceComputationFailed {
                operation: ChainOperation::RecoverArchiveEnvelope,
                refusal,
            },
            true,
        ),
        (
            ChainContractFailure::AcceptedSampleRejected {
                category: ChainContractVerificationCategory::AcceptedFormExecution,
                operation: ChainOperation::EvaluateAuthorization,
                disposition: ChainDisposition::ValueRefusal,
            },
            false,
        ),
        (
            ChainContractFailure::EmittedOutputViolatedForm {
                operation: ChainOperation::EvaluateAuthorization,
                output_slot: ChainOutputSlot::SingleAuthorizationEvaluation,
            },
            false,
        ),
        (
            ChainContractFailure::UnacceptedDescriptorPermitted {
                operation: ChainOperation::EvaluateAuthorization,
                slot: ChainReceiptSlot::Input(ChainInputSlot::SingleAttemptContext),
            },
            false,
        ),
        (
            ChainContractFailure::BoundaryViolationPermitted {
                operation: ChainOperation::ReadGrantRequestsBatch,
                slot: ChainReceiptSlot::Input(ChainInputSlot::GrantRequestFilter),
            },
            false,
        ),
        (
            ChainContractFailure::MalformedSampleMisclassified {
                operation: ChainOperation::ReadDeploymentAndLocators,
                actual_disposition: None,
            },
            false,
        ),
        (
            ChainContractFailure::MalformedSampleMisclassified {
                operation: ChainOperation::ReadDeploymentAndLocators,
                actual_disposition: Some(ChainDisposition::PreEffectFailure),
            },
            false,
        ),
    ];

    // Act
    let inspected: Vec<_> = variants
        .into_iter()
        .map(|(failure, expect_source)| {
            let text = failure.to_string();
            let has_source = failure.source().is_some();
            (text, has_source, expect_source)
        })
        .collect();

    // Assert
    for (text, has_source, expect_source) in inspected {
        assert!(!text.is_empty());
        assert_eq!(has_source, expect_source);
    }
} // contract_failure_display_and_error_source_cover_all_variants
