//! Unit tests for `run_cas_consumer_contract` covering preconditions, typed check violations, and full end-to-end passing consumer contract runs.

use std::collections::BTreeMap;

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    CasIdentifier, CasOperationKind, CasStagePlanParamsOverrides, CasSymlinkPolicyForm,
    build_cas_stage_plan_params,
};
use crate::port::{
    CasCommitArtifactInputOverrides, CasOperationInput, build_cas_commit_artifact_input,
};

use super::interface::{
    CasCallDeps, CasConsumerContractCheck, CasConsumerContractError, CasConsumerContractFn,
    CasConsumerContractReturn, CasConsumerRegressionExpectation, CasContractTicketSample,
};
use super::mock::{
    CasCallDepsOverrides, CasConsumerContractParamsOverrides, CasConsumerContractPayloadOverrides,
    CasConsumerRegressionCaseOverrides, build_cas_call_deps, build_cas_consumer_contract_deps,
    build_cas_consumer_contract_params, build_cas_consumer_contract_payload,
    build_cas_consumer_regression_case, build_cas_registered_member,
    build_cas_verified_tarball_fixture_corpus,
};
use super::run_cas_consumer_contract;
use super::test_harness::{InMemoryTestPort, PortFaultMode};

struct ConsumerViolationCase {
    call_deps: CasCallDeps,
    expected_error: CasConsumerContractError,
}

struct ConsumerViolationOutcome {
    outcome: CasConsumerContractReturn,
    expected_error: CasConsumerContractError,
}

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CONSUMER-CONTRACT-PRECONDITION-REFUSAL
/// Contract: run_cas_consumer_contract refuses unregistered target members, zero seeded_cases, empty verified_tarball_fixtures, and missing accepted codec fixtures.
/// Arrange: empty CasCallDeps plus dual-codec CasCallDeps paired with zero seeded_cases, empty fixtures, and FieldFrame-only fixtures.
/// Act: invoke run_cas_consumer_contract for each precondition violation.
/// Assert: returns the exact expected CasConsumerContractError variant for all four precondition refusals.
#[test]
fn consumer_contract_refuses_all_four_precondition_violations() {
    // Arrange
    let runner: CasConsumerContractFn = run_cas_consumer_contract;
    let empty_deps = build_cas_call_deps(Default::default());
    let dual_deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(
                Box::new(InMemoryTestPort::new(PortFaultMode::Normal)),
                Default::default(),
            ),
        )])),
    });
    let field_frame_only: Vec<_> = build_cas_verified_tarball_fixture_corpus()
        .into_iter()
        .filter(|f| f.codec_kind == MerkleCodecKind::FieldFrame)
        .collect();

    // Act
    let unregistered = runner(
        &build_cas_consumer_contract_deps(&empty_deps, Default::default()),
        build_cas_consumer_contract_params(Default::default()),
        build_cas_consumer_contract_payload(Default::default()),
    );
    let zero_cases = runner(
        &build_cas_consumer_contract_deps(&dual_deps, Default::default()),
        build_cas_consumer_contract_params(CasConsumerContractParamsOverrides {
            seeded_cases: Some(0),
            ..Default::default()
        }),
        build_cas_consumer_contract_payload(Default::default()),
    );
    let empty_fixtures = runner(
        &build_cas_consumer_contract_deps(&dual_deps, Default::default()),
        build_cas_consumer_contract_params(Default::default()),
        build_cas_consumer_contract_payload(CasConsumerContractPayloadOverrides {
            verified_tarball_fixtures: Some(Vec::new()),
            ..Default::default()
        }),
    );
    let missing_codec = runner(
        &build_cas_consumer_contract_deps(&dual_deps, Default::default()),
        build_cas_consumer_contract_params(Default::default()),
        build_cas_consumer_contract_payload(CasConsumerContractPayloadOverrides {
            verified_tarball_fixtures: Some(field_frame_only),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        unregistered,
        Err(CasConsumerContractError::UnregisteredTargetMember {
            identifier: CasIdentifier::Filesystem,
        })
    );
    assert_eq!(
        zero_cases,
        Err(CasConsumerContractError::ZeroSeededCaseCount)
    );
    assert_eq!(
        empty_fixtures,
        Err(CasConsumerContractError::EmptyVerifiedTarballFixtures)
    );
    assert_eq!(
        missing_codec,
        Err(CasConsumerContractError::MissingAcceptedCodecFixture {
            codec_kind: MerkleCodecKind::EvmAbi,
        })
    );
} // consumer_contract_refuses_all_four_precondition_violations

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CONSUMER-CONTRACT-CHECK-VIOLATION
/// Contract: run_cas_consumer_contract detects and reports violations across AcceptedFormSucceeds, UnacceptedDescriptorRefused, OutsideDeclaredBoundFails, MalformedEncodingValueRefusal, MismatchedStreamNotServed, and SingleUseTicketRecoveredOnPreEffectError.
/// Arrange: fault-injected InMemoryTestPort instances built directly inside CasCallDeps and a failing PreEffectValueRefusal regression case expecting refusal on an accepted input.
/// Act: invoke run_cas_consumer_contract against each violating configuration.
/// Assert: each run fails with the exact whole expected Err(CasConsumerContractError::CheckViolation { check, operation, detail }).
#[test]
fn consumer_contract_reports_check_violations() {
    // Arrange
    let cases: [ConsumerViolationCase; 5] = [
        ConsumerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(PortFaultMode::FailPreEffectMember {
                            code: 7,
                        })),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasConsumerContractError::CheckViolation {
                check: CasConsumerContractCheck::AcceptedFormSucceeds,
                operation: CasOperationKind::CommitArtifact,
                detail: "accepted form combination failed: cas operation commit_artifact failed (disposition=pre_effect_failure, member=filesystem): test_adapter_member_error(code=7) [recovery=inspect_member_adapter_diagnostics_and_retry_pre_effect]".to_owned(),
            },
        },
        ConsumerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(
                            PortFaultMode::AcceptOutsideTarballCeiling,
                        )),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasConsumerContractError::CheckViolation {
                check: CasConsumerContractCheck::OutsideDeclaredBoundFails,
                operation: CasOperationKind::CommitArtifact,
                detail: "expected pre-effect ValueRefusal but call_cas returned Ok".to_owned(),
            },
        },
        ConsumerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(PortFaultMode::ServeMismatchedStream)),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasConsumerContractError::CheckViolation {
                check: CasConsumerContractCheck::MismatchedStreamNotServed,
                operation: CasOperationKind::ServeHit,
                detail: "mismatched CommitArtifact stream became serveable under ServeHit"
                    .to_owned(),
            },
        },
        ConsumerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(
                            PortFaultMode::DropSingleUseTicketOnRefusal,
                        )),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasConsumerContractError::CheckViolation {
                check: CasConsumerContractCheck::SingleUseTicketRecoveredOnPreEffectError,
                operation: CasOperationKind::CommitArtifact,
                detail: "pre-effect refusal failed to recover exact SingleUseWrapper by move"
                    .to_owned(),
            },
        },
        ConsumerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(
                            PortFaultMode::AcceptMalformedEncoding,
                        )),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasConsumerContractError::CheckViolation {
                check: CasConsumerContractCheck::MalformedEncodingValueRefusal,
                operation: CasOperationKind::ServeHit,
                detail: "expected pre-effect ValueRefusal but call_cas returned Ok".to_owned(),
            },
        },
    ];
    let healthy_deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(
                Box::new(InMemoryTestPort::new(PortFaultMode::Normal)),
                Default::default(),
            ),
        )])),
    });
    let corpus = build_cas_verified_tarball_fixture_corpus();
    let bad_reg = build_cas_consumer_regression_case(CasConsumerRegressionCaseOverrides {
        expectation: Some(CasConsumerRegressionExpectation::PreEffectValueRefusal),
        operation_input: Some(CasOperationInput::CommitArtifact(
            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                target_root: Some(corpus[0].target_root.clone()),
                tarball_outboard: Some(corpus[0].tarball_outboard.clone()),
                tarball_slices: Some(corpus[0].tarball_slices.clone()),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });

    // Act
    let mut outcomes = Vec::with_capacity(cases.len());
    for case in cases {
        let outcome = run_cas_consumer_contract(
            &build_cas_consumer_contract_deps(&case.call_deps, Default::default()),
            build_cas_consumer_contract_params(CasConsumerContractParamsOverrides {
                seeded_cases: Some(2),
                ..Default::default()
            }),
            build_cas_consumer_contract_payload(Default::default()),
        );
        outcomes.push(ConsumerViolationOutcome {
            outcome,
            expected_error: case.expected_error,
        });
    }
    let reg_outcome = run_cas_consumer_contract(
        &build_cas_consumer_contract_deps(&healthy_deps, Default::default()),
        build_cas_consumer_contract_params(CasConsumerContractParamsOverrides {
            seeded_cases: Some(2),
            ..Default::default()
        }),
        build_cas_consumer_contract_payload(CasConsumerContractPayloadOverrides {
            verified_tarball_fixtures: Some(corpus),
            regression_cases: Some(vec![bad_reg]),
        }),
    );

    // Assert
    for recorded in outcomes {
        assert_eq!(recorded.outcome, Err(recorded.expected_error));
    }
    assert_eq!(
        reg_outcome,
        Err(CasConsumerContractError::CheckViolation {
            check: CasConsumerContractCheck::UnacceptedDescriptorRefused,
            operation: CasOperationKind::CommitArtifact,
            detail: "expected pre-effect ValueRefusal but call_cas returned Ok".to_owned(),
        })
    );
} // consumer_contract_reports_check_violations

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CONSUMER-CONTRACT-SUCCESS
/// Contract: run_cas_consumer_contract verifies persisted AcceptedSuccess and PreEffectValueRefusal regressions, accepted forms, unaccepted descriptors, exact and just-outside bounds, mismatched stream non-serveability, shrinking malformed encodings, and constant-time single-use ticket recovery.
/// Arrange: healthy dual-codec InMemoryTestPort, two regression cases (one AcceptedSuccess, one PreEffectValueRefusal carrying a PublicUnscoped ticket), and 4 seeded proptest cases.
/// Act: invoke run_cas_consumer_contract.
/// Assert: returns Ok with cases_verified reflecting all regression, descriptor, bound, stream, and malformed-encoding checks.
#[test]
fn consumer_contract_succeeds_across_full_consumer_suite() {
    // Arrange
    let call_deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_registered_member(
                Box::new(InMemoryTestPort::new(PortFaultMode::Normal)),
                Default::default(),
            ),
        )])),
    });
    let corpus = build_cas_verified_tarball_fixture_corpus();
    let accepted_reg = build_cas_consumer_regression_case(CasConsumerRegressionCaseOverrides {
        expectation: Some(CasConsumerRegressionExpectation::AcceptedSuccess),
        operation_input: Some(CasOperationInput::CommitArtifact(
            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                target_root: Some(corpus[1].target_root.clone()),
                tarball_outboard: Some(corpus[1].tarball_outboard.clone()),
                tarball_slices: Some(corpus[1].tarball_slices.clone()),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let refused_reg = build_cas_consumer_regression_case(CasConsumerRegressionCaseOverrides {
        expectation: Some(CasConsumerRegressionExpectation::PreEffectValueRefusal),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            symlink_policy: Some(CasSymlinkPolicyForm::SymlinksPermitted),
            ..Default::default()
        })),
        ticket_sample: Some(CasContractTicketSample::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            payload_bytes: vec![0x99_u8; 12],
        }),
        ..Default::default()
    });

    // Act
    let outcome = run_cas_consumer_contract(
        &build_cas_consumer_contract_deps(&call_deps, Default::default()),
        build_cas_consumer_contract_params(CasConsumerContractParamsOverrides {
            seeded_cases: Some(4),
            ..Default::default()
        }),
        build_cas_consumer_contract_payload(CasConsumerContractPayloadOverrides {
            verified_tarball_fixtures: Some(corpus),
            regression_cases: Some(vec![accepted_reg, refused_reg]),
        }),
    );

    // Assert
    let success = outcome.expect("healthy dual-codec member must pass consumer contract");
    assert!(success.cases_verified >= 20);
} // consumer_contract_succeeds_across_full_consumer_suite
