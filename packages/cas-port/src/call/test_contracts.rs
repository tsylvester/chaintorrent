//! Unit tests for `run_cas_producer_contract` covering preconditions, every typed check violation, and full end-to-end passing producer contract runs.

use std::collections::BTreeMap;

use boundary_wrappers::single_use_wrapper::PublicSingleUseMaterialKind;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{CasIdentifier, CasOperationKind};
use crate::port::{
    CasCommitArtifactInputOverrides, CasOperationInput, build_cas_commit_artifact_input,
};

use super::interface::{
    CasCallDeps, CasContractTicketSample, CasProducerContractCheck, CasProducerContractError,
    CasProducerContractFn, CasProducerContractReturn,
};
use super::mock::{
    CasCallDepsOverrides, CasProducerContractParamsOverrides, CasProducerContractPayloadOverrides,
    CasProducerRegressionCaseOverrides, build_cas_call_deps, build_cas_producer_contract_deps,
    build_cas_producer_contract_params, build_cas_producer_contract_payload,
    build_cas_producer_regression_case, build_cas_registered_member,
    build_cas_verified_tarball_fixture_corpus,
};
use super::run_cas_producer_contract;
use super::test_harness::{InMemoryTestPort, PortFaultMode};

struct ProducerViolationCase {
    call_deps: CasCallDeps,
    expected_error: CasProducerContractError,
}

struct ProducerViolationOutcome {
    outcome: CasProducerContractReturn,
    expected_error: CasProducerContractError,
}

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-PRODUCER-CONTRACT-PRECONDITION-REFUSAL
/// Contract: run_cas_producer_contract refuses unregistered target members, zero seeded_cases, empty verified_tarball_fixtures, and missing accepted codec fixtures.
/// Arrange: empty CasCallDeps plus dual-codec CasCallDeps paired with zero seeded_cases, empty fixtures, and FieldFrame-only fixtures.
/// Act: invoke run_cas_producer_contract for each precondition violation.
/// Assert: returns the exact expected CasProducerContractError variant for all four precondition refusals.
#[test]
fn producer_contract_refuses_all_four_precondition_violations() {
    // Arrange
    let runner: CasProducerContractFn = run_cas_producer_contract;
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
        &build_cas_producer_contract_deps(&empty_deps, Default::default()),
        build_cas_producer_contract_params(Default::default()),
        build_cas_producer_contract_payload(Default::default()),
    );
    let zero_cases = runner(
        &build_cas_producer_contract_deps(&dual_deps, Default::default()),
        build_cas_producer_contract_params(CasProducerContractParamsOverrides {
            seeded_cases: Some(0),
            ..Default::default()
        }),
        build_cas_producer_contract_payload(Default::default()),
    );
    let empty_fixtures = runner(
        &build_cas_producer_contract_deps(&dual_deps, Default::default()),
        build_cas_producer_contract_params(Default::default()),
        build_cas_producer_contract_payload(CasProducerContractPayloadOverrides {
            verified_tarball_fixtures: Some(Vec::new()),
            ..Default::default()
        }),
    );
    let missing_codec = runner(
        &build_cas_producer_contract_deps(&dual_deps, Default::default()),
        build_cas_producer_contract_params(Default::default()),
        build_cas_producer_contract_payload(CasProducerContractPayloadOverrides {
            verified_tarball_fixtures: Some(field_frame_only),
            ..Default::default()
        }),
    );

    // Assert
    assert_eq!(
        unregistered,
        Err(CasProducerContractError::UnregisteredTargetMember {
            identifier: CasIdentifier::Filesystem,
        })
    );
    assert_eq!(
        zero_cases,
        Err(CasProducerContractError::ZeroSeededCaseCount)
    );
    assert_eq!(
        empty_fixtures,
        Err(CasProducerContractError::EmptyVerifiedTarballFixtures)
    );
    assert_eq!(
        missing_codec,
        Err(CasProducerContractError::MissingAcceptedCodecFixture {
            codec_kind: MerkleCodecKind::EvmAbi,
        })
    );
} // producer_contract_refuses_all_four_precondition_violations

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-PRODUCER-CONTRACT-CHECK-VIOLATION
/// Contract: run_cas_producer_contract detects and reports every CasProducerContractCheck violation (AcceptedInvocation, OperationAlignment, SlotFormsMatch, FencingTokenPresence, ReceiptConformance, ServedHitIntegrity, PinSetMembership).
/// Arrange: fault-injected InMemoryTestPort instances built directly inside CasCallDeps targeting each of the seven producer checks.
/// Act: invoke run_cas_producer_contract against each fault-injected member.
/// Assert: each run fails with the exact whole expected Err(CasProducerContractError::CheckViolation { check, operation, detail }).
#[test]
fn producer_contract_reports_all_seven_check_violations() {
    // Arrange
    let cases: [ProducerViolationCase; 7] = [
        ProducerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(PortFaultMode::FailPreEffectMember {
                            code: 1,
                        })),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasProducerContractError::CheckViolation {
                check: CasProducerContractCheck::AcceptedInvocation,
                operation: CasOperationKind::CommitArtifact,
                detail: "admitted producer call returned Err: cas operation commit_artifact failed (disposition=pre_effect_failure, member=filesystem): test_adapter_member_error(code=1) [recovery=inspect_member_adapter_diagnostics_and_retry_pre_effect]".to_owned(),
            },
        },
        ProducerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(PortFaultMode::WrongOperationOutput)),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasProducerContractError::CheckViolation {
                check: CasProducerContractCheck::OperationAlignment,
                operation: CasOperationKind::CommitArtifact,
                detail: "returned output operation 'enforce_quota_eviction' disagreed with requested 'commit_artifact'".to_owned(),
            },
        },
        ProducerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(PortFaultMode::WrongSlotFormsOutput)),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasProducerContractError::CheckViolation {
                check: CasProducerContractCheck::SlotFormsMatch,
                operation: CasOperationKind::CommitArtifact,
                detail: "returned output_slot_forms disagreed with accept_cas_forms".to_owned(),
            },
        },
        ProducerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(
                            PortFaultMode::MissingFencingTokenOnMutating,
                        )),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasProducerContractError::CheckViolation {
                check: CasProducerContractCheck::FencingTokenPresence,
                operation: CasOperationKind::CommitArtifact,
                detail: "settled_fencing_token presence (false) disagreed with performs_irreversible_effect (true)".to_owned(),
            },
        },
        ProducerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(
                            PortFaultMode::ProvisionalOnFinalizeReceiptViolation,
                        )),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasProducerContractError::CheckViolation {
                check: CasProducerContractCheck::ReceiptConformance,
                operation: CasOperationKind::FinalizeCommit,
                detail: "CasOutput::validate_receipt failed: CAS finalized commit output must carry serveable_finalized visibility".to_owned(),
            },
        },
        ProducerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(
                            PortFaultMode::CorruptServedTarballLength,
                        )),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasProducerContractError::CheckViolation {
                check: CasProducerContractCheck::ServedHitIntegrity,
                operation: CasOperationKind::ServeHit,
                detail: "served tarball root, form, or byte length disagreed with committed fixture"
                    .to_owned(),
            },
        },
        ProducerViolationCase {
            call_deps: build_cas_call_deps(CasCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    CasIdentifier::Filesystem,
                    build_cas_registered_member(
                        Box::new(InMemoryTestPort::new(
                            PortFaultMode::OmitPinFromResolvingSet,
                        )),
                        Default::default(),
                    ),
                )])),
            }),
            expected_error: CasProducerContractError::CheckViolation {
                check: CasProducerContractCheck::PinSetMembership,
                operation: CasOperationKind::PinProject,
                detail: "CasOutput::validate_receipt failed: CAS pin output omitted pinned project (64-byte id) from resolving_projects".to_owned(),
            },
        },
    ];

    // Act
    let mut outcomes = Vec::with_capacity(cases.len());
    for case in cases {
        let outcome = run_cas_producer_contract(
            &build_cas_producer_contract_deps(&case.call_deps, Default::default()),
            build_cas_producer_contract_params(CasProducerContractParamsOverrides {
                seeded_cases: Some(2),
                ..Default::default()
            }),
            build_cas_producer_contract_payload(Default::default()),
        );
        outcomes.push(ProducerViolationOutcome {
            outcome,
            expected_error: case.expected_error,
        });
    }

    // Assert
    for recorded in outcomes {
        assert_eq!(recorded.outcome, Err(recorded.expected_error));
    }
} // producer_contract_reports_all_seven_check_violations

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-PRODUCER-CONTRACT-SUCCESS
/// Contract: run_cas_producer_contract replays regression cases, verifies boundary multi-operation workflows across accepted codecs, and runs seeded proptest samples returning Ok(CasProducerContractSuccessReturn { cases_verified }).
/// Arrange: healthy dual-codec InMemoryTestPort with one persisted CasProducerRegressionCase carrying a PublicUnscoped ticket sample and 4 seeded proptest cases.
/// Act: invoke run_cas_producer_contract.
/// Assert: returns Ok with cases_verified strictly greater than seeded_cases + regression_cases.
#[test]
fn producer_contract_succeeds_across_regressions_boundaries_and_seeded_proptest() {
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
    let reg = build_cas_producer_regression_case(CasProducerRegressionCaseOverrides {
        operation_input: Some(CasOperationInput::CommitArtifact(
            build_cas_commit_artifact_input(CasCommitArtifactInputOverrides {
                target_root: Some(corpus[0].target_root.clone()),
                tarball_outboard: Some(corpus[0].tarball_outboard.clone()),
                tarball_slices: Some(corpus[0].tarball_slices.clone()),
                ..Default::default()
            }),
        )),
        ticket_sample: Some(CasContractTicketSample::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            payload_bytes: vec![0x77_u8; 8],
        }),
        ..Default::default()
    });

    // Act
    let outcome = run_cas_producer_contract(
        &build_cas_producer_contract_deps(&call_deps, Default::default()),
        build_cas_producer_contract_params(CasProducerContractParamsOverrides {
            seeded_cases: Some(4),
            ..Default::default()
        }),
        build_cas_producer_contract_payload(CasProducerContractPayloadOverrides {
            verified_tarball_fixtures: Some(corpus),
            regression_cases: Some(vec![reg]),
        }),
    );

    // Assert
    let success = outcome.expect("healthy dual-codec member must pass producer contract");
    assert!(success.cases_verified >= 10);
} // producer_contract_succeeds_across_regressions_boundaries_and_seeded_proptest
