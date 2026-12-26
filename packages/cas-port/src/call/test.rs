//! Unit tests for `CasRegisteredMember`, `CasCallDeps`, `CasCallParams`, closed contract identifiers, contract error diagnostics, verified tarball fixture corpus, and standalone function mocks in [`super`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;

use protocol_products::merkle_commitment::{CT_MERKLE_512_4K_LEAF_BYTES, MerkleCodecKind};

use crate::declaration::{
    CasIdentifier, CasOperationKind, CasRootFormDescriptor, CasStagePlanParamsOverrides,
    MIN_CAS_TARBALL_BYTE_LENGTH, build_cas_stage_plan_params,
};
use crate::port::{
    CasCallReturn, CasServedTarballOverrides, build_cas_call_payload, build_cas_served_tarball,
};

use super::interface::{
    CasCallDeps, CasCallFn, CasCallParams, CasConsumerContractCheck, CasConsumerContractError,
    CasConsumerContractFn, CasConsumerRegressionExpectation, CasProducerContractCheck,
    CasProducerContractError, CasProducerContractFn, CasRegisteredMember,
};
use super::mock::{
    CasCallDepsOverrides, CasCallParamsOverrides, CasConsumerContractParamsOverrides,
    CasConsumerContractSuccessReturnOverrides, CasProducerContractParamsOverrides,
    CasProducerContractSuccessReturnOverrides, build_cas_call_deps, build_cas_call_params,
    build_cas_consumer_contract_deps, build_cas_consumer_contract_params,
    build_cas_consumer_contract_payload, build_cas_consumer_contract_success_return,
    build_cas_producer_contract_deps, build_cas_producer_contract_params,
    build_cas_producer_contract_payload, build_cas_producer_contract_success_return,
    build_cas_registered_member, build_cas_verified_tarball_fixture_corpus, mock_call_cas,
    mock_run_cas_consumer_contract, mock_run_cas_producer_contract,
};
use super::mock_fixtures::block_on_future;
use super::test_harness::{InMemoryTestPort, PortFaultMode};

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CALL-TYPES-DEBUG-AND-ORDER
/// Contract: CasRegisteredMember and CasCallDeps format secret-free Debug output without requiring Debug on dyn ICasPort, and CasCallParams orders deterministically by identifier then plan_params.
/// Arrange: a Send + Sync InMemoryTestPort (which omits Debug) registered inside CasCallDeps alongside CommitArtifact and ServeHit CasCallParams.
/// Act: format CasRegisteredMember and CasCallDeps via Debug and collect both CasCallParams into a BTreeSet.
/// Assert: Debug output names Filesystem and declaration without exposing port internals, and BTreeSet orders CommitArtifact before ServeHit.
#[test]
fn call_types_format_secret_free_debug_and_order_params_canonically() {
    // Arrange
    let member = build_cas_registered_member(
        Box::new(InMemoryTestPort::new(PortFaultMode::Normal)),
        Default::default(),
    );
    let deps = build_cas_call_deps(CasCallDepsOverrides {
        members: Some(BTreeMap::from([(CasIdentifier::Filesystem, member)])),
    });
    let commit_params = build_cas_call_params(CasCallParamsOverrides {
        identifier: Some(CasIdentifier::Filesystem),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::CommitArtifact),
            ..Default::default()
        })),
    });
    let serve_params = build_cas_call_params(CasCallParamsOverrides {
        identifier: Some(CasIdentifier::Filesystem),
        plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
            operation: Some(CasOperationKind::ServeHit),
            requested_finality: Some(None),
            finalizer_wired: Some(false),
            compensation_wired: Some(false),
            ..Default::default()
        })),
    });

    // Act
    let member_debug = format!("{:?}", deps.members.get(&CasIdentifier::Filesystem));
    let deps_debug = format!("{deps:?}");
    let ordered: Vec<CasCallParams> = BTreeSet::from([serve_params, commit_params])
        .into_iter()
        .collect();

    // Assert
    assert!(member_debug.contains("CasRegisteredMember"));
    assert!(member_debug.contains("identifier: Filesystem"));
    assert!(member_debug.contains("declaration:"));
    assert!(deps_debug.contains("CasCallDeps"));
    assert!(deps_debug.contains("Filesystem"));
    assert_eq!(ordered, vec![commit_params, serve_params]);
} // call_types_format_secret_free_debug_and_order_params_canonically

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CONTRACT-CLOSED-SET-ORDER-AND-SPELLING
/// Contract: CasProducerContractCheck, CasConsumerContractCheck, CasConsumerRegressionExpectation, and ordered contract params/success structs have strictly ascending ALL slices, matching BTreeSet order, and distinct snake-case spellings.
/// Arrange: ALL slices for all three closed enums plus pairs of ordered params and success structs.
/// Act: check adjacent Ord comparisons, BTreeSet round-trips, and name() uniqueness.
/// Assert: every ALL slice is strictly ascending, BTreeSet preserves exact order, every name() is unique and matches canonical spelling, and params/success structs order by declared fields.
#[test]
fn contract_closed_sets_and_records_preserve_canonical_order_and_spellings() {
    // Arrange
    let producer_checks = CasProducerContractCheck::ALL;
    let consumer_checks = CasConsumerContractCheck::ALL;
    let expectations = CasConsumerRegressionExpectation::ALL;
    let p_low = build_cas_producer_contract_params(CasProducerContractParamsOverrides {
        seeded_cases: Some(1),
        ..Default::default()
    });
    let p_high = build_cas_producer_contract_params(CasProducerContractParamsOverrides {
        seeded_cases: Some(2),
        ..Default::default()
    });
    let ps_low =
        build_cas_producer_contract_success_return(CasProducerContractSuccessReturnOverrides {
            cases_verified: Some(3),
        });
    let ps_high =
        build_cas_producer_contract_success_return(CasProducerContractSuccessReturnOverrides {
            cases_verified: Some(4),
        });
    let c_low = build_cas_consumer_contract_params(CasConsumerContractParamsOverrides {
        seeded_cases: Some(1),
        ..Default::default()
    });
    let c_high = build_cas_consumer_contract_params(CasConsumerContractParamsOverrides {
        seeded_cases: Some(2),
        ..Default::default()
    });
    let cs_low =
        build_cas_consumer_contract_success_return(CasConsumerContractSuccessReturnOverrides {
            cases_verified: Some(5),
        });
    let cs_high =
        build_cas_consumer_contract_success_return(CasConsumerContractSuccessReturnOverrides {
            cases_verified: Some(6),
        });

    // Act
    let producer_sorted: Vec<_> = producer_checks
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let consumer_sorted: Vec<_> = consumer_checks
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let exp_sorted: Vec<_> = expectations
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let producer_names: BTreeSet<&str> = producer_checks.iter().map(|c| c.name()).collect();
    let consumer_names: BTreeSet<&str> = consumer_checks.iter().map(|c| c.name()).collect();
    let exp_names: BTreeSet<&str> = expectations.iter().map(|e| e.name()).collect();

    // Assert
    for pair in producer_checks.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in consumer_checks.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    for pair in expectations.windows(2) {
        assert!(pair[0] < pair[1]);
    }
    assert_eq!(producer_sorted.as_slice(), &producer_checks);
    assert_eq!(consumer_sorted.as_slice(), &consumer_checks);
    assert_eq!(exp_sorted.as_slice(), &expectations);
    assert_eq!(producer_names.len(), producer_checks.len());
    assert_eq!(consumer_names.len(), consumer_checks.len());
    assert_eq!(exp_names.len(), expectations.len());
    assert_eq!(
        CasProducerContractCheck::AcceptedInvocation.name(),
        "accepted_invocation"
    );
    assert_eq!(
        CasProducerContractCheck::OperationAlignment.name(),
        "operation_alignment"
    );
    assert_eq!(
        CasProducerContractCheck::SlotFormsMatch.name(),
        "slot_forms_match"
    );
    assert_eq!(
        CasProducerContractCheck::FencingTokenPresence.name(),
        "fencing_token_presence"
    );
    assert_eq!(
        CasProducerContractCheck::ReceiptConformance.name(),
        "receipt_conformance"
    );
    assert_eq!(
        CasProducerContractCheck::ServedHitIntegrity.name(),
        "served_hit_integrity"
    );
    assert_eq!(
        CasProducerContractCheck::PinSetMembership.name(),
        "pin_set_membership"
    );
    assert_eq!(
        CasConsumerContractCheck::AcceptedFormSucceeds.name(),
        "accepted_form_succeeds"
    );
    assert_eq!(
        CasConsumerContractCheck::UnacceptedDescriptorRefused.name(),
        "unaccepted_descriptor_refused"
    );
    assert_eq!(
        CasConsumerContractCheck::AtDeclaredBoundHolds.name(),
        "at_declared_bound_holds"
    );
    assert_eq!(
        CasConsumerContractCheck::OutsideDeclaredBoundFails.name(),
        "outside_declared_bound_fails"
    );
    assert_eq!(
        CasConsumerContractCheck::MalformedEncodingValueRefusal.name(),
        "malformed_encoding_value_refusal"
    );
    assert_eq!(
        CasConsumerContractCheck::MismatchedStreamNotServed.name(),
        "mismatched_stream_not_served"
    );
    assert_eq!(
        CasConsumerContractCheck::SingleUseTicketRecoveredOnPreEffectError.name(),
        "single_use_ticket_recovered_on_pre_effect_error"
    );
    assert_eq!(
        CasConsumerRegressionExpectation::AcceptedSuccess.name(),
        "accepted_success"
    );
    assert_eq!(
        CasConsumerRegressionExpectation::PreEffectValueRefusal.name(),
        "pre_effect_value_refusal"
    );
    assert!(p_low < p_high);
    assert!(ps_low < ps_high);
    assert!(c_low < c_high);
    assert!(cs_low < cs_high);
} // contract_closed_sets_and_records_preserve_canonical_order_and_spellings

struct ProducerErrorDisplayCase {
    error: CasProducerContractError,
    expected_token: &'static str,
}

struct ConsumerErrorDisplayCase {
    error: CasConsumerContractError,
    expected_token: &'static str,
}

struct RenderedErrorCheck {
    rendered: String,
    has_no_source: bool,
    expected_token: &'static str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ObservedTarballShape {
    codec_kind: MerkleCodecKind,
    tarball_byte_length: u64,
}

struct ObservedSliceCount {
    byte_length: u64,
    slice_count: usize,
}

struct MockCallOutcomeRecord {
    expected_operation: CasOperationKind,
    outcome: CasCallReturn,
}

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: every CasProducerContractError and CasConsumerContractError variant formats secret-free Display using canonical names and returns None from Error::source.
/// Arrange: all six variants of CasProducerContractError and all six variants of CasConsumerContractError.
/// Act: render each variant via Display and inspect std::error::Error::source().
/// Assert: every formatted message names its expected canonical spelling and every source() returns None.
#[test]
fn contract_errors_format_secret_free_display_and_return_none_source() {
    // Arrange
    let producer_errors: [ProducerErrorDisplayCase; 6] = [
        ProducerErrorDisplayCase {
            error: CasProducerContractError::UnregisteredTargetMember {
                identifier: CasIdentifier::Filesystem,
            },
            expected_token: "filesystem",
        },
        ProducerErrorDisplayCase {
            error: CasProducerContractError::EmptyVerifiedTarballFixtures,
            expected_token: "verified_tarball_fixtures",
        },
        ProducerErrorDisplayCase {
            error: CasProducerContractError::ZeroSeededCaseCount,
            expected_token: "seeded_cases",
        },
        ProducerErrorDisplayCase {
            error: CasProducerContractError::MissingAcceptedCodecFixture {
                codec_kind: MerkleCodecKind::EvmAbi,
            },
            expected_token: "evm_abi",
        },
        ProducerErrorDisplayCase {
            error: CasProducerContractError::ProptestRunner {
                reason: "aborted".to_owned(),
            },
            expected_token: "aborted",
        },
        ProducerErrorDisplayCase {
            error: CasProducerContractError::CheckViolation {
                check: CasProducerContractCheck::ServedHitIntegrity,
                operation: CasOperationKind::ServeHit,
                detail: "root mismatch".to_owned(),
            },
            expected_token: "served_hit_integrity",
        },
    ];
    let consumer_errors: [ConsumerErrorDisplayCase; 6] = [
        ConsumerErrorDisplayCase {
            error: CasConsumerContractError::UnregisteredTargetMember {
                identifier: CasIdentifier::Filesystem,
            },
            expected_token: "filesystem",
        },
        ConsumerErrorDisplayCase {
            error: CasConsumerContractError::EmptyVerifiedTarballFixtures,
            expected_token: "verified_tarball_fixtures",
        },
        ConsumerErrorDisplayCase {
            error: CasConsumerContractError::ZeroSeededCaseCount,
            expected_token: "seeded_cases",
        },
        ConsumerErrorDisplayCase {
            error: CasConsumerContractError::MissingAcceptedCodecFixture {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            expected_token: "field_frame",
        },
        ConsumerErrorDisplayCase {
            error: CasConsumerContractError::ProptestRunner {
                reason: "shrunk".to_owned(),
            },
            expected_token: "shrunk",
        },
        ConsumerErrorDisplayCase {
            error: CasConsumerContractError::CheckViolation {
                check: CasConsumerContractCheck::MalformedEncodingValueRefusal,
                operation: CasOperationKind::CommitArtifact,
                detail: "accepted bad frame".to_owned(),
            },
            expected_token: "malformed_encoding_value_refusal",
        },
    ];

    // Act
    let producer_rendered: Vec<RenderedErrorCheck> = producer_errors
        .into_iter()
        .map(|case| RenderedErrorCheck {
            rendered: case.error.to_string(),
            has_no_source: case.error.source().is_none(),
            expected_token: case.expected_token,
        })
        .collect();
    let consumer_rendered: Vec<RenderedErrorCheck> = consumer_errors
        .into_iter()
        .map(|case| RenderedErrorCheck {
            rendered: case.error.to_string(),
            has_no_source: case.error.source().is_none(),
            expected_token: case.expected_token,
        })
        .collect();

    // Assert
    for check in producer_rendered {
        assert!(check.rendered.contains(check.expected_token));
        assert!(check.has_no_source);
    }
    for check in consumer_rendered {
        assert!(check.rendered.contains(check.expected_token));
        assert!(check.has_no_source);
    }
} // contract_errors_format_secret_free_display_and_return_none_source

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, BRANCH-CALL-TYPES-DEBUG-AND-ORDER
/// Contract: build_cas_verified_tarball_fixture_corpus covers both MerkleCodecKind variants across 0, 1, 4_096, and 4_097 bytes with valid receipts, and standalone function mocks conform to their four-slot function-pointer signatures across all eight operations.
/// Arrange: corpus fixtures, empty CasCallDeps, and function-pointer bindings for mock_call_cas, mock_run_cas_producer_contract, and mock_run_cas_consumer_contract.
/// Act: validate every corpus fixture via CasServedTarball::validate_receipt and invoke all three standalone function mocks.
/// Assert: 8 distinct roots cover all 2x4 codec/length combinations (4_097-byte fixtures carry 2 slices), mock_call_cas returns aligned CasOutput for all 8 operations, and both contract mocks return their built default success records.
#[test]
fn verified_tarball_corpus_and_function_mocks_satisfy_invariants() {
    // Arrange
    let corpus = build_cas_verified_tarball_fixture_corpus();
    let empty_deps = build_cas_call_deps(Default::default());
    let call_mock_fn: CasCallFn = mock_call_cas;
    let producer_mock_fn: CasProducerContractFn = mock_run_cas_producer_contract;
    let consumer_mock_fn: CasConsumerContractFn = mock_run_cas_consumer_contract;
    let p_deps = build_cas_producer_contract_deps(&empty_deps, Default::default());
    let c_deps = build_cas_consumer_contract_deps(&empty_deps, Default::default());
    let p_params = build_cas_producer_contract_params(Default::default());
    let c_params = build_cas_consumer_contract_params(Default::default());
    let p_payload = build_cas_producer_contract_payload(Default::default());
    let c_payload = build_cas_consumer_contract_payload(Default::default());

    // Act
    let mut distinct_roots = BTreeSet::new();
    let mut observed_shapes = BTreeSet::new();
    let mut receipt_outcomes = Vec::with_capacity(corpus.len());
    let mut slice_counts = Vec::with_capacity(corpus.len());
    for fixture in &corpus {
        distinct_roots.insert(fixture.verified_root);
        observed_shapes.insert(ObservedTarballShape {
            codec_kind: fixture.codec_kind,
            tarball_byte_length: fixture.tarball_byte_length,
        });
        let served = build_cas_served_tarball(CasServedTarballOverrides {
            committed_root: Some(fixture.target_root.clone()),
            verified_root: Some(fixture.verified_root),
            root_form: Some(CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                codec_kind: fixture.codec_kind,
            }),
            tarball_outboard: Some(fixture.tarball_outboard.clone()),
            tarball_slices: Some(fixture.tarball_slices.clone()),
            tarball_byte_length: Some(fixture.tarball_byte_length),
            ..Default::default()
        });
        receipt_outcomes.push(served.validate_receipt());
        slice_counts.push(ObservedSliceCount {
            byte_length: fixture.tarball_byte_length,
            slice_count: fixture.tarball_slices.len(),
        });
    }
    let mut mock_call_operations = Vec::with_capacity(CasOperationKind::ALL.len());
    for operation in CasOperationKind::ALL {
        let params = build_cas_call_params(CasCallParamsOverrides {
            identifier: Some(CasIdentifier::Filesystem),
            plan_params: Some(build_cas_stage_plan_params(CasStagePlanParamsOverrides {
                operation: Some(operation),
                ..Default::default()
            })),
        });
        let payload = build_cas_call_payload(Default::default());
        let outcome = block_on_future(call_mock_fn(&empty_deps, params, payload));
        mock_call_operations.push(MockCallOutcomeRecord {
            expected_operation: operation,
            outcome,
        });
    }
    let producer_mock_res = producer_mock_fn(&p_deps, p_params, p_payload);
    let consumer_mock_res = consumer_mock_fn(&c_deps, c_params, c_payload);

    // Assert
    assert_eq!(corpus.len(), 8);
    assert_eq!(distinct_roots.len(), 8);
    for receipt_outcome in receipt_outcomes {
        assert_eq!(receipt_outcome, Ok(()));
    }
    for entry in slice_counts {
        if entry.byte_length > u64::try_from(CT_MERKLE_512_4K_LEAF_BYTES).unwrap_or(4_096) {
            assert_eq!(entry.slice_count, 2);
        } else {
            assert_eq!(entry.slice_count, 1);
        }
    }
    for codec in MerkleCodecKind::ALL {
        assert!(observed_shapes.contains(&ObservedTarballShape {
            codec_kind: codec,
            tarball_byte_length: 0,
        }));
        assert!(observed_shapes.contains(&ObservedTarballShape {
            codec_kind: codec,
            tarball_byte_length: MIN_CAS_TARBALL_BYTE_LENGTH,
        }));
        assert!(observed_shapes.contains(&ObservedTarballShape {
            codec_kind: codec,
            tarball_byte_length: 4_096,
        }));
        assert!(observed_shapes.contains(&ObservedTarballShape {
            codec_kind: codec,
            tarball_byte_length: 4_097,
        }));
    }
    for record in mock_call_operations {
        let output = record
            .outcome
            .expect("mock_call_cas always resolves to Ok(CasOutput)");
        assert_eq!(output.operation_kind(), record.expected_operation);
    }
    assert_eq!(
        producer_mock_res,
        Ok(build_cas_producer_contract_success_return(
            Default::default()
        ))
    );
    assert_eq!(
        consumer_mock_res,
        Ok(build_cas_consumer_contract_success_return(
            Default::default()
        ))
    );
} // verified_tarball_corpus_and_function_mocks_satisfy_invariants

fn _assert_member_and_deps_are_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CasRegisteredMember>();
    assert_send_sync::<CasCallDeps>();
    assert_send_sync::<CasProducerContractError>();
    assert_send_sync::<CasConsumerContractError>();
}
