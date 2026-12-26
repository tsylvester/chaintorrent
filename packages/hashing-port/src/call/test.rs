//! Unit tests proving canonical `Ord`, `ALL`, and `wire_code` ordering, `HashingCallParams` projections, secret-free
//! `Debug` and `Display` diagnostics, and closed contract-check spellings and discriminants for [`super`].

#![allow(clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};

use crate::declaration::{
    HashingIdentifier, HashingOperationKind, HashingStagePlanParams,
    HashingStagePlanParamsOverrides, build_hashing_domain_tag, build_hashing_stage_plan_params,
};
use crate::port::{
    HashingPortParams, HashingPortPayload, HashingPortReturn, IHashingPort, SharedHashingPort,
    build_hashing_port_payload,
};

use super::{
    HashingCallDeps, HashingCallFn, HashingCallMember, HashingCallParamsOverrides,
    HashingConsumerContractCheck, HashingConsumerContractDeps, HashingConsumerContractError,
    HashingConsumerContractErrorOverrides, HashingConsumerContractFn,
    HashingConsumerContractParamsOverrides, HashingConsumerRegressionExpectation,
    HashingProducerContractCheck, HashingProducerContractDeps, HashingProducerContractError,
    HashingProducerContractErrorOverrides, HashingProducerContractFn,
    HashingProducerContractParamsOverrides, build_hashing_call_deps, build_hashing_call_member,
    build_hashing_call_params, build_hashing_consumer_contract_deps,
    build_hashing_consumer_contract_error, build_hashing_consumer_contract_params,
    build_hashing_consumer_contract_payload, build_hashing_producer_contract_deps,
    build_hashing_producer_contract_error, build_hashing_producer_contract_params,
    build_hashing_producer_contract_payload, mock_call_hashing, mock_run_hashing_consumer_contract,
    mock_run_hashing_producer_contract,
};

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CR-02@v4, CR-11@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: HashingCallParams, HashingProducerContractCheck::ALL, HashingConsumerContractCheck::ALL, HashingConsumerRegressionExpectation::ALL, HashingProducerContractParams, and HashingConsumerContractParams order deterministically under Ord, ascending wire_code, and BTreeSet iteration.
/// Arrange: reversed ALL slices for all three closed enums, two HashingCallParams differing by identifier and plan_params, and pairs of producer and consumer contract parameter structs differing by seed and case budget.
/// Act: collect reversed ALL slices into BTreeSet instances, inspect wire_code monotonicity, and compare parameter struct pairs via Ord.
/// Assert: every ALL slice and wire_code sequence ascends strictly, BTreeSet iteration reproduces ALL, HashingCallParams orders by identifier then plan_params, and runner params order by seed then case count.
#[test]
fn closed_sets_and_call_parameter_structs_order_canonically() {
    // Arrange
    let ct_commit = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::CtMerkle),
        plan_params: Some(HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            emit_outboard: false,
        }),
    });
    let ct_audit = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::CtMerkle),
        plan_params: Some(HashingStagePlanParams::AuditCustodyResponse),
    });
    let bao_commit = build_hashing_call_params(HashingCallParamsOverrides {
        identifier: Some(HashingIdentifier::Blake3Bao),
        plan_params: Some(HashingStagePlanParams::CommitMerkle {
            target_root_form: MerkleRootForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            },
            emit_outboard: false,
        }),
    });
    let prod_low_seed =
        build_hashing_producer_contract_params(HashingProducerContractParamsOverrides {
            seed: Some([0x10_u8; 32]),
            generated_cases_per_operation: Some(4),
        });
    let prod_high_cases =
        build_hashing_producer_contract_params(HashingProducerContractParamsOverrides {
            seed: Some([0x10_u8; 32]),
            generated_cases_per_operation: Some(8),
        });
    let prod_high_seed =
        build_hashing_producer_contract_params(HashingProducerContractParamsOverrides {
            seed: Some([0x20_u8; 32]),
            generated_cases_per_operation: Some(1),
        });
    let cons_low = build_hashing_consumer_contract_params(HashingConsumerContractParamsOverrides {
        seed: Some([0x11_u8; 32]),
        generated_cases_per_check: Some(2),
    });
    let cons_high =
        build_hashing_consumer_contract_params(HashingConsumerContractParamsOverrides {
            seed: Some([0x11_u8; 32]),
            generated_cases_per_check: Some(5),
        });

    // Act
    let prod_set: BTreeSet<HashingProducerContractCheck> = HashingProducerContractCheck::ALL
        .into_iter()
        .rev()
        .collect();
    let cons_set: BTreeSet<HashingConsumerContractCheck> = HashingConsumerContractCheck::ALL
        .into_iter()
        .rev()
        .collect();
    let exp_set: BTreeSet<HashingConsumerRegressionExpectation> =
        HashingConsumerRegressionExpectation::ALL
            .into_iter()
            .rev()
            .collect();

    // Assert
    assert!(ct_commit < ct_audit);
    assert!(ct_audit < bao_commit);
    assert_eq!(
        prod_set.into_iter().collect::<Vec<_>>(),
        HashingProducerContractCheck::ALL
    );
    assert_eq!(
        cons_set.into_iter().collect::<Vec<_>>(),
        HashingConsumerContractCheck::ALL
    );
    assert_eq!(
        exp_set.into_iter().collect::<Vec<_>>(),
        HashingConsumerRegressionExpectation::ALL
    );
    for pair in HashingProducerContractCheck::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in HashingConsumerContractCheck::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    for pair in HashingConsumerRegressionExpectation::ALL.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(pair[0].wire_code() < pair[1].wire_code());
    }
    assert!(prod_low_seed < prod_high_cases);
    assert!(prod_high_cases < prod_high_seed);
    assert!(cons_low < cons_high);
} // closed_sets_and_call_parameter_structs_order_canonically

/// Covers: CR-02@v4, BRANCH-CALL-PARAMS-PROJECTIONS
/// Contract: HashingCallParams::identifier returns the selected HashingIdentifier, operation_kind delegates across all seven HashingStagePlanParams arms, and into_port_params moves plan_params into HashingPortParams.
/// Arrange: seven HashingCallParams instances spanning every closed HashingOperationKind arm across CtMerkle and Blake3Bao identifiers.
/// Act: query identifier and operation_kind on each borrowed instance, then consume each via into_port_params.
/// Assert: every projection matches its independent expected (HashingIdentifier, HashingOperationKind, HashingPortParams) tuple.
#[test]
fn call_params_project_identifier_operation_kind_and_port_params_across_all_operations() {
    // Arrange
    let domain_tag = build_hashing_domain_tag(Default::default());
    let cases = [
        (
            HashingIdentifier::CtMerkle,
            build_hashing_stage_plan_params(Default::default()),
            HashingOperationKind::CommitMerkle,
        ),
        (
            HashingIdentifier::Blake3Bao,
            build_hashing_stage_plan_params(HashingStagePlanParamsOverrides {
                value: Some(HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: 4_096,
                }),
            }),
            HashingOperationKind::ExtractVerifiedSlice,
        ),
        (
            HashingIdentifier::CtMerkle,
            build_hashing_stage_plan_params(HashingStagePlanParamsOverrides {
                value: Some(HashingStagePlanParams::VerifySliceProof {
                    max_slice_bytes: 4_096,
                }),
            }),
            HashingOperationKind::VerifySliceProof,
        ),
        (
            HashingIdentifier::Blake3Bao,
            build_hashing_stage_plan_params(HashingStagePlanParamsOverrides {
                value: Some(HashingStagePlanParams::AnswerCustodyChallenge {
                    output_codec_kind: MerkleCodecKind::EvmAbi,
                }),
            }),
            HashingOperationKind::AnswerCustodyChallenge,
        ),
        (
            HashingIdentifier::CtMerkle,
            build_hashing_stage_plan_params(HashingStagePlanParamsOverrides {
                value: Some(HashingStagePlanParams::AuditCustodyResponse),
            }),
            HashingOperationKind::AuditCustodyResponse,
        ),
        (
            HashingIdentifier::CtMerkle,
            build_hashing_stage_plan_params(HashingStagePlanParamsOverrides {
                value: Some(HashingStagePlanParams::DigestBytes64 {
                    expected_security_tier:
                        crate::declaration::HashingSecurityTier::PostQuantumCategory5,
                    domain_tag: domain_tag.clone(),
                    secret_output_form: None,
                }),
            }),
            HashingOperationKind::DigestBytes64,
        ),
        (
            HashingIdentifier::Blake3Bao,
            build_hashing_stage_plan_params(HashingStagePlanParamsOverrides {
                value: Some(HashingStagePlanParams::ExpandXof {
                    expected_security_tier: crate::declaration::HashingSecurityTier::Classical128,
                    domain_tag,
                    output_target: crate::declaration::HashingXofOutputTarget::PublicBytes {
                        output_byte_length: 32,
                    },
                }),
            }),
            HashingOperationKind::ExpandXof,
        ),
    ];

    for (expected_id, plan_params, expected_op) in cases {
        let call_params = build_hashing_call_params(HashingCallParamsOverrides {
            identifier: Some(expected_id),
            plan_params: Some(plan_params.clone()),
        });

        // Act
        let actual_id = call_params.identifier();
        let actual_op = call_params.operation_kind();
        let port_params = call_params.into_port_params();

        // Assert
        assert_eq!(actual_id, expected_id);
        assert_eq!(actual_op, expected_op);
        assert_eq!(port_params, HashingPortParams { plan_params });
    }
} // call_params_project_identifier_operation_kind_and_port_params_across_all_operations

struct SecretHoldingNonDebugPort {
    secret_marker: [u8; 16],
}

impl IHashingPort for SecretHoldingNonDebugPort {
    fn invoke(
        &self,
        _params: HashingPortParams,
        _payload: HashingPortPayload,
    ) -> HashingPortReturn {
        let _ = self.secret_marker;
        unreachable!("diagnostic formatting never invokes port")
    }
}

/// Covers: CR-02@v4, CR-11@v3, BRANCH-CALL-DIAGNOSTICS-SECRET-FREE
/// Contract: HashingCallMember, HashingProducerContractDeps, HashingConsumerContractDeps, HashingProducerContractError, and HashingConsumerContractError format declaration and canonical check/operation metadata without requiring Debug on dyn IHashingPort or leaking secret bytes, and satisfy Send + Sync + 'static.
/// Arrange: a non-Debug IHashingPort holding ASCII secret marker "PORT_SECRET_DATA", built member and contract deps, and built producer and consumer contract errors.
/// Act: format member, deps, and contract errors via Debug and Display, inspect std::error::Error::source, and invoke standalone function mocks via their named Fn types.
/// Assert: Debug renders declaration metadata alone without "PORT_SECRET_DATA", contract error Display renders canonical check and operation spellings with None source, all owned types satisfy Send + Sync + 'static, and function mocks return built Ok defaults.
#[test]
fn diagnostics_render_metadata_only_without_secret_leakage_or_port_debug_bound() {
    // Arrange
    assert_send_sync_static::<HashingCallMember>();
    assert_send_sync_static::<HashingCallDeps>();
    assert_send_sync_static::<HashingProducerContractDeps>();
    assert_send_sync_static::<HashingConsumerContractDeps>();
    assert_send_sync_static::<HashingProducerContractError>();
    assert_send_sync_static::<HashingConsumerContractError>();

    let port: SharedHashingPort = std::sync::Arc::new(SecretHoldingNonDebugPort {
        secret_marker: *b"PORT_SECRET_DATA",
    });
    let member = build_hashing_call_member(std::sync::Arc::clone(&port), Default::default());
    let deps = build_hashing_call_deps(Default::default());
    let prod_deps =
        build_hashing_producer_contract_deps(std::sync::Arc::clone(&port), Default::default());
    let cons_deps = build_hashing_consumer_contract_deps(port, Default::default());
    let prod_err = build_hashing_producer_contract_error(HashingProducerContractErrorOverrides {
        failed_check: Some(HashingProducerContractCheck::MerkleOutputReceiptConformance),
        operation: Some(HashingOperationKind::VerifySliceProof),
        detail: Some(String::from("slice receipt decode mismatch")),
    });
    let cons_err = build_hashing_consumer_contract_error(HashingConsumerContractErrorOverrides {
        failed_check: Some(HashingConsumerContractCheck::SingleUseInputsRecoveredOnRefusal),
        operation: Some(HashingOperationKind::DigestBytes64),
        detail: Some(String::from("recovered wrapper count mismatch")),
    });
    let call_fn: HashingCallFn = mock_call_hashing;
    let prod_fn: HashingProducerContractFn = mock_run_hashing_producer_contract;
    let cons_fn: HashingConsumerContractFn = mock_run_hashing_consumer_contract;

    // Act
    let member_debug = format!("{member:?}");
    let deps_debug = format!("{deps:?}");
    let prod_deps_debug = format!("{prod_deps:?}");
    let cons_deps_debug = format!("{cons_deps:?}");
    let prod_err_display = format!("{prod_err}");
    let prod_err_debug = format!("{prod_err:?}");
    let cons_err_display = format!("{cons_err}");
    let cons_err_debug = format!("{cons_err:?}");
    let mock_call_out = call_fn(
        &deps,
        build_hashing_call_params(Default::default()),
        build_hashing_port_payload(Default::default()),
    );
    let mock_prod_out = prod_fn(
        &prod_deps,
        build_hashing_producer_contract_params(Default::default()),
        build_hashing_producer_contract_payload(Default::default()),
    );
    let mock_cons_out = cons_fn(
        &cons_deps,
        build_hashing_consumer_contract_params(Default::default()),
        build_hashing_consumer_contract_payload(Default::default()),
    );

    // Assert
    assert!(member_debug.contains("HashingCallMember"));
    assert!(member_debug.contains("CtMerkle"));
    assert!(!member_debug.contains("PORT_SECRET_DATA"));
    assert!(deps_debug.contains("HashingCallDeps"));
    assert!(prod_deps_debug.contains("HashingProducerContractDeps"));
    assert!(!prod_deps_debug.contains("PORT_SECRET_DATA"));
    assert!(cons_deps_debug.contains("HashingConsumerContractDeps"));
    assert!(!cons_deps_debug.contains("PORT_SECRET_DATA"));
    assert!(prod_err_display.contains("merkle_output_receipt_conformance"));
    assert!(prod_err_display.contains("verify_slice_proof"));
    assert!(prod_err_display.contains("slice receipt decode mismatch"));
    assert!(prod_err_debug.contains("MerkleOutputReceiptConformance"));
    assert!(prod_err.source().is_none());
    assert!(cons_err_display.contains("single_use_inputs_recovered_on_refusal"));
    assert!(cons_err_display.contains("digest_bytes64"));
    assert!(cons_err_display.contains("recovered wrapper count mismatch"));
    assert!(cons_err_debug.contains("SingleUseInputsRecoveredOnRefusal"));
    assert!(cons_err.source().is_none());
    assert!(mock_call_out.is_ok());
    assert_eq!(
        mock_prod_out
            .expect("mock producer succeeds")
            .cases_verified,
        1
    );
    assert_eq!(
        mock_cons_out
            .expect("mock consumer succeeds")
            .cases_verified,
        1
    );
} // diagnostics_render_metadata_only_without_secret_leakage_or_port_debug_bound

/// Covers: CR-02@v4, CR-11@v3, BRANCH-CONTRACT-CHECK-SPELLING-AND-WIRE-CODE
/// Contract: HashingProducerContractCheck, HashingConsumerContractCheck, and HashingConsumerRegressionExpectation map every closed variant to a distinct canonical snake-case spelling and distinct nonzero wire_code reserving 0_u8.
/// Arrange: ALL slices of HashingProducerContractCheck, HashingConsumerContractCheck, and HashingConsumerRegressionExpectation.
/// Act: project (name, wire_code) across every closed variant of all three sets.
/// Assert: projected tuples match exact independent canonical spellings and wire codes 1..=4, 1..=6, and 1..=2 with zero duplicate names and zero 0_u8 wire code.
#[test]
fn contract_check_and_expectation_enums_map_distinct_spellings_and_nonzero_wire_codes() {
    // Arrange
    let producer_all = HashingProducerContractCheck::ALL;
    let consumer_all = HashingConsumerContractCheck::ALL;
    let expectation_all = HashingConsumerRegressionExpectation::ALL;

    // Act
    let producer_projected = producer_all.map(|v| (v.name(), v.wire_code()));
    let consumer_projected = consumer_all.map(|v| (v.name(), v.wire_code()));
    let expectation_projected = expectation_all.map(|v| (v.name(), v.wire_code()));

    // Assert
    assert_eq!(
        producer_projected,
        [
            ("output_descriptor_matches_computed", 1_u8),
            ("merkle_output_receipt_conformance", 2_u8),
            ("single_family_output_receipt_conformance", 3_u8),
            ("no_accepted_operation_covered", 4_u8),
        ]
    );
    assert_eq!(
        consumer_projected,
        [
            ("accepted_form_combination_succeeds", 1_u8),
            ("unaccepted_descriptor_variant_refused", 2_u8),
            ("declared_boundary_acceptance_and_refusal", 3_u8),
            ("malformed_or_invalid_value_refused", 4_u8),
            ("single_use_inputs_recovered_on_refusal", 5_u8),
            ("zero_consumer_cases_executed", 6_u8),
        ]
    );
    assert_eq!(
        expectation_projected,
        [("succeeds", 1_u8), ("fails_with_value_refusal", 2_u8)]
    );
    assert_eq!(
        producer_projected
            .iter()
            .map(|(n, _)| *n)
            .collect::<BTreeSet<_>>()
            .len(),
        4
    );
    assert_eq!(
        consumer_projected
            .iter()
            .map(|(n, _)| *n)
            .collect::<BTreeSet<_>>()
            .len(),
        6
    );
    assert_eq!(
        expectation_projected
            .iter()
            .map(|(n, _)| *n)
            .collect::<BTreeSet<_>>()
            .len(),
        2
    );
} // contract_check_and_expectation_enums_map_distinct_spellings_and_nonzero_wire_codes
