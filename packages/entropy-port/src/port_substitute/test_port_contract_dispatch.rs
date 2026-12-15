//! Unit tests proving [`super::run_entropy_port_contract`] unselected-identifier dispatch checks, lockstep seeded replay-parity violation detection, and delegated producer and consumer contract-runner error propagation.

use std::future::ready;
use std::sync::Arc;

use crate::call::{
    EntropyCallDeps, EntropyCallParams, EntropyConsumerContractErrorReturn,
    EntropyProducerContractErrorReturn, mock_call_entropy,
};
use crate::declaration::{
    ENTROPY_DRAW_HEADER_BYTE_LENGTH, EntropyDeclarationConstructorParamsOverrides,
    EntropyDeclarationError, EntropyDrawFormDescriptorOverrides, EntropyIdentifier,
    EntropyOutputFormsOverrides, EntropyRequestFormDescriptorOverrides, build_entropy_declaration,
    build_entropy_draw_form_descriptor, build_entropy_output_forms,
    build_entropy_request_form_descriptor,
};
use crate::error::{
    EntropyDisposition, EntropyError, EntropyMemberSourceParamsOverrides, EntropyRefusalDetail,
    EntropyRefusalParamsOverrides, build_entropy_member_source_params,
    build_entropy_refusal_params,
};
use crate::port::{EntropyCallFuture, EntropyPortPayload, IEntropyPort};

use super::interface::{
    EntropyPortContractErrorReturn, EntropyPortDeterminismMode, EntropySubstituteFaultKind,
    EntropySubstituteInitialState, EntropySubstituteMemberError,
};
use super::interface_contract::PortContractExecutionConfig;
use super::mock::{
    EntropyPortContractDepsOverrides, EntropyPortContractParamsOverrides,
    EntropyPortContractPayloadOverrides, EntropyPortSubstituteConstructorParamsOverrides,
    build_entropy_port_contract_deps, build_entropy_port_contract_params,
    build_entropy_port_contract_payload, build_entropy_port_substitute,
};
use super::port_contract::{
    canonical_port_contract_execution_config, execute_entropy_port_contract,
};
use super::run_entropy_port_contract;
use super::test::poll_future_to_completion;
use super::test_port_contract::{TestDefectiveEntropyPort, TestPortDefect};

fn dispatch_wrong_unselected_error<'a>(
    _deps: &'a EntropyCallDeps,
    _params: EntropyCallParams,
    _payload: EntropyPortPayload,
) -> EntropyCallFuture<'a> {
    Box::pin(ready(Err(EntropyError::from_refusal_detail(
        build_entropy_refusal_params(EntropyRefusalParamsOverrides {
            disposition: Some(EntropyDisposition::ValueRefusal),
            detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
        }),
    ))))
}

/// Covers: CR-05, BRANCH-PORT-CONTRACT-UNSELECTED-DISPATCH-ACCEPTED, BRANCH-PORT-CONTRACT-UNEXPECTED-UNSELECTED-DISPATCH-ERROR, BRANCH-PORT-CONTRACT-REPLAY-PEER-CALL-ERROR, BRANCH-PORT-CONTRACT-REPLAY-PEER-OUTPUT-MISMATCH, BRANCH-PORT-CONTRACT-PRODUCER-RUNNER-FAILURE, BRANCH-PORT-CONTRACT-CONSUMER-RUNNER-FAILURE
/// Contract: port-contract verification detects empty-map unselected-dispatch acceptance and misclassified unselected-dispatch errors, surfaces ReplayPeerCall and ReplayPeerOutputMismatch when an independent seeded replay peer fails or diverges in lockstep, and carries ProducerContract and ConsumerContract runner errors intact.
/// Arrange: [16, 64] member declaration, healthy SeededHealthy(101) active substitute, AlwaysUnavailable and SeededHealthy(202) replay peers, CorruptDrawReceiptOnCallIndex(0) producer-defective port, AcceptAllBoundaryAndMalformed consumer-defective port, and execution configs overriding empty-map dispatch with mock_call_entropy and dispatch_wrong_unselected_error.
/// Act: poll execute_entropy_port_contract and run_entropy_port_contract across all six violation arrangements.
/// Assert: unselected acceptance returns UnselectedDispatchAccepted(Os, 32B); wrong unselected error returns UnexpectedUnselectedDispatchError(Os, ValueRefusal LiveLeaseConflict); peer failure returns ReplayPeerCall(16B) preserving downcast_member_source; peer seed mismatch returns ReplayPeerOutputMismatch(draw_index: 0, 16B, 16B); producer defect returns ProducerContract(DrawReceiptConformance); consumer defect returns ConsumerContract(BoundaryAcceptedByMember).
#[test]
fn port_contract_detects_unselected_dispatch_replay_peer_and_delegated_producer_and_consumer_violations()
 {
    // Arrange
    let decl_16_64 = build_entropy_declaration(EntropyDeclarationConstructorParamsOverrides {
        min_draw_byte_length: Some(16),
        max_draw_byte_length: Some(64),
        ..Default::default()
    });
    let active_101: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl_16_64),
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 101 }),
            ..Default::default()
        },
    ));
    let failing_peer: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl_16_64),
            initial_state: Some(EntropySubstituteInitialState::AlwaysUnavailable),
            ..Default::default()
        },
    ));
    let mismatched_peer: Arc<dyn IEntropyPort> = Arc::new(build_entropy_port_substitute(
        EntropyPortSubstituteConstructorParamsOverrides {
            declaration: Some(decl_16_64),
            initial_state: Some(EntropySubstituteInitialState::SeededHealthy { seed: 202 }),
            ..Default::default()
        },
    ));
    let producer_defect_port: Arc<dyn IEntropyPort> = Arc::new(TestDefectiveEntropyPort::new(
        decl_16_64,
        TestPortDefect::CorruptDrawReceiptOnCallIndex(0),
    ));
    let consumer_defect_port: Arc<dyn IEntropyPort> = Arc::new(TestDefectiveEntropyPort::new(
        decl_16_64,
        TestPortDefect::AcceptAllBoundaryAndMalformed,
    ));

    let base_deps = build_entropy_port_contract_deps(
        Arc::clone(&active_101),
        EntropyPortContractDepsOverrides::default(),
    );
    let base_params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
        declaration: Some(decl_16_64),
        interior_sample_count: Some(0),
        ..Default::default()
    });
    let replay_params = build_entropy_port_contract_params(EntropyPortContractParamsOverrides {
        declaration: Some(decl_16_64),
        interior_sample_count: Some(0),
        determinism_mode: Some(EntropyPortDeterminismMode::VerifySeededReplayParity),
        ..Default::default()
    });
    let payload =
        build_entropy_port_contract_payload(EntropyPortContractPayloadOverrides::default());
    let base_cfg = canonical_port_contract_execution_config();

    let peer_fail_deps = build_entropy_port_contract_deps(
        Arc::clone(&active_101),
        EntropyPortContractDepsOverrides {
            deterministic_replay_peer: Some(failing_peer),
            ..Default::default()
        },
    );
    let peer_mismatch_deps = build_entropy_port_contract_deps(
        active_101,
        EntropyPortContractDepsOverrides {
            deterministic_replay_peer: Some(mismatched_peer),
            ..Default::default()
        },
    );
    let producer_defect_deps = build_entropy_port_contract_deps(
        producer_defect_port,
        EntropyPortContractDepsOverrides::default(),
    );
    let consumer_defect_deps = build_entropy_port_contract_deps(
        consumer_defect_port,
        EntropyPortContractDepsOverrides::default(),
    );

    // Act
    let unselected_ok_err = poll_future_to_completion(execute_entropy_port_contract(
        &base_deps,
        base_params,
        payload,
        PortContractExecutionConfig {
            dispatch_call: mock_call_entropy,
            ..base_cfg
        },
    ));
    let unselected_wrong_err = poll_future_to_completion(execute_entropy_port_contract(
        &base_deps,
        base_params,
        payload,
        PortContractExecutionConfig {
            dispatch_call: dispatch_wrong_unselected_error,
            ..base_cfg
        },
    ));
    let peer_call_err = poll_future_to_completion(run_entropy_port_contract(
        &peer_fail_deps,
        replay_params,
        payload,
    ));
    let peer_mismatch_err = poll_future_to_completion(run_entropy_port_contract(
        &peer_mismatch_deps,
        replay_params,
        payload,
    ));
    let producer_err = poll_future_to_completion(run_entropy_port_contract(
        &producer_defect_deps,
        base_params,
        payload,
    ));
    let consumer_err = poll_future_to_completion(run_entropy_port_contract(
        &consumer_defect_deps,
        base_params,
        payload,
    ));

    // Assert
    assert_eq!(
        unselected_ok_err,
        Err(EntropyPortContractErrorReturn::UnselectedDispatchAccepted {
            identifier: EntropyIdentifier::Os,
            output_forms: build_entropy_output_forms(EntropyOutputFormsOverrides::default()),
        })
    );
    assert_eq!(
        unselected_wrong_err,
        Err(
            EntropyPortContractErrorReturn::UnexpectedUnselectedDispatchError {
                identifier: EntropyIdentifier::Os,
                error: EntropyError::from_refusal_detail(build_entropy_refusal_params(
                    EntropyRefusalParamsOverrides {
                        disposition: Some(EntropyDisposition::ValueRefusal),
                        detail: Some(EntropyRefusalDetail::LiveLeaseConflict),
                    }
                )),
            }
        )
    );

    let actual_peer_err = peer_call_err.expect_err("AlwaysUnavailable replay peer fails");
    if let EntropyPortContractErrorReturn::ReplayPeerCall { error, .. } = &actual_peer_err {
        assert_eq!(
            error.downcast_member_source::<EntropySubstituteMemberError>(),
            Some(&EntropySubstituteMemberError::InjectedFault {
                fault: EntropySubstituteFaultKind::OsSourceUnavailable,
                call_index: 0,
            })
        );
    }
    assert_eq!(
        actual_peer_err,
        EntropyPortContractErrorReturn::ReplayPeerCall {
            draw_byte_length: 16,
            error: EntropyError::from_member_source(build_entropy_member_source_params(
                EntropySubstituteMemberError::StateLockPoisoned,
                EntropyMemberSourceParamsOverrides {
                    disposition: Some(EntropyDisposition::PreEffectFailure),
                }
            )),
        }
    );

    let form_16 = build_entropy_draw_form_descriptor(EntropyDrawFormDescriptorOverrides {
        draw_byte_length: Some(16),
    });
    assert_eq!(
        peer_mismatch_err,
        Err(EntropyPortContractErrorReturn::ReplayPeerOutputMismatch {
            draw_index: 0,
            expected_form: form_16,
            actual_form: form_16,
        })
    );
    assert_eq!(
        producer_err,
        Err(EntropyPortContractErrorReturn::ProducerContract(
            EntropyProducerContractErrorReturn::DrawReceiptConformance {
                expected_form: form_16,
                error: EntropyDeclarationError::TruncatedDrawEncodingHeader {
                    actual_byte_length: 3,
                    header_byte_length: ENTROPY_DRAW_HEADER_BYTE_LENGTH,
                },
            }
        ))
    );
    assert_eq!(
        consumer_err,
        Err(EntropyPortContractErrorReturn::ConsumerContract(
            EntropyConsumerContractErrorReturn::BoundaryAcceptedByMember {
                plan_draw_byte_length: 15,
                request_form: build_entropy_request_form_descriptor(
                    EntropyRequestFormDescriptorOverrides {
                        draw_byte_length: Some(15),
                    }
                ),
                output_forms: build_entropy_output_forms(EntropyOutputFormsOverrides {
                    random_bytes: Some(build_entropy_draw_form_descriptor(
                        EntropyDrawFormDescriptorOverrides {
                            draw_byte_length: Some(15),
                        }
                    )),
                }),
            }
        ))
    );
} // port_contract_detects_unselected_dispatch_replay_peer_and_delegated_producer_and_consumer_violations
