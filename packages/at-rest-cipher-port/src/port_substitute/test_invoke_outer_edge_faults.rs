//! Unit tests covering [`super::InMemoryAtRestCipherPort`] `invoke` simulated outer-edge service fault states (`KeySlotBackendOffline`, `PreEffectDeadlineElapsed`, `EntropyUnavailable`, `AmbiguousInFlightInterruption`, and `SettledPostEffectFault`).

use crate::declaration::{
    AtRestCipherIdentifier, AtRestContextConstructorParamsOverrides, AtRestContextFormDescriptor,
    AtRestCustodySubjectOverrides, AtRestEraseInputSlotsOverrides, AtRestErasureReason,
    AtRestInputSlotForms, AtRestOpenInputSlotsOverrides, AtRestRecoverableInput,
    AtRestSealInputSlotsOverrides, build_at_rest_associated_data_context,
    build_at_rest_custody_subject, build_at_rest_erase_input_slots, build_at_rest_open_input_slots,
    build_at_rest_seal_input_slots,
};
use crate::error::{
    AtRestCipherError, AtRestCipherErrorNewParams, AtRestCipherTypedFailure,
    AtRestPostEffectDisposition, AtRestPreEffectDisposition,
};
use crate::port::{
    AtRestCipherInput, AtRestCipherInvocationEnvelope, AtRestCipherOutput, AtRestCipherPayload,
    AtRestCipherPayloadOverrides, AtRestCipherPortParams, AtRestCipherPortParamsOverrides,
    AtRestEraseInputOverrides, AtRestOpenInputOverrides, AtRestSealInputOverrides,
    IAtRestCipherPort, build_at_rest_cipher_payload, build_at_rest_cipher_port_params,
    build_at_rest_erase_input, build_at_rest_open_input, build_at_rest_seal_input,
};

use super::interface::{
    AtRestSubstituteCiphertextLifecycle, AtRestSubstituteLedgerSnapshot,
    AtRestSubstituteMemberError, AtRestSubstituteServiceState,
};
use super::mock::{
    AtRestSubstituteLedgerQueryParamsOverrides, AtRestSubstituteLedgerQueryPayloadOverrides,
    AtRestSubstituteStateUpdateParamsOverrides, AtRestSubstituteStateUpdatePayloadOverrides,
    InMemoryAtRestCipherPortConstructorParamsOverrides,
    build_at_rest_substitute_ledger_query_params, build_at_rest_substitute_ledger_query_payload,
    build_at_rest_substitute_state_update_params, build_at_rest_substitute_state_update_payload,
    build_in_memory_at_rest_cipher_port,
};
use super::substitute::InMemoryAtRestCipherPort;
use super::test::poll_ready;
use super::test_invoke_guards_and_faults::{
    ExpectedPreEffectMemberOutcome, assert_invoke_pre_effect_member_error,
};

fn assert_invoke_post_effect_fault_and_snapshot(
    port: &InMemoryAtRestCipherPort,
    params: AtRestCipherPortParams,
    payload: AtRestCipherPayload,
    disposition: AtRestPostEffectDisposition,
    expected_state: AtRestSubstituteServiceState,
) -> AtRestSubstituteLedgerSnapshot {
    let operation = params.plan_params.operation;
    let err = poll_ready(port.invoke(params, payload)).expect_err("expected post-effect fault err");
    let expected_member = AtRestSubstituteMemberError::OuterEdgeState {
        state: expected_state,
    };
    let expected_err = AtRestCipherError::new(AtRestCipherErrorNewParams {
        operation,
        failure: AtRestCipherTypedFailure::PostEffectMember {
            disposition,
            member_identifier: AtRestCipherIdentifier::Aes256Gcm,
            source: Box::new(expected_member.clone()),
        },
    });
    assert_eq!(err, expected_err);
    assert_eq!(
        err.downcast_member_source::<AtRestSubstituteMemberError>(),
        Some(&expected_member)
    );
    assert!(err.into_unconsumed_input().is_none());
    port.inspect_custody_ledger(
        build_at_rest_substitute_ledger_query_params(AtRestSubstituteLedgerQueryParamsOverrides),
        build_at_rest_substitute_ledger_query_payload(AtRestSubstituteLedgerQueryPayloadOverrides),
    )
    .expect("snapshot succeeds")
}

/// Covers: CR-07@v3, BRANCH-INVOKE-OUTER-EDGE-PRE-EFFECT-REFUSAL@v3
/// Contract: KeySlotBackendOffline and PreEffectDeadlineElapsed refuse all operations pre-effect, while EntropyUnavailable refuses Seal pre-effect and admits Open/Erase, preserving unconsumed inputs intact.
/// Arrange: a substitute sealing one entry while Operational, then transitioning across KeySlotBackendOffline, PreEffectDeadlineElapsed, and EntropyUnavailable.
/// Act: invoke Seal under all three states and Open/Erase under KeySlotBackendOffline, PreEffectDeadlineElapsed, and EntropyUnavailable.
/// Assert: every refused call returns whole expected PreEffectFailure carrying OuterEdgeState { state } with intact recoverable inputs, while Open and Erase succeed under EntropyUnavailable.
#[test]
fn invoke_enforces_outer_edge_pre_effect_fault_states_and_entropy_carveout() {
    // Arrange
    let port = build_in_memory_at_rest_cipher_port(Default::default());
    let seed_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides::default());
    let seed_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides::default());
    let AtRestCipherOutput::SealedCiphertext(sealed) =
        poll_ready(port.invoke(seed_params, seed_payload)).expect("initial seal succeeds")
    else {
        panic!("expected SealedCiphertext");
    };
    let ct_form = sealed.ciphertext.form_descriptor();
    let open_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Open(build_at_rest_open_input_slots(
            AtRestOpenInputSlotsOverrides {
                ciphertext_form: Some(ct_form),
                ..Default::default()
            },
        ))),
    });
    let erase_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Erase(
            build_at_rest_erase_input_slots(AtRestEraseInputSlotsOverrides {
                ciphertext_form: Some(ct_form),
                erasure_reason: Some(AtRestErasureReason::DeviceRevoked),
                ..Default::default()
            }),
        )),
    });
    let lease_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
            view: None,
        });
    let lease_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
        ..Default::default()
    });
    let lease_params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(lease_slots)),
    });

    // Act & Assert — KeySlotBackendOffline, PreEffectDeadlineElapsed, EntropyUnavailable refuse Seal
    for fault_state in [
        AtRestSubstituteServiceState::KeySlotBackendOffline,
        AtRestSubstituteServiceState::PreEffectDeadlineElapsed,
        AtRestSubstituteServiceState::EntropyUnavailable,
    ] {
        let _ = port
            .set_service_state(
                build_at_rest_substitute_state_update_params(
                    AtRestSubstituteStateUpdateParamsOverrides,
                ),
                build_at_rest_substitute_state_update_payload(
                    AtRestSubstituteStateUpdatePayloadOverrides {
                        next_state: Some(fault_state),
                    },
                ),
            )
            .expect("state transition succeeds");
        let seal_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
                AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                    context: Some(lease_ctx.clone()),
                    ..Default::default()
                })),
            )),
            ..Default::default()
        });
        assert_invoke_pre_effect_member_error(
            &port,
            lease_params.clone(),
            seal_payload,
            ExpectedPreEffectMemberOutcome {
                disposition: AtRestPreEffectDisposition::PreEffectFailure,
                expected_member: AtRestSubstituteMemberError::OuterEdgeState { state: fault_state },
                expected_recovery: Some(AtRestRecoverableInput::CustodySubject(
                    build_at_rest_custody_subject(AtRestCustodySubjectOverrides {
                        subject: None,
                        plaintext_form: Some(lease_slots.plaintext_form),
                    }),
                )),
            },
        );
    }

    // KeySlotBackendOffline and PreEffectDeadlineElapsed refuse Open and Erase pre-effect
    for fault_state in [
        AtRestSubstituteServiceState::KeySlotBackendOffline,
        AtRestSubstituteServiceState::PreEffectDeadlineElapsed,
    ] {
        let _ = port
            .set_service_state(
                build_at_rest_substitute_state_update_params(
                    AtRestSubstituteStateUpdateParamsOverrides,
                ),
                build_at_rest_substitute_state_update_payload(
                    AtRestSubstituteStateUpdatePayloadOverrides {
                        next_state: Some(fault_state),
                    },
                ),
            )
            .expect("state transition succeeds");
        for (op_params, op_input) in [
            (
                open_params.clone(),
                AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                    ciphertext: Some(sealed.ciphertext.clone()),
                    ..Default::default()
                })),
            ),
            (
                erase_params.clone(),
                AtRestCipherInput::Erase(build_at_rest_erase_input(AtRestEraseInputOverrides {
                    ciphertext: Some(sealed.ciphertext.clone()),
                    erasure_reason: Some(AtRestErasureReason::DeviceRevoked),
                    ..Default::default()
                })),
            ),
        ] {
            assert_invoke_pre_effect_member_error(
                &port,
                op_params,
                build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
                    envelope: Some(AtRestCipherInvocationEnvelope::Fresh(op_input)),
                    ..Default::default()
                }),
                ExpectedPreEffectMemberOutcome {
                    disposition: AtRestPreEffectDisposition::PreEffectFailure,
                    expected_member: AtRestSubstituteMemberError::OuterEdgeState {
                        state: fault_state,
                    },
                    expected_recovery: None,
                },
            );
        }
    }

    // EntropyUnavailable still permits Open and Erase
    let _ = port
        .set_service_state(
            build_at_rest_substitute_state_update_params(
                AtRestSubstituteStateUpdateParamsOverrides,
            ),
            build_at_rest_substitute_state_update_payload(
                AtRestSubstituteStateUpdatePayloadOverrides {
                    next_state: Some(AtRestSubstituteServiceState::EntropyUnavailable),
                },
            ),
        )
        .expect("state transition succeeds");
    for (op_params, op_input) in [
        (
            open_params,
            AtRestCipherInput::Open(build_at_rest_open_input(AtRestOpenInputOverrides {
                ciphertext: Some(sealed.ciphertext.clone()),
                ..Default::default()
            })),
        ),
        (
            erase_params,
            AtRestCipherInput::Erase(build_at_rest_erase_input(AtRestEraseInputOverrides {
                ciphertext: Some(sealed.ciphertext),
                erasure_reason: Some(AtRestErasureReason::DeviceRevoked),
                ..Default::default()
            })),
        ),
    ] {
        let op_payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
            envelope: Some(AtRestCipherInvocationEnvelope::Fresh(op_input)),
            ..Default::default()
        });
        assert!(poll_ready(port.invoke(op_params, op_payload)).is_ok());
    }
} // invoke_enforces_outer_edge_pre_effect_fault_states_and_entropy_carveout

/// Covers: CR-07@v3, BRANCH-INVOKE-OUTER-EDGE-AMBIGUOUS-IN-FLIGHT@v3
/// Contract: AmbiguousInFlightInterruption drops moved custody inputs, leaves settled ledger records unchanged, and returns AmbiguousInFlightFailure with into_unconsumed_input() == None.
/// Arrange: a substitute transitioned to AmbiguousInFlightInterruption and a single-use InFlightLease Seal request.
/// Act: invoke port.invoke and inspect both the returned error and the custody ledger snapshot.
/// Assert: returns AmbiguousInFlightFailure carrying OuterEdgeState { state: AmbiguousInFlightInterruption }, into_unconsumed_input() is None, and ledger counter remains 0.
#[test]
fn invoke_under_ambiguous_in_flight_interruption_drops_payload_and_preserves_ledger() {
    // Arrange
    let port =
        build_in_memory_at_rest_cipher_port(InMemoryAtRestCipherPortConstructorParamsOverrides {
            initial_state: Some(AtRestSubstituteServiceState::AmbiguousInFlightInterruption),
            ..Default::default()
        });
    let lease_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
            view: None,
        });
    let lease_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
        ..Default::default()
    });
    let params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(lease_slots)),
    });
    let payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                context: Some(lease_ctx),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });

    // Act
    let snapshot = assert_invoke_post_effect_fault_and_snapshot(
        &port,
        params,
        payload,
        AtRestPostEffectDisposition::AmbiguousInFlight,
        AtRestSubstituteServiceState::AmbiguousInFlightInterruption,
    );

    // Assert
    assert_eq!(snapshot.sealed_nonce_counter, 0);
    assert!(snapshot.ciphertexts.is_empty());
} // invoke_under_ambiguous_in_flight_interruption_drops_payload_and_preserves_ledger

/// Covers: CR-07@v3, BRANCH-INVOKE-OUTER-EDGE-SETTLED-POST-EFFECT-FAULT@v3
/// Contract: SettledPostEffectFault settles the in-memory transition, drops any reconstructed output, and returns SettledPostEffectFailure carrying OuterEdgeState { state: SettledPostEffectFault } with into_unconsumed_input() == None.
/// Arrange: a substitute in SettledPostEffectFault and a valid InFlightLease single-use Seal request.
/// Act: invoke port.invoke and inspect the returned error and custody ledger snapshot.
/// Assert: returns SettledPostEffectFailure carrying OuterEdgeState { state: SettledPostEffectFault } with into_unconsumed_input() == None while the ledger records sealed_nonce_counter == 1 and PendingSingleClaim.
#[test]
fn invoke_under_settled_post_effect_fault_settles_mutation_then_returns_post_effect_error() {
    // Arrange
    let port =
        build_in_memory_at_rest_cipher_port(InMemoryAtRestCipherPortConstructorParamsOverrides {
            initial_state: Some(AtRestSubstituteServiceState::SettledPostEffectFault),
            ..Default::default()
        });
    let lease_ctx =
        build_at_rest_associated_data_context(AtRestContextConstructorParamsOverrides {
            form_descriptor: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
            view: None,
        });
    let lease_slots = build_at_rest_seal_input_slots(AtRestSealInputSlotsOverrides {
        context_form: Some(AtRestContextFormDescriptor::InFlightLeaseEvm),
        ..Default::default()
    });
    let params = build_at_rest_cipher_port_params(AtRestCipherPortParamsOverrides {
        plan_params: None,
        expected_input_slots: Some(AtRestInputSlotForms::Seal(lease_slots)),
    });
    let payload = build_at_rest_cipher_payload(AtRestCipherPayloadOverrides {
        envelope: Some(AtRestCipherInvocationEnvelope::Fresh(
            AtRestCipherInput::Seal(build_at_rest_seal_input(AtRestSealInputOverrides {
                context: Some(lease_ctx),
                ..Default::default()
            })),
        )),
        ..Default::default()
    });

    // Act
    let snapshot = assert_invoke_post_effect_fault_and_snapshot(
        &port,
        params,
        payload,
        AtRestPostEffectDisposition::SettledPostEffect,
        AtRestSubstituteServiceState::SettledPostEffectFault,
    );

    // Assert
    assert_eq!(snapshot.sealed_nonce_counter, 1);
    assert_eq!(snapshot.ciphertexts.len(), 1);
    assert!(
        snapshot
            .ciphertexts
            .values()
            .all(|v| *v == AtRestSubstituteCiphertextLifecycle::PendingSingleClaim)
    );
} // invoke_under_settled_post_effect_fault_settles_mutation_then_returns_post_effect_error
