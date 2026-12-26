//! Unit tests covering [`super::IpcPortSubstitute`] [`crate::port::IIpcPort::invoke`] pre-commit `XA-02` presence binding/TTL refusals, prompt rejection, outbound frame form/bound refusals, and ledger poison/counter-overflow refusals.

use std::collections::BTreeSet;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::call::{IpcContractFixturePayloadOverrides, build_ipc_contract_fixture_payload};
use crate::declaration::{
    IpcControlPrincipalConstructorParamsOverrides, IpcDeclarationError, IpcFrameDirection,
    IpcIdentifier, IpcOperationIdentifier, IpcPresenceConfirmationSurface, IpcSlotIdentifier,
    PresenceNonceViewOverrides, SingleUsePresenceNonceConstructorParamsOverrides,
    build_ipc_control_principal_product, build_presence_nonce_view,
    build_single_use_presence_nonce,
};
use crate::error::{
    IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputsOverrides,
    PreEffectMemberSourceErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    build_ipc_unconsumed_inputs, build_pre_effect_member_source_ipc_error,
    build_pre_effect_refusal_ipc_error,
};
use crate::port::{
    IIpcPort, IpcInputOverrides, IpcPortParamsOverrides, IpcPortPayloadOverrides, build_ipc_input,
    build_ipc_port_params, build_ipc_port_payload,
};

use super::test::{
    TEST_EXPIRES_MILLIS, assert_error_and_recovery, compute_aligned_fingerprint, poll_ready,
};
use super::{
    IpcPortSubstituteConstructorParamsOverrides, IpcSubstituteFaultStage,
    IpcSubstituteServiceState, IpcSubstituteTransportError, IpcSubstituteTransportErrorOverrides,
    build_ipc_port_substitute, build_ipc_substitute_transport_error,
};

/// Covers: XA-02@v2, XA-09@v2, BRANCH-INVOKE-PRESENCE-BINDING-OR-TTL-REFUSAL, BRANCH-INVOKE-PRESENCE-PROMPT-REJECTED
/// Contract: invoke refuses mismatched presence bindings, pre-issue/expired TTL observations, and operator prompt rejections strictly before single-use commit with full input recovery.
/// Arrange: three presence calls (mismatched operation binding, observed_at == expires_at, and PresencePromptRejected service state).
/// Act: invoke Normal and PresencePromptRejected substitutes.
/// Assert: each returned error equals its whole expected ValueRefusal IpcError, extracts unconsumed caller_principal and SingleUsePresenceNonce intact, and leaves the ledger untouched.
#[test]
fn invoke_refuses_presence_binding_ttl_and_prompt_rejection_without_consuming_nonce() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let normal_sub =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    let reject_sub = build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides {
        service_state: Some(IpcSubstituteServiceState::PresencePromptRejected),
        ..IpcPortSubstituteConstructorParamsOverrides::default()
    });

    let in_bind = build_ipc_input(IpcInputOverrides {
        presence_nonce: Some(Some(build_single_use_presence_nonce(
            SingleUsePresenceNonceConstructorParamsOverrides {
                view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                    operation: Some(IpcOperationIdentifier::AdminUninstall),
                    ..PresenceNonceViewOverrides::default()
                })),
                ..SingleUsePresenceNonceConstructorParamsOverrides::default()
            },
        ))),
        ..IpcInputOverrides::default()
    });
    let fp_bind = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in_bind);
    let pay_bind = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp_bind),
        input: Some(in_bind),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_bind_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::PresenceBindingMismatch {
                operation: IpcOperationIdentifier::IdentityCreate,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides {
                        view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                            operation: Some(IpcOperationIdentifier::AdminUninstall),
                            ..PresenceNonceViewOverrides::default()
                        })),
                        ..SingleUsePresenceNonceConstructorParamsOverrides::default()
                    },
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    let in_exp = build_ipc_input(IpcInputOverrides::default());
    let fp_default = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in_exp);
    let pay_exp = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp_default),
        observed_at_unix_millis: Some(TEST_EXPIRES_MILLIS),
        input: Some(in_exp),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_exp_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::PresenceConfirmationExpired {
                operation: IpcOperationIdentifier::IdentityCreate,
                expires_at_unix_millis: TEST_EXPIRES_MILLIS,
                observed_at_unix_millis: TEST_EXPIRES_MILLIS,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    let pay_rej = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp_default),
        input: Some(build_ipc_input(IpcInputOverrides::default())),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_rej_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::PresenceConfirmationRejected {
                operation: IpcOperationIdentifier::IdentityCreate,
                surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    // Act
    let e_bind = poll_ready(normal_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_bind,
    ))
    .expect_err("binding mismatch");
    let e_exp = poll_ready(normal_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_exp,
    ))
    .expect_err("expired nonce");
    let e_rej = poll_ready(reject_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_rej,
    ))
    .expect_err("prompt rejected");

    // Assert
    assert_error_and_recovery("presence_binding_mismatch", e_bind, expected_bind_err);
    assert_error_and_recovery("presence_ttl_expired", e_exp, expected_exp_err);
    assert_error_and_recovery("presence_prompt_rejected", e_rej, expected_rej_err);
    let snap = reject_sub.ledger_snapshot().expect("snapshot");
    assert!(snap.consumed_presence_nonce_digests.is_empty());
    assert!(snap.recorded_consent_traces.is_empty());
    assert_eq!(snap.completed_call_count, 0);
} // invoke_refuses_presence_binding_ttl_and_prompt_rejection_without_consuming_nonce

/// Covers: XA-01@v2, XA-02@v2, BRANCH-INVOKE-OUTBOUND-FRAME-BOUND-OR-ENCODE-REFUSAL
/// Contract: outbound frame form refusal and outbound frame pre-parse size refusal occur before single-use nonce commit and preserve unconsumed inputs.
/// Arrange: a substitute with an oversized 70_000-byte response_payload_body (70_146-byte mutating V1 frame exceeding 65_536-byte outbound ceiling) and a request omitting the emitted outbound form from params.
/// Act: invoke both calls against Normal substitutes.
/// Assert: oversized response equals the whole expected PreParseFrameBoundExceeded(Outbound, 70_146, 65_536) IpcError and missing outbound form equals ReceiptFormRefusal(OutboundFrame), both preserving unconsumed nonces and zero ledger mutations.
#[test]
fn invoke_refuses_outbound_form_and_bound_failures_before_commit() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let oversized_sub = build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides {
        response_payload_body: Some(vec![0xCC_u8; 70_000]),
        ..IpcPortSubstituteConstructorParamsOverrides::default()
    });
    let normal_sub =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    let in_big = build_ipc_input(IpcInputOverrides::default());
    let fp = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in_big);
    let pay_big = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp),
        input: Some(in_big),
        ..IpcPortPayloadOverrides::default()
    });
    let p_form = build_ipc_port_params(IpcPortParamsOverrides {
        emitted_outbound_frame_forms: Some(BTreeSet::new()),
        ..IpcPortParamsOverrides::default()
    });
    let pay_form = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp),
        input: Some(build_ipc_input(IpcInputOverrides::default())),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_big_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
                direction: IpcFrameDirection::Outbound,
                actual_bytes: 70_146,
                max_bound_bytes: 65_536,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });
    let expected_form_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::OutboundFrame,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    // Act
    let e_big = poll_ready(oversized_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_big,
    ))
    .expect_err("outbound too big");
    let e_form = poll_ready(normal_sub.invoke(p_form, pay_form)).expect_err("outbound unaccepted");

    // Assert
    assert_error_and_recovery("outbound_frame_bound_exceeded", e_big, expected_big_err);
    assert!(
        oversized_sub
            .ledger_snapshot()
            .expect("snapshot")
            .consumed_presence_nonce_digests
            .is_empty()
    );
    assert_error_and_recovery("outbound_form_unaccepted", e_form, expected_form_err);
} // invoke_refuses_outbound_form_and_bound_failures_before_commit

/// Covers: XA-01@v2, BRANCH-INVOKE-LEDGER-POISON-OR-COUNTER-OVERFLOW
/// Contract: invoke refuses a poisoned ledger Mutex with LedgerLockPoisoned member source and completed_call_count == u64::MAX with ArithmeticOverflow, preserving unconsumed inputs before commit.
/// Arrange: one substitute with poisoned ledger Mutex and one substitute with completed_call_count set to u64::MAX.
/// Act: invoke both substitutes with valid presence payloads and downcast the poisoned member source.
/// Assert: poisoned substitute equals the whole expected PreEffectFailure IpcError downcasting to LedgerLockPoisoned, overflow substitute equals ValueRefusal(ArithmeticOverflow), and both extract unconsumed inputs intact.
#[test]
fn invoke_refuses_ledger_poison_and_counter_overflow_with_recovery() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let poisoned_sub =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let _guard = poisoned_sub.ledger.lock().expect("lock");
        panic!("poison for invoke test");
    }));
    let overflow_sub =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    overflow_sub
        .ledger
        .lock()
        .expect("lock")
        .completed_call_count = u64::MAX;
    let in1 = build_ipc_input(IpcInputOverrides::default());
    let fp = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in1);
    let pay1 = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp),
        input: Some(in1),
        ..IpcPortPayloadOverrides::default()
    });
    let pay2 = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp),
        input: Some(build_ipc_input(IpcInputOverrides::default())),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_poison_transport =
        build_ipc_substitute_transport_error(IpcSubstituteTransportErrorOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            fault_stage: Some(IpcSubstituteFaultStage::LedgerLockPoisoned),
        });
    let expected_poison_err =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(IpcIdentifier::UnixSocket),
            source: Some(Box::new(expected_poison_transport)),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
        });
    let expected_overflow_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::BoundaryDeclaration(
                IpcDeclarationError::ArithmeticOverflow,
            )),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    // Act
    let e_poison = poll_ready(poisoned_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay1,
    ))
    .expect_err("poisoned");
    let e_overflow = poll_ready(overflow_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay2,
    ))
    .expect_err("overflow");

    // Assert
    assert_eq!(
        e_poison.downcast_member_source::<IpcSubstituteTransportError>(),
        Some(&expected_poison_transport)
    );
    assert_error_and_recovery("ledger_lock_poisoned", e_poison, expected_poison_err);
    assert_error_and_recovery(
        "completed_call_count_overflow",
        e_overflow,
        expected_overflow_err,
    );
} // invoke_refuses_ledger_poison_and_counter_overflow_with_recovery
