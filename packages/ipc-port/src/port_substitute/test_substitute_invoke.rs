//! Unit tests covering [`super::IpcPortSubstitute`] [`crate::port::IIpcPort::invoke`] outer-edge states, pre-parse bounds, pre-decode receipt form/descriptor checks, and receipt-decode conformance refusals.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::call::{IpcContractFixturePayloadOverrides, build_ipc_contract_fixture_payload};
use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalViewOverrides, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParamsOverrides,
    IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeReceiptParamsOverrides,
    IpcFrameEnvelopeViewOverrides, IpcIdentifier, IpcOperationIdentifier,
    IpcPlanParametersConstructorParamsOverrides, IpcPresenceConfirmationSurface,
    IpcPresenceNonceFormDescriptor, IpcPrincipalAuthMechanism, IpcSlotIdentifier,
    MIN_PRE_PARSE_FRAME_BYTES, PresenceNonceViewOverrides,
    SingleUsePresenceNonceConstructorParamsOverrides, arb_malformed_ipc_frame_envelope_product,
    build_ipc_control_principal_product, build_ipc_control_principal_view,
    build_ipc_frame_envelope_product, build_ipc_frame_envelope_receipt_params,
    build_ipc_frame_envelope_view, build_ipc_plan_parameters, build_presence_nonce_view,
    build_single_use_presence_nonce,
};
use crate::error::{
    IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputsOverrides,
    PreEffectMemberSourceErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    build_ipc_unconsumed_inputs, build_pre_effect_member_source_ipc_error,
    build_pre_effect_refusal_ipc_error,
};
use crate::port::{
    IIpcPort, IpcControlPrincipalBindingOverrides, IpcInputOverrides, IpcPortAuthorityBinding,
    IpcPortParamsOverrides, IpcPortPayloadOverrides, IpcPresenceEscalationBindingOverrides,
    build_ipc_control_principal_binding, build_ipc_input, build_ipc_port_params,
    build_ipc_port_payload, build_ipc_presence_escalation_binding,
};

use super::test::{
    assert_error_and_recovery, compute_aligned_fingerprint, default_package_inbound_form,
    default_package_outbound_form, default_test_nonce_form, default_test_token_form,
    default_token_file_principal_form, poll_ready,
};
use super::{
    IpcPortSubstituteConstructorParamsOverrides, IpcSubstituteFaultStage,
    IpcSubstituteServiceState, IpcSubstituteTransportError, IpcSubstituteTransportErrorOverrides,
    build_ipc_port_substitute, build_ipc_substitute_transport_error,
};

/// Covers: XA-01@v2, BRANCH-INVOKE-ZERO-OBSERVED-TIMESTAMP@v2
/// Contract: IpcPortSubstitute::invoke refuses observed_at_unix_millis == 0 fail-closed with ZeroTimestamp and intact move-only input recovery.
/// Arrange: a Normal substitute, default presence port params, and a presence payload with observed_at_unix_millis set to 0.
/// Act: invoke substitute.invoke directly and extract unconsumed inputs by move.
/// Assert: returned error equals the whole expected ZeroTimestamp ValueRefusal IpcError and recovered inputs equal the original move-only caller_principal and presence_nonce.
#[test]
fn invoke_refuses_zero_observed_timestamp_with_recovery() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let substitute =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    let params = build_ipc_port_params(IpcPortParamsOverrides::default());
    let input = build_ipc_input(IpcInputOverrides::default());
    let fp = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &input);
    let payload = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp),
        observed_at_unix_millis: Some(0),
        input: Some(input),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_error = build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
        disposition: Some(IpcPreEffectDisposition::ValueRefusal),
        member_id: Some(Some(IpcIdentifier::UnixSocket)),
        refusal_detail: Some(IpcLiveRefusalDetail::BoundaryDeclaration(
            IpcDeclarationError::ZeroTimestamp,
        )),
        unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
            control_principal: Some(Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides::default(),
            ))),
            presence_nonce: Some(Some(build_single_use_presence_nonce(
                SingleUsePresenceNonceConstructorParamsOverrides::default(),
            ))),
        })),
    });
    // Act
    let err = poll_ready(substitute.invoke(params, payload)).expect_err("must refuse zero ts");

    // Assert
    assert_error_and_recovery("zero_observed_timestamp", err, expected_error);
} // invoke_refuses_zero_observed_timestamp_with_recovery

/// Covers: XA-01@v2, XA-09@v2, BRANCH-INVOKE-PRE-EFFECT-TRANSPORT-FAULT@v2, BRANCH-INVOKE-INBOUND-QUEUE-SATURATED@v2, BRANCH-INVOKE-DEADLINE-EXCEEDED@v2
/// Contract: outer-edge service states PreEffectTransportFault, InboundQueueSaturated, and DeadlineExceeded fail pre-effect with exact dispositions, opaque member source or refusal detail, and intact unconsumed inputs.
/// Arrange: three substitutes in PreEffectTransportFault, InboundQueueSaturated, and DeadlineExceeded states and aligned default presence payloads.
/// Act: invoke each substitute directly, downcast PreEffectTransportFault's opaque member source, and extract unconsumed inputs from each error.
/// Assert: every returned error equals its whole expected outer IpcError, PreEffectTransportFault downcasts to IpcSubstituteTransportError(PreEffect), and all three recover move-only inputs intact.
#[test]
fn invoke_handles_outer_edge_transport_queue_and_deadline_states() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let pre_fault_sub = build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides {
        service_state: Some(IpcSubstituteServiceState::PreEffectTransportFault),
        ..IpcPortSubstituteConstructorParamsOverrides::default()
    });
    let queue_sub = build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides {
        service_state: Some(IpcSubstituteServiceState::InboundQueueSaturated),
        ..IpcPortSubstituteConstructorParamsOverrides::default()
    });
    let deadline_sub = build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides {
        service_state: Some(IpcSubstituteServiceState::DeadlineExceeded),
        ..IpcPortSubstituteConstructorParamsOverrides::default()
    });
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
    let pay3 = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp),
        input: Some(build_ipc_input(IpcInputOverrides::default())),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_transport_err =
        build_ipc_substitute_transport_error(IpcSubstituteTransportErrorOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            fault_stage: Some(IpcSubstituteFaultStage::PreEffect),
        });
    let expected_fault_err =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(IpcIdentifier::UnixSocket),
            source: Some(Box::new(expected_transport_err)),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
        });
    let expected_queue_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::ValueRefusal),
            member_id: Some(Some(IpcIdentifier::UnixSocket)),
            refusal_detail: Some(IpcLiveRefusalDetail::InboundQueueSaturated {
                max_queue_depth: 64,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
        });
    let expected_deadline_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(Some(IpcIdentifier::UnixSocket)),
            refusal_detail: Some(IpcLiveRefusalDetail::DeadlineExceeded {
                deadline_millis: 5_000,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
        });

    // Act
    let err_fault = poll_ready(pre_fault_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay1,
    ))
    .expect_err("transport fault");
    let err_queue = poll_ready(queue_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay2,
    ))
    .expect_err("queue saturated");
    let err_deadline = poll_ready(deadline_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay3,
    ))
    .expect_err("deadline exceeded");

    // Assert
    assert_eq!(
        err_fault.downcast_member_source::<IpcSubstituteTransportError>(),
        Some(&expected_transport_err)
    );
    assert!(err_fault.source().is_some());
    assert_error_and_recovery("pre_effect_transport_fault", err_fault, expected_fault_err);
    assert_error_and_recovery("inbound_queue_saturated", err_queue, expected_queue_err);
    assert_error_and_recovery("deadline_exceeded", err_deadline, expected_deadline_err);
} // invoke_handles_outer_edge_transport_queue_and_deadline_states

/// Covers: XA-01@v2, XA-09@v2, BRANCH-INVOKE-PRE-PARSE-INBOUND-FRAME-BOUND-EXCEEDED@v2
/// Contract: IpcPortSubstitute::invoke enforces max_inbound_frame_bytes ahead of slot-form acceptance and decode_receipt.
/// Arrange: a 297-byte inbound frame (41-byte V1 non-mutating header + 256-byte body) sent against plan_params with a 256-byte inbound frame bound.
/// Act: invoke a Normal substitute with the oversized inbound frame and extract unconsumed inputs.
/// Assert: returned error equals the whole expected PreParseFrameBoundExceeded(Inbound, 297, 256) ValueRefusal IpcError and recovers the package caller_principal intact.
#[test]
fn invoke_refuses_pre_parse_inbound_frame_bound_exceeded() {
    // Arrange
    let substitute =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    let tight_bound = IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
        max_inbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_outbound_frame_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        max_inbound_queue_depth: 16,
    };
    let params = build_ipc_port_params(IpcPortParamsOverrides {
        plan_params: Some(build_ipc_plan_parameters(
            IpcPlanParametersConstructorParamsOverrides {
                frame_bound: Some(tight_bound),
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                ..IpcPlanParametersConstructorParamsOverrides::default()
            },
        )),
        authority_binding: Some(IpcPortAuthorityBinding::PackageCallerOnly),
        accepted_inbound_frame_forms: Some(BTreeSet::from([default_package_inbound_form()])),
        emitted_outbound_frame_forms: Some(BTreeSet::from([default_package_outbound_form()])),
    });
    let big_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
            max_inbound_frame_bytes: 512,
            max_outbound_frame_bytes: 512,
            max_inbound_queue_depth: 16,
        },
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };
    let big_frame = build_ipc_frame_envelope_product(IpcFrameEnvelopeConstructorParamsOverrides {
        form_descriptor: Some(big_form),
        view: Some(build_ipc_frame_envelope_view(
            IpcFrameEnvelopeViewOverrides {
                operation: Some(IpcOperationIdentifier::PackageResolve),
                idempotency_key: Some(None),
                payload_body: Some(vec![0xAB_u8; 256]),
                ..IpcFrameEnvelopeViewOverrides::default()
            },
        )),
    });
    let pkg_caller =
        build_ipc_control_principal_product(IpcControlPrincipalConstructorParamsOverrides {
            form_descriptor: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
            view: None,
        });
    let payload = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            inbound_frame: Some(big_frame),
            caller_principal: Some(pkg_caller),
            presence_nonce: Some(None),
        })),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_error = build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
        disposition: Some(IpcPreEffectDisposition::ValueRefusal),
        member_id: Some(Some(IpcIdentifier::UnixSocket)),
        refusal_detail: Some(IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
            direction: IpcFrameDirection::Inbound,
            actual_bytes: 297,
            max_bound_bytes: MIN_PRE_PARSE_FRAME_BYTES,
        }),
        unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
            control_principal: Some(Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    form_descriptor: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                    view: None,
                },
            ))),
            presence_nonce: Some(None),
        })),
    });

    // Act
    let err = poll_ready(substitute.invoke(params, payload)).expect_err("must exceed bound");

    // Assert
    assert_error_and_recovery("pre_parse_inbound_bound_exceeded", err, expected_error);
} // invoke_refuses_pre_parse_inbound_frame_bound_exceeded

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-INVOKE-RECEIPT-FORM-AND-DESCRIPTOR-REFUSALS
/// Contract: pre-decode form checks refuse unaccepted inbound frames, mismatched token secret forms, mismatched principal forms, and mismatched presence nonce SingleUseFormDescriptor byte lengths.
/// Arrange: four requests violating InboundFrame acceptance, ControlTokenFormMismatch, PrincipalFormMismatch, and PresenceNonceFormMismatch.
/// Act: invoke a Normal substitute on each case.
/// Assert: each returned error equals its whole expected ValueRefusal IpcError and extracts the exact move-only caller_principal and presence_nonce.
#[test]
fn invoke_refuses_pre_decode_receipt_form_and_descriptor_mismatches() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let substitute =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());

    let p_in = build_ipc_port_params(IpcPortParamsOverrides {
        accepted_inbound_frame_forms: Some(BTreeSet::new()),
        ..IpcPortParamsOverrides::default()
    });
    let pay_in = build_ipc_port_payload(IpcPortPayloadOverrides::default());
    let expected_in_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::InboundFrame,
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

    let p_tok = build_ipc_port_params(IpcPortParamsOverrides {
        authority_binding: Some(IpcPortAuthorityBinding::ControlPrincipalWithPresence(
            build_ipc_presence_escalation_binding(IpcPresenceEscalationBindingOverrides {
                control_binding: Some(build_ipc_control_principal_binding(
                    IpcControlPrincipalBindingOverrides {
                        accepted_principal_forms: Some(BTreeSet::from([
                            default_token_file_principal_form(),
                        ])),
                        expected_token_secret_form: Some(Some(default_test_token_form())),
                        ..IpcControlPrincipalBindingOverrides::default()
                    },
                )),
                ..IpcPresenceEscalationBindingOverrides::default()
            }),
        )),
        ..IpcPortParamsOverrides::default()
    });
    let form_48 = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 48,
    };
    let tok_48_principal_form = IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        token_secret_form: form_48,
        allows_local_presence_escalation: true,
    };
    let pay_tok = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            caller_principal: Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    form_descriptor: Some(tok_48_principal_form),
                    view: Some(build_ipc_control_principal_view(
                        IpcControlPrincipalViewOverrides {
                            auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                            principal: Some(Some(fixture.installing_evm_principal.clone())),
                            auth_token: Some(Some(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(form_48),
                                    secret_bytes: Some(vec![0x77_u8; 48]),
                                },
                            ))),
                            ..IpcControlPrincipalViewOverrides::default()
                        },
                    )),
                },
            )),
            ..IpcInputOverrides::default()
        })),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_tok_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::ControlTokenFormMismatch {
                expected_form: default_test_token_form(),
                actual_form: form_48,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides {
                        form_descriptor: Some(tok_48_principal_form),
                        view: Some(build_ipc_control_principal_view(
                            IpcControlPrincipalViewOverrides {
                                auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                                principal: Some(Some(fixture.installing_evm_principal)),
                                auth_token: Some(Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(form_48),
                                        secret_bytes: Some(vec![0x77_u8; 48]),
                                    },
                                ))),
                                ..IpcControlPrincipalViewOverrides::default()
                            },
                        )),
                    },
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    let p_pf = build_ipc_port_params(IpcPortParamsOverrides::default());
    let pq_peer_form = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        allows_local_presence_escalation: true,
    };
    let pay_pf = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            caller_principal: Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    form_descriptor: Some(pq_peer_form),
                    view: None,
                },
            )),
            ..IpcInputOverrides::default()
        })),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_pf_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides {
                        form_descriptor: Some(pq_peer_form),
                        view: None,
                    },
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    let p_nonce = build_ipc_port_params(IpcPortParamsOverrides::default());
    let nonce_form_48 = IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        nonce_byte_length: 48,
        max_ttl_millis: 30_000,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allowed_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
    };
    let nonce_48 =
        build_single_use_presence_nonce(SingleUsePresenceNonceConstructorParamsOverrides {
            form_descriptor: Some(nonce_form_48),
            view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                nonce_bytes: Some(vec![0x39_u8; 48]),
                ..PresenceNonceViewOverrides::default()
            })),
        });
    let expected_su = default_test_nonce_form()
        .single_use_form_descriptor()
        .expect("32-byte single-use form");
    let actual_su = nonce_48.single_use_form_descriptor();
    let pay_nonce = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            presence_nonce: Some(Some(nonce_48)),
            ..IpcInputOverrides::default()
        })),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_nonce_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::PresenceNonceFormMismatch {
                expected_form: expected_su,
                actual_form: actual_su,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides {
                        form_descriptor: Some(nonce_form_48),
                        view: Some(build_presence_nonce_view(PresenceNonceViewOverrides {
                            nonce_bytes: Some(vec![0x39_u8; 48]),
                            ..PresenceNonceViewOverrides::default()
                        })),
                    },
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    // Act
    let e_in = poll_ready(substitute.invoke(p_in, pay_in)).expect_err("unaccepted inbound");
    let e_tok = poll_ready(substitute.invoke(p_tok, pay_tok)).expect_err("token form mismatch");
    let e_pf = poll_ready(substitute.invoke(p_pf, pay_pf)).expect_err("principal form mismatch");
    let e_nonce = poll_ready(substitute.invoke(p_nonce, pay_nonce)).expect_err("nonce mismatch");

    // Assert
    assert_error_and_recovery("unaccepted_inbound_form", e_in, expected_in_err);
    assert_error_and_recovery("control_token_form_mismatch", e_tok, expected_tok_err);
    assert_error_and_recovery("principal_form_mismatch", e_pf, expected_pf_err);
    assert_error_and_recovery("presence_nonce_form_mismatch", e_nonce, expected_nonce_err);
} // invoke_refuses_pre_decode_receipt_form_and_descriptor_mismatches

/// Covers: XA-01@v2, XA-09@v2, BRANCH-INVOKE-RECEIPT-DECODE-CONFORMANCE-REFUSAL
/// Contract: malformed wrapped bytes under accepted form descriptors fail decode_receipt and surface BoundaryDeclaration with intact unconsumed inputs.
/// Arrange: a malformed IpcFrameEnvelopeProduct generated by arb_malformed_ipc_frame_envelope_product under the accepted package inbound form.
/// Act: invoke a Normal substitute with the malformed frame.
/// Assert: returned error equals the whole expected ValueRefusal IpcError carrying the exact BoundaryDeclaration error and extracts caller_principal intact.
#[test]
fn invoke_refuses_malformed_receipt_encoding_with_recovery() {
    // Arrange
    let substitute =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    let accepted_form = default_package_inbound_form();
    let params = build_ipc_port_params(IpcPortParamsOverrides {
        plan_params: Some(build_ipc_plan_parameters(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                ..IpcPlanParametersConstructorParamsOverrides::default()
            },
        )),
        authority_binding: Some(IpcPortAuthorityBinding::PackageCallerOnly),
        accepted_inbound_frame_forms: Some(BTreeSet::from([accepted_form])),
        emitted_outbound_frame_forms: Some(BTreeSet::from([default_package_outbound_form()])),
    });
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x55_u8; 32]),
    );
    let malformed = arb_malformed_ipc_frame_envelope_product(accepted_form)
        .new_tree(&mut runner)
        .expect("malformed frame tree")
        .current();
    let expected_decl_err = malformed
        .decode_receipt(build_ipc_frame_envelope_receipt_params(
            IpcFrameEnvelopeReceiptParamsOverrides {
                accepted_form: Some(accepted_form),
            },
        ))
        .expect_err("malformed generator emits invalid encoding");
    let payload = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            inbound_frame: Some(malformed),
            caller_principal: Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    form_descriptor: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                    view: None,
                },
            )),
            presence_nonce: Some(None),
        })),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_error = build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
        refusal_detail: Some(IpcLiveRefusalDetail::BoundaryDeclaration(expected_decl_err)),
        unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
            control_principal: Some(Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    form_descriptor: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                    view: None,
                },
            ))),
            presence_nonce: Some(None),
        })),
        ..PreEffectRefusalErrorParamsOverrides::default()
    });

    // Act
    let err = poll_ready(substitute.invoke(params, payload)).expect_err("malformed must fail");

    // Assert
    assert_error_and_recovery("malformed_receipt_encoding", err, expected_error);
} // invoke_refuses_malformed_receipt_encoding_with_recovery
