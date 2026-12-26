//! Unit tests covering [`super::IpcPortSubstitute`] [`crate::port::IIpcPort::invoke`] operation allowlisting, caller authority isolation, presence-slot correspondence, installing control-principal authentication, and mutating key/fingerprint checks.

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretWrapperConstructorParamsOverrides,
    build_keyed_digest, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};

use crate::call::{IpcContractFixturePayloadOverrides, build_ipc_contract_fixture_payload};
use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalViewOverrides, IpcDeclarationError,
    IpcFrameEnvelopeConstructorParamsOverrides, IpcFrameEnvelopeViewOverrides,
    IpcOperationIdentifier, IpcPlanParametersConstructorParamsOverrides, IpcPrincipalAuthMechanism,
    SingleUsePresenceNonceConstructorParamsOverrides, build_ipc_control_principal_product,
    build_ipc_control_principal_view, build_ipc_frame_envelope_product,
    build_ipc_frame_envelope_view, build_ipc_plan_parameters, build_single_use_presence_nonce,
};
use crate::error::{
    IpcLiveRefusalDetail, IpcUnconsumedInputsOverrides, PreEffectRefusalErrorParamsOverrides,
    build_ipc_unconsumed_inputs, build_pre_effect_refusal_ipc_error,
};
use crate::port::{
    IIpcPort, IpcControlPrincipalBindingOverrides, IpcInputOverrides, IpcPortAuthorityBinding,
    IpcPortParamsOverrides, IpcPortPayloadOverrides, IpcPresenceEscalationBindingOverrides,
    build_ipc_control_principal_binding, build_ipc_input, build_ipc_port_params,
    build_ipc_port_payload, build_ipc_presence_escalation_binding,
};

use super::test::{
    assert_error_and_recovery, compute_aligned_fingerprint, default_package_inbound_form,
    default_package_outbound_form, default_test_token_form, default_token_file_principal_form,
    poll_ready,
};
use super::{
    IpcPortSubstituteConstructorParamsOverrides, IpcSubstituteServiceState,
    build_ipc_port_substitute,
};

/// Covers: XA-02@v2, XA-09@v2, BRANCH-INVOKE-UNEXPECTED-OR-MISSING-PRESENCE-NONCE, BRANCH-INVOKE-OPERATION-NOT-PERMITTED, BRANCH-INVOKE-INSUFFICIENT-CALLER-AUTHORITY
/// Contract: invoke enforces operation allowlisting, caller authority isolation ahead of missing presence checks, and exact presence-slot correspondence.
/// Arrange: four calls covering OperationNotPermitted, InsufficientCallerAuthority (unconfirmed ControlPrincipal on IdentityCreate), missing presence nonce, and unexpected presence nonce on PackageResolve.
/// Act: invoke a Normal substitute on all four calls.
/// Assert: each returned error equals its whole expected ValueRefusal IpcError and extracts the exact move-only unconsumed inputs intact.
#[test]
fn invoke_enforces_operation_allowlist_authority_and_presence_slot_correspondence() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let substitute =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());

    let p_op = build_ipc_port_params(IpcPortParamsOverrides {
        plan_params: Some(build_ipc_plan_parameters(
            IpcPlanParametersConstructorParamsOverrides {
                allowed_operations: Some(BTreeSet::from([IpcOperationIdentifier::PackageResolve])),
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                ..IpcPlanParametersConstructorParamsOverrides::default()
            },
        )),
        authority_binding: Some(IpcPortAuthorityBinding::PackageCallerOnly),
        accepted_inbound_frame_forms: Some(BTreeSet::from([default_package_inbound_form()])),
        emitted_outbound_frame_forms: Some(BTreeSet::from([default_package_outbound_form()])),
    });
    let pay_op = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            inbound_frame: Some(build_ipc_frame_envelope_product(
                IpcFrameEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(default_package_inbound_form()),
                    view: Some(build_ipc_frame_envelope_view(
                        IpcFrameEnvelopeViewOverrides {
                            operation: Some(IpcOperationIdentifier::PackageStatus),
                            idempotency_key: Some(None),
                            ..IpcFrameEnvelopeViewOverrides::default()
                        },
                    )),
                },
            )),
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
    let expected_op_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::OperationNotPermitted {
                operation: IpcOperationIdentifier::PackageStatus,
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
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    let p_auth = build_ipc_port_params(IpcPortParamsOverrides::default());
    let pay_auth = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            caller_principal: Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    view: Some(build_ipc_control_principal_view(
                        IpcControlPrincipalViewOverrides {
                            authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                            auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
                            principal: Some(Some(fixture.installing_evm_principal.clone())),
                            auth_token: Some(None),
                        },
                    )),
                    ..IpcControlPrincipalConstructorParamsOverrides::default()
                },
            )),
            presence_nonce: Some(None),
            ..IpcInputOverrides::default()
        })),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_auth_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::InsufficientCallerAuthority {
                operation: IpcOperationIdentifier::IdentityCreate,
                required_tier: IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence,
                actual_tier: IpcCallerAuthorityTier::ControlPrincipal,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides {
                        view: Some(build_ipc_control_principal_view(
                            IpcControlPrincipalViewOverrides {
                                authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                                auth_mechanism: Some(IpcPrincipalAuthMechanism::OsPeerCredentials),
                                principal: Some(Some(fixture.installing_evm_principal)),
                                auth_token: Some(None),
                            },
                        )),
                        ..IpcControlPrincipalConstructorParamsOverrides::default()
                    },
                ))),
                presence_nonce: Some(None),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    let p_miss = build_ipc_port_params(IpcPortParamsOverrides::default());
    let pay_miss = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            presence_nonce: Some(None),
            ..IpcInputOverrides::default()
        })),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_miss_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::PresenceConfirmationRequired {
                operation: IpcOperationIdentifier::IdentityCreate,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(None),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    let p_unexp = build_ipc_port_params(IpcPortParamsOverrides {
        plan_params: Some(build_ipc_plan_parameters(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                ..IpcPlanParametersConstructorParamsOverrides::default()
            },
        )),
        authority_binding: Some(IpcPortAuthorityBinding::PackageCallerOnly),
        accepted_inbound_frame_forms: Some(BTreeSet::from([default_package_inbound_form()])),
        emitted_outbound_frame_forms: Some(BTreeSet::from([default_package_outbound_form()])),
    });
    let pay_unexp = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            inbound_frame: Some(build_ipc_frame_envelope_product(
                IpcFrameEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(default_package_inbound_form()),
                    view: None,
                },
            )),
            caller_principal: Some(build_ipc_control_principal_product(
                IpcControlPrincipalConstructorParamsOverrides {
                    form_descriptor: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                    view: None,
                },
            )),
            presence_nonce: Some(Some(build_single_use_presence_nonce(
                SingleUsePresenceNonceConstructorParamsOverrides::default(),
            ))),
        })),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_unexp_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::BoundaryDeclaration(
                IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                    operation: IpcOperationIdentifier::PackageResolve,
                },
            )),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides {
                        form_descriptor: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
                        view: None,
                    },
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    // Act
    let e_op = poll_ready(substitute.invoke(p_op, pay_op)).expect_err("disallowed op");
    let e_auth = poll_ready(substitute.invoke(p_auth, pay_auth)).expect_err("insufficient tier");
    let e_miss = poll_ready(substitute.invoke(p_miss, pay_miss)).expect_err("missing nonce");
    let e_unexp = poll_ready(substitute.invoke(p_unexp, pay_unexp)).expect_err("unexpected nonce");

    // Assert
    assert_error_and_recovery("operation_not_permitted", e_op, expected_op_err);
    assert_error_and_recovery("insufficient_caller_authority", e_auth, expected_auth_err);
    assert_error_and_recovery("missing_presence_nonce", e_miss, expected_miss_err);
    assert_error_and_recovery("unexpected_presence_nonce", e_unexp, expected_unexp_err);
} // invoke_enforces_operation_allowlist_authority_and_presence_slot_correspondence

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-INVOKE-CONTROL-PRINCIPAL-IDENTITY-OR-AUTH-FAILED, BRANCH-INVOKE-MUTATING-KEY-OR-FINGERPRINT-MISMATCH
/// Contract: invoke refuses mismatched installing principals, rejected OS peer credentials, wrong VerificationSecret tokens, and mismatched mutating idempotency keys or fingerprints with intact recovery.
/// Arrange: five requests exercising PrincipalIdentityMismatch, PeerCredentialsRejected, wrong token bytes, wrong StageIdempotencyKey, and wrong InputFingerprint.
/// Act: invoke Normal and PeerCredentialsRejected substitutes.
/// Assert: every returned error equals its whole expected ValueRefusal IpcError and extracts the exact move-only control_principal and presence_nonce intact.
#[test]
fn invoke_refuses_principal_auth_and_mutating_key_or_fingerprint_mismatches() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let normal_sub =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    let peer_rej_sub = build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides {
        service_state: Some(IpcSubstituteServiceState::PeerCredentialsRejected),
        ..IpcPortSubstituteConstructorParamsOverrides::default()
    });

    let wrong_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0x99_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let in_id = build_ipc_input(IpcInputOverrides {
        caller_principal: Some(build_ipc_control_principal_product(
            IpcControlPrincipalConstructorParamsOverrides {
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        principal: Some(Some(wrong_principal.clone())),
                        ..IpcControlPrincipalViewOverrides::default()
                    },
                )),
                ..IpcControlPrincipalConstructorParamsOverrides::default()
            },
        )),
        ..IpcInputOverrides::default()
    });
    let fp_id = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in_id);
    let pay_id = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp_id),
        input: Some(in_id),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_id_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::PrincipalIdentityMismatch {
                expected_principal: fixture.installing_evm_principal.clone(),
                actual_principal: wrong_principal.clone(),
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides {
                        view: Some(build_ipc_control_principal_view(
                            IpcControlPrincipalViewOverrides {
                                principal: Some(Some(wrong_principal)),
                                ..IpcControlPrincipalViewOverrides::default()
                            },
                        )),
                        ..IpcControlPrincipalConstructorParamsOverrides::default()
                    },
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
            ..PreEffectRefusalErrorParamsOverrides::default()
        });

    let in_peer = build_ipc_input(IpcInputOverrides::default());
    let fp_peer = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in_peer);
    let pay_peer = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp_peer),
        input: Some(in_peer),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_peer_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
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
    let in_tok = build_ipc_input(IpcInputOverrides {
        caller_principal: Some(build_ipc_control_principal_product(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(default_token_file_principal_form()),
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                        principal: Some(Some(fixture.installing_evm_principal.clone())),
                        auth_token: Some(Some(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(default_test_token_form()),
                                secret_bytes: Some(vec![0x11_u8; 32]),
                            },
                        ))),
                        ..IpcControlPrincipalViewOverrides::default()
                    },
                )),
            },
        )),
        ..IpcInputOverrides::default()
    });
    let fp_tok = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in_tok);
    let pay_tok = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp_tok),
        input: Some(in_tok),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_tok_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
            }),
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides {
                        form_descriptor: Some(default_token_file_principal_form()),
                        view: Some(build_ipc_control_principal_view(
                            IpcControlPrincipalViewOverrides {
                                auth_mechanism: Some(IpcPrincipalAuthMechanism::UserOnlyTokenFile),
                                principal: Some(Some(fixture.installing_evm_principal)),
                                auth_token: Some(Some(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(default_test_token_form()),
                                        secret_bytes: Some(vec![0x11_u8; 32]),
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

    let pay_key = build_ipc_port_payload(IpcPortPayloadOverrides {
        idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                correlation_id: Some([0x99_u8; CORRELATION_ID_BYTE_LENGTH]),
                ..StageIdempotencyKeyConstructorParamsOverrides::default()
            },
        )),
        input_fingerprint: Some(fp_peer),
        input: Some(build_ipc_input(IpcInputOverrides::default())),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_key_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::KeyPayloadMismatch),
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

    let pay_fp = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(build_input_fingerprint(
            InputFingerprintConstructorParamsOverrides {
                digest: Some(build_keyed_digest(KeyedDigestOverrides {
                    bytes: Some([0xEE_u8; KEYED_DIGEST_BYTE_LENGTH]),
                })),
            },
        )),
        input: Some(build_ipc_input(IpcInputOverrides::default())),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_fp_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::KeyPayloadMismatch),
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
    let e_id = poll_ready(normal_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_id,
    ))
    .expect_err("wrong principal");
    let e_peer = poll_ready(peer_rej_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_peer,
    ))
    .expect_err("peer rejected");
    let e_tok = poll_ready(normal_sub.invoke(p_tok, pay_tok)).expect_err("wrong token");
    let e_key = poll_ready(normal_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_key,
    ))
    .expect_err("wrong key");
    let e_fp = poll_ready(normal_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_fp,
    ))
    .expect_err("wrong fingerprint");

    // Assert
    assert_error_and_recovery("principal_identity_mismatch", e_id, expected_id_err);
    assert_error_and_recovery("peer_credentials_rejected", e_peer, expected_peer_err);
    assert_error_and_recovery("wrong_token_bytes", e_tok, expected_tok_err);
    assert_error_and_recovery("mutating_key_mismatch", e_key, expected_key_err);
    assert_error_and_recovery("mutating_fingerprint_mismatch", e_fp, expected_fp_err);
} // invoke_refuses_principal_auth_and_mutating_key_or_fingerprint_mismatches
