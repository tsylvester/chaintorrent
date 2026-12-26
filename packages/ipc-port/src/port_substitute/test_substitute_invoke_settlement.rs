//! Unit tests covering [`super::IpcPortSubstitute`] [`crate::port::IIpcPort::invoke`] confirmed `XA-02` presence consumption, single-use nonce replay refusal, post-custody transport faults, non-presence `consent_trace` recording, and unpolled cancel safety.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::call::{IpcContractFixturePayloadOverrides, build_ipc_contract_fixture_payload};
use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalViewOverrides, IpcFrameDirection,
    IpcFrameEnvelopeConstructorParamsOverrides, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeViewOverrides, IpcIdentifier, IpcMemberDeclarationConstructorParamsOverrides,
    IpcOperationIdentifier, IpcPlanParametersConstructorParamsOverrides,
    IpcPresenceConfirmationSurface, IpcPresenceReceiptParamsOverrides,
    SingleUsePresenceNonceConstructorParamsOverrides, build_ipc_control_principal_product,
    build_ipc_control_principal_view, build_ipc_frame_envelope_product,
    build_ipc_frame_envelope_view, build_ipc_member_declaration, build_ipc_plan_parameters,
    build_ipc_presence_receipt_params, build_single_use_presence_nonce,
};
use crate::error::{
    IpcLiveRefusalDetail, IpcPostCustodyDisposition, IpcUnconsumedInputs,
    IpcUnconsumedInputsOverrides, PostCustodyMemberSourceErrorParamsOverrides,
    PreEffectRefusalErrorParamsOverrides, build_ipc_unconsumed_inputs,
    build_post_custody_member_source_ipc_error, build_pre_effect_refusal_ipc_error,
};
use crate::port::{
    IIpcPort, IpcControlPrincipalBindingOverrides, IpcInputOverrides, IpcPortAuthorityBinding,
    IpcPortParamsOverrides, IpcPortPayloadOverrides, IpcPresenceConfirmationOutcome,
    IpcPresenceEscalationBindingOverrides, build_ipc_control_principal_binding, build_ipc_input,
    build_ipc_port_params, build_ipc_port_payload, build_ipc_presence_escalation_binding,
};

use super::test::{
    TEST_ISSUED_MILLIS, TEST_OBSERVED_MILLIS, assert_error_and_recovery,
    compute_aligned_fingerprint, default_package_inbound_form, default_package_outbound_form,
    default_test_frame_bound, default_test_receipt_form, default_test_token_form,
    default_token_file_principal_form, poll_ready,
};
use super::{
    IpcConsentTraceMode, IpcConsentTraceRecordOverrides,
    IpcPortSubstituteConstructorParamsOverrides, IpcSubstituteFaultStage,
    IpcSubstituteServiceState, IpcSubstituteTransportError, IpcSubstituteTransportErrorOverrides,
    build_ipc_consent_trace_record, build_ipc_port_substitute,
    build_ipc_substitute_transport_error,
};

/// Covers: XA-02@v2, XA-09@v2, BRANCH-INVOKE-CONFIRMED-PRESENCE-SUCCESS@v2, BRANCH-INVOKE-PRESENCE-NONCE-ALREADY-CLAIMED
/// Contract: confirmed presence commits the single-use nonce once, records consent_trace and consumed digest, and refuses any replay of the identical nonce digest with AlreadyClaimedSingleUseOutput and recovered inputs.
/// Arrange: a Normal substitute, a token-file PeerCredentialsRejected substitute, and two identical presence payloads carrying the same nonce bytes.
/// Act: invoke first call (and a token-file call on PeerCredentialsRejected), then replay identical nonce on the Normal substitute.
/// Assert: first call succeeds with Confirmed receipt and OutputEmission commit, ledger records 1 consumed digest and 1 InteractiveLocalPresence trace, and replay equals the whole expected AlreadyClaimedSingleUseOutput IpcError with recovered inputs intact.
#[test]
fn invoke_confirms_presence_once_records_ledger_and_refuses_replay() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let normal_sub =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    let peer_rej_sub = build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides {
        service_state: Some(IpcSubstituteServiceState::PeerCredentialsRejected),
        ..IpcPortSubstituteConstructorParamsOverrides::default()
    });
    let in1 = build_ipc_input(IpcInputOverrides::default());
    let fp = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in1);
    let pay1 = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp),
        input: Some(in1),
        ..IpcPortPayloadOverrides::default()
    });
    let pay_replay = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp),
        input: Some(build_ipc_input(IpcInputOverrides::default())),
        ..IpcPortPayloadOverrides::default()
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
                view: None,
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
    let expected_replay_err =
        build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
            refusal_detail: Some(IpcLiveRefusalDetail::AlreadyClaimedSingleUseOutput),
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
    let out = poll_ready(normal_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay1,
    ))
    .expect("first call succeeds");
    let replay_err = poll_ready(normal_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_replay,
    ))
    .expect_err("replay fails");
    let tok_out =
        poll_ready(peer_rej_sub.invoke(p_tok, pay_tok)).expect("token file bypasses peer creds");

    // Assert
    let IpcPresenceConfirmationOutcome::Confirmed(confirmed) = out.presence_outcome else {
        panic!("expected confirmed presence outcome");
    };
    assert_eq!(
        confirmed.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    let decoded_receipt = confirmed
        .presence_receipt
        .decode_receipt(build_ipc_presence_receipt_params(
            IpcPresenceReceiptParamsOverrides {
                accepted_form: Some(default_test_receipt_form()),
            },
        ))
        .expect("valid presence receipt");
    assert!(decoded_receipt.consent_trace_recorded);
    assert_eq!(
        decoded_receipt.confirmed_at_unix_millis,
        TEST_OBSERVED_MILLIS
    );

    let snap = normal_sub.ledger_snapshot().expect("snapshot");
    assert_eq!(snap.completed_call_count, 1);
    assert!(
        snap.consumed_presence_nonce_digests
            .contains(&decoded_receipt.nonce_digest)
    );
    assert_eq!(
        snap.recorded_consent_traces,
        vec![build_ipc_consent_trace_record(
            IpcConsentTraceRecordOverrides {
                mode: Some(IpcConsentTraceMode::InteractiveLocalPresence {
                    confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                    nonce_digest: decoded_receipt.nonce_digest,
                }),
                ..IpcConsentTraceRecordOverrides::default()
            }
        )]
    );

    assert_error_and_recovery("presence_nonce_replay", replay_err, expected_replay_err);
    assert!(matches!(
        tok_out.presence_outcome,
        IpcPresenceConfirmationOutcome::Confirmed(_)
    ));
} // invoke_confirms_presence_once_records_ledger_and_refuses_replay

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2, BRANCH-INVOKE-POST-CUSTODY-TRANSPORT-FAULT@v2, BRANCH-INVOKE-NON-PRESENCE-SUCCESS@v2
/// Contract: PostCustodyTransportFault consumes presence custody and returns SettledPostEffectFailure with empty unconsumed inputs; non-presence calls return NotRequired and record ControlPrincipalUnprotected consent traces when required.
/// Arrange: a PostCustodyTransportFault substitute with a presence payload, a Normal substitute with a PackageResolve payload and a SettingsSetUnprotected payload, plus an unpolled future for cancel safety.
/// Act: drop the unpolled future, then poll PostCustodyTransportFault, PackageResolve, and SettingsSetUnprotected.
/// Assert: dropped unpolled future leaves ledger empty; PostCustodyTransportFault equals the whole expected SettledPostEffectFailure IpcError downcasting to PostCustody with empty unconsumed inputs; PackageResolve records no consent trace; SettingsSetUnprotected records ControlPrincipalUnprotected consent trace.
#[test]
fn invoke_handles_post_custody_fault_non_presence_consent_trace_and_cancel_safety() {
    // Arrange
    let fixture = build_ipc_contract_fixture_payload(IpcContractFixturePayloadOverrides::default());
    let cancel_sub =
        build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides::default());
    let in_cancel = build_ipc_input(IpcInputOverrides::default());
    let fp_presence = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in_cancel);
    let pay_cancel = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp_presence),
        input: Some(in_cancel),
        ..IpcPortPayloadOverrides::default()
    });
    let unpolled = cancel_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_cancel,
    );
    drop(unpolled);

    let post_sub = build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides {
        service_state: Some(IpcSubstituteServiceState::PostCustodyTransportFault),
        ..IpcPortSubstituteConstructorParamsOverrides::default()
    });
    let pay_post = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp_presence),
        input: Some(build_ipc_input(IpcInputOverrides::default())),
        ..IpcPortPayloadOverrides::default()
    });
    let expected_post_transport =
        build_ipc_substitute_transport_error(IpcSubstituteTransportErrorOverrides {
            member_id: Some(IpcIdentifier::UnixSocket),
            fault_stage: Some(IpcSubstituteFaultStage::PostCustody),
        });
    let expected_post_err =
        build_post_custody_member_source_ipc_error(PostCustodyMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPostCustodyDisposition::SettledPostEffect),
            member_id: Some(IpcIdentifier::UnixSocket),
            source: Some(Box::new(expected_post_transport)),
        });

    let bound = default_test_frame_bound();
    let ctrl_in = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: true,
    };
    let ctrl_out = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound: bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: true,
    };
    let mut decl_outbound =
        build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides::default())
            .emitted_outbound_frame_forms()
            .clone();
    let _ = decl_outbound.insert(ctrl_out);
    let ctrl_decl = build_ipc_member_declaration(IpcMemberDeclarationConstructorParamsOverrides {
        emitted_outbound_frame_forms: Some(decl_outbound),
        ..IpcMemberDeclarationConstructorParamsOverrides::default()
    });
    let normal_sub = build_ipc_port_substitute(IpcPortSubstituteConstructorParamsOverrides {
        declaration: Some(ctrl_decl),
        ..IpcPortSubstituteConstructorParamsOverrides::default()
    });
    let p_pkg = build_ipc_port_params(IpcPortParamsOverrides {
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
    let in_pkg = build_ipc_input(IpcInputOverrides {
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
        presence_nonce: Some(None),
    });
    let fp_pkg = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in_pkg);
    let pay_pkg = build_ipc_port_payload(IpcPortPayloadOverrides {
        input_fingerprint: Some(fp_pkg),
        input: Some(in_pkg),
        ..IpcPortPayloadOverrides::default()
    });

    let peer_form = IpcControlPrincipalFormDescriptor::ControlPrincipalPeerCreds {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        allows_local_presence_escalation: true,
    };
    let p_settings = build_ipc_port_params(IpcPortParamsOverrides {
        plan_params: Some(build_ipc_plan_parameters(
            IpcPlanParametersConstructorParamsOverrides {
                allowed_operations: Some(BTreeSet::from([
                    IpcOperationIdentifier::SettingsSetUnprotected,
                ])),
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                ..IpcPlanParametersConstructorParamsOverrides::default()
            },
        )),
        authority_binding: Some(IpcPortAuthorityBinding::ControlPrincipalOnly(
            build_ipc_control_principal_binding(IpcControlPrincipalBindingOverrides {
                accepted_principal_forms: Some(BTreeSet::from([peer_form])),
                ..IpcControlPrincipalBindingOverrides::default()
            }),
        )),
        accepted_inbound_frame_forms: Some(BTreeSet::from([ctrl_in])),
        emitted_outbound_frame_forms: Some(BTreeSet::from([ctrl_out])),
    });
    let settings_corr = [0x6D_u8; CORRELATION_ID_BYTE_LENGTH];
    let settings_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        correlation_id: Some(settings_corr),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    let in_settings = build_ipc_input(IpcInputOverrides {
        inbound_frame: Some(build_ipc_frame_envelope_product(
            IpcFrameEnvelopeConstructorParamsOverrides {
                form_descriptor: Some(ctrl_in),
                view: Some(build_ipc_frame_envelope_view(
                    IpcFrameEnvelopeViewOverrides {
                        operation: Some(IpcOperationIdentifier::SettingsSetUnprotected),
                        correlation_id: Some(settings_corr),
                        idempotency_key: Some(Some(settings_key)),
                        payload_body: Some(b"set-unprotected".to_vec()),
                        ..IpcFrameEnvelopeViewOverrides::default()
                    },
                )),
            },
        )),
        caller_principal: Some(build_ipc_control_principal_product(
            IpcControlPrincipalConstructorParamsOverrides {
                form_descriptor: Some(peer_form),
                view: Some(build_ipc_control_principal_view(
                    IpcControlPrincipalViewOverrides {
                        authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
                        ..IpcControlPrincipalViewOverrides::default()
                    },
                )),
            },
        )),
        presence_nonce: Some(None),
    });
    let settings_fp = compute_aligned_fingerprint(&fixture.fingerprint_digest_key, &in_settings);
    let pay_settings = build_ipc_port_payload(IpcPortPayloadOverrides {
        idempotency_key: Some(settings_key),
        input_fingerprint: Some(settings_fp),
        observed_at_unix_millis: Some(TEST_ISSUED_MILLIS.saturating_add(5_000)),
        input: Some(in_settings),
    });

    // Act
    let post_err = poll_ready(post_sub.invoke(
        build_ipc_port_params(IpcPortParamsOverrides::default()),
        pay_post,
    ))
    .expect_err("post-custody fault");
    let pkg_out = poll_ready(normal_sub.invoke(p_pkg, pay_pkg)).expect("package resolve ok");
    let settings_out =
        poll_ready(normal_sub.invoke(p_settings, pay_settings)).expect("settings set ok");

    // Assert
    assert!(
        cancel_sub
            .ledger_snapshot()
            .expect("cancel snapshot")
            .consumed_presence_nonce_digests
            .is_empty()
    );
    assert_eq!(post_err, expected_post_err);
    assert!(!post_err.has_unconsumed_inputs());
    assert!(post_err.source().is_some());
    assert_eq!(
        post_err.downcast_member_source::<IpcSubstituteTransportError>(),
        Some(&expected_post_transport)
    );
    assert_eq!(
        post_err.into_unconsumed_inputs(),
        IpcUnconsumedInputs::empty()
    );
    assert_eq!(
        post_sub
            .ledger_snapshot()
            .expect("post snapshot")
            .consumed_presence_nonce_digests
            .len(),
        1
    );

    assert_eq!(
        pkg_out.presence_outcome,
        IpcPresenceConfirmationOutcome::NotRequired
    );
    assert_eq!(
        settings_out.presence_outcome,
        IpcPresenceConfirmationOutcome::NotRequired
    );
    let normal_snap = normal_sub.ledger_snapshot().expect("normal snapshot");
    assert_eq!(normal_snap.completed_call_count, 2);
    assert_eq!(
        normal_snap.recorded_consent_traces,
        vec![build_ipc_consent_trace_record(
            IpcConsentTraceRecordOverrides {
                operation: Some(IpcOperationIdentifier::SettingsSetUnprotected),
                correlation_id: Some(settings_corr),
                mode: Some(IpcConsentTraceMode::ControlPrincipalUnprotected),
                recorded_at_unix_millis: Some(TEST_ISSUED_MILLIS.saturating_add(5_000)),
                ..IpcConsentTraceRecordOverrides::default()
            }
        )]
    );
} // invoke_handles_post_custody_fault_non_presence_consent_trace_and_cancel_safety
