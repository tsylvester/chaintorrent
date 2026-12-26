//! Unit tests proving [`super::IIpcPort`] pre-decode form, operation, installing-principal, and mutating-fingerprint refusals plus opaque pre-effect and post-custody member-source downcasting (`XA-01`, `XA-02`, `XA-09`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, build_input_fingerprint,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalViewOverrides,
    PrincipalIdConstructorParamsOverrides, PrincipalIdFormDescriptor, PrincipalIdView,
    build_evm_bytes20_principal_view, build_principal_id,
};

use crate::declaration::{
    IpcControlPrincipalConstructorParamsOverrides, IpcIdentifier, IpcOperationIdentifier,
    IpcPlanParametersConstructorParamsOverrides, IpcSlotIdentifier,
    SingleUsePresenceNonceConstructorParamsOverrides, build_ipc_control_principal_product,
    build_ipc_plan_parameters, build_single_use_presence_nonce,
};
use crate::error::{
    IpcLiveRefusalDetail, IpcPostCustodyDisposition, IpcPreEffectDisposition, IpcUnconsumedInputs,
    IpcUnconsumedInputsOverrides, PostCustodyMemberSourceErrorParamsOverrides,
    PreEffectMemberSourceErrorParamsOverrides, PreEffectRefusalErrorParamsOverrides,
    SampleIpcMemberError, SampleIpcMemberErrorOverrides, build_ipc_unconsumed_inputs,
    build_post_custody_member_source_ipc_error, build_pre_effect_member_source_ipc_error,
    build_pre_effect_refusal_ipc_error, build_sample_ipc_member_error,
};

use super::test_dispatch::{ProbeIpcPort, ProbeMode, poll_ready};
use super::{
    IIpcPort, IpcControlPrincipalBindingOverrides, IpcPortAuthorityBinding, IpcPortParamsOverrides,
    IpcPortPayloadOverrides, IpcPresenceEscalationBindingOverrides,
    build_ipc_control_principal_binding, build_ipc_port_params, build_ipc_port_payload,
    build_ipc_presence_escalation_binding,
};

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2
/// Contract: IIpcPort pre-decode form refusals, disallowed operations, installing-principal mismatches, and mutating KeyPayloadMismatch refusals return exact ValueRefusal NamedPipe IpcError outcomes while preserving move-only caller_principal and presence_nonce intact by move.
/// Arrange: a Box<dyn IIpcPort> probe and a table of four refusal scenarios covering ReceiptFormRefusal(InboundFrame), OperationNotPermitted, PrincipalIdentityMismatch, and KeyPayloadMismatch paired with whole expected IpcError and IpcUnconsumedInputs values.
/// Act: invoke each scenario through Box<dyn IIpcPort>.
/// Assert: every scenario equals its whole expected ValueRefusal NamedPipe IpcError and extracts both caller_principal and presence_nonce equal to the inputs supplied before the call.
#[test]
fn dyn_iipc_port_refuses_form_operation_identity_and_fingerprint_mismatches_with_recovery() {
    // Arrange
    let port: Box<dyn IIpcPort> = Box::new(ProbeIpcPort {
        member_id: IpcIdentifier::NamedPipe,
        mode: ProbeMode::Normal {
            approve_presence: true,
        },
    });
    let other_installing_principal = build_principal_id(PrincipalIdConstructorParamsOverrides {
        form_descriptor: Some(PrincipalIdFormDescriptor::EvmBytes20),
        view: Some(PrincipalIdView::EvmBytes20(
            build_evm_bytes20_principal_view(EvmBytes20PrincipalViewOverrides {
                bytes: Some([0xBB_u8; EVM_PRINCIPAL_ID_BYTES]),
            }),
        )),
    });
    let cases = [
        (
            "unaccepted_inbound_form",
            build_ipc_port_params(IpcPortParamsOverrides {
                accepted_inbound_frame_forms: Some(BTreeSet::new()),
                ..IpcPortParamsOverrides::default()
            }),
            build_ipc_port_payload(IpcPortPayloadOverrides::default()),
            build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(IpcPreEffectDisposition::ValueRefusal),
                member_id: Some(Some(IpcIdentifier::NamedPipe)),
                refusal_detail: Some(IpcLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IpcSlotIdentifier::InboundFrame,
                }),
                unconsumed_inputs: Some(build_ipc_unconsumed_inputs(
                    IpcUnconsumedInputsOverrides {
                        control_principal: Some(Some(build_ipc_control_principal_product(
                            IpcControlPrincipalConstructorParamsOverrides::default(),
                        ))),
                        presence_nonce: Some(Some(build_single_use_presence_nonce(
                            SingleUsePresenceNonceConstructorParamsOverrides::default(),
                        ))),
                    },
                )),
            }),
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            }),
        ),
        (
            "disallowed_operation",
            build_ipc_port_params(IpcPortParamsOverrides {
                plan_params: Some(build_ipc_plan_parameters(
                    IpcPlanParametersConstructorParamsOverrides {
                        allowed_operations: Some(BTreeSet::from([
                            IpcOperationIdentifier::StatusHealth,
                        ])),
                        ..IpcPlanParametersConstructorParamsOverrides::default()
                    },
                )),
                ..IpcPortParamsOverrides::default()
            }),
            build_ipc_port_payload(IpcPortPayloadOverrides::default()),
            build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(IpcPreEffectDisposition::ValueRefusal),
                member_id: Some(Some(IpcIdentifier::NamedPipe)),
                refusal_detail: Some(IpcLiveRefusalDetail::OperationNotPermitted {
                    operation: IpcOperationIdentifier::IdentityCreate,
                }),
                unconsumed_inputs: Some(build_ipc_unconsumed_inputs(
                    IpcUnconsumedInputsOverrides {
                        control_principal: Some(Some(build_ipc_control_principal_product(
                            IpcControlPrincipalConstructorParamsOverrides::default(),
                        ))),
                        presence_nonce: Some(Some(build_single_use_presence_nonce(
                            SingleUsePresenceNonceConstructorParamsOverrides::default(),
                        ))),
                    },
                )),
            }),
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            }),
        ),
        (
            "installing_principal_mismatch",
            build_ipc_port_params(IpcPortParamsOverrides {
                authority_binding: Some(IpcPortAuthorityBinding::ControlPrincipalWithPresence(
                    build_ipc_presence_escalation_binding(IpcPresenceEscalationBindingOverrides {
                        control_binding: Some(build_ipc_control_principal_binding(
                            IpcControlPrincipalBindingOverrides {
                                installing_principal: Some(other_installing_principal.clone()),
                                ..IpcControlPrincipalBindingOverrides::default()
                            },
                        )),
                        ..IpcPresenceEscalationBindingOverrides::default()
                    }),
                )),
                ..IpcPortParamsOverrides::default()
            }),
            build_ipc_port_payload(IpcPortPayloadOverrides::default()),
            build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(IpcPreEffectDisposition::ValueRefusal),
                member_id: Some(Some(IpcIdentifier::NamedPipe)),
                refusal_detail: Some(IpcLiveRefusalDetail::PrincipalIdentityMismatch {
                    expected_principal: other_installing_principal,
                    actual_principal: build_principal_id(
                        PrincipalIdConstructorParamsOverrides::default(),
                    ),
                }),
                unconsumed_inputs: Some(build_ipc_unconsumed_inputs(
                    IpcUnconsumedInputsOverrides {
                        control_principal: Some(Some(build_ipc_control_principal_product(
                            IpcControlPrincipalConstructorParamsOverrides::default(),
                        ))),
                        presence_nonce: Some(Some(build_single_use_presence_nonce(
                            SingleUsePresenceNonceConstructorParamsOverrides::default(),
                        ))),
                    },
                )),
            }),
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            }),
        ),
        (
            "mutating_fingerprint_mismatch",
            build_ipc_port_params(IpcPortParamsOverrides::default()),
            build_ipc_port_payload(IpcPortPayloadOverrides {
                input_fingerprint: Some(build_input_fingerprint(
                    InputFingerprintConstructorParamsOverrides {
                        digest: Some(build_keyed_digest(KeyedDigestOverrides {
                            bytes: Some([0xEE_u8; KEYED_DIGEST_BYTE_LENGTH]),
                        })),
                    },
                )),
                ..IpcPortPayloadOverrides::default()
            }),
            build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(IpcPreEffectDisposition::ValueRefusal),
                member_id: Some(Some(IpcIdentifier::NamedPipe)),
                refusal_detail: Some(IpcLiveRefusalDetail::KeyPayloadMismatch),
                unconsumed_inputs: Some(build_ipc_unconsumed_inputs(
                    IpcUnconsumedInputsOverrides {
                        control_principal: Some(Some(build_ipc_control_principal_product(
                            IpcControlPrincipalConstructorParamsOverrides::default(),
                        ))),
                        presence_nonce: Some(Some(build_single_use_presence_nonce(
                            SingleUsePresenceNonceConstructorParamsOverrides::default(),
                        ))),
                    },
                )),
            }),
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            }),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, case_params, case_payload, expected_err, expected_recovered)| {
                let actual_err = poll_ready(port.invoke(case_params, case_payload))
                    .expect_err("value refusal scenario must fail");
                (case_name, actual_err, expected_err, expected_recovered)
            },
        )
        .collect();

    // Assert
    for (case_name, actual_err, expected_err, expected_recovered) in outcomes {
        assert_eq!(&actual_err, &expected_err, "{case_name}");
        let actual_recovered = actual_err.into_unconsumed_inputs();
        assert_eq!(actual_recovered, expected_recovered, "{case_name}");
    }
} // dyn_iipc_port_refuses_form_operation_identity_and_fingerprint_mismatches_with_recovery

/// Covers: XA-01@v2, XA-09@v2
/// Contract: IIpcPort propagates opaque platform member errors intact for reference-based downcasting, recovering move-only inputs on PreEffectFailure and carrying zero unconsumed inputs on SettledPostEffectFailure.
/// Arrange: pre-effect and post-custody faulting &dyn IIpcPort probes wrapping SampleIpcMemberError values with distinct detail codes alongside whole expected outer IpcError, SampleIpcMemberError, and IpcUnconsumedInputs values.
/// Act: invoke both probes through &dyn IIpcPort.
/// Assert: both errors equal their whole expected outer IpcError values, reference-downcast via downcast_member_source::<SampleIpcMemberError>() to their exact built SampleIpcMemberError values, and extract both default move-only inputs on PreEffectFailure while reporting has_unconsumed_inputs() == false and empty unconsumed inputs on SettledPostEffectFailure.
#[test]
fn dyn_iipc_port_surfaces_opaque_pre_effect_and_post_custody_member_sources_intact() {
    // Arrange
    let pre_probe = ProbeIpcPort {
        member_id: IpcIdentifier::UnixSocket,
        mode: ProbeMode::PreEffectFault { detail_code: 4_201 },
    };
    let post_probe = ProbeIpcPort {
        member_id: IpcIdentifier::NamedPipe,
        mode: ProbeMode::PostCustodyFault { detail_code: 4_202 },
    };
    let pre_port: &dyn IIpcPort = &pre_probe;
    let post_port: &dyn IIpcPort = &post_probe;
    let params = build_ipc_port_params(IpcPortParamsOverrides::default());
    let expected_pre_member_err = build_sample_ipc_member_error(SampleIpcMemberErrorOverrides {
        member_id: Some(IpcIdentifier::UnixSocket),
        detail_code: Some(4_201),
    });
    let expected_post_member_err = build_sample_ipc_member_error(SampleIpcMemberErrorOverrides {
        member_id: Some(IpcIdentifier::NamedPipe),
        detail_code: Some(4_202),
    });
    let expected_pre_err =
        build_pre_effect_member_source_ipc_error(PreEffectMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPreEffectDisposition::PreEffectFailure),
            member_id: Some(IpcIdentifier::UnixSocket),
            source: None,
            unconsumed_inputs: Some(build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(Some(build_single_use_presence_nonce(
                    SingleUsePresenceNonceConstructorParamsOverrides::default(),
                ))),
            })),
        });
    let expected_pre_recovered = build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
        control_principal: Some(Some(build_ipc_control_principal_product(
            IpcControlPrincipalConstructorParamsOverrides::default(),
        ))),
        presence_nonce: Some(Some(build_single_use_presence_nonce(
            SingleUsePresenceNonceConstructorParamsOverrides::default(),
        ))),
    });
    let expected_post_err =
        build_post_custody_member_source_ipc_error(PostCustodyMemberSourceErrorParamsOverrides {
            disposition: Some(IpcPostCustodyDisposition::SettledPostEffect),
            member_id: Some(IpcIdentifier::NamedPipe),
            source: None,
        });

    // Act
    let pre_err = poll_ready(pre_port.invoke(
        params.clone(),
        build_ipc_port_payload(IpcPortPayloadOverrides::default()),
    ))
    .expect_err("pre-effect transport fault must return Err");
    let post_err = poll_ready(post_port.invoke(
        params,
        build_ipc_port_payload(IpcPortPayloadOverrides::default()),
    ))
    .expect_err("post-custody transport fault must return Err");

    // Assert
    assert_eq!(&pre_err, &expected_pre_err);
    assert_eq!(
        pre_err.downcast_member_source::<SampleIpcMemberError>(),
        Some(&expected_pre_member_err)
    );
    let pre_recovered = pre_err.into_unconsumed_inputs();
    assert_eq!(pre_recovered, expected_pre_recovered);

    assert_eq!(&post_err, &expected_post_err);
    assert_eq!(
        post_err.downcast_member_source::<SampleIpcMemberError>(),
        Some(&expected_post_member_err)
    );
    assert!(!post_err.has_unconsumed_inputs());
    let post_recovered = post_err.into_unconsumed_inputs();
    assert_eq!(post_recovered, IpcUnconsumedInputs::empty());
} // dyn_iipc_port_surfaces_opaque_pre_effect_and_post_custody_member_sources_intact
