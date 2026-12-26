//! Unit tests proving [`super::IIpcPort`] interactive `XA-02` local-presence nonce gating, deterministic TTL expiry, rejection recovery prior to commit, and single-use `OutputEmission` approval (`XA-02`, `XA-09`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::sync::Arc;

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides, IpcDeclarationError,
    IpcFrameDirection, IpcFrameEnvelopeConstructorParamsOverrides, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeViewOverrides, IpcIdentifier, IpcOperationIdentifier,
    IpcPresenceConfirmationSurface, IpcPresenceReceiptParamsOverrides,
    SingleUsePresenceNonceConstructorParamsOverrides, build_ipc_control_principal_product,
    build_ipc_frame_envelope_product, build_ipc_frame_envelope_view,
    build_ipc_presence_receipt_params, build_single_use_presence_nonce,
};
use crate::error::{
    IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputsOverrides,
    PreEffectRefusalErrorParamsOverrides, build_ipc_unconsumed_inputs,
    build_pre_effect_refusal_ipc_error,
};

use super::test_dispatch::{ProbeIpcPort, ProbeMode, poll_ready};
use super::{
    IIpcPort, IpcInputOverrides, IpcPortParamsOverrides, IpcPortPayloadOverrides,
    IpcPresenceConfirmationOutcome, build_ipc_input, build_ipc_port_params, build_ipc_port_payload,
};

/// Covers: XA-02@v2, XA-09@v2
/// Contract: IIpcPort enforces presence-nonce presence, deterministic TTL expiry against observed_at_unix_millis, rejection recovery prior to single-use commit, and subsequent approval committing the recovered SingleUsePresenceNonce once under OutputEmission.
/// Arrange: rejecting and approving Arc<dyn IIpcPort> probes, a table of four pre-commit refusal cases (missing nonce, unexpected nonce on read-only StatusHealth, expired TTL, and declined prompt) paired with whole expected IpcError and IpcUnconsumedInputs values, plus a live IdentityCreate payload rejected once then retried with its recovered move-only inputs.
/// Act: invoke each refusal case through Arc<dyn IIpcPort>, and invoke the rejecting probe on the live payload to recover unconsumed caller_principal and presence_nonce by move and re-invoke the approving probe.
/// Assert: every pre-commit refusal equals its whole expected ValueRefusal UnixSocket IpcError and extracts its exact unconsumed move-only inputs, and the retried approval returns Confirmed(IpcConfirmedPresenceOutput) with OutputEmission commit mode, consent_trace_recorded == true, and confirmed_at_unix_millis == 1_700_000_005_000.
#[test]
fn dyn_iipc_port_enforces_interactive_presence_expiry_rejection_and_single_use_commit() {
    // Arrange
    let rejecting_port: Arc<dyn IIpcPort> = Arc::new(ProbeIpcPort {
        member_id: IpcIdentifier::UnixSocket,
        mode: ProbeMode::Normal {
            approve_presence: false,
        },
    });
    let approving_port: Arc<dyn IIpcPort> = Arc::new(ProbeIpcPort {
        member_id: IpcIdentifier::UnixSocket,
        mode: ProbeMode::Normal {
            approve_presence: true,
        },
    });
    let params = build_ipc_port_params(IpcPortParamsOverrides::default());
    let status_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound: params.plan_params.frame_bound(),
        authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: false,
    };
    let expired_observed_at = 1_700_000_030_000_u64;
    let refusal_cases = [
        (
            "missing_presence_nonce",
            Arc::clone(&approving_port),
            params.clone(),
            build_ipc_port_payload(IpcPortPayloadOverrides {
                input: Some(build_ipc_input(IpcInputOverrides {
                    presence_nonce: Some(None),
                    ..IpcInputOverrides::default()
                })),
                ..IpcPortPayloadOverrides::default()
            }),
            build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(IpcPreEffectDisposition::ValueRefusal),
                member_id: Some(Some(IpcIdentifier::UnixSocket)),
                refusal_detail: Some(IpcLiveRefusalDetail::PresenceConfirmationRequired {
                    operation: IpcOperationIdentifier::IdentityCreate,
                }),
                unconsumed_inputs: Some(build_ipc_unconsumed_inputs(
                    IpcUnconsumedInputsOverrides {
                        control_principal: Some(Some(build_ipc_control_principal_product(
                            IpcControlPrincipalConstructorParamsOverrides::default(),
                        ))),
                        presence_nonce: Some(None),
                    },
                )),
            }),
            build_ipc_unconsumed_inputs(IpcUnconsumedInputsOverrides {
                control_principal: Some(Some(build_ipc_control_principal_product(
                    IpcControlPrincipalConstructorParamsOverrides::default(),
                ))),
                presence_nonce: Some(None),
            }),
        ),
        (
            "unexpected_presence_nonce_on_read_only",
            Arc::clone(&approving_port),
            build_ipc_port_params(IpcPortParamsOverrides {
                accepted_inbound_frame_forms: Some(BTreeSet::from([status_form])),
                ..IpcPortParamsOverrides::default()
            }),
            build_ipc_port_payload(IpcPortPayloadOverrides {
                input: Some(build_ipc_input(IpcInputOverrides {
                    inbound_frame: Some(build_ipc_frame_envelope_product(
                        IpcFrameEnvelopeConstructorParamsOverrides {
                            form_descriptor: Some(status_form),
                            view: Some(build_ipc_frame_envelope_view(
                                IpcFrameEnvelopeViewOverrides {
                                    direction: Some(IpcFrameDirection::Inbound),
                                    operation: Some(IpcOperationIdentifier::StatusHealth),
                                    idempotency_key: Some(None),
                                    ..IpcFrameEnvelopeViewOverrides::default()
                                },
                            )),
                        },
                    )),
                    ..IpcInputOverrides::default()
                })),
                ..IpcPortPayloadOverrides::default()
            }),
            build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(IpcPreEffectDisposition::ValueRefusal),
                member_id: Some(Some(IpcIdentifier::UnixSocket)),
                refusal_detail: Some(IpcLiveRefusalDetail::BoundaryDeclaration(
                    IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                        operation: IpcOperationIdentifier::StatusHealth,
                    },
                )),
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
            "expired_presence_nonce_ttl",
            Arc::clone(&approving_port),
            params.clone(),
            build_ipc_port_payload(IpcPortPayloadOverrides {
                observed_at_unix_millis: Some(expired_observed_at),
                ..IpcPortPayloadOverrides::default()
            }),
            build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(IpcPreEffectDisposition::ValueRefusal),
                member_id: Some(Some(IpcIdentifier::UnixSocket)),
                refusal_detail: Some(IpcLiveRefusalDetail::PresenceConfirmationExpired {
                    operation: IpcOperationIdentifier::IdentityCreate,
                    expires_at_unix_millis: 1_700_000_030_000,
                    observed_at_unix_millis: expired_observed_at,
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
            "operator_declined_presence_prompt",
            Arc::clone(&rejecting_port),
            params.clone(),
            build_ipc_port_payload(IpcPortPayloadOverrides::default()),
            build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
                disposition: Some(IpcPreEffectDisposition::ValueRefusal),
                member_id: Some(Some(IpcIdentifier::UnixSocket)),
                refusal_detail: Some(IpcLiveRefusalDetail::PresenceConfirmationRejected {
                    operation: IpcOperationIdentifier::IdentityCreate,
                    surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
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
    ];
    let live_payload = build_ipc_port_payload(IpcPortPayloadOverrides::default());

    // Act
    let refusal_outcomes: Vec<_> = refusal_cases
        .into_iter()
        .map(
            |(
                case_name,
                case_port,
                case_params,
                case_payload,
                expected_err,
                expected_recovered,
            )| {
                let actual_err = poll_ready(case_port.invoke(case_params, case_payload))
                    .expect_err("pre-commit presence refusal case must fail");
                (case_name, actual_err, expected_err, expected_recovered)
            },
        )
        .collect();
    let rejected_for_retry = poll_ready(rejecting_port.invoke(params.clone(), live_payload))
        .expect_err("operator decline must fail prior to commit");
    let recovered = rejected_for_retry.into_unconsumed_inputs();
    let retry_payload = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            caller_principal: recovered.control_principal,
            presence_nonce: Some(recovered.presence_nonce),
            ..IpcInputOverrides::default()
        })),
        ..IpcPortPayloadOverrides::default()
    });
    let approved_output = poll_ready(approving_port.invoke(params, retry_payload))
        .expect("retrying with recovered move-only inputs succeeds on approval");

    // Assert
    for (case_name, actual_err, expected_err, expected_recovered) in refusal_outcomes {
        assert_eq!(&actual_err, &expected_err, "{case_name}");
        let actual_recovered = actual_err.into_unconsumed_inputs();
        assert_eq!(actual_recovered, expected_recovered, "{case_name}");
    }
    let confirmed = match approved_output.presence_outcome {
        IpcPresenceConfirmationOutcome::NotRequired => None,
        IpcPresenceConfirmationOutcome::Confirmed(confirmed) => Some(confirmed),
    }
    .expect("approved presence operation must return Confirmed");
    assert_eq!(
        confirmed.commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    let decoded_receipt = confirmed
        .presence_receipt
        .decode_receipt(build_ipc_presence_receipt_params(
            IpcPresenceReceiptParamsOverrides {
                accepted_form: Some(confirmed.presence_receipt.form_descriptor()),
            },
        ))
        .expect("confirmed presence receipt decodes cleanly");
    assert!(decoded_receipt.consent_trace_recorded);
    assert_eq!(
        decoded_receipt.confirmed_at_unix_millis,
        1_700_000_005_000_u64
    );
} // dyn_iipc_port_enforces_interactive_presence_expiry_rejection_and_single_use_commit
