//! Unit tests and in-memory `IIpcPort` probe proving [`super::IIpcPort`] `dyn` `Send + Sync` dispatch across package-caller isolation (`XA-01`, `XA-02`, `XA-09`).

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseCommitParamsOverrides, build_single_use_commit_params,
};

use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalConstructorParamsOverrides,
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalReceiptParams, IpcDeclarationError,
    IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeConstructorParamsOverrides, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeProduct, IpcFrameEnvelopeReceiptParams, IpcFrameEnvelopeView,
    IpcFrameFingerprintParamsOverrides, IpcIdentifier, IpcOperationIdentifier,
    IpcPlanParametersConstructorParamsOverrides, IpcPresenceReceiptConstructorParams,
    IpcPresenceReceiptProduct, IpcPresenceReceiptView, IpcSlotIdentifier,
    PresenceNonceKeyedDigestParamsOverrides, PresenceNonceReceiptParams,
    build_ipc_control_principal_product, build_ipc_frame_envelope_product,
    build_ipc_frame_fingerprint_params, build_ipc_plan_parameters,
    build_presence_nonce_keyed_digest_params,
};
use crate::error::{
    IpcError, IpcLiveRefusalDetail, IpcPostCustodyDisposition, IpcPreEffectDisposition,
    IpcUnconsumedInputs, IpcUnconsumedInputsOverrides, PostCustodyMemberSourceErrorParams,
    PreEffectMemberSourceErrorParams, PreEffectRefusalErrorParams,
    PreEffectRefusalErrorParamsOverrides, SampleIpcMemberErrorOverrides,
    build_ipc_unconsumed_inputs, build_pre_effect_refusal_ipc_error, build_sample_ipc_member_error,
};

use super::{
    IIpcPort, IpcCallFuture, IpcConfirmedPresenceOutput, IpcInputOverrides, IpcOutput,
    IpcPortAuthorityBinding, IpcPortParams, IpcPortParamsOverrides, IpcPortPayload,
    IpcPortPayloadOverrides, IpcPresenceConfirmationOutcome, build_ipc_input,
    build_ipc_port_params, build_ipc_port_payload,
};

pub(super) fn poll_ready<T>(mut future: Pin<Box<dyn Future<Output = T> + Send + '_>>) -> T {
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    let ready = match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    };
    ready.expect("in-memory probe future resolves synchronously")
}

#[derive(Clone, Copy)]
pub(super) enum ProbeMode {
    Normal { approve_presence: bool },
    PreEffectFault { detail_code: u16 },
    PostCustodyFault { detail_code: u16 },
}

pub(super) struct ProbeIpcPort {
    pub(super) member_id: IpcIdentifier,
    pub(super) mode: ProbeMode,
}

fn refusal_with_inputs(
    member_id: IpcIdentifier,
    refusal_detail: IpcLiveRefusalDetail,
    caller_principal: crate::declaration::IpcControlPrincipalProduct,
    presence_nonce: Option<crate::declaration::SingleUsePresenceNonce>,
) -> IpcError {
    IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: IpcPreEffectDisposition::ValueRefusal,
        member_id: Some(member_id),
        refusal_detail,
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(caller_principal),
            presence_nonce,
        },
    })
}

fn evaluate_probe_request(
    member_id: IpcIdentifier,
    mode: ProbeMode,
    params: IpcPortParams,
    payload: IpcPortPayload,
) -> Result<IpcOutput, IpcError> {
    let IpcPortPayload {
        idempotency_key,
        input_fingerprint,
        observed_at_unix_millis,
        input,
    } = payload;
    let crate::port::IpcInput {
        inbound_frame,
        caller_principal,
        presence_nonce,
    } = input;

    match mode {
        ProbeMode::PreEffectFault { detail_code } => {
            return Err(IpcError::from_pre_effect_member_source(
                PreEffectMemberSourceErrorParams {
                    disposition: IpcPreEffectDisposition::PreEffectFailure,
                    member_id,
                    source: Box::new(build_sample_ipc_member_error(
                        SampleIpcMemberErrorOverrides {
                            member_id: Some(member_id),
                            detail_code: Some(detail_code),
                        },
                    )),
                    unconsumed_inputs: IpcUnconsumedInputs {
                        control_principal: Some(caller_principal),
                        presence_nonce,
                    },
                },
            ));
        }
        ProbeMode::PostCustodyFault { detail_code } => {
            return Err(IpcError::from_post_custody_member_source(
                PostCustodyMemberSourceErrorParams {
                    disposition: IpcPostCustodyDisposition::SettledPostEffect,
                    member_id,
                    source: Box::new(build_sample_ipc_member_error(
                        SampleIpcMemberErrorOverrides {
                            member_id: Some(member_id),
                            detail_code: Some(detail_code),
                        },
                    )),
                },
            ));
        }
        ProbeMode::Normal { .. } => {}
    }

    let approve_presence = match mode {
        ProbeMode::Normal { approve_presence } => approve_presence,
        ProbeMode::PreEffectFault { .. } | ProbeMode::PostCustodyFault { .. } => false,
    };

    let inbound_form = inbound_frame.form_descriptor();
    if !params.accepted_inbound_frame_forms.contains(&inbound_form) {
        return Err(refusal_with_inputs(
            member_id,
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::InboundFrame,
            },
            caller_principal,
            presence_nonce,
        ));
    }

    let frame_view = match inbound_frame.decode_receipt(IpcFrameEnvelopeReceiptParams {
        accepted_form: inbound_form,
    }) {
        Ok(view) => view,
        Err(err) => {
            return Err(refusal_with_inputs(
                member_id,
                IpcLiveRefusalDetail::BoundaryDeclaration(err),
                caller_principal,
                presence_nonce,
            ));
        }
    };

    if !params
        .plan_params
        .allowed_operations()
        .contains(&frame_view.operation)
    {
        return Err(refusal_with_inputs(
            member_id,
            IpcLiveRefusalDetail::OperationNotPermitted {
                operation: frame_view.operation,
            },
            caller_principal,
            presence_nonce,
        ));
    }

    let principal_form = caller_principal.form_descriptor();
    let principal_view = match caller_principal.decode_receipt(IpcControlPrincipalReceiptParams {
        accepted_form: principal_form,
    }) {
        Ok(view) => view,
        Err(err) => {
            return Err(refusal_with_inputs(
                member_id,
                IpcLiveRefusalDetail::BoundaryDeclaration(err),
                caller_principal,
                presence_nonce,
            ));
        }
    };

    let required_tier = frame_view.operation.required_authority_tier();
    if !principal_view
        .authority_tier
        .satisfies_required_tier(required_tier)
    {
        return Err(refusal_with_inputs(
            member_id,
            IpcLiveRefusalDetail::InsufficientCallerAuthority {
                operation: frame_view.operation,
                required_tier,
                actual_tier: principal_view.authority_tier,
            },
            caller_principal,
            presence_nonce,
        ));
    }

    match &params.authority_binding {
        IpcPortAuthorityBinding::PackageCallerOnly => {}
        IpcPortAuthorityBinding::ControlPrincipalOnly(control_binding) => {
            if let Some(actual_principal) = principal_view.principal.as_ref()
                && actual_principal != &control_binding.installing_principal
            {
                return Err(refusal_with_inputs(
                    member_id,
                    IpcLiveRefusalDetail::PrincipalIdentityMismatch {
                        expected_principal: control_binding.installing_principal.clone(),
                        actual_principal: actual_principal.clone(),
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
        }
        IpcPortAuthorityBinding::ControlPrincipalWithPresence(escalation_binding) => {
            if let Some(actual_principal) = principal_view.principal.as_ref()
                && actual_principal != &escalation_binding.control_binding.installing_principal
            {
                return Err(refusal_with_inputs(
                    member_id,
                    IpcLiveRefusalDetail::PrincipalIdentityMismatch {
                        expected_principal: escalation_binding
                            .control_binding
                            .installing_principal
                            .clone(),
                        actual_principal: actual_principal.clone(),
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
        }
    }

    if frame_view.operation.is_mutating() {
        let computed_fp = inbound_frame
            .input_fingerprint(build_ipc_frame_fingerprint_params(
                IpcFrameFingerprintParamsOverrides::default(),
            ))
            .expect("valid inbound frame computes deterministic fingerprint");
        if frame_view.idempotency_key != Some(idempotency_key) || computed_fp != input_fingerprint {
            return Err(refusal_with_inputs(
                member_id,
                IpcLiveRefusalDetail::KeyPayloadMismatch,
                caller_principal,
                presence_nonce,
            ));
        }
    }

    let presence_outcome = if !frame_view.operation.requires_local_presence() {
        if presence_nonce.is_some() {
            return Err(refusal_with_inputs(
                member_id,
                IpcLiveRefusalDetail::BoundaryDeclaration(
                    IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                        operation: frame_view.operation,
                    },
                ),
                caller_principal,
                presence_nonce,
            ));
        }
        IpcPresenceConfirmationOutcome::NotRequired
    } else {
        let Some(nonce) = presence_nonce else {
            return Err(refusal_with_inputs(
                member_id,
                IpcLiveRefusalDetail::PresenceConfirmationRequired {
                    operation: frame_view.operation,
                },
                caller_principal,
                None,
            ));
        };
        let nonce_form = nonce.form_descriptor();
        let nonce_view = match nonce.decode_receipt(PresenceNonceReceiptParams {
            accepted_form: nonce_form,
        }) {
            Ok(view) => view,
            Err(err) => {
                return Err(refusal_with_inputs(
                    member_id,
                    IpcLiveRefusalDetail::BoundaryDeclaration(err),
                    caller_principal,
                    Some(nonce),
                ));
            }
        };
        if observed_at_unix_millis < nonce_view.issued_at_unix_millis
            || observed_at_unix_millis >= nonce_view.expires_at_unix_millis
        {
            return Err(refusal_with_inputs(
                member_id,
                IpcLiveRefusalDetail::PresenceConfirmationExpired {
                    operation: frame_view.operation,
                    expires_at_unix_millis: nonce_view.expires_at_unix_millis,
                    observed_at_unix_millis,
                },
                caller_principal,
                Some(nonce),
            ));
        }
        if !approve_presence {
            return Err(refusal_with_inputs(
                member_id,
                IpcLiveRefusalDetail::PresenceConfirmationRejected {
                    operation: frame_view.operation,
                    surface: nonce_view.allowed_surface,
                },
                caller_principal,
                Some(nonce),
            ));
        }
        let nonce_digest = nonce
            .keyed_digest(build_presence_nonce_keyed_digest_params(
                PresenceNonceKeyedDigestParamsOverrides::default(),
            ))
            .expect("valid pending nonce computes keyed digest");
        let commit_outcome = nonce
            .commit(build_single_use_commit_params(
                SingleUseCommitParamsOverrides {
                    mode: Some(SingleUseCommitMode::OutputEmission),
                },
            ))
            .expect("approved pending nonce commits once under OutputEmission");
        let receipt_form = match &params.authority_binding {
            IpcPortAuthorityBinding::ControlPrincipalWithPresence(binding) => *binding
                .emitted_presence_receipt_forms
                .iter()
                .next()
                .expect("presence binding declares an emitted receipt form"),
            IpcPortAuthorityBinding::PackageCallerOnly
            | IpcPortAuthorityBinding::ControlPrincipalOnly(_) => {
                return Err(refusal_with_inputs(
                    member_id,
                    IpcLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IpcSlotIdentifier::PresenceReceipt,
                    },
                    caller_principal,
                    None,
                ));
            }
        };
        let presence_receipt =
            IpcPresenceReceiptProduct::try_new(IpcPresenceReceiptConstructorParams {
                form_descriptor: receipt_form,
                view: IpcPresenceReceiptView {
                    operation: frame_view.operation,
                    correlation_id: frame_view.correlation_id,
                    principal: nonce_view.principal,
                    confirmation_surface: nonce_view.allowed_surface,
                    nonce_digest,
                    confirmed_at_unix_millis: observed_at_unix_millis,
                    consent_trace_recorded: true,
                },
            })
            .expect("confirmed presence receipt satisfies form invariants");
        IpcPresenceConfirmationOutcome::Confirmed(IpcConfirmedPresenceOutput {
            presence_receipt,
            commit_receipt: commit_outcome.commit_receipt,
        })
    };

    let outbound_form = *params
        .emitted_outbound_frame_forms
        .iter()
        .next()
        .expect("port params declare an outbound frame form");
    let outbound_frame = IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
        form_descriptor: outbound_form,
        view: IpcFrameEnvelopeView {
            direction: IpcFrameDirection::Outbound,
            operation: frame_view.operation,
            correlation_id: frame_view.correlation_id,
            idempotency_key: frame_view.idempotency_key,
            payload_body: b"ok".to_vec(),
        },
    })
    .expect("probe outbound frame satisfies emitted_outbound_frame_forms");
    Ok(IpcOutput {
        outbound_frame,
        presence_outcome,
    })
}

impl IIpcPort for ProbeIpcPort {
    fn invoke<'a>(&'a self, params: IpcPortParams, payload: IpcPortPayload) -> IpcCallFuture<'a> {
        let member_id = self.member_id;
        let mode = self.mode;
        Box::pin(async move { evaluate_probe_request(member_id, mode, params, payload) })
    }
}

/// Covers: XA-01@v2, XA-02@v2, XA-09@v2
/// Contract: IIpcPort dispatches dynamically via Arc<dyn IIpcPort>, admitting PackageResolve for a PackageCallerOnly caller with NotRequired and refusing unprivileged escalation to StatusHealth with InsufficientCallerAuthority while returning unconsumed caller_principal intact by move.
/// Arrange: an Arc<dyn IIpcPort> probe, PackageCallerOnly params admitting PackageResolve, and a higher-tier params set where a PackageCallerOnly caller attempts StatusHealth.
/// Act: invoke both payloads through Arc<dyn IIpcPort> and poll the Send futures.
/// Assert: PackageResolve returns Ok with NotRequired and pkg_out_form outbound descriptor, while StatusHealth returns Err equal to the whole expected ValueRefusal UnixSocket InsufficientCallerAuthority IpcError and recovers caller_principal equal to the original PackageCallerOnly product with None presence_nonce.
#[test]
fn dyn_iipc_port_isolates_package_callers_and_admits_read_only_queries() {
    // Arrange
    let port: Arc<dyn IIpcPort> = Arc::new(ProbeIpcPort {
        member_id: IpcIdentifier::UnixSocket,
        mode: ProbeMode::Normal {
            approve_presence: true,
        },
    });
    let default_params = build_ipc_port_params(IpcPortParamsOverrides::default());
    let frame_bound = default_params.plan_params.frame_bound();
    let pkg_in_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };
    let pkg_out_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Outbound,
        frame_bound,
        authority_tier: IpcCallerAuthorityTier::AnyLocalCaller,
        requires_idempotency_key: false,
    };
    let pkg_params = build_ipc_port_params(IpcPortParamsOverrides {
        plan_params: Some(build_ipc_plan_parameters(
            IpcPlanParametersConstructorParamsOverrides {
                max_caller_authority_tier: Some(IpcCallerAuthorityTier::AnyLocalCaller),
                ..IpcPlanParametersConstructorParamsOverrides::default()
            },
        )),
        authority_binding: Some(IpcPortAuthorityBinding::PackageCallerOnly),
        accepted_inbound_frame_forms: Some(BTreeSet::from([pkg_in_form])),
        emitted_outbound_frame_forms: Some(BTreeSet::from([pkg_out_form])),
    });
    let ok_payload = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            inbound_frame: Some(build_ipc_frame_envelope_product(
                IpcFrameEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(pkg_in_form),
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
        })),
        ..IpcPortPayloadOverrides::default()
    });

    let status_in_form = IpcFrameEnvelopeFormDescriptor::FramedOperationEnvelope {
        direction: IpcFrameDirection::Inbound,
        frame_bound,
        authority_tier: IpcCallerAuthorityTier::ControlPrincipal,
        requires_idempotency_key: false,
    };
    let escalation_params = build_ipc_port_params(IpcPortParamsOverrides {
        accepted_inbound_frame_forms: Some(BTreeSet::from([status_in_form])),
        ..IpcPortParamsOverrides::default()
    });
    let expected_caller =
        build_ipc_control_principal_product(IpcControlPrincipalConstructorParamsOverrides {
            form_descriptor: Some(IpcControlPrincipalFormDescriptor::PackageCallerOnly),
            view: None,
        });
    let escalated_payload = build_ipc_port_payload(IpcPortPayloadOverrides {
        input: Some(build_ipc_input(IpcInputOverrides {
            inbound_frame: Some(build_ipc_frame_envelope_product(
                IpcFrameEnvelopeConstructorParamsOverrides {
                    form_descriptor: Some(status_in_form),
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
        })),
        ..IpcPortPayloadOverrides::default()
    });

    // Act
    let ok_outcome = poll_ready(port.invoke(pkg_params, ok_payload));
    let refused_outcome = poll_ready(port.invoke(escalation_params, escalated_payload));

    // Assert
    let output = ok_outcome.expect("PackageResolve succeeds for PackageCallerOnly");
    assert_eq!(
        output.presence_outcome,
        IpcPresenceConfirmationOutcome::NotRequired
    );
    assert_eq!(output.outbound_frame.form_descriptor(), pkg_out_form);
    let err = refused_outcome.expect_err("PackageCallerOnly cannot invoke StatusHealth");
    let expected_err = build_pre_effect_refusal_ipc_error(PreEffectRefusalErrorParamsOverrides {
        disposition: Some(IpcPreEffectDisposition::ValueRefusal),
        member_id: Some(Some(IpcIdentifier::UnixSocket)),
        refusal_detail: Some(IpcLiveRefusalDetail::InsufficientCallerAuthority {
            operation: IpcOperationIdentifier::StatusHealth,
            required_tier: IpcCallerAuthorityTier::ControlPrincipal,
            actual_tier: IpcCallerAuthorityTier::AnyLocalCaller,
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
    assert_eq!(&err, &expected_err);
    let recovered = err.into_unconsumed_inputs();
    assert_eq!(recovered.control_principal, Some(expected_caller));
    assert_eq!(recovered.presence_nonce, None);
} // dyn_iipc_port_isolates_package_callers_and_admits_read_only_queries
