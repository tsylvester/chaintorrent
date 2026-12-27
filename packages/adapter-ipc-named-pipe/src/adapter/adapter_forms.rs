//! Pre-decode slot form descriptor checks, `accept_ipc_forms` composition refusal mapping, and pre-effect refusal helpers for [`super::NamedPipeIpcAdapter`].

use ipc_port::acceptance::{
    IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload, IpcAcceptedForms,
    IpcCompositionRefusal, accept_ipc_forms,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct,
    IpcFrameDirection, IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeView, IpcIdentifier,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptConstructorParams,
    IpcPresenceReceiptFormDescriptor, IpcPresenceReceiptProduct, IpcPresenceReceiptView,
    IpcSlotIdentifier, SingleUsePresenceNonce,
};
use ipc_port::error::{
    IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};
use ipc_port::port::{
    IpcControlPrincipalBinding, IpcPortAuthorityBinding, IpcPortParams,
    IpcPresenceEscalationBinding,
};
use protocol_products::deployment_identity::PrincipalId;

use super::adapter_validate::VerifiedNonceInfo;
use super::interface::{NAMED_PIPE_ADAPTER_TRACING_TARGET, NamedPipeIpcAdapter};

pub(super) struct PreparedPresenceReceipt {
    pub(super) receipt: IpcPresenceReceiptProduct,
    pub(super) installing_principal: PrincipalId,
}

pub(super) fn prepare_presence_receipt(
    params: &IpcPortParams,
    accepted_forms: &IpcAcceptedForms,
    frame_view: &IpcFrameEnvelopeView,
    info: &VerifiedNonceInfo,
    observed_at_unix_millis: u64,
) -> Result<PreparedPresenceReceipt, IpcLiveRefusalDetail> {
    let IpcPortAuthorityBinding::ControlPrincipalWithPresence(ref escalation) =
        params.authority_binding
    else {
        return Err(IpcLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: IpcSlotIdentifier::PresenceReceipt,
        });
    };
    let Some(receipt_form) = accepted_forms.accepted_presence_receipt_form else {
        return Err(IpcLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: IpcSlotIdentifier::PresenceReceipt,
        });
    };
    if !escalation
        .emitted_presence_receipt_forms
        .contains(&receipt_form)
    {
        return Err(IpcLiveRefusalDetail::ReceiptFormRefusal {
            expected_slot: IpcSlotIdentifier::PresenceReceipt,
        });
    }
    let receipt = IpcPresenceReceiptProduct::try_new(IpcPresenceReceiptConstructorParams {
        form_descriptor: receipt_form,
        view: IpcPresenceReceiptView {
            operation: frame_view.operation,
            correlation_id: frame_view.correlation_id,
            principal: escalation.control_binding.installing_principal.clone(),
            confirmation_surface: info.view.allowed_surface,
            nonce_digest: info.digest,
            confirmed_at_unix_millis: observed_at_unix_millis,
            consent_trace_recorded: true,
        },
    })
    .map_err(IpcLiveRefusalDetail::BoundaryDeclaration)?;
    Ok(PreparedPresenceReceipt {
        receipt,
        installing_principal: escalation.control_binding.installing_principal.clone(),
    })
}

pub(super) type PreDecodeFormsReturn = Result<Option<IpcAcceptedForms>, IpcLiveRefusalDetail>;

pub(super) fn control_binding_of(
    binding: &IpcPortAuthorityBinding,
) -> Option<&IpcControlPrincipalBinding> {
    match binding {
        IpcPortAuthorityBinding::PackageCallerOnly => None,
        IpcPortAuthorityBinding::ControlPrincipalOnly(control)
        | IpcPortAuthorityBinding::ControlPrincipalWithPresence(IpcPresenceEscalationBinding {
            control_binding: control,
            ..
        }) => Some(control),
    }
}

fn select_matching_receipt_form(
    escalation: &IpcPresenceEscalationBinding,
    nonce_form: IpcPresenceNonceFormDescriptor,
) -> Option<IpcPresenceReceiptFormDescriptor> {
    let IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
        principal_form,
        allowed_surface,
        ..
    } = nonce_form;
    let exact = IpcPresenceReceiptFormDescriptor::DaemonConfirmedPresenceReceipt {
        principal_form,
        confirmation_surface: allowed_surface,
    };
    if escalation.emitted_presence_receipt_forms.contains(&exact) {
        Some(exact)
    } else {
        escalation
            .emitted_presence_receipt_forms
            .iter()
            .next()
            .copied()
    }
}

fn map_composition_refusal(refusal: IpcCompositionRefusal) -> IpcLiveRefusalDetail {
    match refusal {
        IpcCompositionRefusal::MemberIdentifierMismatch {
            selected_member, ..
        } => IpcLiveRefusalDetail::UnselectedIdentifier {
            identifier: selected_member,
        },
        IpcCompositionRefusal::UnsupportedPlanOperation { operation, .. } => {
            IpcLiveRefusalDetail::OperationNotPermitted { operation }
        }
        IpcCompositionRefusal::Declaration(err) => IpcLiveRefusalDetail::BoundaryDeclaration(err),
        IpcCompositionRefusal::UnacceptedPlanFrameBound { .. }
        | IpcCompositionRefusal::InboundSlotDirectionMismatch { .. }
        | IpcCompositionRefusal::InboundFrameBoundMismatch { .. }
        | IpcCompositionRefusal::InboundTierExceedsCallerPrincipal { .. }
        | IpcCompositionRefusal::InboundTierExceedsPlanCeiling { .. }
        | IpcCompositionRefusal::NoPlanOperationMatchesInboundForm { .. } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::InboundFrame,
            }
        }
        IpcCompositionRefusal::UnacceptedCallerPrincipalForm { .. } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::CallerPrincipal,
            }
        }
        IpcCompositionRefusal::UnexpectedPresenceSlotForTier { slot, .. }
        | IpcCompositionRefusal::MissingPresenceSlotForEscalation { missing_slot: slot } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: slot,
            }
        }
        IpcCompositionRefusal::UnacceptedPresenceNonceForm { .. }
        | IpcCompositionRefusal::PresenceSurfaceDisagreement { .. }
        | IpcCompositionRefusal::UnadmittedPresenceSurface { .. }
        | IpcCompositionRefusal::PresenceNonceTtlExceedsPlanLimit { .. } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::PresenceNonce,
            }
        }
        IpcCompositionRefusal::UnacceptedPresenceReceiptForm { .. } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::PresenceReceipt,
            }
        }
        IpcCompositionRefusal::PrincipalFormMismatch {
            expected_principal_form,
            actual_principal_form,
            ..
        } => IpcLiveRefusalDetail::PrincipalFormMismatch {
            expected_form: expected_principal_form,
            actual_form: actual_principal_form,
        },
        IpcCompositionRefusal::IncompatibleSlotInheritanceRule { .. }
        | IpcCompositionRefusal::NoMatchingOutboundFrameForm { .. }
        | IpcCompositionRefusal::OutboundFrameExceedsDeclaredCeiling { .. }
        | IpcCompositionRefusal::UnsatisfiedSlotInheritanceRule { .. }
        | IpcCompositionRefusal::AmbiguousOutboundFrameForm { .. } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::OutboundFrame,
            }
        }
    }
}

impl NamedPipeIpcAdapter {
    pub(super) fn value_refusal(
        &self,
        detail: IpcLiveRefusalDetail,
        caller_principal: IpcControlPrincipalProduct,
        presence_nonce: Option<SingleUsePresenceNonce>,
    ) -> IpcError {
        let capability = detail.failed_capability();
        let recovery = detail.recovery_action();
        tracing::warn!(
            target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
            outcome = "refused",
            disposition = "value_refusal",
            failed_capability = capability.name(),
            recovery_action = recovery.name(),
            "named-pipe IPC call refused pre-effect"
        );
        IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: IpcPreEffectDisposition::ValueRefusal,
            member_id: Some(IpcIdentifier::NamedPipe),
            refusal_detail: detail,
            unconsumed_inputs: IpcUnconsumedInputs {
                control_principal: Some(caller_principal),
                presence_nonce,
            },
        })
    }

    pub(super) fn check_pre_decode_forms(
        &self,
        params: &IpcPortParams,
        inbound_form: IpcFrameEnvelopeFormDescriptor,
        principal_form: IpcControlPrincipalFormDescriptor,
        presence_nonce: Option<&SingleUsePresenceNonce>,
    ) -> PreDecodeFormsReturn {
        let _ = inbound_form
            .validate()
            .map_err(IpcLiveRefusalDetail::BoundaryDeclaration)?;
        let _ = principal_form
            .validate()
            .map_err(IpcLiveRefusalDetail::BoundaryDeclaration)?;
        if let Some(nonce) = presence_nonce {
            let _ = nonce
                .form_descriptor()
                .validate()
                .map_err(IpcLiveRefusalDetail::BoundaryDeclaration)?;
        }

        let member_decl = self.declaration.member_declaration();
        if inbound_form.direction() != IpcFrameDirection::Inbound
            || inbound_form.frame_bound() != params.plan_params.frame_bound()
            || !params.accepted_inbound_frame_forms.contains(&inbound_form)
        {
            return Err(IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::InboundFrame,
            });
        }

        match &params.authority_binding {
            IpcPortAuthorityBinding::PackageCallerOnly => {
                if principal_form != IpcControlPrincipalFormDescriptor::PackageCallerOnly
                    || !member_decl
                        .accepted_principal_forms()
                        .contains(&principal_form)
                {
                    return Err(IpcLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IpcSlotIdentifier::CallerPrincipal,
                    });
                }
            }
            IpcPortAuthorityBinding::ControlPrincipalOnly(control_binding)
            | IpcPortAuthorityBinding::ControlPrincipalWithPresence(
                IpcPresenceEscalationBinding {
                    control_binding, ..
                },
            ) => {
                let expected_pf = control_binding.installing_principal.form_descriptor();
                if let Some(actual_pf) = principal_form.principal_form()
                    && actual_pf != expected_pf
                {
                    return Err(IpcLiveRefusalDetail::PrincipalFormMismatch {
                        expected_form: expected_pf,
                        actual_form: actual_pf,
                    });
                }
                if let (Some(expected_tf), Some(actual_tf)) = (
                    control_binding.expected_token_secret_form,
                    principal_form.token_secret_form(),
                ) && actual_tf != expected_tf
                {
                    return Err(IpcLiveRefusalDetail::ControlTokenFormMismatch {
                        expected_form: expected_tf,
                        actual_form: actual_tf,
                    });
                }
                if !control_binding
                    .accepted_principal_forms
                    .contains(&principal_form)
                    || !member_decl
                        .accepted_principal_forms()
                        .contains(&principal_form)
                {
                    return Err(IpcLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IpcSlotIdentifier::CallerPrincipal,
                    });
                }
            }
        }

        let mut presence_nonce_form = None;
        let mut presence_receipt_form = None;
        if let (IpcPortAuthorityBinding::ControlPrincipalWithPresence(escalation), Some(nonce)) =
            (&params.authority_binding, presence_nonce)
        {
            let nonce_form = nonce.form_descriptor();
            let IpcPresenceNonceFormDescriptor::DaemonIssuedPendingNonce {
                principal_form: nonce_pf,
                ..
            } = nonce_form;
            let expected_pf = escalation
                .control_binding
                .installing_principal
                .form_descriptor();
            if nonce_pf != expected_pf {
                return Err(IpcLiveRefusalDetail::PrincipalFormMismatch {
                    expected_form: expected_pf,
                    actual_form: nonce_pf,
                });
            }
            let actual_su = nonce.single_use_form_descriptor();
            let derived_su = nonce_form
                .single_use_form_descriptor()
                .map_err(IpcLiveRefusalDetail::BoundaryDeclaration)?;
            if actual_su != derived_su {
                return Err(IpcLiveRefusalDetail::PresenceNonceFormMismatch {
                    expected_form: derived_su,
                    actual_form: actual_su,
                });
            }
            if !escalation
                .accepted_presence_nonce_forms
                .contains(&nonce_form)
            {
                let any_matching_su = escalation
                    .accepted_presence_nonce_forms
                    .iter()
                    .any(|f| f.single_use_form_descriptor() == Ok(actual_su));
                if !any_matching_su
                    && let Some(expected_su) = escalation
                        .accepted_presence_nonce_forms
                        .iter()
                        .next()
                        .and_then(|f| f.single_use_form_descriptor().ok())
                {
                    return Err(IpcLiveRefusalDetail::PresenceNonceFormMismatch {
                        expected_form: expected_su,
                        actual_form: actual_su,
                    });
                }
                return Err(IpcLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IpcSlotIdentifier::PresenceNonce,
                });
            }
            if !member_decl
                .accepted_presence_nonce_forms()
                .contains(&nonce_form)
            {
                return Err(IpcLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IpcSlotIdentifier::PresenceNonce,
                });
            }
            presence_nonce_form = Some(nonce_form);
            presence_receipt_form = select_matching_receipt_form(escalation, nonce_form);
        }

        let inbound_requires_presence = inbound_form.authority_tier()
            == IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence;
        if inbound_requires_presence == presence_nonce.is_some() {
            let accepted = accept_ipc_forms(
                &IpcAcceptanceDeps,
                IpcAcceptanceParams {
                    selected_member: member_decl.member_id(),
                    declaration: member_decl.clone(),
                    plan_params: params.plan_params.clone(),
                },
                IpcAcceptancePayload {
                    inbound_frame_form: inbound_form,
                    caller_principal_form: principal_form,
                    presence_nonce_form,
                    presence_receipt_form,
                },
            )
            .map_err(map_composition_refusal)?;
            return Ok(Some(accepted));
        }

        Ok(None)
    }
}
