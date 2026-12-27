//! Pre-decode slot form descriptor and `ipc-port/acceptance` validation helpers for [`super::UnixSocketIpcAdapter`].

use ipc_port::acceptance::{
    IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload, IpcAcceptedForms,
    IpcCompositionRefusal, accept_ipc_forms,
};
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcFrameDirection,
    IpcFrameEnvelopeFormDescriptor, IpcPresenceNonceFormDescriptor,
    IpcPresenceReceiptFormDescriptor, IpcSlotIdentifier, SingleUsePresenceNonce,
};
use ipc_port::error::IpcLiveRefusalDetail;
use ipc_port::port::{
    IpcControlPrincipalBinding, IpcPortAuthorityBinding, IpcPortParams,
    IpcPresenceEscalationBinding,
};

use crate::declaration::UNIX_SOCKET_IPC_IDENTIFIER;

use super::interface::UnixSocketIpcAdapter;

pub(super) type PreDecodeFormsReturn = Result<Option<IpcAcceptedForms>, IpcLiveRefusalDetail>;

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
        IpcCompositionRefusal::Declaration(decl_err) => {
            IpcLiveRefusalDetail::BoundaryDeclaration(decl_err)
        }
        IpcCompositionRefusal::PrincipalFormMismatch {
            expected_principal_form,
            actual_principal_form,
            ..
        } => IpcLiveRefusalDetail::PrincipalFormMismatch {
            expected_form: expected_principal_form,
            actual_form: actual_principal_form,
        },
        IpcCompositionRefusal::UnacceptedPlanFrameBound { .. }
        | IpcCompositionRefusal::InboundSlotDirectionMismatch { .. }
        | IpcCompositionRefusal::InboundFrameBoundMismatch { .. }
        | IpcCompositionRefusal::InboundTierExceedsPlanCeiling { .. }
        | IpcCompositionRefusal::NoPlanOperationMatchesInboundForm { .. }
        | IpcCompositionRefusal::IncompatibleSlotInheritanceRule { .. } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::InboundFrame,
            }
        }
        IpcCompositionRefusal::UnacceptedCallerPrincipalForm { .. }
        | IpcCompositionRefusal::InboundTierExceedsCallerPrincipal { .. } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::CallerPrincipal,
            }
        }
        IpcCompositionRefusal::UnexpectedPresenceSlotForTier { slot, .. } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: slot,
            }
        }
        IpcCompositionRefusal::MissingPresenceSlotForEscalation { missing_slot } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: missing_slot,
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
        IpcCompositionRefusal::NoMatchingOutboundFrameForm { .. }
        | IpcCompositionRefusal::OutboundFrameExceedsDeclaredCeiling { .. }
        | IpcCompositionRefusal::UnsatisfiedSlotInheritanceRule { .. }
        | IpcCompositionRefusal::AmbiguousOutboundFrameForm { .. } => {
            IpcLiveRefusalDetail::ReceiptFormRefusal {
                expected_slot: IpcSlotIdentifier::OutboundFrame,
            }
        }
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
    escalation
        .emitted_presence_receipt_forms
        .iter()
        .copied()
        .find(|form| {
            form.principal_form() == principal_form
                && form.confirmation_surface() == allowed_surface
        })
        .or_else(|| {
            escalation
                .emitted_presence_receipt_forms
                .iter()
                .next()
                .copied()
        })
}

pub(super) fn control_binding_of(
    authority_binding: &IpcPortAuthorityBinding,
) -> Option<&IpcControlPrincipalBinding> {
    match authority_binding {
        IpcPortAuthorityBinding::PackageCallerOnly => None,
        IpcPortAuthorityBinding::ControlPrincipalOnly(binding) => Some(binding),
        IpcPortAuthorityBinding::ControlPrincipalWithPresence(escalation) => {
            Some(&escalation.control_binding)
        }
    }
}

impl UnixSocketIpcAdapter {
    pub(super) fn check_pre_decode_forms(
        &self,
        params: &IpcPortParams,
        inbound_form: IpcFrameEnvelopeFormDescriptor,
        principal_form: IpcControlPrincipalFormDescriptor,
        presence_nonce: Option<&SingleUsePresenceNonce>,
    ) -> PreDecodeFormsReturn {
        let declaration = self.declaration_bundle.member_declaration();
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
                    || !declaration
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
                    || !declaration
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
            if !declaration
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
                    selected_member: UNIX_SOCKET_IPC_IDENTIFIER,
                    declaration: declaration.clone(),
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
