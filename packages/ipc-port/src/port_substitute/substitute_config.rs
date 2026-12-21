//! Constructor validation, accessors, ledger snapshot, refusal-construction helper, and `accept_ipc_forms` refusal mapping for [`super::IpcPortSubstitute`].

use std::sync::Mutex;

use boundary_wrappers::secret_wrapper::SecretMaterialKind;

use crate::acceptance::IpcCompositionRefusal;
use crate::declaration::{
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct, IpcMemberDeclaration,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor, IpcSlotIdentifier,
    MAX_CONTROL_AUTH_TOKEN_BYTES, MAX_IPC_PAYLOAD_BODY_BYTES, MIN_CONTROL_AUTH_TOKEN_BYTES,
    SingleUsePresenceNonce,
};
use crate::error::{
    IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};
use crate::port::{
    IpcControlPrincipalBinding, IpcPortAuthorityBinding, IpcPresenceEscalationBinding,
};

use super::interface::{
    IpcPortSubstitute, IpcPortSubstituteConstructorParams, IpcPortSubstituteReturn,
    IpcSubstituteConfigError, IpcSubstituteLedgerSnapshot, IpcSubstituteLedgerSnapshotReturn,
    IpcSubstituteLedgerState, IpcSubstituteServiceState,
};

pub(super) fn map_composition_refusal(refusal: IpcCompositionRefusal) -> IpcLiveRefusalDetail {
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

pub(super) fn select_matching_receipt_form(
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

impl IpcPortSubstitute {
    /// Validates digest key, control auth tokens, declared token-file coverage, and response payload ceiling before constructing a stateful [`IpcPortSubstitute`].
    pub fn try_new(params: IpcPortSubstituteConstructorParams) -> IpcPortSubstituteReturn {
        let actual_kind = params
            .fingerprint_digest_key
            .form_descriptor()
            .material_kind();
        if actual_kind != SecretMaterialKind::VerificationSecret {
            return Err(
                IpcSubstituteConfigError::InvalidFingerprintDigestKeyMaterial { actual_kind },
            );
        }

        for (&key_form, wrapper) in &params.control_auth_tokens {
            let valid_kind = key_form.material_kind() == SecretMaterialKind::VerificationSecret;
            let valid_len = (MIN_CONTROL_AUTH_TOKEN_BYTES..=MAX_CONTROL_AUTH_TOKEN_BYTES)
                .contains(&key_form.declared_byte_length());
            if !valid_kind || !valid_len {
                return Err(IpcSubstituteConfigError::InvalidControlAuthTokenForm {
                    form: key_form,
                });
            }
            let wrapper_form = wrapper.form_descriptor();
            if wrapper_form != key_form {
                return Err(IpcSubstituteConfigError::ControlAuthTokenFormMismatch {
                    key_form,
                    wrapper_form,
                });
            }
        }

        for &principal_form in params.declaration.accepted_principal_forms() {
            if let IpcControlPrincipalFormDescriptor::ControlPrincipalTokenFile {
                token_secret_form,
                ..
            } = principal_form
                && !params.control_auth_tokens.contains_key(&token_secret_form)
            {
                return Err(IpcSubstituteConfigError::MissingDeclaredControlAuthToken {
                    expected_form: token_secret_form,
                });
            }
        }

        if params.response_payload_body.len() > MAX_IPC_PAYLOAD_BODY_BYTES {
            return Err(IpcSubstituteConfigError::ResponsePayloadExceedsCeiling {
                actual_bytes: params.response_payload_body.len(),
                max_bytes: MAX_IPC_PAYLOAD_BODY_BYTES,
            });
        }

        Ok(Self {
            declaration: params.declaration,
            service_state: params.service_state,
            control_auth_tokens: params.control_auth_tokens,
            fingerprint_digest_key: params.fingerprint_digest_key,
            response_payload_body: params.response_payload_body,
            ledger: Mutex::new(IpcSubstituteLedgerState {
                consumed_presence_nonce_digests: params.initial_consumed_nonce_digests,
                recorded_consent_traces: Vec::new(),
                completed_call_count: 0_u64,
            }),
        })
    }

    /// Borrows the validated static [`IpcMemberDeclaration`] simulated by this substitute.
    #[must_use]
    pub const fn declaration(&self) -> &IpcMemberDeclaration {
        &self.declaration
    }

    /// Returns the explicit initial [`IpcSubstituteServiceState`] configured on this substitute.
    #[must_use]
    pub const fn service_state(&self) -> IpcSubstituteServiceState {
        self.service_state
    }

    /// Captures an immutable [`IpcSubstituteLedgerSnapshot`] under a brief synchronous `Mutex` lock, refusing poisoned state fail-closed.
    pub fn ledger_snapshot(&self) -> IpcSubstituteLedgerSnapshotReturn {
        let guard = self
            .ledger
            .lock()
            .map_err(|_| IpcSubstituteConfigError::LedgerLockPoisoned)?;
        let snapshot = IpcSubstituteLedgerSnapshot {
            consumed_presence_nonce_digests: guard.consumed_presence_nonce_digests.clone(),
            recorded_consent_traces: guard.recorded_consent_traces.clone(),
            completed_call_count: guard.completed_call_count,
        };
        drop(guard);
        Ok(snapshot)
    }

    pub(super) fn value_refusal(
        &self,
        detail: IpcLiveRefusalDetail,
        caller_principal: IpcControlPrincipalProduct,
        presence_nonce: Option<SingleUsePresenceNonce>,
    ) -> IpcError {
        IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
            disposition: IpcPreEffectDisposition::ValueRefusal,
            member_id: Some(self.declaration.member_id()),
            refusal_detail: detail,
            unconsumed_inputs: IpcUnconsumedInputs {
                control_principal: Some(caller_principal),
                presence_nonce,
            },
        })
    }
}
