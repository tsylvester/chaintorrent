//! Receipt decoding, authority/principal authentication, mutating fingerprint verification, and presence binding/TTL validation for [`super::UnixSocketIpcAdapter`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::KeyedDigest;
use ipc_port::acceptance::IpcAcceptedForms;
use ipc_port::declaration::{
    IpcControlPrincipalProduct, IpcControlPrincipalReceiptParams, IpcControlPrincipalView,
    IpcDeclarationError, IpcFrameEnvelopeReceiptParams, IpcFrameEnvelopeView,
    IpcFrameFingerprintParams, IpcPrincipalAuthMechanism, IpcProductKeyedDigestParams,
    IpcSlotIdentifier, PresenceNonceKeyedDigestParams, PresenceNonceReceiptParams,
    PresenceNonceView, SingleUsePresenceNonce,
};
use ipc_port::error::{
    IpcError, IpcLiveRefusalDetail, IpcPreEffectDisposition, IpcUnconsumedInputs,
    PreEffectRefusalErrorParams,
};
use ipc_port::port::{IpcPortAuthorityBinding, IpcPortParams, IpcPortPayload};
use subtle::ConstantTimeEq;

use crate::declaration::UNIX_SOCKET_IPC_IDENTIFIER;

use super::interface::UnixSocketIpcAdapter;
use super::telemetry::emit_setting_event;
use super::validate_forms::control_binding_of;

pub(super) struct VerifiedNonceInfo {
    pub(super) view: PresenceNonceView,
    pub(super) digest: KeyedDigest,
}

pub(super) struct ValidatedAdapterRequest {
    pub(super) observed_at_unix_millis: u64,
    pub(super) caller_principal: IpcControlPrincipalProduct,
    pub(super) presence_nonce: Option<SingleUsePresenceNonce>,
    pub(super) frame_view: IpcFrameEnvelopeView,
    pub(super) principal_view: IpcControlPrincipalView,
    pub(super) accepted_forms: IpcAcceptedForms,
    pub(super) nonce_info: Option<VerifiedNonceInfo>,
}

pub(super) type ValidatedAdapterRequestReturn = Result<ValidatedAdapterRequest, IpcError>;

pub(super) fn value_refusal(
    detail: IpcLiveRefusalDetail,
    caller_principal: IpcControlPrincipalProduct,
    presence_nonce: Option<SingleUsePresenceNonce>,
) -> IpcError {
    IpcError::from_pre_effect_refusal(PreEffectRefusalErrorParams {
        disposition: IpcPreEffectDisposition::ValueRefusal,
        member_id: Some(UNIX_SOCKET_IPC_IDENTIFIER),
        refusal_detail: detail,
        unconsumed_inputs: IpcUnconsumedInputs {
            control_principal: Some(caller_principal),
            presence_nonce,
        },
    })
}

impl UnixSocketIpcAdapter {
    pub(super) fn validate_and_decode_request(
        &self,
        params: &IpcPortParams,
        payload: IpcPortPayload,
    ) -> ValidatedAdapterRequestReturn {
        let declaration = self.declaration_bundle.member_declaration();
        let IpcPortPayload {
            idempotency_key,
            input_fingerprint,
            observed_at_unix_millis,
            input,
        } = payload;
        let inbound_frame = input.inbound_frame;
        let caller_principal = input.caller_principal;
        let presence_nonce = input.presence_nonce;

        let inbound_form = inbound_frame.form_descriptor();
        let principal_form = caller_principal.form_descriptor();
        let pre_accepted_forms = match self.check_pre_decode_forms(
            params,
            inbound_form,
            principal_form,
            presence_nonce.as_ref(),
        ) {
            Ok(forms) => forms,
            Err(detail) => {
                return Err(value_refusal(detail, caller_principal, presence_nonce));
            }
        };

        let frame_view = match inbound_frame.decode_receipt(IpcFrameEnvelopeReceiptParams {
            accepted_form: inbound_form,
        }) {
            Ok(view) => view,
            Err(decl_err) => {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                    caller_principal,
                    presence_nonce,
                ));
            }
        };
        let principal_view =
            match caller_principal.decode_receipt(IpcControlPrincipalReceiptParams {
                accepted_form: principal_form,
            }) {
                Ok(view) => view,
                Err(decl_err) => {
                    return Err(value_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        caller_principal,
                        presence_nonce,
                    ));
                }
            };

        if !params
            .plan_params
            .allowed_operations()
            .contains(&frame_view.operation)
            || !declaration
                .supported_operations()
                .contains(&frame_view.operation)
        {
            return Err(value_refusal(
                IpcLiveRefusalDetail::OperationNotPermitted {
                    operation: frame_view.operation,
                },
                caller_principal,
                presence_nonce,
            ));
        }
        let required_tier = frame_view.operation.required_authority_tier();
        if !principal_view
            .authority_tier
            .satisfies_required_tier(required_tier)
            || !principal_view
                .auth_mechanism
                .admits_authority_tier(required_tier)
            || !params
                .plan_params
                .max_caller_authority_tier()
                .satisfies_required_tier(required_tier)
        {
            return Err(value_refusal(
                IpcLiveRefusalDetail::InsufficientCallerAuthority {
                    operation: frame_view.operation,
                    required_tier,
                    actual_tier: principal_view.authority_tier,
                },
                caller_principal,
                presence_nonce,
            ));
        }

        if frame_view.operation.requires_local_presence() {
            if presence_nonce.is_none() {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::PresenceConfirmationRequired {
                        operation: frame_view.operation,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
        } else if presence_nonce.is_some() {
            return Err(value_refusal(
                IpcLiveRefusalDetail::BoundaryDeclaration(
                    IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                        operation: frame_view.operation,
                    },
                ),
                caller_principal,
                presence_nonce,
            ));
        }

        let digest_key = self.fingerprint_digest_key.expose_secret_bytes();
        let nonce_info = if let Some(ref nonce) = presence_nonce {
            let nonce_view = match nonce.decode_receipt(PresenceNonceReceiptParams {
                accepted_form: nonce.form_descriptor(),
            }) {
                Ok(view) => view,
                Err(decl_err) => {
                    return Err(value_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        caller_principal,
                        presence_nonce,
                    ));
                }
            };
            let nonce_digest = match nonce.keyed_digest(PresenceNonceKeyedDigestParams {
                digest_key,
                context: &[],
            }) {
                Ok(digest) => digest,
                Err(decl_err) => {
                    return Err(value_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        caller_principal,
                        presence_nonce,
                    ));
                }
            };
            Some(VerifiedNonceInfo {
                view: nonce_view,
                digest: nonce_digest,
            })
        } else {
            None
        };

        if let Some(control_binding) = control_binding_of(&params.authority_binding) {
            let Some(ref caller_id) = principal_view.principal else {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                        mechanism: principal_view.auth_mechanism,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            };
            if caller_id != &control_binding.installing_principal {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::PrincipalIdentityMismatch {
                        expected_principal: control_binding.installing_principal.clone(),
                        actual_principal: caller_id.clone(),
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
            if principal_view.auth_mechanism == IpcPrincipalAuthMechanism::UserOnlyTokenFile {
                let Some(ref token) = principal_view.auth_token else {
                    return Err(value_refusal(
                        IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                            mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
                        },
                        caller_principal,
                        presence_nonce,
                    ));
                };
                let Some(expected_token) = self.control_auth_tokens.get(&token.form_descriptor())
                else {
                    return Err(value_refusal(
                        IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                            mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
                        },
                        caller_principal,
                        presence_nonce,
                    ));
                };
                let presented_bytes = token.expose_secret_bytes();
                let expected_bytes = expected_token.expose_secret_bytes();
                let equal = presented_bytes.len() == expected_bytes.len()
                    && bool::from(presented_bytes.ct_eq(expected_bytes));
                if !equal {
                    return Err(value_refusal(
                        IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                            mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
                        },
                        caller_principal,
                        presence_nonce,
                    ));
                }
            }
        }

        if frame_view.operation.is_mutating() {
            if frame_view.idempotency_key != Some(idempotency_key) {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::KeyPayloadMismatch,
                    caller_principal,
                    presence_nonce,
                ));
            }
            let principal_digest =
                match caller_principal.keyed_digest(IpcProductKeyedDigestParams {
                    secret: &self.fingerprint_digest_key,
                    digest_key,
                    context: &[],
                }) {
                    Ok(digest) => digest,
                    Err(decl_err) => {
                        return Err(value_refusal(
                            IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                            caller_principal,
                            presence_nonce,
                        ));
                    }
                };
            let mut secret_digests = vec![principal_digest];
            if let Some(ref info) = nonce_info {
                secret_digests.push(info.digest);
            }
            let expected_fp = match inbound_frame.input_fingerprint(IpcFrameFingerprintParams {
                digest_key,
                secret_digests: &secret_digests,
            }) {
                Ok(fp) => fp,
                Err(decl_err) => {
                    return Err(value_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        caller_principal,
                        presence_nonce,
                    ));
                }
            };
            if let Err(fp_err) = expected_fp.verify_matches(&input_fingerprint) {
                let detail = if let IdempotencyPrimitiveError::InputFingerprintMismatch = fp_err {
                    IpcLiveRefusalDetail::KeyPayloadMismatch
                } else {
                    IpcLiveRefusalDetail::BoundaryDeclaration(
                        IpcDeclarationError::IdempotencyPrimitive(fp_err),
                    )
                };
                return Err(value_refusal(detail, caller_principal, presence_nonce));
            }
        }

        if let Some(ref info) = nonce_info {
            let IpcPortAuthorityBinding::ControlPrincipalWithPresence(ref escalation) =
                params.authority_binding
            else {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::PresenceBindingMismatch {
                        operation: frame_view.operation,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            };
            if info.view.operation != frame_view.operation
                || info.view.correlation_id != frame_view.correlation_id
                || info.view.principal != escalation.control_binding.installing_principal
                || !params
                    .plan_params
                    .required_presence_surfaces()
                    .contains(&info.view.allowed_surface)
            {
                return Err(value_refusal(
                    IpcLiveRefusalDetail::PresenceBindingMismatch {
                        operation: frame_view.operation,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
            if observed_at_unix_millis < info.view.issued_at_unix_millis
                || observed_at_unix_millis >= info.view.expires_at_unix_millis
            {
                emit_setting_event("presence_ttl_millis");
                return Err(value_refusal(
                    IpcLiveRefusalDetail::PresenceConfirmationExpired {
                        operation: frame_view.operation,
                        expires_at_unix_millis: info.view.expires_at_unix_millis,
                        observed_at_unix_millis,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
        }

        let Some(accepted_forms) = pre_accepted_forms else {
            return Err(value_refusal(
                IpcLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IpcSlotIdentifier::PresenceNonce,
                },
                caller_principal,
                presence_nonce,
            ));
        };

        Ok(ValidatedAdapterRequest {
            observed_at_unix_millis,
            caller_principal,
            presence_nonce,
            frame_view,
            principal_view,
            accepted_forms,
            nonce_info,
        })
    }
}
