//! Pre-parse bounds, pre-decode form checks, receipt decoding, principal authentication, mutating fingerprint verification, and presence binding/TTL validation for [`super::IpcPortSubstitute`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;

use crate::acceptance::{
    IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload, accept_ipc_forms,
};
use crate::declaration::{
    IpcCallerAuthorityTier, IpcControlPrincipalFormDescriptor, IpcControlPrincipalReceiptParams,
    IpcDeclarationError, IpcFrameDirection, IpcFrameEnvelopeFormDescriptor,
    IpcFrameEnvelopeReceiptParams, IpcFrameFingerprintParams, IpcPresenceNonceFormDescriptor,
    IpcPrincipalAuthMechanism, IpcProductKeyedDigestParams, IpcSlotIdentifier,
    PreParseFrameSizeCheckParams, PresenceNonceKeyedDigestParams, PresenceNonceReceiptParams,
    SingleUsePresenceNonce,
};
use crate::error::IpcLiveRefusalDetail;
use crate::port::{
    IpcPortAuthorityBinding, IpcPortParams, IpcPortPayload, IpcPresenceEscalationBinding,
};

use super::interface::{IpcPortSubstitute, IpcSubstituteServiceState};
use super::interface_contract::{
    PreDecodeFormsReturn, ValidatedInvokeRequest, ValidatedInvokeRequestReturn, VerifiedNonceInfo,
};
use super::substitute_config::{
    control_binding_of, map_composition_refusal, select_matching_receipt_form,
};

impl IpcPortSubstitute {
    fn check_pre_decode_forms(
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
                    || !self
                        .declaration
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
                    || !self
                        .declaration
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
            if !self
                .declaration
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
                    selected_member: self.declaration.member_id(),
                    declaration: self.declaration.clone(),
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

    pub(super) fn validate_and_decode_request(
        &self,
        params: &IpcPortParams,
        payload: IpcPortPayload,
    ) -> ValidatedInvokeRequestReturn {
        let IpcPortPayload {
            idempotency_key,
            input_fingerprint,
            observed_at_unix_millis,
            input,
        } = payload;
        let inbound_frame = input.inbound_frame;
        let caller_principal = input.caller_principal;
        let presence_nonce = input.presence_nonce;

        // 1. Pre-parse inbound frame size bound check strictly ahead of form acceptance and decode.
        let encoded_len_u32 = match u32::try_from(inbound_frame.encoded_byte_length()) {
            Ok(len) => len,
            Err(_) => {
                return Err(self.value_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(
                        IpcDeclarationError::ArithmeticOverflow,
                    ),
                    caller_principal,
                    presence_nonce,
                ));
            }
        };
        if let Err(decl_err) = params.plan_params.frame_bound().check_pre_parse_frame_size(
            PreParseFrameSizeCheckParams {
                direction: IpcFrameDirection::Inbound,
                declared_frame_bytes: encoded_len_u32,
            },
        ) {
            let detail = if let IpcDeclarationError::FrameSizeExceedsPreParseBound {
                direction,
                actual_bytes,
                max_bound_bytes,
            } = decl_err
            {
                IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
                    direction,
                    actual_bytes,
                    max_bound_bytes,
                }
            } else {
                IpcLiveRefusalDetail::BoundaryDeclaration(decl_err)
            };
            return Err(self.value_refusal(detail, caller_principal, presence_nonce));
        }

        // 2. Pre-decode slot form descriptor and acceptance checks.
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
                return Err(self.value_refusal(detail, caller_principal, presence_nonce));
            }
        };

        // 3. Receipt decoding for inbound frame and caller principal.
        let frame_view = match inbound_frame.decode_receipt(IpcFrameEnvelopeReceiptParams {
            accepted_form: inbound_form,
        }) {
            Ok(view) => view,
            Err(decl_err) => {
                return Err(self.value_refusal(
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
                    return Err(self.value_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        caller_principal,
                        presence_nonce,
                    ));
                }
            };

        // 4. Operation allowlist and caller authority isolation.
        if !params
            .plan_params
            .allowed_operations()
            .contains(&frame_view.operation)
            || !self
                .declaration
                .supported_operations()
                .contains(&frame_view.operation)
        {
            return Err(self.value_refusal(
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
            return Err(self.value_refusal(
                IpcLiveRefusalDetail::InsufficientCallerAuthority {
                    operation: frame_view.operation,
                    required_tier,
                    actual_tier: principal_view.authority_tier,
                },
                caller_principal,
                presence_nonce,
            ));
        }

        // 5. Presence-slot correspondence (after caller authority isolation).
        if frame_view.operation.requires_local_presence() {
            if presence_nonce.is_none() {
                return Err(self.value_refusal(
                    IpcLiveRefusalDetail::PresenceConfirmationRequired {
                        operation: frame_view.operation,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
        } else if presence_nonce.is_some() {
            return Err(self.value_refusal(
                IpcLiveRefusalDetail::BoundaryDeclaration(
                    IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                        operation: frame_view.operation,
                    },
                ),
                caller_principal,
                presence_nonce,
            ));
        }

        // 6. Borrow-only receipt decode of SingleUsePresenceNonce when required.
        let digest_key = self.fingerprint_digest_key.expose_secret_bytes();
        let nonce_info = if let Some(ref nonce) = presence_nonce {
            let nonce_view = match nonce.decode_receipt(PresenceNonceReceiptParams {
                accepted_form: nonce.form_descriptor(),
            }) {
                Ok(view) => view,
                Err(decl_err) => {
                    return Err(self.value_refusal(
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
                    return Err(self.value_refusal(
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

        // 7. Installing control-principal identity and authentication.
        if let Some(control_binding) = control_binding_of(&params.authority_binding) {
            let Some(ref caller_id) = principal_view.principal else {
                return Err(self.value_refusal(
                    IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                        mechanism: principal_view.auth_mechanism,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            };
            if caller_id != &control_binding.installing_principal {
                return Err(self.value_refusal(
                    IpcLiveRefusalDetail::PrincipalIdentityMismatch {
                        expected_principal: control_binding.installing_principal.clone(),
                        actual_principal: caller_id.clone(),
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
            match principal_view.auth_mechanism {
                IpcPrincipalAuthMechanism::OsPeerCredentials => {
                    if self.service_state == IpcSubstituteServiceState::PeerCredentialsRejected {
                        return Err(self.value_refusal(
                            IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                                mechanism: IpcPrincipalAuthMechanism::OsPeerCredentials,
                            },
                            caller_principal,
                            presence_nonce,
                        ));
                    }
                }
                IpcPrincipalAuthMechanism::UserOnlyTokenFile => {
                    let Some(ref token) = principal_view.auth_token else {
                        return Err(self.value_refusal(
                            IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                                mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
                            },
                            caller_principal,
                            presence_nonce,
                        ));
                    };
                    if self.control_auth_tokens.get(&token.form_descriptor()) != Some(token) {
                        return Err(self.value_refusal(
                            IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                                mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
                            },
                            caller_principal,
                            presence_nonce,
                        ));
                    }
                }
                IpcPrincipalAuthMechanism::UnauthenticatedLocal => {}
            }
        }

        // 8. Mutating StageIdempotencyKey and InputFingerprint integrity.
        if frame_view.operation.is_mutating() {
            if frame_view.idempotency_key != Some(idempotency_key) {
                return Err(self.value_refusal(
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
                        return Err(self.value_refusal(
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
                    return Err(self.value_refusal(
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
                return Err(self.value_refusal(detail, caller_principal, presence_nonce));
            }
        }

        // 9. Presence binding, TTL expiry, and operator prompt rejection checks.
        if let Some(ref info) = nonce_info {
            let IpcPortAuthorityBinding::ControlPrincipalWithPresence(ref escalation) =
                params.authority_binding
            else {
                return Err(self.value_refusal(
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
                return Err(self.value_refusal(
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
                return Err(self.value_refusal(
                    IpcLiveRefusalDetail::PresenceConfirmationExpired {
                        operation: frame_view.operation,
                        expires_at_unix_millis: info.view.expires_at_unix_millis,
                        observed_at_unix_millis,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
            if self.service_state == IpcSubstituteServiceState::PresencePromptRejected {
                return Err(self.value_refusal(
                    IpcLiveRefusalDetail::PresenceConfirmationRejected {
                        operation: frame_view.operation,
                        surface: info.view.allowed_surface,
                    },
                    caller_principal,
                    presence_nonce,
                ));
            }
        }

        let Some(accepted_forms) = pre_accepted_forms else {
            return Err(self.value_refusal(
                IpcLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IpcSlotIdentifier::PresenceNonce,
                },
                caller_principal,
                presence_nonce,
            ));
        };

        Ok(ValidatedInvokeRequest {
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
