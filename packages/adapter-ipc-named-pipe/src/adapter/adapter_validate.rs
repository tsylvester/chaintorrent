//! Pre-parse bounds, receipt decoding, control-principal authentication (`subtle::ConstantTimeEq`), mutating fingerprint verification, and `XA-02@v2` presence binding/TTL validation for [`super::NamedPipeIpcAdapter`].

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::KeyedDigest;
use ipc_port::acceptance::IpcAcceptedForms;
use ipc_port::declaration::{
    IpcControlPrincipalProduct, IpcControlPrincipalReceiptParams, IpcControlPrincipalView,
    IpcDeclarationError, IpcFrameDirection, IpcFrameEnvelopeReceiptParams, IpcFrameEnvelopeView,
    IpcFrameFingerprintParams, IpcPrincipalAuthMechanism, IpcProductKeyedDigestParams,
    IpcSlotIdentifier, PreParseFrameSizeCheckParams, PresenceNonceKeyedDigestParams,
    PresenceNonceReceiptParams, PresenceNonceView, SingleUsePresenceNonce,
};
use ipc_port::error::{IpcError, IpcLiveRefusalDetail};
use ipc_port::port::{IpcPortAuthorityBinding, IpcPortParams, IpcPortPayload};
use subtle::ConstantTimeEq;

use super::adapter_forms::control_binding_of;
#[cfg(any(test, feature = "test-support"))]
use super::interface::NamedPipeContractScenario;
use super::interface::{
    NAMED_PIPE_ADAPTER_TRACING_TARGET, NamedPipeIpcAdapter, SETTING_MAX_INBOUND_FRAME_BYTES,
    SETTING_PRESENCE_TTL_MILLIS,
};

pub(super) struct VerifiedNonceInfo {
    pub(super) view: PresenceNonceView,
    pub(super) digest: KeyedDigest,
}

pub(super) struct ValidatedInvokeRequest {
    pub(super) observed_at_unix_millis: u64,
    pub(super) caller_principal: IpcControlPrincipalProduct,
    pub(super) presence_nonce: Option<SingleUsePresenceNonce>,
    pub(super) frame_view: IpcFrameEnvelopeView,
    pub(super) principal_view: IpcControlPrincipalView,
    pub(super) accepted_forms: IpcAcceptedForms,
    pub(super) nonce_info: Option<VerifiedNonceInfo>,
}

pub(super) type ValidatedInvokeRequestReturn = Result<ValidatedInvokeRequest, IpcError>;

impl NamedPipeIpcAdapter {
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
            tracing::warn!(
                target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                setting = SETTING_MAX_INBOUND_FRAME_BYTES,
                actual_bytes = encoded_len_u32,
                "pre-parse inbound frame bound exceeded"
            );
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
        let member_decl = self.declaration.member_declaration();
        if !params
            .plan_params
            .allowed_operations()
            .contains(&frame_view.operation)
            || !member_decl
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

        // 5. Presence-slot correspondence.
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

        // 7. Installing control-principal identity and constant-time token authentication.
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
                    #[cfg(any(test, feature = "test-support"))]
                    if self.contract_scenario == NamedPipeContractScenario::PeerCredentialsRejected
                    {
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
                    let token_matches = self
                        .control_auth_tokens
                        .get(&token.form_descriptor())
                        .is_some_and(|expected| {
                            bool::from(
                                expected
                                    .expose_secret_bytes()
                                    .ct_eq(token.expose_secret_bytes()),
                            )
                        });
                    if !token_matches {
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
                tracing::warn!(
                    target: NAMED_PIPE_ADAPTER_TRACING_TARGET,
                    setting = SETTING_PRESENCE_TTL_MILLIS,
                    expires_at_unix_millis = info.view.expires_at_unix_millis,
                    observed_at_unix_millis,
                    "presence confirmation nonce expired"
                );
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
            #[cfg(any(test, feature = "test-support"))]
            if self.contract_scenario == NamedPipeContractScenario::PresencePromptRejected {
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
