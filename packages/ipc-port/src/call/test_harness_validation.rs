//! Pre-parse bound checks, receipt decoding, principal/token verification, mutating fingerprint verification, and `accept_ipc_forms` checks for [`super::test_harness::ConformingTestPort`].

use boundary_wrappers::idempotency_primitives::{
    InputFingerprint, MIN_ISSUED_AT_UNIX_MILLIS, StageIdempotencyKey,
};
use boundary_wrappers::secret_wrapper::KeyedDigest;

use crate::acceptance::{
    IpcAcceptanceDeps, IpcAcceptanceParams, IpcAcceptancePayload, IpcAcceptedForms,
    accept_ipc_forms,
};
use crate::declaration::{
    IpcControlPrincipalFormDescriptor, IpcControlPrincipalProduct,
    IpcControlPrincipalReceiptParams, IpcControlPrincipalView, IpcDeclarationError,
    IpcFrameBoundFormDescriptor, IpcFrameDirection, IpcFrameEnvelopeConstructorParams,
    IpcFrameEnvelopeFormDescriptor, IpcFrameEnvelopeProduct, IpcFrameEnvelopeReceiptParams,
    IpcFrameEnvelopeView, IpcFrameFingerprintParams, IpcOperationIdentifier,
    IpcPresenceNonceFormDescriptor, IpcPresenceReceiptFormDescriptor, IpcPrincipalAuthMechanism,
    IpcProductKeyedDigestParams, IpcSlotIdentifier, PreParseFrameSizeCheckParams,
    PresenceNonceKeyedDigestParams, PresenceNonceReceiptParams, PresenceNonceView,
    SingleUsePresenceNonce,
};
use crate::error::{IpcError, IpcLiveRefusalDetail};
use crate::port::{
    IpcOutput, IpcPortAuthorityBinding, IpcPortParams, IpcPortPayload,
    IpcPresenceConfirmationOutcome,
};

use super::test_harness::{ConformingTestPort, HarnessFault};

pub(super) enum PreParseStepOutcome {
    EarlyFaultOutput(IpcOutput),
    Decoded(Box<DecodedInvocationInput>),
}

pub(super) struct DecodedInvocationInput {
    pub(super) idempotency_key: StageIdempotencyKey,
    pub(super) input_fingerprint: InputFingerprint,
    pub(super) observed_at_unix_millis: u64,
    pub(super) caller_opt: Option<IpcControlPrincipalProduct>,
    pub(super) nonce_opt: Option<SingleUsePresenceNonce>,
    pub(super) inbound_frame: IpcFrameEnvelopeProduct,
    pub(super) inbound_form: IpcFrameEnvelopeFormDescriptor,
    pub(super) principal_form: IpcControlPrincipalFormDescriptor,
    pub(super) frame_view: IpcFrameEnvelopeView,
    pub(super) principal_view: IpcControlPrincipalView,
}

pub(super) struct VerifiedNonceContext {
    pub(super) form: IpcPresenceNonceFormDescriptor,
    pub(super) view: PresenceNonceView,
    pub(super) digest: KeyedDigest,
}

pub(super) struct ValidatedInvocationContext {
    pub(super) observed_at_unix_millis: u64,
    pub(super) caller_opt: Option<IpcControlPrincipalProduct>,
    pub(super) nonce_opt: Option<SingleUsePresenceNonce>,
    pub(super) inbound_form: IpcFrameEnvelopeFormDescriptor,
    pub(super) frame_view: IpcFrameEnvelopeView,
    pub(super) nonce_meta: Option<VerifiedNonceContext>,
    pub(super) accepted_receipt_form: Option<IpcPresenceReceiptFormDescriptor>,
    pub(super) accepted_forms: Option<IpcAcceptedForms>,
}

impl ConformingTestPort {
    pub(super) fn validate_pre_parse_and_decode(
        &self,
        params: &IpcPortParams,
        payload: IpcPortPayload,
    ) -> Result<PreParseStepOutcome, IpcError> {
        let IpcPortPayload {
            idempotency_key,
            input_fingerprint,
            observed_at_unix_millis,
            input,
        } = payload;
        let caller_opt = Some(input.caller_principal);
        let nonce_opt = input.presence_nonce;
        let inbound_frame = input.inbound_frame;

        if observed_at_unix_millis < MIN_ISSUED_AT_UNIX_MILLIS {
            return Err(self.make_refusal(
                IpcLiveRefusalDetail::BoundaryDeclaration(IpcDeclarationError::ZeroTimestamp),
                caller_opt,
                nonce_opt,
            ));
        }

        if self.fault == HarnessFault::RejectAcceptedInput {
            return Err(self.make_refusal(
                IpcLiveRefusalDetail::LiveLeaseConflict,
                caller_opt,
                nonce_opt,
            ));
        }

        let frame_bound = params.plan_params.frame_bound();
        let encoded_len_u32 = match u32::try_from(inbound_frame.encoded_byte_length()) {
            Ok(len) => len,
            Err(_) => {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(
                        IpcDeclarationError::ArithmeticOverflow,
                    ),
                    caller_opt,
                    nonce_opt,
                ));
            }
        };
        if self.fault == HarnessFault::RejectAtBoundFrame {
            let IpcFrameBoundFormDescriptor::LengthPrefixedBoundedFrame {
                max_inbound_frame_bytes,
                ..
            } = frame_bound;
            if encoded_len_u32 == max_inbound_frame_bytes && self.invoke_count() > 3 {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::PreParseFrameBoundExceeded {
                        direction: IpcFrameDirection::Inbound,
                        actual_bytes: encoded_len_u32,
                        max_bound_bytes: max_inbound_frame_bytes,
                    },
                    caller_opt,
                    nonce_opt,
                ));
            }
        }
        if let Err(decl_err) =
            frame_bound.check_pre_parse_frame_size(PreParseFrameSizeCheckParams {
                direction: IpcFrameDirection::Inbound,
                declared_frame_bytes: encoded_len_u32,
            })
        {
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
            return Err(self.make_refusal(detail, caller_opt, nonce_opt));
        }

        let inbound_form = inbound_frame.form_descriptor();
        if self.fault != HarnessFault::AdmitUnacceptedInboundForm
            && (inbound_form.direction() != IpcFrameDirection::Inbound
                || inbound_form.frame_bound() != frame_bound
                || !params.accepted_inbound_frame_forms.contains(&inbound_form))
        {
            return Err(self.make_refusal(
                IpcLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IpcSlotIdentifier::InboundFrame,
                },
                caller_opt,
                nonce_opt,
            ));
        }

        let Some(caller_ref) = caller_opt.as_ref() else {
            return Err(self.make_refusal(
                IpcLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IpcSlotIdentifier::CallerPrincipal,
                },
                caller_opt,
                nonce_opt,
            ));
        };
        let principal_form = caller_ref.form_descriptor();
        match &params.authority_binding {
            IpcPortAuthorityBinding::PackageCallerOnly => {
                if principal_form != IpcControlPrincipalFormDescriptor::PackageCallerOnly {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::ReceiptFormRefusal {
                            expected_slot: IpcSlotIdentifier::CallerPrincipal,
                        },
                        caller_opt,
                        nonce_opt,
                    ));
                }
            }
            IpcPortAuthorityBinding::ControlPrincipalOnly(binding)
            | IpcPortAuthorityBinding::ControlPrincipalWithPresence(
                crate::port::IpcPresenceEscalationBinding {
                    control_binding: binding,
                    ..
                },
            ) => {
                if !binding.accepted_principal_forms.contains(&principal_form) {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::ReceiptFormRefusal {
                            expected_slot: IpcSlotIdentifier::CallerPrincipal,
                        },
                        caller_opt,
                        nonce_opt,
                    ));
                }
            }
        }

        let frame_view = match inbound_frame.decode_receipt(IpcFrameEnvelopeReceiptParams {
            accepted_form: inbound_form,
        }) {
            Ok(view) => view,
            Err(decl_err) => {
                if self.fault == HarnessFault::AdmitMalformedFrame
                    && let Some(&outbound_form) = params.emitted_outbound_frame_forms.iter().next()
                {
                    let fallback_op = params
                        .plan_params
                        .allowed_operations()
                        .iter()
                        .copied()
                        .find(|op| op.is_mutating() == outbound_form.requires_idempotency_key())
                        .unwrap_or(IpcOperationIdentifier::PackageResolve);
                    let key_opt = if outbound_form.requires_idempotency_key() {
                        Some(idempotency_key)
                    } else {
                        None
                    };
                    if let Ok(outbound_frame) =
                        IpcFrameEnvelopeProduct::try_new(IpcFrameEnvelopeConstructorParams {
                            form_descriptor: outbound_form,
                            view: IpcFrameEnvelopeView {
                                direction: IpcFrameDirection::Outbound,
                                operation: fallback_op,
                                correlation_id: *idempotency_key.correlation_id(),
                                idempotency_key: key_opt,
                                payload_body: b"admitted".to_vec(),
                            },
                        })
                    {
                        return Ok(PreParseStepOutcome::EarlyFaultOutput(IpcOutput {
                            outbound_frame,
                            presence_outcome: IpcPresenceConfirmationOutcome::NotRequired,
                        }));
                    }
                }
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                    caller_opt,
                    nonce_opt,
                ));
            }
        };

        let principal_view = match caller_ref.decode_receipt(IpcControlPrincipalReceiptParams {
            accepted_form: principal_form,
        }) {
            Ok(view) => view,
            Err(decl_err) => {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                    caller_opt,
                    nonce_opt,
                ));
            }
        };

        Ok(PreParseStepOutcome::Decoded(Box::new(
            DecodedInvocationInput {
                idempotency_key,
                input_fingerprint,
                observed_at_unix_millis,
                caller_opt,
                nonce_opt,
                inbound_frame,
                inbound_form,
                principal_form,
                frame_view,
                principal_view,
            },
        )))
    }

    pub(super) fn validate_principal_and_fingerprint(
        &self,
        params: &IpcPortParams,
        decoded: DecodedInvocationInput,
    ) -> Result<ValidatedInvocationContext, IpcError> {
        let DecodedInvocationInput {
            idempotency_key,
            input_fingerprint,
            observed_at_unix_millis,
            caller_opt,
            nonce_opt,
            inbound_frame,
            inbound_form,
            principal_form,
            frame_view,
            principal_view,
        } = decoded;

        if !params
            .plan_params
            .allowed_operations()
            .contains(&frame_view.operation)
            || !self
                .declaration
                .supported_operations()
                .contains(&frame_view.operation)
        {
            return Err(self.make_refusal(
                IpcLiveRefusalDetail::OperationNotPermitted {
                    operation: frame_view.operation,
                },
                caller_opt,
                nonce_opt,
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
            return Err(self.make_refusal(
                IpcLiveRefusalDetail::InsufficientCallerAuthority {
                    operation: frame_view.operation,
                    required_tier,
                    actual_tier: principal_view.authority_tier,
                },
                caller_opt,
                nonce_opt,
            ));
        }

        if let Some(binding) = Self::control_binding(&params.authority_binding) {
            let Some(ref caller_principal_id) = principal_view.principal else {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                        mechanism: principal_view.auth_mechanism,
                    },
                    caller_opt,
                    nonce_opt,
                ));
            };
            if caller_principal_id != &binding.installing_principal {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::PrincipalIdentityMismatch {
                        expected_principal: binding.installing_principal.clone(),
                        actual_principal: caller_principal_id.clone(),
                    },
                    caller_opt,
                    nonce_opt,
                ));
            }
            if principal_view.auth_mechanism == IpcPrincipalAuthMechanism::UserOnlyTokenFile {
                let Some(ref token) = principal_view.auth_token else {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                            mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
                        },
                        caller_opt,
                        nonce_opt,
                    ));
                };
                let expected = self.control_auth_tokens.get(&token.form_descriptor());
                if expected != Some(token) {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::ControlPrincipalAuthenticationFailed {
                            mechanism: IpcPrincipalAuthMechanism::UserOnlyTokenFile,
                        },
                        caller_opt,
                        nonce_opt,
                    ));
                }
            }
        }

        if frame_view.operation.requires_local_presence() {
            if nonce_opt.is_none() {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::PresenceConfirmationRequired {
                        operation: frame_view.operation,
                    },
                    caller_opt,
                    nonce_opt,
                ));
            }
        } else if nonce_opt.is_some() {
            return Err(self.make_refusal(
                IpcLiveRefusalDetail::BoundaryDeclaration(
                    IpcDeclarationError::OperationDoesNotRequireLocalPresence {
                        operation: frame_view.operation,
                    },
                ),
                caller_opt,
                nonce_opt,
            ));
        }

        let Some(caller_ref) = caller_opt.as_ref() else {
            return Err(self.make_refusal(
                IpcLiveRefusalDetail::ReceiptFormRefusal {
                    expected_slot: IpcSlotIdentifier::CallerPrincipal,
                },
                caller_opt,
                nonce_opt,
            ));
        };
        let digest_key = self.fingerprint_digest_key.expose_secret_bytes();
        let mut secret_digests = Vec::new();
        let principal_digest = match caller_ref.keyed_digest(IpcProductKeyedDigestParams {
            secret: &self.fingerprint_digest_key,
            digest_key,
            context: &[],
        }) {
            Ok(digest) => digest,
            Err(decl_err) => {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                    caller_opt,
                    nonce_opt,
                ));
            }
        };
        secret_digests.push(principal_digest);

        let nonce_meta = if let Some(ref nonce) = nonce_opt {
            let IpcPortAuthorityBinding::ControlPrincipalWithPresence(ref escalation) =
                params.authority_binding
            else {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IpcSlotIdentifier::PresenceNonce,
                    },
                    caller_opt,
                    nonce_opt,
                ));
            };
            let nonce_form = nonce.form_descriptor();
            if !escalation
                .accepted_presence_nonce_forms
                .contains(&nonce_form)
            {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::ReceiptFormRefusal {
                        expected_slot: IpcSlotIdentifier::PresenceNonce,
                    },
                    caller_opt,
                    nonce_opt,
                ));
            }
            let nonce_view = match nonce.decode_receipt(PresenceNonceReceiptParams {
                accepted_form: nonce_form,
            }) {
                Ok(view) => view,
                Err(decl_err) => {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        caller_opt,
                        nonce_opt,
                    ));
                }
            };
            let nonce_digest = match nonce.keyed_digest(PresenceNonceKeyedDigestParams {
                digest_key,
                context: &[],
            }) {
                Ok(digest) => digest,
                Err(decl_err) => {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        caller_opt,
                        nonce_opt,
                    ));
                }
            };
            secret_digests.push(nonce_digest);
            Some(VerifiedNonceContext {
                form: nonce_form,
                view: nonce_view,
                digest: nonce_digest,
            })
        } else {
            None
        };

        if frame_view.operation.is_mutating() {
            if frame_view.idempotency_key != Some(idempotency_key) {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::KeyPayloadMismatch,
                    caller_opt,
                    nonce_opt,
                ));
            }
            let expected_fp = match inbound_frame.input_fingerprint(IpcFrameFingerprintParams {
                digest_key,
                secret_digests: &secret_digests,
            }) {
                Ok(fp) => fp,
                Err(decl_err) => {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::BoundaryDeclaration(decl_err),
                        caller_opt,
                        nonce_opt,
                    ));
                }
            };
            if expected_fp.verify_matches(&input_fingerprint).is_err() {
                return Err(self.make_refusal(
                    IpcLiveRefusalDetail::KeyPayloadMismatch,
                    caller_opt,
                    nonce_opt,
                ));
            }
        }

        let accepted_receipt_form = match &params.authority_binding {
            IpcPortAuthorityBinding::ControlPrincipalWithPresence(escalation)
                if frame_view.operation.requires_local_presence() =>
            {
                escalation
                    .emitted_presence_receipt_forms
                    .iter()
                    .next()
                    .copied()
            }
            IpcPortAuthorityBinding::PackageCallerOnly
            | IpcPortAuthorityBinding::ControlPrincipalOnly(_)
            | IpcPortAuthorityBinding::ControlPrincipalWithPresence(_) => None,
        };

        let accepted_forms = if self.fault == HarnessFault::AdmitUnacceptedInboundForm {
            None
        } else {
            match accept_ipc_forms(
                &IpcAcceptanceDeps,
                IpcAcceptanceParams {
                    selected_member: self.declaration.member_id(),
                    declaration: self.declaration.clone(),
                    plan_params: params.plan_params.clone(),
                },
                IpcAcceptancePayload {
                    inbound_frame_form: inbound_form,
                    caller_principal_form: principal_form,
                    presence_nonce_form: nonce_meta.as_ref().map(|meta| meta.form),
                    presence_receipt_form: accepted_receipt_form,
                },
            ) {
                Ok(forms) => Some(forms),
                Err(_) => {
                    return Err(self.make_refusal(
                        IpcLiveRefusalDetail::ReceiptFormRefusal {
                            expected_slot: IpcSlotIdentifier::InboundFrame,
                        },
                        caller_opt,
                        nonce_opt,
                    ));
                }
            }
        };

        Ok(ValidatedInvocationContext {
            observed_at_unix_millis,
            caller_opt,
            nonce_opt,
            inbound_form,
            frame_view,
            nonce_meta,
            accepted_receipt_form,
            accepted_forms,
        })
    }
}
