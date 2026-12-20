//! Per-sample invariant evaluation helpers consumed by [`super::conformance::run_wallet_declaration_conformance`].

use protocol_products::intent_and_voucher_forms::{
    SignedIntentReceiptParams, SignedIntentView, signature_byte_bounds_for_scheme,
};

use super::interface::{
    WalletCustodyIsolationPosture, WalletSessionFormDescriptor, WalletSigningRequestFormDescriptor,
};
use super::interface_account_scope::Caip10AccountId;
use super::interface_error::{
    WalletDeclarationConformanceCheck, WalletDeclarationConformanceError, WalletDeclarationSample,
};
use super::interface_products::{
    AssembleSignedIntentParams, UntrustedWalletSessionDecodeParams,
    UntrustedWalletSigningRequestDecodeParams, WalletSessionBinding,
    WalletSessionBindingConstructorParams, WalletSessionBindingReceiptParams, WalletSigningRequest,
    WalletSigningRequestConstructorParams, WalletSigningRequestReceiptParams,
    WalletSigningRequestView,
};

pub(super) fn fail(
    check: WalletDeclarationConformanceCheck,
    sample: WalletDeclarationSample,
    detail: impl Into<String>,
) -> WalletDeclarationConformanceError {
    WalletDeclarationConformanceError {
        check,
        sample,
        detail: detail.into(),
    }
}

fn decode_valid_signing_request_frame(
    check: WalletDeclarationConformanceCheck,
    sample: &WalletDeclarationSample,
    form_descriptor: WalletSigningRequestFormDescriptor,
    raw_bytes: &[u8],
) -> Result<WalletSigningRequestView, WalletDeclarationConformanceError> {
    let decoded =
        WalletSigningRequest::decode_untrusted_bytes(UntrustedWalletSigningRequestDecodeParams {
            expected_form: form_descriptor,
            raw_bytes,
        })
        .map_err(|err| {
            fail(
                check,
                sample.clone(),
                format!("untrusted decode failed: {err}"),
            )
        })?;
    decoded
        .decode_receipt(WalletSigningRequestReceiptParams {
            accepted_form: form_descriptor,
        })
        .map_err(|err| {
            fail(
                check,
                sample.clone(),
                format!("receipt decode failed: {err}"),
            )
        })
}

pub(super) fn check_sample(
    check: WalletDeclarationConformanceCheck,
    sample: &WalletDeclarationSample,
) -> Result<(), WalletDeclarationConformanceError> {
    match (check, sample) {
        (
            WalletDeclarationConformanceCheck::Caip10ValidRoundTrip,
            WalletDeclarationSample::Caip10Text(text),
        ) => {
            let parsed = Caip10AccountId::try_from_caip10_text(text)
                .map_err(|err| fail(check, sample.clone(), format!("parse failed: {err}")))?;
            if parsed.as_caip10_text() != text {
                return Err(fail(check, sample.clone(), "CAIP-10 text changed on parse"));
            }
            let widened = Caip10AccountId::from_narrowed(parsed.clone().into_narrowing());
            if widened != parsed {
                return Err(fail(
                    check,
                    sample.clone(),
                    "CAIP-10 narrowing altered account",
                ));
            }
            Ok(())
        }
        (
            WalletDeclarationConformanceCheck::Caip10MalformedRejected,
            WalletDeclarationSample::Caip10Text(text),
        ) => {
            if Caip10AccountId::try_from_caip10_text(text).is_ok() {
                return Err(fail(
                    check,
                    sample.clone(),
                    "malformed CAIP-10 string was accepted",
                ));
            }
            Ok(())
        }
        (
            WalletDeclarationConformanceCheck::SessionBindingValidRoundTrip,
            WalletDeclarationSample::SessionBindingFrame {
                form_descriptor,
                raw_bytes,
            },
        ) => {
            let decoded =
                WalletSessionBinding::decode_untrusted_bytes(UntrustedWalletSessionDecodeParams {
                    expected_form: *form_descriptor,
                    raw_bytes,
                })
                .map_err(|err| {
                    fail(
                        check,
                        sample.clone(),
                        format!("untrusted decode failed: {err}"),
                    )
                })?;
            let view = decoded
                .decode_receipt(WalletSessionBindingReceiptParams {
                    accepted_form: *form_descriptor,
                })
                .map_err(|err| {
                    fail(
                        check,
                        sample.clone(),
                        format!("receipt decode failed: {err}"),
                    )
                })?;
            let reencoded = WalletSessionBinding::try_new(WalletSessionBindingConstructorParams {
                form_descriptor: *form_descriptor,
                view,
            })
            .map_err(|err| fail(check, sample.clone(), format!("re-encode failed: {err}")))?;
            if reencoded.raw_encoding_for_test() != raw_bytes.as_slice() {
                return Err(fail(
                    check,
                    sample.clone(),
                    "session binding re-encoding diverged from canonical frame",
                ));
            }
            Ok(())
        }
        (
            WalletDeclarationConformanceCheck::SessionBindingMalformedRejected,
            WalletDeclarationSample::SessionBindingFrame {
                form_descriptor,
                raw_bytes,
            },
        ) => {
            let untrusted_res =
                WalletSessionBinding::decode_untrusted_bytes(UntrustedWalletSessionDecodeParams {
                    expected_form: *form_descriptor,
                    raw_bytes,
                });
            let wrapped =
                WalletSessionBinding::from_raw_for_test(*form_descriptor, raw_bytes.clone());
            let receipt_res = wrapped.decode_receipt(WalletSessionBindingReceiptParams {
                accepted_form: *form_descriptor,
            });
            if untrusted_res.is_ok() || receipt_res.is_ok() {
                return Err(fail(
                    check,
                    sample.clone(),
                    "malformed session binding was accepted by decoder",
                ));
            }
            Ok(())
        }
        (
            WalletDeclarationConformanceCheck::SigningRequestValidRoundTrip,
            WalletDeclarationSample::SigningRequestFrame {
                form_descriptor,
                raw_bytes,
            },
        ) => {
            let view =
                decode_valid_signing_request_frame(check, sample, *form_descriptor, raw_bytes)?;
            let reencoded = WalletSigningRequest::try_new(WalletSigningRequestConstructorParams {
                form_descriptor: *form_descriptor,
                view,
            })
            .map_err(|err| fail(check, sample.clone(), format!("re-encode failed: {err}")))?;
            if reencoded.raw_encoding_for_test() != raw_bytes.as_slice() {
                return Err(fail(
                    check,
                    sample.clone(),
                    "signing request re-encoding diverged from canonical frame",
                ));
            }
            Ok(())
        }
        (
            WalletDeclarationConformanceCheck::SigningRequestSignedIntentPreservation,
            WalletDeclarationSample::SigningRequestFrame {
                form_descriptor,
                raw_bytes,
            },
        ) => {
            let view =
                decode_valid_signing_request_frame(check, sample, *form_descriptor, raw_bytes)?;
            let sig_len = signature_byte_bounds_for_scheme(view.expected_signer_scheme()).min_bytes;
            let signed = view
                .assemble_signed_intent(AssembleSignedIntentParams {
                    signature_bytes: vec![0x7B_u8; sig_len],
                })
                .map_err(|err| fail(check, sample.clone(), format!("assembly failed: {err}")))?;
            let emitted = signed
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: form_descriptor.emitted_signed_intent_form(),
                })
                .map_err(|err| {
                    fail(
                        check,
                        sample.clone(),
                        format!("emitted signed intent decode failed: {err}"),
                    )
                })?;
            let preserved = match (&view, &emitted) {
                (WalletSigningRequestView::BaseEip712(req), SignedIntentView::EvmEip712(sig)) => {
                    sig.chain_id == req.chain_id.chain_id()
                        && sig.target_contract == req.target_contract
                        && sig.acting_identity == req.acting_identity
                        && sig.action_kind == req.action_kind
                        && sig.intent_nonce == req.intent_nonce
                        && sig.expires_at_unix_seconds == req.expires_at_unix_seconds
                        && sig.eip712_domain_separator == req.eip712_domain_separator
                        && sig.eip712_struct_hash == req.eip712_struct_hash
                        && sig.call_payload == req.call_payload
                        && sig.signer_scheme == req.expected_signer_scheme
                        && sig.signer_key_commitment == req.expected_signer_key_commitment
                }
                (
                    WalletSigningRequestView::ChainPqSignIntent(req),
                    SignedIntentView::PqNativeMlDsa87(sig),
                ) => {
                    sig.chain_id == req.chain_id.chain_id()
                        && sig.target_contract == req.target_contract
                        && sig.acting_identity == req.acting_identity
                        && sig.action_kind == req.action_kind
                        && sig.intent_nonce == req.intent_nonce
                        && sig.expires_at_unix_seconds == req.expires_at_unix_seconds
                        && sig.unsigned_intent_digest == req.unsigned_intent_digest
                        && sig.call_payload == req.call_payload
                        && sig.signer_scheme == req.expected_signer_scheme
                        && sig.signer_key_commitment == req.expected_signer_key_commitment
                }
                (WalletSigningRequestView::BaseEip712(_), SignedIntentView::PqNativeMlDsa87(_))
                | (
                    WalletSigningRequestView::ChainPqSignIntent(_),
                    SignedIntentView::EvmEip712(_),
                ) => false,
            };
            if !preserved {
                return Err(fail(
                    check,
                    sample.clone(),
                    "assemble_signed_intent altered unsigned intent fields",
                ));
            }
            Ok(())
        }
        (
            WalletDeclarationConformanceCheck::SigningRequestMalformedRejected,
            WalletDeclarationSample::SigningRequestFrame {
                form_descriptor,
                raw_bytes,
            },
        ) => {
            let untrusted_res = WalletSigningRequest::decode_untrusted_bytes(
                UntrustedWalletSigningRequestDecodeParams {
                    expected_form: *form_descriptor,
                    raw_bytes,
                },
            );
            let wrapped =
                WalletSigningRequest::from_raw_for_test(*form_descriptor, raw_bytes.clone());
            let receipt_res = wrapped.decode_receipt(WalletSigningRequestReceiptParams {
                accepted_form: *form_descriptor,
            });
            if untrusted_res.is_ok() || receipt_res.is_ok() {
                return Err(fail(
                    check,
                    sample.clone(),
                    "malformed signing request was accepted by decoder",
                ));
            }
            Ok(())
        }
        (
            WalletDeclarationConformanceCheck::SigningOnlySecretIsolation,
            WalletDeclarationSample::SecretForm(secret_form),
        ) => {
            let res = WalletCustodyIsolationPosture::SigningOnlyZeroCustodySecrets
                .verify_secret_isolation(*secret_form);
            if res.is_ok() {
                return Err(fail(
                    check,
                    sample.clone(),
                    "expected forbidden secret form to be refused by verify_secret_isolation",
                ));
            }
            Ok(())
        }
        (
            WalletDeclarationConformanceCheck::Eip1193BaseOnlyNamespaceScoping,
            WalletDeclarationSample::MemberNamespacePair {
                wallet_identifier,
                namespace,
            },
        ) => {
            let res = WalletSessionFormDescriptor::resolve(*wallet_identifier, *namespace);
            if res.is_ok() {
                return Err(fail(
                    check,
                    sample.clone(),
                    "expected unsupported (wallet_identifier, namespace) pair to be refused",
                ));
            }
            Ok(())
        }
        (
            WalletDeclarationConformanceCheck::Caip10ValidRoundTrip
            | WalletDeclarationConformanceCheck::Caip10MalformedRejected,
            WalletDeclarationSample::SessionBindingFrame { .. }
            | WalletDeclarationSample::SigningRequestFrame { .. }
            | WalletDeclarationSample::SecretForm(_)
            | WalletDeclarationSample::MemberNamespacePair { .. },
        )
        | (
            WalletDeclarationConformanceCheck::SessionBindingValidRoundTrip
            | WalletDeclarationConformanceCheck::SessionBindingMalformedRejected,
            WalletDeclarationSample::Caip10Text(_)
            | WalletDeclarationSample::SigningRequestFrame { .. }
            | WalletDeclarationSample::SecretForm(_)
            | WalletDeclarationSample::MemberNamespacePair { .. },
        )
        | (
            WalletDeclarationConformanceCheck::SigningRequestValidRoundTrip
            | WalletDeclarationConformanceCheck::SigningRequestSignedIntentPreservation
            | WalletDeclarationConformanceCheck::SigningRequestMalformedRejected,
            WalletDeclarationSample::Caip10Text(_)
            | WalletDeclarationSample::SessionBindingFrame { .. }
            | WalletDeclarationSample::SecretForm(_)
            | WalletDeclarationSample::MemberNamespacePair { .. },
        )
        | (
            WalletDeclarationConformanceCheck::SigningOnlySecretIsolation,
            WalletDeclarationSample::Caip10Text(_)
            | WalletDeclarationSample::SessionBindingFrame { .. }
            | WalletDeclarationSample::SigningRequestFrame { .. }
            | WalletDeclarationSample::MemberNamespacePair { .. },
        )
        | (
            WalletDeclarationConformanceCheck::Eip1193BaseOnlyNamespaceScoping,
            WalletDeclarationSample::Caip10Text(_)
            | WalletDeclarationSample::SessionBindingFrame { .. }
            | WalletDeclarationSample::SigningRequestFrame { .. }
            | WalletDeclarationSample::SecretForm(_),
        ) => Err(fail(
            check,
            sample.clone(),
            "regression sample kind did not match conformance check",
        )),
    }
}
