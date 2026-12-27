//! Inner-family `signature-port` (`call_signature`) verification helpers for intent and sponsor signatures in [`super::invoke_fresh`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, IntentNonce, SignedIntentProduct, SignedIntentView,
};
use protocol_products::key_commitment::{ReplayKeyingModeIdentifier, SignatureSchemeId};
use signature_port::call::{
    SignatureCallInput, SignatureCallParams, SignatureCallPayload, call_signature,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
    DigitalSignatureView, SignatureContextPolicy, SignatureIdentifier, SignatureKeyUsageIsolation,
    SignatureLayerRole, SignatureMessageConstructorParams, SignatureMessageFormDescriptor,
    SignatureMessageProduct, SignatureMessageView, SignatureOperationKind, SignatureReplayBinding,
    SignatureStagePlanParams, SignatureStagePlanParamsInput,
};
use signature_port::port::SignatureVerifyInput;
use submission_port::declaration::{
    SponsorshipEnvelopeFormDescriptor, SponsorshipEnvelopeView, SubmissionFundingMode,
    SubmissionOperationKind,
};
use submission_port::error::{SubmissionError, ValueRefusalRecoveryAction};
use tracing::Instrument;

use crate::error::{
    PaymasterFromSignatureErrorParams, PaymasterSponsorshipPolicyFault, PaymasterSubmissionError,
    PaymasterSubmissionErrorKind,
};

use super::interface::PaymasterSubmissionAdapter;
use super::telemetry::{emit_error_event, make_pre_effect_err, make_value_refusal_err};

const PAYMASTER_SPONSOR_SIG_DOMAIN_CONTEXT: &[u8] = b"chaintorrent.paymaster.sponsorship.v1";
const PAYMASTER_INTENT_SIG_DOMAIN_CONTEXT: &[u8] = b"chaintorrent.paymaster.intent.v1";

const fn digital_sig_form_for_scheme(scheme: SignatureSchemeId) -> DigitalSignatureFormDescriptor {
    match scheme {
        SignatureSchemeId::MlDsa87 => DigitalSignatureFormDescriptor::MlDsa87,
        SignatureSchemeId::MlDsa65 => DigitalSignatureFormDescriptor::MlDsa65,
        SignatureSchemeId::Ed25519 => DigitalSignatureFormDescriptor::Ed25519,
        SignatureSchemeId::Secp256k1 => DigitalSignatureFormDescriptor::Secp256k1,
        SignatureSchemeId::EcdsaP256 => DigitalSignatureFormDescriptor::EcdsaP256,
        SignatureSchemeId::EcdsaP384 => DigitalSignatureFormDescriptor::EcdsaP384,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => {
            DigitalSignatureFormDescriptor::CompositeMlDsa87P384
        }
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => {
            DigitalSignatureFormDescriptor::CompositeMlDsa65P384
        }
    }
}

fn lift_signature_error(
    operation: SubmissionOperationKind,
    source: signature_port::error::SignatureError,
    signed_intent: SignedIntentProduct,
) -> SubmissionError {
    match PaymasterSubmissionError::from_signature_error(PaymasterFromSignatureErrorParams {
        operation,
        source,
        unconsumed_signed_intent: Some(signed_intent),
    }) {
        Ok(err) => {
            emit_error_event(
                err.disposition(),
                err.recovery_action(),
                err.category(),
                "inner_signature_error",
            );
            err.into_submission_error()
        }
        Err(build_err) => {
            let recovered = build_err.into_unconsumed_signed_intent();
            make_pre_effect_err(operation, recovered, "signature_error_lift_failed")
        }
    }
}

struct SignatureVerifyRequest<'a> {
    operation: SubmissionOperationKind,
    exec_key: ExecutionStageIdempotencyKey,
    sig_id: SignatureIdentifier,
    scheme: SignatureSchemeId,
    key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    signature_bytes: &'a [u8],
    message_form: SignatureMessageFormDescriptor,
    layer_role: SignatureLayerRole,
    context_policy: SignatureContextPolicy,
    domain_context: &'a [u8],
    replay_binding: SignatureReplayBinding,
    required_replay_mode: Option<ReplayKeyingModeIdentifier>,
    message_bytes: Vec<u8>,
}

async fn verify_one_signature(
    adapter: &PaymasterSubmissionAdapter,
    req: SignatureVerifyRequest<'_>,
    signed_intent: SignedIntentProduct,
) -> Result<SignedIntentProduct, SubmissionError> {
    let Some(verifying_key) = adapter.verifying_keys.get(&req.key_commitment).cloned() else {
        return Ok(signed_intent);
    };

    let Ok(message) = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
        form_descriptor: req.message_form,
        view: SignatureMessageView {
            layer_role: req.layer_role,
            context_policy: req.context_policy,
            domain_context: req.domain_context.to_vec(),
            replay_binding: req.replay_binding,
            message_bytes: req.message_bytes,
        },
    }) else {
        return Err(make_pre_effect_err(
            req.operation,
            Some(signed_intent),
            "signature_message_build_failed",
        ));
    };
    let Ok(signature) = DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
        form_descriptor: digital_sig_form_for_scheme(req.scheme),
        view: DigitalSignatureView {
            scheme_id: req.scheme,
            usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
            layer_role: req.layer_role,
            context_policy: req.context_policy,
            signer_key_commitment: req.key_commitment,
            signature_bytes: req.signature_bytes.to_vec(),
        },
    }) else {
        return Err(make_pre_effect_err(
            req.operation,
            Some(signed_intent),
            "digital_signature_build_failed",
        ));
    };
    let Ok(plan_params) = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
        operation: SignatureOperationKind::Verify,
        layer_role: req.layer_role,
        context_policy: req.context_policy,
        declared_context_bounds: req.context_policy.context_byte_bounds(),
        required_replay_mode: req.required_replay_mode,
        disallowed_component_commitments: BTreeSet::new(),
    }) else {
        return Err(make_pre_effect_err(
            req.operation,
            Some(signed_intent),
            "signature_plan_build_failed",
        ));
    };

    let sig_span = tracing::info_span!(
        target: "adapter_submission_paymaster::adapter",
        "adapter_submission_paymaster.inner_signature",
        inner_family = "signature"
    );
    match call_signature(
        &adapter.deps.signature,
        SignatureCallParams {
            identifier: req.sig_id,
            plan_params,
        },
        SignatureCallPayload {
            idempotency_key: req.exec_key,
            input: SignatureCallInput::Verify(SignatureVerifyInput {
                verifying_key,
                message,
                signature,
            }),
        },
    )
    .instrument(sig_span)
    .await
    {
        Ok(_) => Ok(signed_intent),
        Err(sig_err) => Err(lift_signature_error(req.operation, sig_err, signed_intent)),
    }
}

struct IntentSignatureFields<'a> {
    scheme: SignatureSchemeId,
    key_commitment: [u8; BYTES64_IDENTIFIER_BYTES],
    sig_bytes: &'a [u8],
    nonce: IntentNonce,
    msg_form: SignatureMessageFormDescriptor,
    layer_role: SignatureLayerRole,
    context_policy: SignatureContextPolicy,
    domain_context: &'a [u8],
    message_bytes: Vec<u8>,
}

/// Verifies intent and optional sponsor signatures via `call_signature` inside a child `tracing` span (`CR-03@v4`, `LC07@v3`).
pub(super) async fn verify_intent_and_sponsor_signatures(
    adapter: &PaymasterSubmissionAdapter,
    operation: SubmissionOperationKind,
    exec_key: ExecutionStageIdempotencyKey,
    intent_view: &SignedIntentView,
    sponsorship: Option<(SponsorshipEnvelopeFormDescriptor, &SponsorshipEnvelopeView)>,
    signed_intent: SignedIntentProduct,
) -> Result<SignedIntentProduct, SubmissionError> {
    let intent_fields = match intent_view {
        SignedIntentView::EvmEip712(evm) => IntentSignatureFields {
            scheme: evm.signer_scheme,
            key_commitment: evm.signer_key_commitment,
            sig_bytes: &evm.signature_bytes,
            nonce: evm.intent_nonce,
            msg_form: SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
            layer_role: SignatureLayerRole::BaseChainAccountAndIntent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            domain_context: PAYMASTER_INTENT_SIG_DOMAIN_CONTEXT,
            message_bytes: evm.eip712_struct_hash.to_vec(),
        },
        SignedIntentView::PqNativeMlDsa87(pq) => IntentSignatureFields {
            scheme: pq.signer_scheme,
            key_commitment: pq.signer_key_commitment,
            sig_bytes: &pq.signature_bytes,
            nonce: pq.intent_nonce,
            msg_form: SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext,
            layer_role: SignatureLayerRole::ChainPqNativeIntent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            domain_context: PAYMASTER_INTENT_SIG_DOMAIN_CONTEXT,
            message_bytes: pq.unsigned_intent_digest.to_vec(),
        },
    };

    let Some(&intent_sig_id) = adapter.signature_identifiers.get(&intent_fields.scheme) else {
        return Err(make_value_refusal_err(
            operation,
            PaymasterSubmissionErrorKind::SponsorshipPolicy {
                fault: PaymasterSponsorshipPolicyFault::SponsorSignatureInvalid,
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: None,
                action_kind: None,
                chain_namespace: None,
            },
            ValueRefusalRecoveryAction::CorrectInputAndRetry,
            Some(signed_intent),
            "intent_signer_scheme_unwired",
        ));
    };

    let signed_intent = verify_one_signature(
        adapter,
        SignatureVerifyRequest {
            operation,
            exec_key,
            sig_id: intent_sig_id,
            scheme: intent_fields.scheme,
            key_commitment: intent_fields.key_commitment,
            signature_bytes: intent_fields.sig_bytes,
            message_form: intent_fields.msg_form,
            layer_role: intent_fields.layer_role,
            context_policy: intent_fields.context_policy,
            domain_context: intent_fields.domain_context,
            replay_binding: SignatureReplayBinding::ExplicitIntentCounter(intent_fields.nonce),
            required_replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
            message_bytes: intent_fields.message_bytes,
        },
        signed_intent,
    )
    .await?;

    if let Some((envelope_form, sp_view)) = sponsorship {
        let unsigned_frame = match sp_view.encode_unsigned_envelope_frame(envelope_form) {
            Ok(frame) => frame,
            Err(_) => {
                return Err(make_value_refusal_err(
                    operation,
                    PaymasterSubmissionErrorKind::SponsorshipPolicy {
                        fault: PaymasterSponsorshipPolicyFault::SponsorSignatureInvalid,
                        funding_mode: SubmissionFundingMode::Sponsored,
                        payment_class: None,
                        action_kind: None,
                        chain_namespace: Some(sp_view.chain_id.namespace()),
                    },
                    ValueRefusalRecoveryAction::CorrectInputAndRetry,
                    Some(signed_intent),
                    "sponsorship_unsigned_frame_failed",
                ));
            }
        };
        let Some(&sponsor_sig_id) = adapter.signature_identifiers.get(&sp_view.sponsor_scheme)
        else {
            return Err(make_value_refusal_err(
                operation,
                PaymasterSubmissionErrorKind::SponsorshipPolicy {
                    fault: PaymasterSponsorshipPolicyFault::SponsorSignatureInvalid,
                    funding_mode: SubmissionFundingMode::Sponsored,
                    payment_class: None,
                    action_kind: None,
                    chain_namespace: Some(sp_view.chain_id.namespace()),
                },
                ValueRefusalRecoveryAction::CorrectInputAndRetry,
                Some(signed_intent),
                "sponsor_scheme_unwired",
            ));
        };
        let (sp_msg_form, sp_layer_role) = match sp_view.chain_id.namespace() {
            Caip2ChainNamespace::Eip155 => (
                SignatureMessageFormDescriptor::BaseChainExplicitContextIntent,
                SignatureLayerRole::BaseChainAccountAndIntent,
            ),
            Caip2ChainNamespace::ChainPq => (
                SignatureMessageFormDescriptor::ChainPqNativeIntentNonEmptyContext,
                SignatureLayerRole::ChainPqNativeIntent,
            ),
        };
        return verify_one_signature(
            adapter,
            SignatureVerifyRequest {
                operation,
                exec_key,
                sig_id: sponsor_sig_id,
                scheme: sp_view.sponsor_scheme,
                key_commitment: sp_view.sponsor_key_commitment,
                signature_bytes: &sp_view.sponsor_signature,
                message_form: sp_msg_form,
                layer_role: sp_layer_role,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                domain_context: PAYMASTER_SPONSOR_SIG_DOMAIN_CONTEXT,
                replay_binding: SignatureReplayBinding::ExplicitIntentCounter(sp_view.intent_nonce),
                required_replay_mode: Some(ReplayKeyingModeIdentifier::IntentCounter),
                message_bytes: unsigned_frame,
            },
            signed_intent,
        )
        .await;
    }

    Ok(signed_intent)
}
