//! Canonical framing (`EvmAbiCodec`/`Canonical512WordCodec` + `call_chain_forms`), sponsor signature verification (`call_signature`), clock (`read_clock`/`wait_clock_retry`), and durable custody (`call_idempotency_store`) helpers for [`super::invoke`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, StageIdempotencyKey,
};
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    ByteLengthBounds, Canonical512WordCodec, Canonical512WordCodecConstructorParams,
    EncodeFrameParams, EncodeFramePayload, FieldDescriptor, FieldFrame,
    FieldFrameConstructorParams, FieldFrameSchema, FieldFrameSchemaConstructorParams, FieldValue,
    ICanonicalWordCodec,
};
use chain_forms_port::call::{
    ChainFormsCallDeps, ChainFormsCallParams, ChainFormsCallPayload, call_chain_forms,
};
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsPlanConstructorParams,
    ChainFormsPlanParams, ChainIntentTranscriptFormDescriptor, ChainUnsignedIntentInputForms,
    ChainWordLayout, ContentTermsFormExpectation, DeploymentAllocationSlotExpectation,
    HashCardFormExpectation, PaymentAssetFormExpectation,
};
use chain_forms_port::port::{
    ChainFormsInput, ChainFormsInvocationEnvelope, ChainFormsOperationParams,
    EncodeUnsignedIntentTranscriptInput, EncodeUnsignedIntentTranscriptParams,
    IntentClaimVoucherAttachment, IntentContentTermsAttachment,
    IntentDeploymentAllocationAttachment, IntentHashCardAttachment, IntentPaymentAssetAttachment,
    IntentPqCommitmentAttachment, IntentProtocolAttachments, IntentReleaseSetAttachment,
    IntentSingleUseAttachments, IntentStatementTranscriptAttachment,
};
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::deployment_identity::{
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView, ProtocolBytes64PrincipalView, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, ClaimVoucherFormDescriptor,
    SignedIntentProduct, SignedIntentView,
};
use protocol_products::key_commitment::SignatureSchemeId;
use signature_port::call::{
    SignatureCallDeps, SignatureCallInput, SignatureCallParams, SignatureCallPayload,
    call_signature,
};
use signature_port::declaration::{
    DigitalSignatureConstructorParams, DigitalSignatureFormDescriptor, DigitalSignatureProduct,
    DigitalSignatureView, SignatureContextPolicy, SignatureIdentifier, SignatureKeyUsageIsolation,
    SignatureLayerRole, SignatureMessageConstructorParams, SignatureMessageFormDescriptor,
    SignatureMessageProduct, SignatureMessageView, SignatureOperationKind, SignatureReplayBinding,
    SignatureStagePlanParams, SignatureStagePlanParamsInput, VerifyingKeyProduct,
};
use signature_port::port::SignatureVerifyInput;
use submission_port::declaration::{
    SponsorshipEnvelopeFormDescriptor, SponsorshipEnvelopeView, SubmissionOperationKind,
    SubmissionPlanParameters,
};
use submission_port::error::ValueRefusalRecoveryAction;
use tracing::Instrument;

use crate::error::{
    RelayerSubmissionCause, RelayerSubmissionError, RelayerSubmissionErrorOutcome,
    RelayerSubmissionErrorParams,
};

use super::interface::RelayerTransportBackend;
use super::telemetry::create_inner_call_span;

const SPONSOR_SIG_DOMAIN_CONTEXT: &[u8] = b"chaintorrent.relayer.sponsorship.v1";

pub(super) fn signature_identifier_for_scheme(scheme: SignatureSchemeId) -> SignatureIdentifier {
    match scheme {
        SignatureSchemeId::MlDsa87 => SignatureIdentifier::MlDsa87,
        SignatureSchemeId::MlDsa65 => SignatureIdentifier::MlDsa65,
        SignatureSchemeId::Ed25519 => SignatureIdentifier::Ed25519,
        SignatureSchemeId::Secp256k1 => SignatureIdentifier::Secp256k1,
        SignatureSchemeId::EcdsaP256 => SignatureIdentifier::P256,
        SignatureSchemeId::EcdsaP384 => SignatureIdentifier::P384,
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => {
            SignatureIdentifier::CompositeMlDsa87P384
        }
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => {
            SignatureIdentifier::CompositeMlDsa65P384
        }
    }
}

pub(super) fn digital_sig_form_for_scheme(
    scheme: SignatureSchemeId,
) -> DigitalSignatureFormDescriptor {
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

fn empty_protocol_attachments() -> IntentProtocolAttachments {
    IntentProtocolAttachments {
        release_compatibility_set: IntentReleaseSetAttachment::Unconstrained,
        hash_card: IntentHashCardAttachment::Unattached,
        content_terms: IntentContentTermsAttachment::Unattached,
        payment_asset: IntentPaymentAssetAttachment::Unattached,
        statement_transcript: IntentStatementTranscriptAttachment::Unattached,
        pq_key_commitment: IntentPqCommitmentAttachment::Unattached,
    }
}

fn empty_single_use_attachments() -> IntentSingleUseAttachments {
    IntentSingleUseAttachments {
        deployment_allocation: IntentDeploymentAllocationAttachment::Absent,
        claim_voucher: IntentClaimVoucherAttachment::Absent,
    }
}

/// Frames the signed intent canonically via `EvmAbiCodec` (`Eip155`) or `Canonical512WordCodec` (`ChainPq`) and exercises `call_chain_forms` where registered (`CR-09@v4`, `LC-13@v3`).
pub(super) fn frame_intent_canonically(
    chain_forms_deps: &ChainFormsCallDeps,
    stage_key: StageIdempotencyKey,
    intent_view: &SignedIntentView,
    plan_params: &SubmissionPlanParameters,
    signed_intent: SignedIntentProduct,
) -> Result<(Vec<u8>, SignedIntentProduct), RelayerSubmissionError> {
    let make_framing_err = |si: SignedIntentProduct| {
        RelayerSubmissionError::new(RelayerSubmissionErrorParams {
            operation: plan_params.operation_kind(),
            stage_idempotency_key: Some(stage_key),
            cause: RelayerSubmissionCause::SponsorshipFormRejected {
                envelope_form: plan_params.sponsorship_envelope_form(),
                quota_form: plan_params.quota_allowance_form(),
                chain_namespace: plan_params.target_chain_id().namespace(),
            },
            outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                unconsumed_signed_intent: Some(si),
            },
        })
    };

    match intent_view {
        SignedIntentView::EvmEip712(evm) => {
            let max_bytes = plan_params.max_call_payload_bytes();
            let schema = match FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
                descriptors: vec![
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Bytes20,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes,
                    }),
                ],
                max_encoded_bytes: max_bytes.saturating_add(512),
            }) {
                Ok(s) => s,
                Err(_) => return Err(make_framing_err(signed_intent)),
            };
            let frame = match FieldFrame::try_new(FieldFrameConstructorParams {
                fields: vec![
                    FieldValue::Uint64(evm.chain_id),
                    FieldValue::Bytes20(evm.target_contract),
                    FieldValue::Bytes20(evm.acting_identity),
                    FieldValue::Uint64(evm.intent_nonce.counter()),
                    FieldValue::Bytes(evm.call_payload.clone()),
                ],
            }) {
                Ok(f) => f,
                Err(_) => return Err(make_framing_err(signed_intent)),
            };
            let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
            let encoded = match codec.encode_frame(
                EncodeFrameParams { schema },
                EncodeFramePayload { frame: &frame },
            ) {
                Ok(enc) => enc.bytes,
                Err(_) => return Err(make_framing_err(signed_intent)),
            };
            if chain_forms_deps
                .members
                .contains_key(&ChainFormsIdentifier::Evm)
            {
                let span =
                    create_inner_call_span("chain_forms", "encode_unsigned_intent_transcript");
                let _entered = span.enter();
                let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: evm.target_contract,
                    }),
                });
                let acting_identity = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: evm.acting_identity,
                    }),
                });
                let caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                    namespace: Caip2ChainNamespace::Eip155,
                    chain_id: evm.chain_id,
                });
                if let (Ok(tc), Ok(ai), Ok(cid)) =
                    (target_contract, acting_identity, caip2_chain_id)
                {
                    let cf_plan =
                        ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
                            identifier: ChainFormsIdentifier::Evm,
                            release_compatibility_form:
                                ReleaseCompatibilitySetFormDescriptor::DualStage,
                            expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
                            expected_hash_card_form: HashCardFormExpectation::Unconstrained,
                            expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
                            expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
                        });
                    let input_forms = ChainUnsignedIntentInputForms {
                        caip2_namespace: Caip2ChainNamespace::Eip155,
                        word_layout: ChainWordLayout::EvmWords256,
                        target_contract_form: PrincipalIdFormDescriptor::EvmBytes20,
                        acting_identity_form: PrincipalIdFormDescriptor::EvmBytes20,
                        action_kind: evm.action_kind,
                        replay_mode: evm.intent_nonce.replay_mode(),
                        allocation_slot: DeploymentAllocationSlotExpectation::Absent,
                        hash_card_form: HashCardFormExpectation::Unconstrained,
                        content_terms_form: ContentTermsFormExpectation::Unconstrained,
                        payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
                        claim_voucher_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                    };
                    let cf_res = call_chain_forms(
                        chain_forms_deps,
                        ChainFormsCallParams {
                            identifier: ChainFormsIdentifier::Evm,
                            operation_params:
                                ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
                                    EncodeUnsignedIntentTranscriptParams {
                                        plan_params: cf_plan,
                                        input_forms,
                                        expected_intent_transcript_form:
                                            ChainIntentTranscriptFormDescriptor::EvmEip712,
                                    },
                                ),
                        },
                        ChainFormsCallPayload {
                            idempotency_key: stage_key,
                            envelope: ChainFormsInvocationEnvelope::Fresh(
                                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                                    EncodeUnsignedIntentTranscriptInput {
                                        caip2_chain_id: cid,
                                        target_contract: tc,
                                        acting_identity: ai,
                                        action_kind: evm.action_kind,
                                        intent_nonce: evm.intent_nonce,
                                        expires_at_unix_seconds: evm.expires_at_unix_seconds,
                                        call_payload: evm.call_payload.clone(),
                                        protocol_attachments: empty_protocol_attachments(),
                                        single_use_attachments: empty_single_use_attachments(),
                                    },
                                )),
                            ),
                        },
                    );
                    if let Err(cf_err) = cf_res {
                        return Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
                            operation: plan_params.operation_kind(),
                            stage_idempotency_key: Some(stage_key),
                            cause: RelayerSubmissionCause::ChainFormsPort {
                                operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
                                source: Box::new(cf_err),
                            },
                            outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                                recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                                unconsumed_signed_intent: Some(signed_intent),
                            },
                        }));
                    }
                }
            }
            Ok((encoded, signed_intent))
        }
        SignedIntentView::PqNativeMlDsa87(pq) => {
            let max_bytes = plan_params.max_call_payload_bytes();
            let schema = match FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
                descriptors: vec![
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 1,
                        max_bytes,
                    }),
                ],
                max_encoded_bytes: max_bytes.saturating_add(1_024),
            }) {
                Ok(s) => s,
                Err(_) => return Err(make_framing_err(signed_intent)),
            };
            let frame = match FieldFrame::try_new(FieldFrameConstructorParams {
                fields: vec![
                    FieldValue::Uint64(pq.chain_id),
                    FieldValue::Bytes64(pq.target_contract),
                    FieldValue::Bytes64(pq.acting_identity),
                    FieldValue::Uint64(pq.intent_nonce.counter()),
                    FieldValue::Bytes(pq.call_payload.clone()),
                ],
            }) {
                Ok(f) => f,
                Err(_) => return Err(make_framing_err(signed_intent)),
            };
            let codec = Canonical512WordCodec::new(Canonical512WordCodecConstructorParams);
            let encoded = match codec.encode_frame(
                EncodeFrameParams { schema },
                EncodeFramePayload { frame: &frame },
            ) {
                Ok(enc) => enc.bytes,
                Err(_) => return Err(make_framing_err(signed_intent)),
            };
            if chain_forms_deps
                .members
                .contains_key(&ChainFormsIdentifier::Pq)
            {
                let span =
                    create_inner_call_span("chain_forms", "encode_unsigned_intent_transcript");
                let _entered = span.enter();
                let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: pq.target_contract,
                    }),
                });
                let acting_identity = PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: pq.acting_identity,
                    }),
                });
                let caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
                    namespace: Caip2ChainNamespace::ChainPq,
                    chain_id: pq.chain_id,
                });
                if let (Ok(tc), Ok(ai), Ok(cid)) =
                    (target_contract, acting_identity, caip2_chain_id)
                {
                    let cf_plan =
                        ChainFormsPlanParams::for_identifier(ChainFormsPlanConstructorParams {
                            identifier: ChainFormsIdentifier::Pq,
                            release_compatibility_form:
                                ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
                            expected_settlement_tier_floor: SettlementTierIdentifier::Soft,
                            expected_hash_card_form: HashCardFormExpectation::Unconstrained,
                            expected_content_terms_form: ContentTermsFormExpectation::Unconstrained,
                            expected_payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
                        });
                    let input_forms = ChainUnsignedIntentInputForms {
                        caip2_namespace: Caip2ChainNamespace::ChainPq,
                        word_layout: ChainWordLayout::PqWords512,
                        target_contract_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                        acting_identity_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                        action_kind: pq.action_kind,
                        replay_mode: pq.intent_nonce.replay_mode(),
                        allocation_slot: DeploymentAllocationSlotExpectation::Absent,
                        hash_card_form: HashCardFormExpectation::Unconstrained,
                        content_terms_form: ContentTermsFormExpectation::Unconstrained,
                        payment_asset_form: PaymentAssetFormExpectation::Unconstrained,
                        claim_voucher_form: ClaimVoucherFormDescriptor::PqPureMlDsa87,
                    };
                    let cf_res = call_chain_forms(
                        chain_forms_deps,
                        ChainFormsCallParams {
                            identifier: ChainFormsIdentifier::Pq,
                            operation_params:
                                ChainFormsOperationParams::EncodeUnsignedIntentTranscript(
                                    EncodeUnsignedIntentTranscriptParams {
                                        plan_params: cf_plan,
                                        input_forms,
                                        expected_intent_transcript_form:
                                            ChainIntentTranscriptFormDescriptor::PqMlDsa87,
                                    },
                                ),
                        },
                        ChainFormsCallPayload {
                            idempotency_key: stage_key,
                            envelope: ChainFormsInvocationEnvelope::Fresh(
                                ChainFormsInput::EncodeUnsignedIntentTranscript(Box::new(
                                    EncodeUnsignedIntentTranscriptInput {
                                        caip2_chain_id: cid,
                                        target_contract: tc,
                                        acting_identity: ai,
                                        action_kind: pq.action_kind,
                                        intent_nonce: pq.intent_nonce,
                                        expires_at_unix_seconds: pq.expires_at_unix_seconds,
                                        call_payload: pq.call_payload.clone(),
                                        protocol_attachments: empty_protocol_attachments(),
                                        single_use_attachments: empty_single_use_attachments(),
                                    },
                                )),
                            ),
                        },
                    );
                    if let Err(cf_err) = cf_res {
                        return Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
                            operation: plan_params.operation_kind(),
                            stage_idempotency_key: Some(stage_key),
                            cause: RelayerSubmissionCause::ChainFormsPort {
                                operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
                                source: Box::new(cf_err),
                            },
                            outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                                recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                                unconsumed_signed_intent: Some(signed_intent),
                            },
                        }));
                    }
                }
            }
            Ok((encoded, signed_intent))
        }
    }
}

/// Verifies `SponsorshipEnvelopeView::encode_unsigned_envelope_frame` and invokes `call_signature` when a sponsor verifying key is resolved (`CR-03@v4`, `LC07@v3`).
pub(super) async fn verify_sponsorship_envelope_signature(
    signature_deps: &SignatureCallDeps,
    transport: &RelayerTransportBackend,
    exec_key: ExecutionStageIdempotencyKey,
    envelope_form: SponsorshipEnvelopeFormDescriptor,
    sponsorship_view: &SponsorshipEnvelopeView,
    operation: SubmissionOperationKind,
    signed_intent: SignedIntentProduct,
) -> Result<SignedIntentProduct, RelayerSubmissionError> {
    let stage_key = exec_key.into_stage_idempotency_key();
    let unsigned_frame = match sponsorship_view.encode_unsigned_envelope_frame(envelope_form) {
        Ok(frame) => frame,
        Err(_) => {
            return Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
                operation,
                stage_idempotency_key: Some(stage_key),
                cause: RelayerSubmissionCause::SponsorshipFormRejected {
                    envelope_form: Some(envelope_form),
                    quota_form: None,
                    chain_namespace: sponsorship_view.chain_id.namespace(),
                },
                outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                    recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                    unconsumed_signed_intent: Some(signed_intent),
                },
            }));
        }
    };

    let resolved_vk: Option<VerifyingKeyProduct> = match transport {
        RelayerTransportBackend::LiveTls13 => None,
        #[cfg(any(test, feature = "test-support"))]
        RelayerTransportBackend::Injected(injected) => {
            injected.resolve_sponsor_verifying_key(&sponsorship_view.sponsor_key_commitment)
        }
    };

    if let Some(verifying_key) = resolved_vk {
        let sig_id = signature_identifier_for_scheme(sponsorship_view.sponsor_scheme);
        let sig_form = digital_sig_form_for_scheme(sponsorship_view.sponsor_scheme);
        let msg = SignatureMessageProduct::try_new(SignatureMessageConstructorParams {
            form_descriptor: SignatureMessageFormDescriptor::HandshakeAndContentNonEmptyContext,
            view: SignatureMessageView {
                layer_role: SignatureLayerRole::HandshakeAndContent,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                domain_context: SPONSOR_SIG_DOMAIN_CONTEXT.to_vec(),
                replay_binding: SignatureReplayBinding::LayerScopedNoCounter,
                message_bytes: unsigned_frame,
            },
        });
        let sig = DigitalSignatureProduct::try_new(DigitalSignatureConstructorParams {
            form_descriptor: sig_form,
            view: DigitalSignatureView {
                scheme_id: sponsorship_view.sponsor_scheme,
                usage_isolation: SignatureKeyUsageIsolation::SingleSchemeIsolated,
                layer_role: SignatureLayerRole::HandshakeAndContent,
                context_policy: SignatureContextPolicy::RequiredNonEmpty,
                signer_key_commitment: sponsorship_view.sponsor_key_commitment,
                signature_bytes: sponsorship_view.sponsor_signature.clone(),
            },
        });
        let sig_plan = SignatureStagePlanParams::try_new(SignatureStagePlanParamsInput {
            operation: SignatureOperationKind::Verify,
            layer_role: SignatureLayerRole::HandshakeAndContent,
            context_policy: SignatureContextPolicy::RequiredNonEmpty,
            declared_context_bounds: SignatureContextPolicy::RequiredNonEmpty.context_byte_bounds(),
            required_replay_mode: None,
            disallowed_component_commitments: BTreeSet::new(),
        });
        if let (Ok(message), Ok(signature), Ok(plan_params)) = (msg, sig, sig_plan) {
            let verify_res = call_signature(
                signature_deps,
                SignatureCallParams {
                    identifier: sig_id,
                    plan_params,
                },
                SignatureCallPayload {
                    idempotency_key: exec_key,
                    input: SignatureCallInput::Verify(SignatureVerifyInput {
                        verifying_key,
                        message,
                        signature,
                    }),
                },
            )
            .instrument(create_inner_call_span("signature", "verify"))
            .await;
            if let Err(sig_err) = verify_res {
                return Err(RelayerSubmissionError::new(RelayerSubmissionErrorParams {
                    operation,
                    stage_idempotency_key: Some(stage_key),
                    cause: RelayerSubmissionCause::SignaturePort {
                        operation: SignatureOperationKind::Verify,
                        source: Box::new(sig_err),
                    },
                    outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
                        recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
                        unconsumed_signed_intent: Some(signed_intent),
                    },
                }));
            }
        }
    }

    Ok(signed_intent)
}

/// Builds a value-refusal `SponsorshipFormRejected` error carrying the unconsumed signed intent.
pub(super) fn sponsorship_refusal(
    plan: &SubmissionPlanParameters,
    stage_key: StageIdempotencyKey,
    envelope_form: Option<SponsorshipEnvelopeFormDescriptor>,
    quota_form: Option<submission_port::declaration::QuotaAllowanceFormDescriptor>,
    signed_intent: SignedIntentProduct,
) -> RelayerSubmissionError {
    RelayerSubmissionError::new(RelayerSubmissionErrorParams {
        operation: plan.operation_kind(),
        stage_idempotency_key: Some(stage_key),
        cause: RelayerSubmissionCause::SponsorshipFormRejected {
            envelope_form,
            quota_form,
            chain_namespace: plan.target_chain_id().namespace(),
        },
        outcome: RelayerSubmissionErrorOutcome::ValueRefusal {
            recovery_action: ValueRefusalRecoveryAction::CorrectInputAndRetry,
            unconsumed_signed_intent: Some(signed_intent),
        },
    })
}
