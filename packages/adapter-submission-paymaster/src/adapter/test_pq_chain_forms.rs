//! Test-only `IChainFormsPort` implementation for `ChainFormsIdentifier::Pq` while `concrete-chain-forms-pq/src/concrete` is plan-only.

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainIntentTranscriptConstructorParamsOverrides,
    ChainIntentTranscriptFormDescriptor, ChainWordLayout, build_chain_intent_transcript_product,
};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsMemberContext,
    ChainFormsPreEffectCause, ChainFormsPreEffectDisposition, ChainFormsRefusalDetail,
    ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};
use chain_forms_port::port::{
    AssembleSignedIntentParams, AssembleSignedIntentPayload, AssembleSignedIntentReturn,
    DerivePrincipalParams, DerivePrincipalPayload, DerivePrincipalReturn,
    EncodeStatementTranscriptParams, EncodeStatementTranscriptPayload,
    EncodeStatementTranscriptReturn, EncodeUnsignedIntentTranscriptParams,
    EncodeUnsignedIntentTranscriptPayload, EncodeUnsignedIntentTranscriptReturn,
    ExtractSignedIntentTranscriptInvocationEnvelope, ExtractSignedIntentTranscriptOutput,
    ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptReturn, ExtractedIntentSignerSummary, IChainFormsPort,
};
use protocol_products::deployment_identity::{
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainId, Caip2ChainIdConstructorParams, Caip2ChainNamespace, SignedIntentReceiptParams,
    SignedIntentView,
};

pub(super) struct TestPqChainFormsPort;

impl TestPqChainFormsPort {
    fn unsupported_op(
        operation: ChainFormsOperationKind,
        stage_key: StageIdempotencyKey,
    ) -> ChainFormsError {
        ChainFormsError::new(ChainFormsErrorParams {
            context: ChainFormsErrorContext {
                member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
                operation,
                stage_key: ChainFormsStageKeyContext::Bound(stage_key),
            },
            classification: ChainFormsFailureClassification::WithoutInputRecovery {
                disposition: ChainFormsDisposition::PreEffectFailure,
                cause: ChainFormsErrorCause::RefusalDetail(
                    ChainFormsRefusalDetail::KeyPayloadMismatch,
                ),
            },
        })
    }
}

impl IChainFormsPort for TestPqChainFormsPort {
    fn derive_principal(
        &self,
        _params: DerivePrincipalParams,
        payload: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn {
        Err(Self::unsupported_op(
            ChainFormsOperationKind::DerivePrincipal,
            payload.idempotency_key,
        ))
    }

    fn encode_statement_transcript(
        &self,
        _params: EncodeStatementTranscriptParams,
        payload: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn {
        Err(Self::unsupported_op(
            ChainFormsOperationKind::EncodeStatementTranscript,
            payload.idempotency_key,
        ))
    }

    fn encode_unsigned_intent_transcript(
        &self,
        _params: EncodeUnsignedIntentTranscriptParams,
        payload: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn {
        Err(Self::unsupported_op(
            ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
            payload.idempotency_key,
        ))
    }

    fn assemble_signed_intent(
        &self,
        _params: AssembleSignedIntentParams,
        payload: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn {
        Err(Self::unsupported_op(
            ChainFormsOperationKind::AssembleSignedIntent,
            payload.idempotency_key,
        ))
    }

    fn extract_signed_intent_transcript(
        &self,
        params: ExtractSignedIntentTranscriptParams,
        payload: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn {
        let ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(fresh) = payload.envelope else {
            return Err(Self::unsupported_op(
                ChainFormsOperationKind::ExtractSignedIntentTranscript,
                payload.idempotency_key,
            ));
        };
        let signed_intent = fresh.signed_intent;
        let view = match signed_intent.decode_receipt(SignedIntentReceiptParams {
            accepted_form: params.accepted_signed_intent_form,
        }) {
            Ok(SignedIntentView::PqNativeMlDsa87(pq)) => pq,
            Ok(SignedIntentView::EvmEip712(_)) | Err(_) => {
                return Err(ChainFormsError::new(ChainFormsErrorParams {
                    context: ChainFormsErrorContext {
                        member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
                        operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
                        stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
                    },
                    classification: ChainFormsFailureClassification::PreEffectRecovered {
                        disposition: ChainFormsPreEffectDisposition::ValueRefusal,
                        cause: ChainFormsPreEffectCause::KeyPayloadMismatch,
                        unconsumed_inputs: vec![ChainFormsSingleUseInput::SignedIntent(
                            signed_intent,
                        )],
                    },
                }));
            }
        };
        let caip2_chain_id = Caip2ChainId::try_new(Caip2ChainIdConstructorParams {
            namespace: Caip2ChainNamespace::ChainPq,
            chain_id: view.chain_id,
        })
        .unwrap_or_else(|err| unreachable!("valid pq chain id: {err}"));
        let target_contract = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
            view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: view.target_contract,
            }),
        })
        .unwrap_or_else(|err| unreachable!("valid pq target: {err}"));
        let acting_identity = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
            view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                bytes: view.acting_identity,
            }),
        })
        .unwrap_or_else(|err| unreachable!("valid pq acting: {err}"));
        let intent_transcript = build_chain_intent_transcript_product(
            ChainIntentTranscriptConstructorParamsOverrides {
                form_descriptor: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
                ..Default::default()
            },
        );
        Ok(ExtractSignedIntentTranscriptOutput {
            intent_transcript_form: ChainIntentTranscriptFormDescriptor::PqMlDsa87,
            word_layout: ChainWordLayout::PqWords512,
            intent_transcript,
            signer_summary: ExtractedIntentSignerSummary {
                caip2_chain_id,
                target_contract,
                acting_identity,
                action_kind: view.action_kind,
                intent_nonce: view.intent_nonce,
                expires_at_unix_seconds: view.expires_at_unix_seconds,
                signer_scheme: view.signer_scheme,
                signer_key_commitment_bytes: view.signer_key_commitment,
            },
            signed_intent,
        })
    }
}
