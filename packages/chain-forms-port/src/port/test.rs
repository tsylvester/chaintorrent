//! Unit tests for [`super`] cohesive `dyn IChainFormsPort` dynamic dispatch across all five synchronous operations and concrete-independent test port helper.

use std::sync::Arc;

use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, SignedIntentFormDescriptor,
    build_caip2_chain_id,
};

use crate::declaration::{
    ChainDeliveryTranscriptFormDescriptor, ChainFormsIdentifier, ChainFormsOperationKind,
    ChainIdentityFormDescriptor, ChainIntentTranscriptFormDescriptor,
    ChainStatementTranscriptFormDescriptor, ChainWordLayout,
};
use crate::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsInputSlot,
    ChainFormsMemberContext, ChainFormsPreEffectCause, ChainFormsPreEffectDisposition,
    ChainFormsRefusalDetail, ChainFormsSingleUseInput, ChainFormsStageKeyContext,
    SampleChainFormsMemberError, SampleChainFormsMemberErrorOverrides,
    build_sample_chain_forms_member_error,
};

use super::{
    AssembleSignedIntentInvocationEnvelope, AssembleSignedIntentOutputOverrides,
    AssembleSignedIntentParams, AssembleSignedIntentParamsOverrides, AssembleSignedIntentPayload,
    AssembleSignedIntentPayloadOverrides, AssembleSignedIntentReturn, DerivePrincipalInput,
    DerivePrincipalInvocationEnvelope, DerivePrincipalOutputOverrides, DerivePrincipalParams,
    DerivePrincipalParamsOverrides, DerivePrincipalPayload, DerivePrincipalPayloadOverrides,
    DerivePrincipalReturn, EncodeStatementTranscriptInvocationEnvelope,
    EncodeStatementTranscriptOutputOverrides, EncodeStatementTranscriptParams,
    EncodeStatementTranscriptParamsOverrides, EncodeStatementTranscriptPayload,
    EncodeStatementTranscriptPayloadOverrides, EncodeStatementTranscriptReturn,
    EncodeUnsignedIntentTranscriptInputOverrides, EncodeUnsignedIntentTranscriptInvocationEnvelope,
    EncodeUnsignedIntentTranscriptOutputOverrides, EncodeUnsignedIntentTranscriptParams,
    EncodeUnsignedIntentTranscriptParamsOverrides, EncodeUnsignedIntentTranscriptPayload,
    EncodeUnsignedIntentTranscriptPayloadOverrides, EncodeUnsignedIntentTranscriptReturn,
    ExtractSignedIntentTranscriptInputOverrides, ExtractSignedIntentTranscriptInvocationEnvelope,
    ExtractSignedIntentTranscriptOutputOverrides, ExtractSignedIntentTranscriptParams,
    ExtractSignedIntentTranscriptParamsOverrides, ExtractSignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptPayloadOverrides, ExtractSignedIntentTranscriptReturn,
    ExtractedIntentSignerSummaryOverrides, IChainFormsPort, IntentClaimVoucherAttachment,
    IntentDeploymentAllocationAttachment, IntentSingleUseAttachments,
    PqPrincipalBindingInputOverrides, build_assemble_signed_intent_output,
    build_assemble_signed_intent_params, build_assemble_signed_intent_payload,
    build_derive_principal_output, build_derive_principal_params, build_derive_principal_payload,
    build_encode_statement_transcript_output, build_encode_statement_transcript_params,
    build_encode_statement_transcript_payload, build_encode_unsigned_intent_transcript_input,
    build_encode_unsigned_intent_transcript_output, build_encode_unsigned_intent_transcript_params,
    build_encode_unsigned_intent_transcript_payload, build_extract_signed_intent_transcript_input,
    build_extract_signed_intent_transcript_output, build_extract_signed_intent_transcript_params,
    build_extract_signed_intent_transcript_payload, build_extracted_intent_signer_summary,
    build_pq_principal_binding_input,
};

pub(super) struct DeterministicTestChainFormsPort {
    pub(super) member: ChainFormsIdentifier,
}

fn collect_single_use_attachments(
    attachments: IntentSingleUseAttachments,
) -> Vec<ChainFormsSingleUseInput> {
    let mut recovered = Vec::new();
    match attachments.deployment_allocation {
        IntentDeploymentAllocationAttachment::Absent => {}
        IntentDeploymentAllocationAttachment::SingleUseAllocation(wrapper) => {
            recovered.push(ChainFormsSingleUseInput::BoundaryWrapper(wrapper));
        }
    }
    match attachments.claim_voucher {
        IntentClaimVoucherAttachment::Absent => {}
        IntentClaimVoucherAttachment::ClaimVoucher(voucher) => {
            recovered.push(ChainFormsSingleUseInput::ClaimVoucher(voucher));
        }
    }
    recovered
}

fn stateless_resume_refusal(
    member: ChainFormsIdentifier,
    operation: ChainFormsOperationKind,
    idempotency_key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
) -> ChainFormsError {
    ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(member),
            operation,
            stage_key: ChainFormsStageKeyContext::Bound(idempotency_key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::PreEffectFailure,
            cause: ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch),
        },
    })
}

impl IChainFormsPort for DeterministicTestChainFormsPort {
    fn derive_principal(
        &self,
        params: DerivePrincipalParams,
        payload: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn {
        match payload.envelope {
            DerivePrincipalInvocationEnvelope::ResumeByKey => Err(stateless_resume_refusal(
                self.member,
                ChainFormsOperationKind::DerivePrincipal,
                payload.idempotency_key,
            )),
            DerivePrincipalInvocationEnvelope::Fresh(input) => {
                let matches_member = match (&input, self.member) {
                    (DerivePrincipalInput::EvmAccount(_), ChainFormsIdentifier::Evm)
                    | (DerivePrincipalInput::PqNativePrincipal(_), ChainFormsIdentifier::Pq) => {
                        params.expected_identity_form == self.member.identity_form()
                    }
                    (DerivePrincipalInput::EvmAccount(_), ChainFormsIdentifier::Pq)
                    | (DerivePrincipalInput::PqNativePrincipal(_), ChainFormsIdentifier::Evm) => {
                        false
                    }
                };
                if !matches_member {
                    return Err(ChainFormsError::new(ChainFormsErrorParams {
                        context: ChainFormsErrorContext {
                            member: ChainFormsMemberContext::Selected(self.member),
                            operation: ChainFormsOperationKind::DerivePrincipal,
                            stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
                        },
                        classification: ChainFormsFailureClassification::WithoutInputRecovery {
                            disposition: ChainFormsDisposition::ValueRefusal,
                            cause: ChainFormsErrorCause::from_member_error(
                                build_sample_chain_forms_member_error(
                                    SampleChainFormsMemberErrorOverrides {
                                        code: Some(4_201),
                                        detail: Some("principal derivation member mismatch"),
                                    },
                                ),
                            ),
                        },
                    }));
                }
                Ok(build_derive_principal_output(
                    DerivePrincipalOutputOverrides {
                        identity_form: Some(self.member.identity_form()),
                        word_layout: Some(self.member.word_layout()),
                        ..DerivePrincipalOutputOverrides::default()
                    },
                ))
            }
        }
    }

    fn encode_statement_transcript(
        &self,
        params: EncodeStatementTranscriptParams,
        payload: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn {
        match payload.envelope {
            EncodeStatementTranscriptInvocationEnvelope::ResumeByKey => {
                Err(stateless_resume_refusal(
                    self.member,
                    ChainFormsOperationKind::EncodeStatementTranscript,
                    payload.idempotency_key,
                ))
            }
            EncodeStatementTranscriptInvocationEnvelope::Fresh(_input) => {
                if params.expected_transcript_form.chain_forms_identifier() != self.member {
                    return Err(ChainFormsError::new(ChainFormsErrorParams {
                        context: ChainFormsErrorContext {
                            member: ChainFormsMemberContext::Selected(self.member),
                            operation: ChainFormsOperationKind::EncodeStatementTranscript,
                            stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
                        },
                        classification: ChainFormsFailureClassification::WithoutInputRecovery {
                            disposition: ChainFormsDisposition::ValueRefusal,
                            cause: ChainFormsErrorCause::RefusalDetail(
                                ChainFormsRefusalDetail::ReceiptFormRefusal {
                                    expected_slot: ChainFormsInputSlot::StatementTranscript,
                                },
                            ),
                        },
                    }));
                }
                Ok(build_encode_statement_transcript_output(
                    EncodeStatementTranscriptOutputOverrides {
                        transcript_form: Some(params.expected_transcript_form),
                        word_layout: Some(self.member.word_layout()),
                        ..EncodeStatementTranscriptOutputOverrides::default()
                    },
                ))
            }
        }
    }

    fn encode_unsigned_intent_transcript(
        &self,
        params: EncodeUnsignedIntentTranscriptParams,
        payload: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn {
        match payload.envelope {
            EncodeUnsignedIntentTranscriptInvocationEnvelope::ResumeByKey => {
                Err(stateless_resume_refusal(
                    self.member,
                    ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
                    payload.idempotency_key,
                ))
            }
            EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(boxed_input) => {
                let input = *boxed_input;
                if input.caip2_chain_id.namespace() != self.member.caip2_namespace()
                    || params.expected_intent_transcript_form
                        != self.member.intent_transcript_form()
                {
                    let unconsumed_inputs =
                        collect_single_use_attachments(input.single_use_attachments);
                    return Err(ChainFormsError::new(ChainFormsErrorParams {
                        context: ChainFormsErrorContext {
                            member: ChainFormsMemberContext::Selected(self.member),
                            operation: ChainFormsOperationKind::EncodeUnsignedIntentTranscript,
                            stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
                        },
                        classification: ChainFormsFailureClassification::PreEffectRecovered {
                            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
                            cause: ChainFormsPreEffectCause::ReceiptFormRefusal {
                                expected_slot: ChainFormsInputSlot::Caip2ChainId,
                            },
                            unconsumed_inputs,
                        },
                    }));
                }
                Ok(build_encode_unsigned_intent_transcript_output(
                    EncodeUnsignedIntentTranscriptOutputOverrides {
                        intent_transcript_form: Some(self.member.intent_transcript_form()),
                        word_layout: Some(self.member.word_layout()),
                        caip2_namespace: Some(self.member.caip2_namespace()),
                        returned_single_use_attachments: Some(input.single_use_attachments),
                        ..EncodeUnsignedIntentTranscriptOutputOverrides::default()
                    },
                ))
            }
        }
    }

    fn assemble_signed_intent(
        &self,
        params: AssembleSignedIntentParams,
        payload: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn {
        match payload.envelope {
            AssembleSignedIntentInvocationEnvelope::ResumeByKey => Err(stateless_resume_refusal(
                self.member,
                ChainFormsOperationKind::AssembleSignedIntent,
                payload.idempotency_key,
            )),
            AssembleSignedIntentInvocationEnvelope::Fresh(_input) => {
                if params.expected_signed_intent_form != self.member.signed_intent_form() {
                    return Err(ChainFormsError::new(ChainFormsErrorParams {
                        context: ChainFormsErrorContext {
                            member: ChainFormsMemberContext::Selected(self.member),
                            operation: ChainFormsOperationKind::AssembleSignedIntent,
                            stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
                        },
                        classification: ChainFormsFailureClassification::WithoutInputRecovery {
                            disposition: ChainFormsDisposition::ValueRefusal,
                            cause: ChainFormsErrorCause::RefusalDetail(
                                ChainFormsRefusalDetail::ReceiptFormRefusal {
                                    expected_slot: ChainFormsInputSlot::UnsignedIntentTranscript,
                                },
                            ),
                        },
                    }));
                }
                Ok(build_assemble_signed_intent_output(
                    AssembleSignedIntentOutputOverrides {
                        signed_intent_form: Some(self.member.signed_intent_form()),
                        ..AssembleSignedIntentOutputOverrides::default()
                    },
                ))
            }
        }
    }

    fn extract_signed_intent_transcript(
        &self,
        params: ExtractSignedIntentTranscriptParams,
        payload: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn {
        match payload.envelope {
            ExtractSignedIntentTranscriptInvocationEnvelope::ResumeByKey => {
                Err(stateless_resume_refusal(
                    self.member,
                    ChainFormsOperationKind::ExtractSignedIntentTranscript,
                    payload.idempotency_key,
                ))
            }
            ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(input) => {
                if input.signed_intent.form_descriptor() != params.accepted_signed_intent_form
                    || params.accepted_signed_intent_form != self.member.signed_intent_form()
                {
                    return Err(ChainFormsError::new(ChainFormsErrorParams {
                        context: ChainFormsErrorContext {
                            member: ChainFormsMemberContext::Selected(self.member),
                            operation: ChainFormsOperationKind::ExtractSignedIntentTranscript,
                            stage_key: ChainFormsStageKeyContext::Bound(payload.idempotency_key),
                        },
                        classification: ChainFormsFailureClassification::PreEffectRecovered {
                            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
                            cause: ChainFormsPreEffectCause::ReceiptFormRefusal {
                                expected_slot: ChainFormsInputSlot::SignedIntent,
                            },
                            unconsumed_inputs: vec![ChainFormsSingleUseInput::SignedIntent(
                                input.signed_intent,
                            )],
                        },
                    }));
                }
                let caip2_chain_id = match self.member {
                    ChainFormsIdentifier::Evm => {
                        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::Eip155),
                            chain_id: Some(8_453),
                        })
                    }
                    ChainFormsIdentifier::Pq => {
                        build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
                            namespace: Some(Caip2ChainNamespace::ChainPq),
                            chain_id: Some(512_001),
                        })
                    }
                };
                Ok(build_extract_signed_intent_transcript_output(
                    ExtractSignedIntentTranscriptOutputOverrides {
                        intent_transcript_form: Some(self.member.intent_transcript_form()),
                        word_layout: Some(self.member.word_layout()),
                        signer_summary: Some(build_extracted_intent_signer_summary(
                            ExtractedIntentSignerSummaryOverrides {
                                caip2_chain_id: Some(caip2_chain_id),
                                ..ExtractedIntentSignerSummaryOverrides::default()
                            },
                        )),
                        signed_intent: Some(input.signed_intent),
                        ..ExtractSignedIntentTranscriptOutputOverrides::default()
                    },
                ))
            }
        }
    }
}

/// Covers: CR-09@v2, LC-13, BS32, BS33@v2
/// Contract: Arc<dyn IChainFormsPort> dispatches all five cohesive synchronous operations across shared references, returning Chain_PQ 512-bit / CAIP-2 chainpq outputs on matching Fresh inputs, downcasting opaque member errors on mismatched inputs, and refusing stateless ResumeByKey fail-closed.
/// Arrange: an Arc<dyn IChainFormsPort> wrapping DeterministicTestChainFormsPort for ChainFormsIdentifier::Pq, matching Chain_PQ Fresh payloads across all five operations, one cross-chain EvmAccount DerivePrincipalPayload, and one ResumeByKey EncodeStatementTranscriptPayload.
/// Act: invoke all five trait methods on &dyn IChainFormsPort for the Fresh Chain_PQ payloads plus the cross-chain EvmAccount and ResumeByKey payloads.
/// Assert: all five Fresh Chain_PQ calls return PqWords512 / ChainPq / ProtocolBytes64 outputs, the cross-chain EvmAccount call returns the whole expected ValueRefusal ChainFormsError whose opaque source downcasts to SampleChainFormsMemberError(4201), and ResumeByKey returns the whole expected PreEffectFailure KeyPayloadMismatch ChainFormsError.
#[test]
fn arc_dyn_chain_forms_port_dispatches_all_five_operations_synchronously() {
    // Arrange
    let port: Arc<dyn IChainFormsPort> = Arc::new(DeterministicTestChainFormsPort {
        member: ChainFormsIdentifier::Pq,
    });
    let shared_port = Arc::clone(&port);
    let derive_params = build_derive_principal_params(DerivePrincipalParamsOverrides {
        expected_identity_form: Some(ChainIdentityFormDescriptor::PqBytes64Native),
        ..DerivePrincipalParamsOverrides::default()
    });
    let derive_fresh = build_derive_principal_payload(DerivePrincipalPayloadOverrides {
        envelope: Some(DerivePrincipalInvocationEnvelope::Fresh(
            DerivePrincipalInput::PqNativePrincipal(build_pq_principal_binding_input(
                PqPrincipalBindingInputOverrides::default(),
            )),
        )),
        ..DerivePrincipalPayloadOverrides::default()
    });
    let derive_mismatch =
        build_derive_principal_payload(DerivePrincipalPayloadOverrides::default());
    let mismatch_stage_key = derive_mismatch.idempotency_key;
    let statement_params =
        build_encode_statement_transcript_params(EncodeStatementTranscriptParamsOverrides {
            expected_transcript_form: Some(ChainStatementTranscriptFormDescriptor::Delivery(
                ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive,
            )),
            ..EncodeStatementTranscriptParamsOverrides::default()
        });
    let statement_fresh = build_encode_statement_transcript_payload(
        EncodeStatementTranscriptPayloadOverrides::default(),
    );
    let statement_resume =
        build_encode_statement_transcript_payload(EncodeStatementTranscriptPayloadOverrides {
            envelope: Some(EncodeStatementTranscriptInvocationEnvelope::ResumeByKey),
            ..EncodeStatementTranscriptPayloadOverrides::default()
        });
    let resume_stage_key = statement_resume.idempotency_key;
    let unsigned_params = build_encode_unsigned_intent_transcript_params(
        EncodeUnsignedIntentTranscriptParamsOverrides {
            expected_intent_transcript_form: Some(ChainIntentTranscriptFormDescriptor::PqMlDsa87),
            ..EncodeUnsignedIntentTranscriptParamsOverrides::default()
        },
    );
    let unsigned_fresh = build_encode_unsigned_intent_transcript_payload(
        EncodeUnsignedIntentTranscriptPayloadOverrides {
            envelope: Some(EncodeUnsignedIntentTranscriptInvocationEnvelope::Fresh(
                Box::new(build_encode_unsigned_intent_transcript_input(
                    EncodeUnsignedIntentTranscriptInputOverrides {
                        caip2_chain_id: Some(build_caip2_chain_id(
                            Caip2ChainIdConstructorParamsOverrides {
                                namespace: Some(Caip2ChainNamespace::ChainPq),
                                chain_id: Some(512_001),
                            },
                        )),
                        ..EncodeUnsignedIntentTranscriptInputOverrides::default()
                    },
                )),
            )),
            ..EncodeUnsignedIntentTranscriptPayloadOverrides::default()
        },
    );
    let assemble_params =
        build_assemble_signed_intent_params(AssembleSignedIntentParamsOverrides {
            expected_signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            ..AssembleSignedIntentParamsOverrides::default()
        });
    let assemble_fresh =
        build_assemble_signed_intent_payload(AssembleSignedIntentPayloadOverrides::default());
    let extract_params = build_extract_signed_intent_transcript_params(
        ExtractSignedIntentTranscriptParamsOverrides {
            accepted_signed_intent_form: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            ..ExtractSignedIntentTranscriptParamsOverrides::default()
        },
    );
    let extract_fresh = build_extract_signed_intent_transcript_payload(
        ExtractSignedIntentTranscriptPayloadOverrides {
            envelope: Some(ExtractSignedIntentTranscriptInvocationEnvelope::Fresh(
                build_extract_signed_intent_transcript_input(
                    ExtractSignedIntentTranscriptInputOverrides {
                        signed_intent: Some(
                            protocol_products::intent_and_voucher_forms::build_signed_intent_product(
                                protocol_products::intent_and_voucher_forms::SignedIntentConstructorParamsOverrides {
                                    form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
                                    view: None,
                                },
                            ),
                        ),
                    },
                ),
            )),
            ..ExtractSignedIntentTranscriptPayloadOverrides::default()
        },
    );

    // Act
    let derived = shared_port
        .derive_principal(derive_params, derive_fresh)
        .expect("matching Chain_PQ derive_principal succeeds");
    let mismatch_err = shared_port
        .derive_principal(derive_params, derive_mismatch)
        .expect_err("cross-chain EvmAccount on Pq member fails closed");
    let statement_out = shared_port
        .encode_statement_transcript(statement_params, statement_fresh)
        .expect("matching Chain_PQ encode_statement_transcript succeeds");
    let resume_err = shared_port
        .encode_statement_transcript(statement_params, statement_resume)
        .expect_err("stateless ResumeByKey fails closed");
    let unsigned_out = shared_port
        .encode_unsigned_intent_transcript(unsigned_params, unsigned_fresh)
        .expect("matching Chain_PQ encode_unsigned_intent_transcript succeeds");
    let assembled_out = shared_port
        .assemble_signed_intent(assemble_params, assemble_fresh)
        .expect("matching Chain_PQ assemble_signed_intent succeeds");
    let extracted_out = shared_port
        .extract_signed_intent_transcript(extract_params, extract_fresh)
        .expect("matching Chain_PQ extract_signed_intent_transcript succeeds");

    // Assert
    assert_eq!(derived.word_layout, ChainWordLayout::PqWords512);
    assert_eq!(
        derived.derived_principal.form_descriptor(),
        PrincipalIdFormDescriptor::ProtocolBytes64
    );
    assert_eq!(statement_out.word_layout, ChainWordLayout::PqWords512);
    assert_eq!(
        statement_out.transcript_form,
        ChainStatementTranscriptFormDescriptor::Delivery(
            ChainDeliveryTranscriptFormDescriptor::PqAlternativeDConjunctive
        )
    );
    assert_eq!(unsigned_out.word_layout, ChainWordLayout::PqWords512);
    assert_eq!(unsigned_out.caip2_namespace, Caip2ChainNamespace::ChainPq);
    assert_eq!(
        assembled_out.signed_intent_form,
        SignedIntentFormDescriptor::PqNativeMlDsa87
    );
    assert_eq!(extracted_out.word_layout, ChainWordLayout::PqWords512);
    assert_eq!(
        extracted_out.signer_summary.caip2_chain_id.namespace(),
        Caip2ChainNamespace::ChainPq
    );
    let expected_member_err =
        build_sample_chain_forms_member_error(SampleChainFormsMemberErrorOverrides {
            code: Some(4_201),
            detail: Some("principal derivation member mismatch"),
        });
    let expected_mismatch_outer = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            operation: ChainFormsOperationKind::DerivePrincipal,
            stage_key: ChainFormsStageKeyContext::Bound(mismatch_stage_key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            cause: ChainFormsErrorCause::from_member_error(expected_member_err.clone()),
        },
    });
    assert_eq!(mismatch_err, expected_mismatch_outer);
    assert_eq!(
        mismatch_err.downcast_member_source::<SampleChainFormsMemberError>(),
        Some(&expected_member_err)
    );
    let expected_resume_outer = ChainFormsError::new(ChainFormsErrorParams {
        context: ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(ChainFormsIdentifier::Pq),
            operation: ChainFormsOperationKind::EncodeStatementTranscript,
            stage_key: ChainFormsStageKeyContext::Bound(resume_stage_key),
        },
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::PreEffectFailure,
            cause: ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch),
        },
    });
    assert_eq!(resume_err, expected_resume_outer);
} // arc_dyn_chain_forms_port_dispatches_all_five_operations_synchronously
