//! Output-descriptor, `decode_receipt`, single-use attachment custody, and determinism / `X33` `encode_unsigned_frame` verification for [`super::mock_producer`].

use protocol_products::deployment_identity::PrincipalIdReceiptParams;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherReceiptParams, SignedIntentProduct, SignedIntentReceiptParams,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorFormDescriptor, DidDocumentAnchorReceiptParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentReceiptParams,
};

use crate::declaration::{
    ChainFormsIdentifier, ChainFormsOperationKind, ChainFormsOperationOutputForms,
    ChainIntentTranscriptReceiptParams, ChainStatementTranscriptReceiptParams,
};
use crate::port::{
    ChainFormsOutput, IntentClaimVoucherAttachment, IntentSingleUseAttachments,
    StatementTranscriptBindingSummary,
};

use super::interface_contract::{
    ChainFormsProducerContractCheck, ChainFormsProducerContractError, ChainFormsReceiptDecodeError,
    InternalProducerUnitReturn,
};

pub(super) struct ProducerOutputCheckContext {
    pub(super) identifier: ChainFormsIdentifier,
    pub(super) check: ChainFormsProducerContractCheck,
    pub(super) operation: ChainFormsOperationKind,
    pub(super) expected_forms: ChainFormsOperationOutputForms,
}

pub(super) fn verify_output_pair(
    ctx: ProducerOutputCheckContext,
    first_out: ChainFormsOutput,
    second_out: ChainFormsOutput,
    expected_unsigned_attachments: Option<IntentSingleUseAttachments>,
    expected_extracted_signed: Option<SignedIntentProduct>,
) -> InternalProducerUnitReturn {
    let ProducerOutputCheckContext {
        identifier,
        check,
        operation,
        expected_forms,
    } = ctx;
    match (expected_forms, first_out, second_out) {
        (
            ChainFormsOperationOutputForms::DerivedPrincipal {
                principal_form,
                word_layout,
            },
            ChainFormsOutput::DerivePrincipal(o1),
            ChainFormsOutput::DerivePrincipal(o2),
        ) => {
            if o1.identity_form != identifier.identity_form()
                || o1.word_layout != word_layout
                || o1.derived_principal.form_descriptor() != principal_form
            {
                return Err(ChainFormsProducerContractError::EmittedDescriptorMismatch {
                    check,
                    identifier,
                    operation,
                });
            }
            o1.derived_principal
                .decode_receipt(PrincipalIdReceiptParams {
                    accepted_form: principal_form,
                })
                .map_err(
                    |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                        check,
                        identifier,
                        operation,
                        source: ChainFormsReceiptDecodeError::DeploymentIdentity(e),
                    },
                )?;
            o1.pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                })
                .map_err(
                    |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                        check,
                        identifier,
                        operation,
                        source: ChainFormsReceiptDecodeError::KeyAnchor(e),
                    },
                )?;
            o1.did_document_anchor
                .decode_receipt(DidDocumentAnchorReceiptParams {
                    accepted_form: DidDocumentAnchorFormDescriptor::OnChainJcsDigest,
                })
                .map_err(
                    |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                        check,
                        identifier,
                        operation,
                        source: ChainFormsReceiptDecodeError::KeyAnchor(e),
                    },
                )?;
            if o1 != o2 {
                return Err(
                    ChainFormsProducerContractError::NonDeterministicOutputOrTxid {
                        check,
                        identifier,
                        operation,
                    },
                );
            }
            Ok(())
        }
        (
            ChainFormsOperationOutputForms::StatementTranscript(transcript_form),
            ChainFormsOutput::EncodeStatementTranscript(o1),
            ChainFormsOutput::EncodeStatementTranscript(o2),
        ) => {
            if o1.transcript_form != transcript_form
                || o1.word_layout != identifier.word_layout()
                || o1.transcript.form_descriptor() != transcript_form
            {
                return Err(ChainFormsProducerContractError::EmittedDescriptorMismatch {
                    check,
                    identifier,
                    operation,
                });
            }
            o1.transcript
                .decode_receipt(ChainStatementTranscriptReceiptParams {
                    accepted_form: transcript_form,
                })
                .map_err(
                    |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                        check,
                        identifier,
                        operation,
                        source: ChainFormsReceiptDecodeError::TranscriptDeclaration(e),
                    },
                )?;
            match &o1.summary {
                StatementTranscriptBindingSummary::DeliverySettlement(s) => {
                    s.author_principal
                        .decode_receipt(PrincipalIdReceiptParams {
                            accepted_form: identifier.principal_form(),
                        })
                        .map_err(
                            |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                                check,
                                identifier,
                                operation,
                                source: ChainFormsReceiptDecodeError::DeploymentIdentity(e),
                            },
                        )?;
                }
                StatementTranscriptBindingSummary::RecipientPopRegistration(s) => {
                    s.registrant_pq_key_commitment
                        .decode_receipt(PqKeyCommitmentReceiptParams {
                            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
                        })
                        .map_err(
                            |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                                check,
                                identifier,
                                operation,
                                source: ChainFormsReceiptDecodeError::KeyAnchor(e),
                            },
                        )?;
                }
            }
            if o1 != o2 {
                return Err(
                    ChainFormsProducerContractError::NonDeterministicOutputOrTxid {
                        check,
                        identifier,
                        operation,
                    },
                );
            }
            Ok(())
        }
        (
            ChainFormsOperationOutputForms::UnsignedIntentTranscript(intent_form),
            ChainFormsOutput::EncodeUnsignedIntentTranscript(o1),
            ChainFormsOutput::EncodeUnsignedIntentTranscript(o2),
        ) => {
            if o1.intent_transcript_form != intent_form
                || o1.word_layout != identifier.word_layout()
                || o1.caip2_namespace != identifier.caip2_namespace()
                || o1.intent_transcript.form_descriptor() != intent_form
            {
                return Err(ChainFormsProducerContractError::EmittedDescriptorMismatch {
                    check,
                    identifier,
                    operation,
                });
            }
            o1.intent_transcript
                .decode_receipt(ChainIntentTranscriptReceiptParams {
                    accepted_form: intent_form,
                })
                .map_err(
                    |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                        check,
                        identifier,
                        operation,
                        source: ChainFormsReceiptDecodeError::TranscriptDeclaration(e),
                    },
                )?;
            if let IntentClaimVoucherAttachment::ClaimVoucher(ref v) =
                o1.returned_single_use_attachments.claim_voucher
            {
                v.decode_receipt(ClaimVoucherReceiptParams {
                    accepted_form: identifier.claim_voucher_form(),
                })
                .map_err(|e| {
                    ChainFormsProducerContractError::ReceiptConformanceFailed {
                        check,
                        identifier,
                        operation,
                        source: ChainFormsReceiptDecodeError::IntentOrVoucher(e),
                    }
                })?;
            }
            let Some(expected_att) = expected_unsigned_attachments else {
                return Err(
                    ChainFormsProducerContractError::SingleUseAttachmentLostOrMutated {
                        check,
                        identifier,
                        operation,
                    },
                );
            };
            if o1.returned_single_use_attachments != expected_att {
                return Err(
                    ChainFormsProducerContractError::SingleUseAttachmentLostOrMutated {
                        check,
                        identifier,
                        operation,
                    },
                );
            }
            if o1.intent_transcript != o2.intent_transcript {
                return Err(
                    ChainFormsProducerContractError::NonDeterministicOutputOrTxid {
                        check,
                        identifier,
                        operation,
                    },
                );
            }
            Ok(())
        }
        (
            ChainFormsOperationOutputForms::AssembledSignedIntent(signed_form),
            ChainFormsOutput::AssembleSignedIntent(o1),
            ChainFormsOutput::AssembleSignedIntent(o2),
        ) => {
            if o1.signed_intent_form != signed_form
                || o1.signed_intent.form_descriptor() != signed_form
                || o1.caip2_chain_id.namespace() != identifier.caip2_namespace()
            {
                return Err(ChainFormsProducerContractError::EmittedDescriptorMismatch {
                    check,
                    identifier,
                    operation,
                });
            }
            let v1 = o1
                .signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: signed_form,
                })
                .map_err(
                    |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                        check,
                        identifier,
                        operation,
                        source: ChainFormsReceiptDecodeError::IntentOrVoucher(e),
                    },
                )?;
            let v2 = o2
                .signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: signed_form,
                })
                .map_err(
                    |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                        check,
                        identifier,
                        operation,
                        source: ChainFormsReceiptDecodeError::IntentOrVoucher(e),
                    },
                )?;
            let frame1 = v1.encode_unsigned_frame().map_err(|e| {
                ChainFormsProducerContractError::ReceiptConformanceFailed {
                    check,
                    identifier,
                    operation,
                    source: ChainFormsReceiptDecodeError::IntentOrVoucher(e),
                }
            })?;
            let frame2 = v2.encode_unsigned_frame().map_err(|e| {
                ChainFormsProducerContractError::ReceiptConformanceFailed {
                    check,
                    identifier,
                    operation,
                    source: ChainFormsReceiptDecodeError::IntentOrVoucher(e),
                }
            })?;
            if frame1 != frame2 {
                return Err(
                    ChainFormsProducerContractError::NonDeterministicOutputOrTxid {
                        check,
                        identifier,
                        operation,
                    },
                );
            }
            Ok(())
        }
        (
            ChainFormsOperationOutputForms::ExtractedIntentTranscript(intent_form),
            ChainFormsOutput::ExtractSignedIntentTranscript(o1),
            ChainFormsOutput::ExtractSignedIntentTranscript(o2),
        ) => {
            let signed_form = identifier.signed_intent_form();
            if o1.intent_transcript_form != intent_form
                || o1.word_layout != identifier.word_layout()
                || o1.intent_transcript.form_descriptor() != intent_form
                || o1.signed_intent.form_descriptor() != signed_form
            {
                return Err(ChainFormsProducerContractError::EmittedDescriptorMismatch {
                    check,
                    identifier,
                    operation,
                });
            }
            o1.intent_transcript
                .decode_receipt(ChainIntentTranscriptReceiptParams {
                    accepted_form: intent_form,
                })
                .map_err(
                    |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                        check,
                        identifier,
                        operation,
                        source: ChainFormsReceiptDecodeError::TranscriptDeclaration(e),
                    },
                )?;
            o1.signed_intent
                .decode_receipt(SignedIntentReceiptParams {
                    accepted_form: signed_form,
                })
                .map_err(
                    |e| ChainFormsProducerContractError::ReceiptConformanceFailed {
                        check,
                        identifier,
                        operation,
                        source: ChainFormsReceiptDecodeError::IntentOrVoucher(e),
                    },
                )?;
            let Some(expected_si) = expected_extracted_signed else {
                return Err(
                    ChainFormsProducerContractError::SingleUseAttachmentLostOrMutated {
                        check,
                        identifier,
                        operation,
                    },
                );
            };
            if o1.signed_intent != expected_si {
                return Err(
                    ChainFormsProducerContractError::SingleUseAttachmentLostOrMutated {
                        check,
                        identifier,
                        operation,
                    },
                );
            }
            if o1.intent_transcript != o2.intent_transcript
                || o1.signer_summary != o2.signer_summary
            {
                return Err(
                    ChainFormsProducerContractError::NonDeterministicOutputOrTxid {
                        check,
                        identifier,
                        operation,
                    },
                );
            }
            Ok(())
        }
        (
            ChainFormsOperationOutputForms::DerivedPrincipal { .. }
            | ChainFormsOperationOutputForms::StatementTranscript(_)
            | ChainFormsOperationOutputForms::UnsignedIntentTranscript(_)
            | ChainFormsOperationOutputForms::AssembledSignedIntent(_)
            | ChainFormsOperationOutputForms::ExtractedIntentTranscript(_),
            ChainFormsOutput::DerivePrincipal(_)
            | ChainFormsOutput::EncodeStatementTranscript(_)
            | ChainFormsOutput::EncodeUnsignedIntentTranscript(_)
            | ChainFormsOutput::AssembleSignedIntent(_)
            | ChainFormsOutput::ExtractSignedIntentTranscript(_),
            ChainFormsOutput::DerivePrincipal(_)
            | ChainFormsOutput::EncodeStatementTranscript(_)
            | ChainFormsOutput::EncodeUnsignedIntentTranscript(_)
            | ChainFormsOutput::AssembleSignedIntent(_)
            | ChainFormsOutput::ExtractSignedIntentTranscript(_),
        ) => Err(ChainFormsProducerContractError::EmittedDescriptorMismatch {
            check,
            identifier,
            operation,
        }),
    }
}
