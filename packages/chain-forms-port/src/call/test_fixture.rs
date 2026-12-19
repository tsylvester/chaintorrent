//! Deterministic `#[cfg(test)]` reference `IChainFormsPort` implementation and targeted fault modes exercising [`super::call_chain_forms`], [`super::run_chain_forms_producer_contract`], and [`super::run_chain_forms_consumer_contract`].

#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicU8, Ordering};

use boundary_wrappers::idempotency_primitives::StageIdempotencyKey;
use protocol_products::compatibility_suite::CompatibilityStatementReceiptParams;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorReceiptParams, DidDocumentAnchorView, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentConstructorParamsOverrides, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentReceiptParams, PqKeyCommitmentView, build_pq_key_commitment,
};

use crate::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use crate::declaration::{
    ChainFormsDeclaration, ChainFormsIdentifier, ChainFormsOperationInputForms,
    ChainFormsOperationKind,
};
use crate::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorContext,
    ChainFormsErrorParams, ChainFormsFailureClassification, ChainFormsInputSlot,
    ChainFormsMemberContext, ChainFormsPreEffectCause, ChainFormsPreEffectDisposition,
    ChainFormsRefusalDetail, ChainFormsSingleUseInput, ChainFormsStageKeyContext,
    SampleChainFormsMemberError,
};
use crate::port::{
    AssembleSignedIntentParams, AssembleSignedIntentPayload, AssembleSignedIntentReturn,
    DerivePrincipalInput, DerivePrincipalInvocationEnvelope, DerivePrincipalOutput,
    DerivePrincipalParams, DerivePrincipalPayload, DerivePrincipalReturn,
    EncodeStatementTranscriptParams, EncodeStatementTranscriptPayload,
    EncodeStatementTranscriptReturn, EncodeUnsignedIntentTranscriptParams,
    EncodeUnsignedIntentTranscriptPayload, EncodeUnsignedIntentTranscriptReturn,
    ExtractSignedIntentTranscriptParams, ExtractSignedIntentTranscriptPayload,
    ExtractSignedIntentTranscriptReturn, IChainFormsPort,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum TestPortFaultMode {
    Compliant,
    MemberFailure(SampleChainFormsMemberError),
    WrongOutputDescriptor,
    ReceiptDecodeFailure,
    DropSingleUseAttachment,
    NonDeterministicOutput,
    AdmitOutOfBoundOrMalformed,
    WrongErrorDisposition,
    DropRecoveredSingleUseOnError,
}

pub(super) struct ReferenceTestChainFormsPort {
    pub(super) member: ChainFormsIdentifier,
    pub(super) fault: TestPortFaultMode,
    pub(super) counter: AtomicU8,
}

impl ReferenceTestChainFormsPort {
    pub(super) const fn compliant(member: ChainFormsIdentifier) -> Self {
        Self {
            member,
            fault: TestPortFaultMode::Compliant,
            counter: AtomicU8::new(1),
        }
    }

    pub(super) const fn with_fault(member: ChainFormsIdentifier, fault: TestPortFaultMode) -> Self {
        Self {
            member,
            fault,
            counter: AtomicU8::new(1),
        }
    }

    pub(super) fn context(
        &self,
        operation: ChainFormsOperationKind,
        stage_key: StageIdempotencyKey,
    ) -> ChainFormsErrorContext {
        ChainFormsErrorContext {
            member: ChainFormsMemberContext::Selected(self.member),
            operation,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        }
    }

    pub(super) fn resume_error(
        &self,
        operation: ChainFormsOperationKind,
        stage_key: StageIdempotencyKey,
    ) -> ChainFormsError {
        let disposition = match self.fault {
            TestPortFaultMode::WrongErrorDisposition => {
                ChainFormsDisposition::SettledPostEffectFailure
            }
            TestPortFaultMode::Compliant
            | TestPortFaultMode::MemberFailure(_)
            | TestPortFaultMode::WrongOutputDescriptor
            | TestPortFaultMode::ReceiptDecodeFailure
            | TestPortFaultMode::DropSingleUseAttachment
            | TestPortFaultMode::NonDeterministicOutput
            | TestPortFaultMode::AdmitOutOfBoundOrMalformed
            | TestPortFaultMode::DropRecoveredSingleUseOnError => {
                ChainFormsDisposition::PreEffectFailure
            }
        };
        ChainFormsError::new(ChainFormsErrorParams {
            context: self.context(operation, stage_key),
            classification: ChainFormsFailureClassification::WithoutInputRecovery {
                disposition,
                cause: ChainFormsErrorCause::RefusalDetail(
                    ChainFormsRefusalDetail::KeyPayloadMismatch,
                ),
            },
        })
    }

    pub(super) fn value_refusal_with_recovery(
        &self,
        operation: ChainFormsOperationKind,
        stage_key: StageIdempotencyKey,
        slot: ChainFormsInputSlot,
        recovered: Vec<ChainFormsSingleUseInput>,
    ) -> ChainFormsError {
        match self.fault {
            TestPortFaultMode::WrongErrorDisposition => {
                ChainFormsError::new(ChainFormsErrorParams {
                    context: self.context(operation, stage_key),
                    classification: ChainFormsFailureClassification::WithoutInputRecovery {
                        disposition: ChainFormsDisposition::SettledPostEffectFailure,
                        cause: ChainFormsErrorCause::RefusalDetail(
                            ChainFormsRefusalDetail::ReceiptFormRefusal {
                                expected_slot: slot,
                            },
                        ),
                    },
                })
            }
            TestPortFaultMode::DropRecoveredSingleUseOnError => {
                ChainFormsError::new(ChainFormsErrorParams {
                    context: self.context(operation, stage_key),
                    classification: ChainFormsFailureClassification::WithoutInputRecovery {
                        disposition: ChainFormsDisposition::ValueRefusal,
                        cause: ChainFormsErrorCause::RefusalDetail(
                            ChainFormsRefusalDetail::ReceiptFormRefusal {
                                expected_slot: slot,
                            },
                        ),
                    },
                })
            }
            TestPortFaultMode::Compliant
            | TestPortFaultMode::MemberFailure(_)
            | TestPortFaultMode::WrongOutputDescriptor
            | TestPortFaultMode::ReceiptDecodeFailure
            | TestPortFaultMode::DropSingleUseAttachment
            | TestPortFaultMode::NonDeterministicOutput
            | TestPortFaultMode::AdmitOutOfBoundOrMalformed => {
                ChainFormsError::new(ChainFormsErrorParams {
                    context: self.context(operation, stage_key),
                    classification: ChainFormsFailureClassification::PreEffectRecovered {
                        disposition: ChainFormsPreEffectDisposition::ValueRefusal,
                        cause: ChainFormsPreEffectCause::ReceiptFormRefusal {
                            expected_slot: slot,
                        },
                        unconsumed_inputs: recovered,
                    },
                })
            }
        }
    }

    pub(super) fn member_source_error(
        &self,
        operation: ChainFormsOperationKind,
        stage_key: StageIdempotencyKey,
        err: SampleChainFormsMemberError,
        recovered: Vec<ChainFormsSingleUseInput>,
    ) -> ChainFormsError {
        ChainFormsError::new(ChainFormsErrorParams {
            context: self.context(operation, stage_key),
            classification: ChainFormsFailureClassification::PreEffectRecovered {
                disposition: ChainFormsPreEffectDisposition::ValueRefusal,
                cause: ChainFormsPreEffectCause::from_member_error(err),
                unconsumed_inputs: recovered,
            },
        })
    }

    pub(super) fn next_jitter_or(&self, deterministic_byte: u8) -> u8 {
        match self.fault {
            TestPortFaultMode::NonDeterministicOutput => {
                let raw = self.counter.fetch_add(1, Ordering::Relaxed);
                if raw == 0 { 1 } else { raw }
            }
            TestPortFaultMode::Compliant
            | TestPortFaultMode::MemberFailure(_)
            | TestPortFaultMode::WrongOutputDescriptor
            | TestPortFaultMode::ReceiptDecodeFailure
            | TestPortFaultMode::DropSingleUseAttachment
            | TestPortFaultMode::AdmitOutOfBoundOrMalformed
            | TestPortFaultMode::WrongErrorDisposition
            | TestPortFaultMode::DropRecoveredSingleUseOnError => {
                if deterministic_byte == 0 {
                    0x5A
                } else {
                    deterministic_byte
                }
            }
        }
    }

    fn handle_derive_principal(
        &self,
        params: DerivePrincipalParams,
        payload: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn {
        let op = ChainFormsOperationKind::DerivePrincipal;
        let stage_key = payload.idempotency_key;
        let DerivePrincipalInvocationEnvelope::Fresh(input) = payload.envelope else {
            return Err(self.resume_error(op, stage_key));
        };
        if let TestPortFaultMode::MemberFailure(ref err) = self.fault {
            return Err(self.member_source_error(op, stage_key, err.clone(), Vec::new()));
        }
        if accept_chain_forms(
            &ChainFormsAcceptanceDeps,
            ChainFormsAcceptanceParams {
                declaration: ChainFormsDeclaration::for_identifier(self.member),
                plan_params: params.plan_params,
            },
            ChainFormsAcceptancePayload {
                input_forms: ChainFormsOperationInputForms::DerivePrincipal(params.input_forms),
                single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
            },
        )
        .is_err()
            || !self
                .member
                .admits_compatibility_statement_form(params.expected_compatibility_form)
            || !params
                .plan_params
                .release_compatibility_form
                .admits_statement_form(params.expected_compatibility_form)
            || params.expected_identity_form != self.member.identity_form()
        {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::CompatibilitySuite,
                Vec::new(),
            ));
        }

        let (compat, pq_commitment, did_anchor, hk_byte) = match (&params.input_forms, input) {
            (
                crate::declaration::ChainIdentityInputForms::EvmBytes20(forms),
                DerivePrincipalInput::EvmAccount(evm),
            ) => {
                if evm.compatibility_statement.form_descriptor()
                    != params.expected_compatibility_form
                {
                    return Err(self.value_refusal_with_recovery(
                        op,
                        stage_key,
                        ChainFormsInputSlot::CompatibilitySuite,
                        Vec::new(),
                    ));
                }
                let hk_res = evm.handshake_key_commitment.decode_receipt(
                    HandshakeKeyCommitmentReceiptParams {
                        accepted_form: forms.handshake_commitment_form,
                    },
                );
                let h_byte = match hk_res {
                    Ok(view) => view.commitment[0],
                    Err(_)
                        if matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed) =>
                    {
                        0x33
                    }
                    Err(_) => {
                        return Err(self.value_refusal_with_recovery(
                            op,
                            stage_key,
                            ChainFormsInputSlot::HandshakeKeyCommitment,
                            Vec::new(),
                        ));
                    }
                };
                (
                    evm.compatibility_statement,
                    evm.pq_key_commitment,
                    evm.did_document_anchor,
                    h_byte,
                )
            }
            (
                crate::declaration::ChainIdentityInputForms::PqBytes64Native(_),
                DerivePrincipalInput::PqNativePrincipal(pq),
            ) => {
                if pq.compatibility_statement.form_descriptor()
                    != params.expected_compatibility_form
                {
                    return Err(self.value_refusal_with_recovery(
                        op,
                        stage_key,
                        ChainFormsInputSlot::CompatibilitySuite,
                        Vec::new(),
                    ));
                }
                (
                    pq.compatibility_statement,
                    pq.pq_key_commitment,
                    pq.did_document_anchor,
                    0x44,
                )
            }
            (
                crate::declaration::ChainIdentityInputForms::EvmBytes20(_),
                DerivePrincipalInput::PqNativePrincipal(_),
            )
            | (
                crate::declaration::ChainIdentityInputForms::PqBytes64Native(_),
                DerivePrincipalInput::EvmAccount(_),
            ) => {
                return Err(self.value_refusal_with_recovery(
                    op,
                    stage_key,
                    ChainFormsInputSlot::HandshakeKeyCommitment,
                    Vec::new(),
                ));
            }
        };

        let compat_res = compat.decode_receipt(CompatibilityStatementReceiptParams {
            accepted_form: params.expected_compatibility_form,
        });
        if compat_res.is_err()
            && !matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed)
        {
            return Err(self.value_refusal_with_recovery(
                op,
                stage_key,
                ChainFormsInputSlot::CompatibilitySuite,
                Vec::new(),
            ));
        }

        let pq_byte = match pq_commitment.decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        }) {
            Ok(PqKeyCommitmentView::InitialAnchor(v)) => v.commitment[0],
            Ok(PqKeyCommitmentView::RotationGuarded(v)) => v.new_commitment[0],
            Err(_) if matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed) => 0x55,
            Err(_) => {
                return Err(self.value_refusal_with_recovery(
                    op,
                    stage_key,
                    ChainFormsInputSlot::PqKeyCommitment,
                    Vec::new(),
                ));
            }
        };

        let did_byte = match did_anchor.decode_receipt(DidDocumentAnchorReceiptParams {
            accepted_form: params.input_forms.did_anchor_form(),
        }) {
            Ok(DidDocumentAnchorView::OnChainJcsDigest(v)) => v.jcs_anchor_digest[0],
            Ok(DidDocumentAnchorView::W3cCidRfc9964AkpProfile(v)) => v.jcs_anchor_digest[0],
            Ok(DidDocumentAnchorView::W3cCidMultikeyDocument(v)) => v.jcs_anchor_digest[0],
            Err(_) if matches!(self.fault, TestPortFaultMode::AdmitOutOfBoundOrMalformed) => 0x66,
            Err(_) => {
                return Err(self.value_refusal_with_recovery(
                    op,
                    stage_key,
                    ChainFormsInputSlot::DidDocumentAnchor,
                    Vec::new(),
                ));
            }
        };

        let fill = self.next_jitter_or(hk_byte ^ pq_byte ^ did_byte);
        let derived_principal = match self.member.principal_form() {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
                    view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
                        bytes: [fill; EVM_PRINCIPAL_ID_BYTES],
                    }),
                })
                .expect("non-zero 20-byte principal encodes")
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                PrincipalId::try_new(PrincipalIdConstructorParams {
                    form_descriptor: PrincipalIdFormDescriptor::ProtocolBytes64,
                    view: PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView {
                        bytes: [fill; BYTES64_IDENTIFIER_BYTES],
                    }),
                })
                .expect("non-zero 64-byte principal encodes")
            }
        };

        let word_layout = if matches!(self.fault, TestPortFaultMode::WrongOutputDescriptor) {
            match self.member.word_layout() {
                crate::declaration::ChainWordLayout::EvmWords256 => {
                    crate::declaration::ChainWordLayout::PqWords512
                }
                crate::declaration::ChainWordLayout::PqWords512 => {
                    crate::declaration::ChainWordLayout::EvmWords256
                }
            }
        } else {
            self.member.word_layout()
        };

        let out_pq_commitment = if matches!(self.fault, TestPortFaultMode::ReceiptDecodeFailure) {
            build_pq_key_commitment(PqKeyCommitmentConstructorParamsOverrides {
                form_descriptor: Some(PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87),
                view: None,
            })
        } else {
            pq_commitment
        };

        Ok(DerivePrincipalOutput {
            identity_form: params.expected_identity_form,
            word_layout,
            derived_principal,
            pq_key_commitment: out_pq_commitment,
            did_document_anchor: did_anchor,
        })
    }
}

impl IChainFormsPort for ReferenceTestChainFormsPort {
    fn derive_principal(
        &self,
        params: DerivePrincipalParams,
        payload: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn {
        self.handle_derive_principal(params, payload)
    }

    fn encode_statement_transcript(
        &self,
        params: EncodeStatementTranscriptParams,
        payload: EncodeStatementTranscriptPayload,
    ) -> EncodeStatementTranscriptReturn {
        self.handle_encode_statement_transcript(params, payload)
    }

    fn encode_unsigned_intent_transcript(
        &self,
        params: EncodeUnsignedIntentTranscriptParams,
        payload: EncodeUnsignedIntentTranscriptPayload,
    ) -> EncodeUnsignedIntentTranscriptReturn {
        self.handle_encode_unsigned_intent_transcript(params, payload)
    }

    fn assemble_signed_intent(
        &self,
        params: AssembleSignedIntentParams,
        payload: AssembleSignedIntentPayload,
    ) -> AssembleSignedIntentReturn {
        self.handle_assemble_signed_intent(params, payload)
    }

    fn extract_signed_intent_transcript(
        &self,
        params: ExtractSignedIntentTranscriptParams,
        payload: ExtractSignedIntentTranscriptPayload,
    ) -> ExtractSignedIntentTranscriptReturn {
        self.handle_extract_signed_intent_transcript(params, payload)
    }
}
