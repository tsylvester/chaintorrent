//! `IChainFormsPort::derive_principal` implementation for [`EvmChainFormsConcrete`] (`CR-09`, `LC-13`, `BS33`, `X33`).

use std::time::Instant;

use canonical_codec::field_frame::{ByteLengthBounds, FieldDescriptor, FieldValue};
use chain_forms_port::acceptance::{
    ChainFormsAcceptanceDeps, ChainFormsAcceptanceParams, ChainFormsAcceptancePayload,
    ChainFormsSingleUseInspection, accept_chain_forms,
};
use chain_forms_port::declaration::{
    ChainFormsOperationInputForms, ChainFormsOperationKind, ChainFormsOperationOutputForms,
    ChainIdentityFormDescriptor, ChainIdentityInputForms, ChainWordLayout,
};
use chain_forms_port::error::ChainFormsInputSlot;
use chain_forms_port::port::{
    DerivePrincipalInput, DerivePrincipalInvocationEnvelope, DerivePrincipalOutput,
    DerivePrincipalParams, DerivePrincipalPayload, DerivePrincipalReturn,
};
use protocol_products::compatibility_suite::{
    CompatibilityStatementReceiptParams, SuiteChainFormsIdentifier,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdFormDescriptor,
    CompatibilitySuiteIdReceiptParams, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdView,
};
use protocol_products::key_commitment::{
    DidDocumentAnchorReceiptParams, DidDocumentAnchorView, HandshakeKeyCommitmentReceiptParams,
    PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
};

use crate::error::{EvmChainFormsErrorDetail, EvmCodecStage};

use super::interface::{
    EVM_PRINCIPAL_DERIVATION_DOMAIN_TAG, EvmChainFormsConcrete, InternalConcreteReturn,
};
use super::support::{
    acceptance_slot_for_refusal, build_member_value_refusal_error, build_resume_by_key_error,
    emit_success_event, encode_evm_abi_frame, enter_operation_span, keccak256_bytes32,
};

const PRINCIPAL_PREIMAGE_MAX_ABI_BYTES: usize = 512;

fn principal_derivation_refusal(
    slot: ChainFormsInputSlot,
    actual_byte_length: usize,
) -> EvmChainFormsErrorDetail {
    EvmChainFormsErrorDetail::PrincipalDerivation {
        slot,
        expected_byte_length: EVM_PRINCIPAL_ID_BYTES,
        actual_byte_length,
    }
}

impl EvmChainFormsConcrete {
    pub(super) fn handle_derive_principal(
        &self,
        params: DerivePrincipalParams,
        payload: DerivePrincipalPayload,
    ) -> DerivePrincipalReturn {
        let operation = ChainFormsOperationKind::DerivePrincipal;
        let stage_key = payload.idempotency_key;
        let span = enter_operation_span(operation, stage_key);
        let _entered = span.enter();
        let started_at = Instant::now();

        let DerivePrincipalInvocationEnvelope::Fresh(input) = payload.envelope else {
            return Err(build_resume_by_key_error(started_at, operation, stage_key));
        };

        match self.derive_principal_fresh(params, input) {
            Ok(output) => {
                emit_success_event(started_at, operation, output.identity_form.name());
                Ok(output)
            }
            Err(detail) => Err(build_member_value_refusal_error(
                started_at,
                operation,
                stage_key,
                detail,
                Vec::new(),
            )),
        }
    }

    fn derive_principal_fresh(
        &self,
        params: DerivePrincipalParams,
        input: DerivePrincipalInput,
    ) -> InternalConcreteReturn<DerivePrincipalOutput> {
        let DerivePrincipalInput::EvmAccount(binding) = input else {
            return Err(principal_derivation_refusal(
                ChainFormsInputSlot::HandshakeKeyCommitment,
                BYTES64_IDENTIFIER_BYTES,
            ));
        };
        if params.expected_identity_form != ChainIdentityFormDescriptor::EvmBytes20 {
            return Err(principal_derivation_refusal(
                ChainFormsInputSlot::HandshakeKeyCommitment,
                BYTES64_IDENTIFIER_BYTES,
            ));
        }
        let ChainIdentityInputForms::EvmBytes20(forms) = params.input_forms else {
            return Err(principal_derivation_refusal(
                ChainFormsInputSlot::HandshakeKeyCommitment,
                BYTES64_IDENTIFIER_BYTES,
            ));
        };
        if binding.compatibility_statement.form_descriptor() != params.expected_compatibility_form
            || !self
                .declaration
                .admits_compatibility_statement_form(params.expected_compatibility_form)
            || !params
                .plan_params
                .release_compatibility_form
                .admits_statement_form(params.expected_compatibility_form)
        {
            return Err(principal_derivation_refusal(
                ChainFormsInputSlot::CompatibilitySuite,
                0,
            ));
        }
        if binding.handshake_key_commitment.form_descriptor() != forms.handshake_commitment_form {
            return Err(principal_derivation_refusal(
                ChainFormsInputSlot::HandshakeKeyCommitment,
                0,
            ));
        }
        if binding.pq_key_commitment.form_descriptor() != forms.pq_anchor_form {
            return Err(principal_derivation_refusal(
                ChainFormsInputSlot::PqKeyCommitment,
                0,
            ));
        }
        if binding.did_document_anchor.form_descriptor() != forms.did_anchor_form {
            return Err(principal_derivation_refusal(
                ChainFormsInputSlot::DidDocumentAnchor,
                0,
            ));
        }

        let computed = accept_chain_forms(
            &ChainFormsAcceptanceDeps,
            ChainFormsAcceptanceParams {
                declaration: self.declaration.port_declaration(),
                plan_params: params.plan_params,
            },
            ChainFormsAcceptancePayload {
                input_forms: ChainFormsOperationInputForms::DerivePrincipal(params.input_forms),
                single_use_inspection: ChainFormsSingleUseInspection::FoldDeclarationOnly,
            },
        )
        .map_err(|source| EvmChainFormsErrorDetail::ReceiptAcceptance {
            slot: acceptance_slot_for_refusal(&source),
            source,
        })?;
        match computed {
            ChainFormsOperationOutputForms::DerivedPrincipal {
                principal_form: PrincipalIdFormDescriptor::EvmBytes20,
                word_layout: ChainWordLayout::EvmWords256,
            } => {}
            ChainFormsOperationOutputForms::DerivedPrincipal { .. }
            | ChainFormsOperationOutputForms::StatementTranscript(_)
            | ChainFormsOperationOutputForms::UnsignedIntentTranscript(_)
            | ChainFormsOperationOutputForms::AssembledSignedIntent(_)
            | ChainFormsOperationOutputForms::ExtractedIntentTranscript(_) => {
                return Err(principal_derivation_refusal(
                    ChainFormsInputSlot::HandshakeKeyCommitment,
                    BYTES64_IDENTIFIER_BYTES,
                ));
            }
        }

        let compat = binding
            .compatibility_statement
            .decode_receipt(CompatibilityStatementReceiptParams {
                accepted_form: params.expected_compatibility_form,
            })
            .map_err(|_| {
                principal_derivation_refusal(ChainFormsInputSlot::CompatibilitySuite, 0)
            })?;
        if compat.chain_forms() != SuiteChainFormsIdentifier::Evm
            || !self
                .declaration
                .admits_capability_choice(compat.capability_choice())
        {
            return Err(principal_derivation_refusal(
                ChainFormsInputSlot::CompatibilitySuite,
                BYTES64_IDENTIFIER_BYTES,
            ));
        }
        let suite_id_bytes = compat
            .suite_id()
            .decode_receipt(CompatibilitySuiteIdReceiptParams {
                accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
            })
            .map_err(|_| principal_derivation_refusal(ChainFormsInputSlot::CompatibilitySuite, 0))?
            .bytes;

        let handshake = binding
            .handshake_key_commitment
            .decode_receipt(HandshakeKeyCommitmentReceiptParams {
                accepted_form: forms.handshake_commitment_form,
            })
            .map_err(|_| {
                principal_derivation_refusal(ChainFormsInputSlot::HandshakeKeyCommitment, 0)
            })?;
        let initial_pq =
            match binding
                .pq_key_commitment
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: forms.pq_anchor_form,
                }) {
                Ok(PqKeyCommitmentView::InitialAnchor(view)) => view,
                Ok(PqKeyCommitmentView::RotationGuarded(_)) | Err(_) => {
                    return Err(principal_derivation_refusal(
                        ChainFormsInputSlot::PqKeyCommitment,
                        0,
                    ));
                }
            };
        let on_chain_did =
            match binding
                .did_document_anchor
                .decode_receipt(DidDocumentAnchorReceiptParams {
                    accepted_form: forms.did_anchor_form,
                }) {
                Ok(DidDocumentAnchorView::OnChainJcsDigest(view)) => view,
                Ok(
                    DidDocumentAnchorView::W3cCidRfc9964AkpProfile(_)
                    | DidDocumentAnchorView::W3cCidMultikeyDocument(_),
                )
                | Err(_) => {
                    return Err(principal_derivation_refusal(
                        ChainFormsInputSlot::DidDocumentAnchor,
                        0,
                    ));
                }
            };

        let tag_len = EVM_PRINCIPAL_DERIVATION_DOMAIN_TAG.len();
        let preimage = encode_evm_abi_frame(
            &self.codec,
            EvmCodecStage::PrincipalAddressEncoding,
            ChainFormsInputSlot::HandshakeKeyCommitment,
            vec![
                FieldDescriptor::Bytes(ByteLengthBounds {
                    min_bytes: tag_len,
                    max_bytes: tag_len,
                }),
                FieldDescriptor::Bytes64,
                FieldDescriptor::Uint16,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Uint16,
                FieldDescriptor::Bytes64,
                FieldDescriptor::Bytes64,
            ],
            vec![
                FieldValue::Bytes(EVM_PRINCIPAL_DERIVATION_DOMAIN_TAG.to_vec()),
                FieldValue::Bytes64(suite_id_bytes),
                FieldValue::Uint16(handshake.scheme_id.wire_code()),
                FieldValue::Bytes64(handshake.commitment),
                FieldValue::Uint16(initial_pq.scheme_id.wire_code()),
                FieldValue::Bytes64(initial_pq.commitment),
                FieldValue::Bytes64(on_chain_did.jcs_anchor_digest),
            ],
            PRINCIPAL_PREIMAGE_MAX_ABI_BYTES,
        )?;
        let digest = keccak256_bytes32(&preimage);
        let addr_slice = digest.get(12..32).ok_or_else(|| {
            principal_derivation_refusal(ChainFormsInputSlot::HandshakeKeyCommitment, 0)
        })?;
        let addr_bytes: [u8; EVM_PRINCIPAL_ID_BYTES] = addr_slice.try_into().map_err(|_| {
            principal_derivation_refusal(
                ChainFormsInputSlot::HandshakeKeyCommitment,
                addr_slice.len(),
            )
        })?;
        let derived_principal = PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
            view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: addr_bytes }),
        })
        .map_err(|_| {
            principal_derivation_refusal(ChainFormsInputSlot::HandshakeKeyCommitment, 0)
        })?;

        Ok(DerivePrincipalOutput {
            identity_form: ChainIdentityFormDescriptor::EvmBytes20,
            word_layout: ChainWordLayout::EvmWords256,
            derived_principal,
            pq_key_commitment: binding.pq_key_commitment,
            did_document_anchor: binding.did_document_anchor,
        })
    }
}
