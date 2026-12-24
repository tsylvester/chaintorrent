//! Private pure-data `alloy-primitives` / `alloy-sol-types` `EIP-712` domain-separator, struct-hash, and attachment-digest folding helpers for [`super::intent_encode`] (`CR-09`, `LC-13`, `BS33`, `X33`).

use alloy_primitives::{Address, FixedBytes, Keccak256, U256, keccak256};
use alloy_sol_types::{SolType, sol_data};
use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use chain_forms_port::declaration::{
    ChainFormsIdentifier, ChainStatementTranscriptReceiptParams, ChainStatementTranscriptView,
    ChainWordLayout,
};
use chain_forms_port::error::ChainFormsInputSlot;
use chain_forms_port::port::{
    EncodeUnsignedIntentTranscriptInput, EncodeUnsignedIntentTranscriptParams,
    IntentClaimVoucherAttachment, IntentContentTermsAttachment,
    IntentDeploymentAllocationAttachment, IntentHashCardAttachment, IntentPaymentAssetAttachment,
    IntentPqCommitmentAttachment, IntentReleaseSetAttachment, IntentStatementTranscriptAttachment,
};
use protocol_products::compatibility_suite::{
    DeploymentHashCardReceiptParams, ReleaseCompatibilitySetReceiptParams,
};
use protocol_products::deployment_identity::{
    ContentTermsProductReceiptParams, DeploymentIdFormDescriptor, EVM_PRINCIPAL_ID_BYTES,
    PaymentAssetIdReceiptParams, PaymentAssetIdView, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
};
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, ClaimVoucherReceiptParams, ClaimVoucherView, EIP712_HASH_BYTES,
    IntentActionKind,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
};

use crate::error::{EvmChainFormsErrorDetail, EvmIntentFieldDefect};

use super::interface::{
    EVM_EIP712_DOMAIN_NAME, EVM_EIP712_DOMAIN_TYPEHASH_SIGNATURE, EVM_EIP712_DOMAIN_VERSION,
    EVM_EIP712_INTENT_TYPEHASH_SIGNATURE, EVM_INTENT_ATTACHMENTS_DOMAIN_TAG, InternalBytes32Return,
};
use super::support::is_all_zero;

const DEPLOYMENT_ID_V1_WIRE_CODE: u8 = 1_u8;
const EIP712_DOMAIN_ENCODED_BYTES: usize = 160;
const EIP712_INTENT_ENCODED_BYTES: usize = 288;

pub(super) fn intent_field_refusal(
    slot: ChainFormsInputSlot,
    defect: EvmIntentFieldDefect,
) -> EvmChainFormsErrorDetail {
    EvmChainFormsErrorDetail::Eip712Intent { slot, defect }
}

pub(super) fn compute_eip712_domain_separator(
    chain_id: u64,
    verifying_contract: [u8; EVM_PRINCIPAL_ID_BYTES],
) -> [u8; EIP712_HASH_BYTES] {
    let domain_typehash = keccak256(EVM_EIP712_DOMAIN_TYPEHASH_SIGNATURE.as_bytes());
    let name_hash = keccak256(EVM_EIP712_DOMAIN_NAME.as_bytes());
    let version_hash = keccak256(EVM_EIP712_DOMAIN_VERSION.as_bytes());
    let chain_id_u256 = U256::from(chain_id);
    let contract_addr = Address::from(verifying_contract);

    let mut encoded = Vec::with_capacity(EIP712_DOMAIN_ENCODED_BYTES);
    encoded.extend_from_slice(&<sol_data::FixedBytes<32> as SolType>::abi_encode(
        &domain_typehash,
    ));
    encoded.extend_from_slice(&<sol_data::FixedBytes<32> as SolType>::abi_encode(
        &name_hash,
    ));
    encoded.extend_from_slice(&<sol_data::FixedBytes<32> as SolType>::abi_encode(
        &version_hash,
    ));
    encoded.extend_from_slice(&<sol_data::Uint<256> as SolType>::abi_encode(
        &chain_id_u256,
    ));
    encoded.extend_from_slice(&<sol_data::Address as SolType>::abi_encode(&contract_addr));
    keccak256(encoded).0
}

pub(super) fn compute_eip712_struct_hash(
    input: &EncodeUnsignedIntentTranscriptInput,
    target_bytes: [u8; EVM_PRINCIPAL_ID_BYTES],
    acting_bytes: [u8; EVM_PRINCIPAL_ID_BYTES],
    attachments_digest: [u8; EIP712_HASH_BYTES],
) -> [u8; EIP712_HASH_BYTES] {
    let intent_typehash = keccak256(EVM_EIP712_INTENT_TYPEHASH_SIGNATURE.as_bytes());
    let caip2_hash = keccak256(input.caip2_chain_id.as_caip2_text().as_bytes());
    let target_addr = Address::from(target_bytes);
    let acting_addr = Address::from(acting_bytes);
    let action_code = input.action_kind.wire_code();
    let nonce_counter = input.intent_nonce.counter();
    let expires_at = input.expires_at_unix_seconds;
    let call_payload_hash = keccak256(&input.call_payload);
    let attachments_b256 = FixedBytes::from(attachments_digest);

    let mut encoded = Vec::with_capacity(EIP712_INTENT_ENCODED_BYTES);
    encoded.extend_from_slice(&<sol_data::FixedBytes<32> as SolType>::abi_encode(
        &intent_typehash,
    ));
    encoded.extend_from_slice(&<sol_data::FixedBytes<32> as SolType>::abi_encode(
        &caip2_hash,
    ));
    encoded.extend_from_slice(&<sol_data::Address as SolType>::abi_encode(&target_addr));
    encoded.extend_from_slice(&<sol_data::Address as SolType>::abi_encode(&acting_addr));
    encoded.extend_from_slice(&<sol_data::Uint<8> as SolType>::abi_encode(&action_code));
    encoded.extend_from_slice(&<sol_data::Uint<64> as SolType>::abi_encode(&nonce_counter));
    encoded.extend_from_slice(&<sol_data::Uint<64> as SolType>::abi_encode(&expires_at));
    encoded.extend_from_slice(&<sol_data::FixedBytes<32> as SolType>::abi_encode(
        &call_payload_hash,
    ));
    encoded.extend_from_slice(&<sol_data::FixedBytes<32> as SolType>::abi_encode(
        &attachments_b256,
    ));
    keccak256(encoded).0
}

pub(super) fn fold_optional_attachments(
    params: EncodeUnsignedIntentTranscriptParams,
    input: &EncodeUnsignedIntentTranscriptInput,
) -> InternalBytes32Return {
    let mut hasher = Keccak256::new();
    hasher.update(EVM_INTENT_ATTACHMENTS_DOMAIN_TAG);
    let att = &input.protocol_attachments;

    let admitted_release_set = match &att.release_compatibility_set {
        IntentReleaseSetAttachment::Unconstrained => {
            hasher.update([0_u8]);
            None
        }
        IntentReleaseSetAttachment::AdmittedSet(set) => {
            let rel_view = set
                .decode_receipt(ReleaseCompatibilitySetReceiptParams {
                    accepted_form: params.plan_params.release_compatibility_form,
                })
                .map_err(|_| {
                    intent_field_refusal(
                        ChainFormsInputSlot::CompatibilitySuite,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    )
                })?;
            hasher.update([1_u8, set.form_descriptor().wire_code()]);
            hasher.update(rel_view.release_set_digest);
            Some(set)
        }
    };

    match &att.hash_card {
        IntentHashCardAttachment::Unattached => hasher.update([0_u8]),
        IntentHashCardAttachment::HashCard(hc) => {
            let hc_view = hc
                .decode_receipt(DeploymentHashCardReceiptParams {
                    accepted_form: hc.form_descriptor(),
                    admitted_release_set,
                })
                .map_err(|_| {
                    intent_field_refusal(
                        ChainFormsInputSlot::DeploymentHashCard,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    )
                })?;
            hasher.update([1_u8, hc.form_descriptor().wire_code()]);
            hasher.update(hc_view.ciphertext_root.to_bytes());
        }
    }

    match &att.content_terms {
        IntentContentTermsAttachment::Unattached => hasher.update([0_u8]),
        IntentContentTermsAttachment::Terms(ct) => {
            let ct_view = ct
                .decode_receipt(ContentTermsProductReceiptParams {
                    accepted_form: ct.form_descriptor(),
                })
                .map_err(|_| {
                    intent_field_refusal(
                        ChainFormsInputSlot::ContentTerms,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    )
                })?;
            hasher.update([1_u8, ct.form_descriptor().wire_code()]);
            hasher.update(ct_view.terms_digest);
        }
    }

    match &att.payment_asset {
        IntentPaymentAssetAttachment::Unattached => hasher.update([0_u8]),
        IntentPaymentAssetAttachment::PaymentAsset(pa) => {
            let pa_view = pa
                .decode_receipt(PaymentAssetIdReceiptParams {
                    accepted_form: pa.form_descriptor(),
                })
                .map_err(|_| {
                    intent_field_refusal(
                        ChainFormsInputSlot::PaymentAssetId,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    )
                })?;
            hasher.update([1_u8, pa.form_descriptor().wire_code()]);
            match pa_view {
                PaymentAssetIdView::Digest(v) => hasher.update(v.asset_id),
                PaymentAssetIdView::Caip19Native(v)
                | PaymentAssetIdView::Caip19ContractAsset(v) => {
                    hasher.update(v.asset_id);
                    hasher.update(v.caip19_asset_type.as_bytes());
                }
            }
        }
    }

    match &att.statement_transcript {
        IntentStatementTranscriptAttachment::Unattached => hasher.update([0_u8]),
        IntentStatementTranscriptAttachment::Transcript(st) => {
            if st.form_descriptor().word_layout() != ChainWordLayout::EvmWords256
                || st.form_descriptor().chain_forms_identifier() != ChainFormsIdentifier::Evm
            {
                return Err(intent_field_refusal(
                    ChainFormsInputSlot::StatementTranscript,
                    EvmIntentFieldDefect::TranscriptBindingMismatch,
                ));
            }
            let st_view = st
                .decode_receipt(ChainStatementTranscriptReceiptParams {
                    accepted_form: st.form_descriptor(),
                })
                .map_err(|_| {
                    intent_field_refusal(
                        ChainFormsInputSlot::StatementTranscript,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    )
                })?;
            hasher.update([1_u8, st.form_descriptor().wire_code()]);
            match st_view {
                ChainStatementTranscriptView::EvmChainedSchnorr(v)
                | ChainStatementTranscriptView::EvmUnchainedLnp22(v) => {
                    hasher.update(v.transcript_digest);
                }
                ChainStatementTranscriptView::EvmAlternativeDConjunctive(v) => {
                    hasher.update(v.transcript_digest);
                    hasher.update(v.shared_t3_context_digest);
                }
                ChainStatementTranscriptView::EvmRecipientPop(v) => {
                    hasher.update(v.transcript_digest);
                }
                ChainStatementTranscriptView::PqUnchainedLnp22(_)
                | ChainStatementTranscriptView::PqAlternativeDConjunctive(_)
                | ChainStatementTranscriptView::PqRecipientPop(_) => {
                    return Err(intent_field_refusal(
                        ChainFormsInputSlot::StatementTranscript,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    ));
                }
            }
        }
    }

    match &att.pq_key_commitment {
        IntentPqCommitmentAttachment::Unattached => hasher.update([0_u8]),
        IntentPqCommitmentAttachment::PqCommitment(pq) => {
            let expected_form = if input.action_kind == IntentActionKind::RotatePqKeyCommitment {
                PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87
            } else {
                PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor
            };
            let pq_view = pq
                .decode_receipt(PqKeyCommitmentReceiptParams {
                    accepted_form: expected_form,
                })
                .map_err(|_| {
                    intent_field_refusal(
                        ChainFormsInputSlot::PqKeyCommitment,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    )
                })?;
            hasher.update([1_u8, expected_form.wire_code()]);
            match pq_view {
                PqKeyCommitmentView::InitialAnchor(v) => hasher.update(v.commitment),
                PqKeyCommitmentView::RotationGuarded(v) => {
                    hasher.update(v.previous_commitment);
                    hasher.update(v.new_commitment);
                    hasher.update(v.explicit_rotation_nonce.to_be_bytes());
                }
            }
        }
    }

    match &input.single_use_attachments.deployment_allocation {
        IntentDeploymentAllocationAttachment::Absent => hasher.update([0_u8]),
        IntentDeploymentAllocationAttachment::SingleUseAllocation(wrapper) => {
            let accepted_form =
                DeploymentIdFormDescriptor::CanonicalBytes64.single_use_form_descriptor();
            let raw = wrapper
                .inspect_for_receipt(ReceiptInspectionParams { accepted_form })
                .map_err(|source| EvmChainFormsErrorDetail::SingleUseCustody {
                    slot: ChainFormsInputSlot::DeploymentAllocation,
                    source,
                })?;
            if raw.len() != VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES {
                return Err(EvmChainFormsErrorDetail::WireLengthOutOfBounds {
                    slot: ChainFormsInputSlot::DeploymentAllocation,
                    actual_byte_length: raw.len(),
                    min_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                    max_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
                });
            }
            let Some(&version_tag) = raw.first() else {
                return Err(intent_field_refusal(
                    ChainFormsInputSlot::DeploymentAllocation,
                    EvmIntentFieldDefect::TranscriptBindingMismatch,
                ));
            };
            let Some(id_bytes) = raw.get(1..) else {
                return Err(intent_field_refusal(
                    ChainFormsInputSlot::DeploymentAllocation,
                    EvmIntentFieldDefect::TranscriptBindingMismatch,
                ));
            };
            if version_tag != DEPLOYMENT_ID_V1_WIRE_CODE || is_all_zero(id_bytes) {
                return Err(intent_field_refusal(
                    ChainFormsInputSlot::DeploymentAllocation,
                    EvmIntentFieldDefect::TranscriptBindingMismatch,
                ));
            }
            hasher.update([1_u8]);
            hasher.update(id_bytes);
        }
    }

    match &input.single_use_attachments.claim_voucher {
        IntentClaimVoucherAttachment::Absent => hasher.update([0_u8]),
        IntentClaimVoucherAttachment::ClaimVoucher(voucher) => {
            let voucher_view = voucher
                .decode_receipt(ClaimVoucherReceiptParams {
                    accepted_form: ClaimVoucherFormDescriptor::BaseDualSigned,
                })
                .map_err(|_| {
                    intent_field_refusal(
                        ChainFormsInputSlot::ClaimVoucher,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    )
                })?;
            let ClaimVoucherView::BaseDualSigned(ref base_view) = voucher_view else {
                return Err(intent_field_refusal(
                    ChainFormsInputSlot::ClaimVoucher,
                    EvmIntentFieldDefect::TranscriptBindingMismatch,
                ));
            };
            if base_view.chain_id != input.caip2_chain_id.chain_id() {
                return Err(intent_field_refusal(
                    ChainFormsInputSlot::ClaimVoucher,
                    EvmIntentFieldDefect::InvalidCaip2ChainReference,
                ));
            }
            let preimage = voucher_view
                .encode_unsigned_voucher_preimage()
                .map_err(|_| {
                    intent_field_refusal(
                        ChainFormsInputSlot::ClaimVoucher,
                        EvmIntentFieldDefect::TranscriptBindingMismatch,
                    )
                })?;
            hasher.update([1_u8]);
            hasher.update(&preimage);
        }
    }

    Ok(hasher.finalize().0)
}
