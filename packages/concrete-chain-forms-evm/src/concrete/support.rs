//! Shared telemetry, error-mapping, boundary receipt-decoding, `EvmAbiCodec` framing, and `keccak256` helpers for [`super`] (`CR-09`, `LC-13`, `BS33`, `S32`, `X33`).

use std::time::Instant;

use alloy_primitives::{Keccak256, keccak256};
use boundary_wrappers::idempotency_primitives::{CORRELATION_ID_BYTE_LENGTH, StageIdempotencyKey};
use canonical_codec::evm_abi::EvmAbiCodec;
use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, EncodeFrameParams, EncodeFramePayload, FieldDescriptor,
    FieldFrame, FieldFrameConstructorParams, FieldFrameSchema, FieldFrameSchemaConstructorParams,
    FieldValue, ICanonicalWordCodec,
};
use chain_forms_port::acceptance::{ChainFormsAcceptanceSlot, ChainFormsCompositionRefusal};
use chain_forms_port::declaration::{
    CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG, ChainFormsOperationKind, MAX_INTENT_TRANSCRIPT_WIRE_BYTES,
};
use chain_forms_port::error::{
    ChainFormsDisposition, ChainFormsError, ChainFormsErrorCause, ChainFormsErrorParams,
    ChainFormsFailureClassification, ChainFormsInputSlot, ChainFormsPreEffectDisposition,
    ChainFormsRefusalDetail, ChainFormsSingleUseInput, ChainFormsStageKeyContext,
};
use chain_forms_port::port::{
    IntentClaimVoucherAttachment, IntentDeploymentAllocationAttachment, IntentSingleUseAttachments,
};
use protocol_products::deployment_identity::{
    EntitlementId, EntitlementIdFormDescriptor, EntitlementIdReceiptParams, EntitlementIdView,
    PrincipalId, PrincipalIdFormDescriptor, PrincipalIdReceiptParams, PrincipalIdView,
};
use protocol_products::intent_and_voucher_forms::{
    EIP712_HASH_BYTES, MAX_INTENT_CALL_PAYLOAD_BYTES, MIN_INTENT_CALL_PAYLOAD_BYTES,
};
use protocol_products::key_commitment::{
    PqKeyCommitment, PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams,
    PqKeyCommitmentView,
};

use crate::error::{
    EvmCanonicalFramingDefect, EvmChainFormsError, EvmChainFormsErrorContext,
    EvmChainFormsErrorDetail, EvmChainFormsErrorParams, EvmChainFormsFailureClassification,
    EvmCodecStage, EvmIntentFieldDefect,
};

use super::interface::{
    CONCRETE_TELEMETRY_TARGET, EVM_MEMBER_ID, EVM_UNSIGNED_TXID_DOMAIN_TAG,
    EvmUnsignedTranscriptFrameInput, EvmUnsignedTranscriptFrameOutput, InternalBytes20Return,
    InternalBytes32Return, InternalBytes64Return, InternalConcreteReturn,
};

const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";
const EIP712_PREFIX_BYTES: [u8; 2] = [0x19_u8, 0x01_u8];

pub(super) fn format_correlation_id_hex(
    correlation_id: [u8; CORRELATION_ID_BYTE_LENGTH],
) -> String {
    let mut out = String::with_capacity(CORRELATION_ID_BYTE_LENGTH.saturating_mul(2));
    for byte in correlation_id {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0F);
        out.push(char::from(HEX_DIGITS[high]));
        out.push(char::from(HEX_DIGITS[low]));
    }
    out
}

pub(super) fn enter_operation_span(
    operation: ChainFormsOperationKind,
    stage_key: StageIdempotencyKey,
) -> tracing::Span {
    let run_key = format_correlation_id_hex(*stage_key.correlation_id());
    tracing::info_span!(
        target: CONCRETE_TELEMETRY_TARGET,
        "evm_chain_forms_operation",
        run_key = %run_key,
        stage = operation.name(),
        member = EVM_MEMBER_ID.name(),
    )
}

pub(super) fn elapsed_duration_ns(started_at: Instant) -> u64 {
    u64::try_from(started_at.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

pub(super) fn emit_success_event(
    started_at: Instant,
    operation: ChainFormsOperationKind,
    output_form: &'static str,
) {
    let duration_ns = elapsed_duration_ns(started_at);
    tracing::debug!(
        target: CONCRETE_TELEMETRY_TARGET,
        stage = operation.name(),
        member = EVM_MEMBER_ID.name(),
        duration_ns,
        output_form,
        "evm_chain_forms_operation_succeeded",
    );
}

pub(super) fn build_resume_by_key_error(
    started_at: Instant,
    operation: ChainFormsOperationKind,
    stage_key: StageIdempotencyKey,
) -> ChainFormsError {
    let duration_ns = elapsed_duration_ns(started_at);
    tracing::warn!(
        target: CONCRETE_TELEMETRY_TARGET,
        stage = operation.name(),
        member = EVM_MEMBER_ID.name(),
        duration_ns,
        disposition = ChainFormsDisposition::PreEffectFailure.name(),
        refusal_detail = "key_payload_mismatch",
        "evm_chain_forms_resume_by_key_refused",
    );
    let context = EvmChainFormsErrorContext {
        operation,
        stage_key: ChainFormsStageKeyContext::Bound(stage_key),
    }
    .to_port_context();
    ChainFormsError::new(ChainFormsErrorParams {
        context,
        classification: ChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::PreEffectFailure,
            cause: ChainFormsErrorCause::RefusalDetail(ChainFormsRefusalDetail::KeyPayloadMismatch),
        },
    })
}

pub(super) fn build_member_value_refusal_error(
    started_at: Instant,
    operation: ChainFormsOperationKind,
    stage_key: StageIdempotencyKey,
    detail: EvmChainFormsErrorDetail,
    unconsumed_inputs: Vec<ChainFormsSingleUseInput>,
) -> ChainFormsError {
    let duration_ns = elapsed_duration_ns(started_at);
    let error_kind = detail.kind().name();
    tracing::warn!(
        target: CONCRETE_TELEMETRY_TARGET,
        stage = operation.name(),
        member = EVM_MEMBER_ID.name(),
        duration_ns,
        disposition = ChainFormsDisposition::ValueRefusal.name(),
        error_kind,
        "evm_chain_forms_operation_refused",
    );
    let classification = if unconsumed_inputs.is_empty() {
        EvmChainFormsFailureClassification::WithoutInputRecovery {
            disposition: ChainFormsDisposition::ValueRefusal,
            detail,
        }
    } else {
        EvmChainFormsFailureClassification::PreEffectRecovered {
            disposition: ChainFormsPreEffectDisposition::ValueRefusal,
            detail,
            unconsumed_inputs,
        }
    };
    EvmChainFormsError::new(EvmChainFormsErrorParams {
        context: EvmChainFormsErrorContext {
            operation,
            stage_key: ChainFormsStageKeyContext::Bound(stage_key),
        },
        classification,
    })
    .into_family_error()
}

pub(super) fn extract_intent_single_use(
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

pub(super) const fn acceptance_slot_for_refusal(
    refusal: &ChainFormsCompositionRefusal,
) -> ChainFormsAcceptanceSlot {
    match refusal {
        ChainFormsCompositionRefusal::InvalidDeclaration { slot, .. }
        | ChainFormsCompositionRefusal::InvalidPlanParams { slot, .. }
        | ChainFormsCompositionRefusal::WordLayoutConflict { slot, .. }
        | ChainFormsCompositionRefusal::PrincipalWidthConflict { slot, .. }
        | ChainFormsCompositionRefusal::EntitlementWidthConflict { slot, .. }
        | ChainFormsCompositionRefusal::InadmissibleHandshakeCommitmentForm { slot, .. }
        | ChainFormsCompositionRefusal::InadmissiblePqAnchorForm { slot, .. }
        | ChainFormsCompositionRefusal::PlanExpectationViolated { slot }
        | ChainFormsCompositionRefusal::UnexpectedSingleUseWrapper { slot, .. }
        | ChainFormsCompositionRefusal::SecretMaterialOnPublicChainSlot { slot, .. }
        | ChainFormsCompositionRefusal::InadmissibleSingleUsePublicForm { slot, .. } => *slot,
        ChainFormsCompositionRefusal::UnknownIdentifierName { .. }
        | ChainFormsCompositionRefusal::UnknownWireCode { .. }
        | ChainFormsCompositionRefusal::SelectedMemberDisagreement { .. } => {
            ChainFormsAcceptanceSlot::MemberDeclaration
        }
        ChainFormsCompositionRefusal::UnsupportedDidAnchorForm { .. } => {
            ChainFormsAcceptanceSlot::DidDocumentAnchor
        }
        ChainFormsCompositionRefusal::IncompatibleSuiteStatement { .. } => {
            ChainFormsAcceptanceSlot::CompatibilitySuite
        }
        ChainFormsCompositionRefusal::IncompatibleDeliveryCollaborators { .. }
        | ChainFormsCompositionRefusal::DisallowedDeliveryPurpose { .. }
        | ChainFormsCompositionRefusal::DeliveryTranscriptResolutionFailed { .. } => {
            ChainFormsAcceptanceSlot::DeliveryStatement
        }
        ChainFormsCompositionRefusal::InvalidIntervalTransition { .. } => {
            ChainFormsAcceptanceSlot::IntervalTransition
        }
        ChainFormsCompositionRefusal::PopTranscriptResolutionFailed { .. } => {
            ChainFormsAcceptanceSlot::RecipientPop
        }
        ChainFormsCompositionRefusal::InadmissibleAssetRootForm { .. } => {
            ChainFormsAcceptanceSlot::AssetRootCommitment
        }
        ChainFormsCompositionRefusal::InsufficientSettlementTier { .. } => {
            ChainFormsAcceptanceSlot::SettlementTier
        }
        ChainFormsCompositionRefusal::Caip2NamespaceConflict { .. } => {
            ChainFormsAcceptanceSlot::Caip2Namespace
        }
        ChainFormsCompositionRefusal::InadmissibleReplayKeyingMode { .. } => {
            ChainFormsAcceptanceSlot::ReplayKeying
        }
        ChainFormsCompositionRefusal::InvalidDeploymentAllocationSlot { .. } => {
            ChainFormsAcceptanceSlot::DeploymentAllocation
        }
        ChainFormsCompositionRefusal::IntentTranscriptFormDisagreement { .. } => {
            ChainFormsAcceptanceSlot::UnsignedIntentTranscript
        }
        ChainFormsCompositionRefusal::SignedIntentFormDisagreement { .. } => {
            ChainFormsAcceptanceSlot::SignedIntent
        }
        ChainFormsCompositionRefusal::UnauthorizedIntentSignerScheme { .. } => {
            ChainFormsAcceptanceSlot::SignerScheme
        }
        ChainFormsCompositionRefusal::IncompatibleSignerCommitmentForm { .. } => {
            ChainFormsAcceptanceSlot::SignerKeyCommitment
        }
    }
}

pub(super) const fn map_codec_error_to_defect(
    error: &CanonicalCodecError,
) -> EvmCanonicalFramingDefect {
    match error {
        CanonicalCodecError::SchemaFieldCountOutOfBounds { .. }
        | CanonicalCodecError::SchemaByteLimitOutOfBounds { .. }
        | CanonicalCodecError::SchemaDescriptorBounds { .. }
        | CanonicalCodecError::FrameFieldCountOutOfBounds { .. }
        | CanonicalCodecError::FrameFieldBytesExceedMax { .. }
        | CanonicalCodecError::FieldCountMismatch { .. }
        | CanonicalCodecError::FieldKindMismatch { .. }
        | CanonicalCodecError::FieldLengthOutOfBounds { .. }
        | CanonicalCodecError::EncodedFrameExceedsLimit { .. }
        | CanonicalCodecError::TruncatedHeader { .. }
        | CanonicalCodecError::TruncatedField { .. } => {
            EvmCanonicalFramingDefect::UnalignedWordBoundary
        }
        CanonicalCodecError::UnknownFieldKindName { .. }
        | CanonicalCodecError::UnknownFieldTag { .. }
        | CanonicalCodecError::NonCanonicalEncoding { .. } => {
            EvmCanonicalFramingDefect::NonCanonicalPadding
        }
        CanonicalCodecError::TrailingBytes { .. } => {
            EvmCanonicalFramingDefect::TrailingBytesPresent
        }
    }
}

pub(super) fn encode_evm_abi_frame(
    codec: &EvmAbiCodec,
    stage: EvmCodecStage,
    slot: ChainFormsInputSlot,
    descriptors: Vec<FieldDescriptor>,
    fields: Vec<FieldValue>,
    max_encoded_bytes: usize,
) -> InternalConcreteReturn<Vec<u8>> {
    let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(|error| EvmChainFormsErrorDetail::PrivateCodec {
        stage,
        slot,
        defect: map_codec_error_to_defect(&error),
    })?;
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields }).map_err(|error| {
        EvmChainFormsErrorDetail::PrivateCodec {
            stage,
            slot,
            defect: map_codec_error_to_defect(&error),
        }
    })?;
    let encoded = codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map_err(|error| EvmChainFormsErrorDetail::PrivateCodec {
            stage,
            slot,
            defect: map_codec_error_to_defect(&error),
        })?;
    Ok(encoded.bytes)
}

pub(super) fn decode_evm_principal_bytes(
    principal: &PrincipalId,
    slot: ChainFormsInputSlot,
) -> InternalBytes20Return {
    match principal.decode_receipt(PrincipalIdReceiptParams {
        accepted_form: PrincipalIdFormDescriptor::EvmBytes20,
    }) {
        Ok(PrincipalIdView::EvmBytes20(view)) => Ok(view.bytes),
        Ok(PrincipalIdView::ProtocolBytes64(_)) | Err(_) => {
            Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            })
        }
    }
}

pub(super) fn decode_evm_entitlement_bytes(
    entitlement: &EntitlementId,
    slot: ChainFormsInputSlot,
) -> InternalBytes32Return {
    match entitlement.decode_receipt(EntitlementIdReceiptParams {
        accepted_form: EntitlementIdFormDescriptor::EvmUint256,
    }) {
        Ok(EntitlementIdView::EvmUint256(view)) => Ok(view.bytes),
        Ok(EntitlementIdView::ProtocolBytes64(_)) | Err(_) => {
            Err(EvmChainFormsErrorDetail::PrivateCodec {
                stage: EvmCodecStage::DeliveryTranscriptEncoding,
                slot,
                defect: EvmCanonicalFramingDefect::NonCanonicalPadding,
            })
        }
    }
}

pub(super) fn decode_initial_pq_anchor_bytes(
    pq_commitment: &PqKeyCommitment,
    slot: ChainFormsInputSlot,
) -> InternalBytes64Return {
    match pq_commitment.decode_receipt(PqKeyCommitmentReceiptParams {
        accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
    }) {
        Ok(PqKeyCommitmentView::InitialAnchor(view)) => Ok(view.commitment),
        Ok(PqKeyCommitmentView::RotationGuarded(_)) | Err(_) => {
            Err(EvmChainFormsErrorDetail::Eip712Intent {
                slot,
                defect: EvmIntentFieldDefect::TranscriptBindingMismatch,
            })
        }
    }
}

pub(super) fn is_all_zero(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0)
}

pub(super) fn keccak256_bytes32(data: &[u8]) -> [u8; EIP712_HASH_BYTES] {
    keccak256(data).0
}

pub(super) fn compute_eip712_signing_digest(
    domain_separator: [u8; EIP712_HASH_BYTES],
    struct_hash: [u8; EIP712_HASH_BYTES],
) -> [u8; EIP712_HASH_BYTES] {
    let mut hasher = Keccak256::new();
    hasher.update(EIP712_PREFIX_BYTES);
    hasher.update(domain_separator);
    hasher.update(struct_hash);
    hasher.finalize().0
}

pub(super) fn encode_unsigned_intent_transcript_frame(
    codec: &EvmAbiCodec,
    input: EvmUnsignedTranscriptFrameInput<'_>,
) -> InternalConcreteReturn<EvmUnsignedTranscriptFrameOutput> {
    let tag_len = CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG.len();
    let descriptors = vec![
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: tag_len,
            max_bytes: tag_len,
        }),
        FieldDescriptor::Uint64,
        FieldDescriptor::Bytes20,
        FieldDescriptor::Bytes20,
        FieldDescriptor::Uint8,
        FieldDescriptor::Uint64,
        FieldDescriptor::Uint64,
        FieldDescriptor::Bytes32,
        FieldDescriptor::Bytes32,
        FieldDescriptor::Bytes32,
        FieldDescriptor::Bytes(ByteLengthBounds {
            min_bytes: MIN_INTENT_CALL_PAYLOAD_BYTES,
            max_bytes: MAX_INTENT_CALL_PAYLOAD_BYTES,
        }),
    ];
    let fields = vec![
        FieldValue::Bytes(CHAIN_INTENT_TRANSCRIPT_DOMAIN_TAG.to_vec()),
        FieldValue::Uint64(input.chain_id),
        FieldValue::Bytes20(input.target_contract),
        FieldValue::Bytes20(input.acting_identity),
        FieldValue::Uint8(input.action_kind_code),
        FieldValue::Uint64(input.intent_nonce_counter),
        FieldValue::Uint64(input.expires_at_unix_seconds),
        FieldValue::Bytes32(input.eip712_domain_separator),
        FieldValue::Bytes32(input.eip712_struct_hash),
        FieldValue::Bytes32(input.eip712_signing_digest),
        FieldValue::Bytes(input.call_payload.to_vec()),
    ];
    let canonical_unsigned_transcript_bytes = encode_evm_abi_frame(
        codec,
        EvmCodecStage::Eip712StructDigest,
        ChainFormsInputSlot::UnsignedIntentTranscript,
        descriptors,
        fields,
        MAX_INTENT_TRANSCRIPT_WIRE_BYTES,
    )?;

    let mut txid_hasher = Keccak256::new();
    txid_hasher.update(EVM_UNSIGNED_TXID_DOMAIN_TAG);
    txid_hasher.update(input.eip712_signing_digest);
    txid_hasher.update(&canonical_unsigned_transcript_bytes);
    let unsigned_txid = txid_hasher.finalize().0;

    Ok(EvmUnsignedTranscriptFrameOutput {
        canonical_unsigned_transcript_bytes,
        unsigned_txid,
    })
}
