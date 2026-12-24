//! Private canonical `EvmAbiCodec` transcript framing and receipt-decoding helpers for [`super`].

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, EncodeFrameParams, EncodeFramePayload, FieldDescriptor,
    FieldFrame, FieldFrameConstructorParams, FieldFrameSchema, FieldFrameSchemaConstructorParams,
    FieldValue, ICanonicalWordCodec,
};
use kdf_port::declaration::{
    KdfContextKind, KdfDomainProfile, KdfOperationMode, KdfOutputKind, KdfOutputWidthDescriptor,
};
use kdf_port::port::{KdfContextInput, KdfKeyInput};
use protocol_products::capsule_and_key_forms::{
    CapsuleAndKeyFormsError, EncapsulatedKeyProductReceiptParams,
    SingleUseEncapsulatedKeyProductReceiptParams,
};
use protocol_products::deployment_identity::{
    DeploymentIdReceiptParams, ParameterSetDigestReceiptParams,
};
use protocol_products::piece_geometry::DecodeGroupIndexReceiptParams;
use zeroize::Zeroizing;

use crate::error::{
    Blake3KeyedFramingReason, Blake3KeyedFramingStage, Blake3KeyedKdfFailureDetail,
};

use super::interface::{
    BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES, BLAKE3_KEYED_DOMAIN_FRAME_MAX_BYTES,
    BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES, BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES,
    BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES, DecodedContext, DecodedPieceGroupBinding,
    FramedPrimaryKey, InternalDecodedContextReturn, InternalFrameBytesReturn,
    InternalFramedKeyReturn,
};

const KEY_LENGTH_PREFIX_BYTES: usize = 8;

pub(super) const fn map_codec_error_reason(err: &CanonicalCodecError) -> Blake3KeyedFramingReason {
    match err {
        CanonicalCodecError::FieldCountMismatch { .. }
        | CanonicalCodecError::SchemaFieldCountOutOfBounds { .. }
        | CanonicalCodecError::FrameFieldCountOutOfBounds { .. } => {
            Blake3KeyedFramingReason::FieldCountMismatch
        }
        CanonicalCodecError::EncodedFrameExceedsLimit { .. }
        | CanonicalCodecError::SchemaByteLimitOutOfBounds { .. }
        | CanonicalCodecError::FrameFieldBytesExceedMax { .. }
        | CanonicalCodecError::FieldLengthOutOfBounds { .. }
        | CanonicalCodecError::SchemaDescriptorBounds { .. } => {
            Blake3KeyedFramingReason::BufferLimitExceeded
        }
        CanonicalCodecError::UnknownFieldKindName { .. }
        | CanonicalCodecError::FieldKindMismatch { .. }
        | CanonicalCodecError::TruncatedHeader { .. }
        | CanonicalCodecError::UnknownFieldTag { .. }
        | CanonicalCodecError::TruncatedField { .. }
        | CanonicalCodecError::NonCanonicalEncoding { .. }
        | CanonicalCodecError::TrailingBytes { .. } => {
            Blake3KeyedFramingReason::MalformedContextEncoding
        }
    }
}

fn encode_evm_abi_frame(
    stage: Blake3KeyedFramingStage,
    descriptors: Vec<FieldDescriptor>,
    fields: Vec<FieldValue>,
    actual_bytes: usize,
    max_encoded_bytes: usize,
) -> InternalFrameBytesReturn {
    let schema = FieldFrameSchema::try_new(FieldFrameSchemaConstructorParams {
        descriptors,
        max_encoded_bytes,
    })
    .map_err(|err| Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
        stage,
        reason: map_codec_error_reason(&err),
        actual_bytes,
        max_bytes: max_encoded_bytes,
    })?;
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields }).map_err(|err| {
        Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
            stage,
            reason: map_codec_error_reason(&err),
            actual_bytes,
            max_bytes: max_encoded_bytes,
        }
    })?;
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map(|encoded| encoded.bytes)
        .map_err(|err| Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
            stage,
            reason: map_codec_error_reason(&err),
            actual_bytes,
            max_bytes: max_encoded_bytes,
        })
}

/// Decodes and canonically frames `derivation_context` ahead of touching primary key material.
pub(super) fn decode_and_frame_context(
    context: &KdfContextInput,
    max_context_bytes: usize,
) -> InternalDecodedContextReturn {
    match context {
        KdfContextInput::BoundedPublicTranscript(ctx) => {
            let actual_bytes = ctx.transcript_bytes.len();
            if actual_bytes > max_context_bytes {
                return Err(Blake3KeyedKdfFailureDetail::DerivationContextOversized {
                    actual_bytes,
                    max_bytes: max_context_bytes,
                });
            }
            let frame = encode_evm_abi_frame(
                Blake3KeyedFramingStage::PublicTranscript,
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes(ByteLengthBounds {
                        min_bytes: 0_usize,
                        max_bytes: max_context_bytes,
                    }),
                ],
                vec![
                    FieldValue::Uint8(KdfContextKind::BoundedPublicTranscript.wire_code()),
                    FieldValue::Bytes(ctx.transcript_bytes.clone()),
                ],
                actual_bytes,
                BLAKE3_KEYED_PUBLIC_TRANSCRIPT_FRAME_MAX_BYTES,
            )?;
            Ok(DecodedContext {
                frame,
                piece_group_binding: None,
            })
        }
        KdfContextInput::DeploymentPieceGroup(ctx) => {
            let dep_view = ctx
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: ctx.deployment_id.form_descriptor(),
                })
                .map_err(|_| Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
                    stage: Blake3KeyedFramingStage::PublicTranscript,
                    reason: Blake3KeyedFramingReason::MalformedContextEncoding,
                    actual_bytes: 0_usize,
                    max_bytes: BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES,
                })?;
            let group_view = ctx
                .group_index
                .decode_receipt(DecodeGroupIndexReceiptParams {
                    accepted_form: ctx.group_index.form(),
                })
                .map_err(|_| Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
                    stage: Blake3KeyedFramingStage::PublicTranscript,
                    reason: Blake3KeyedFramingReason::MalformedContextEncoding,
                    actual_bytes: 0_usize,
                    max_bytes: BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES,
                })?;
            let frame = encode_evm_abi_frame(
                Blake3KeyedFramingStage::PublicTranscript,
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Uint8,
                ],
                vec![
                    FieldValue::Uint8(KdfContextKind::DeploymentPieceGroup.wire_code()),
                    FieldValue::Bytes64(dep_view.bytes),
                    FieldValue::Uint64(group_view.group_index.index()),
                    FieldValue::Uint8(ctx.counter_layout.wire_code()),
                ],
                BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES,
                BLAKE3_KEYED_DEPLOYMENT_PIECE_GROUP_FRAME_BYTES,
            )?;
            Ok(DecodedContext {
                frame,
                piece_group_binding: Some(DecodedPieceGroupBinding {
                    deployment_id: ctx.deployment_id.clone(),
                    group_index: group_view.group_index,
                    counter_layout: ctx.counter_layout,
                }),
            })
        }
        KdfContextInput::SidecarParameterSetGroup(ctx) => {
            let dep_view = ctx
                .deployment_id
                .decode_receipt(DeploymentIdReceiptParams {
                    accepted_form: ctx.deployment_id.form_descriptor(),
                })
                .map_err(|_| Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
                    stage: Blake3KeyedFramingStage::PublicTranscript,
                    reason: Blake3KeyedFramingReason::MalformedContextEncoding,
                    actual_bytes: 0_usize,
                    max_bytes: BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES,
                })?;
            let digest_view = ctx
                .parameter_set_digest
                .decode_receipt(ParameterSetDigestReceiptParams {
                    accepted_form: ctx.parameter_set_digest.form_descriptor(),
                })
                .map_err(|_| Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
                    stage: Blake3KeyedFramingStage::PublicTranscript,
                    reason: Blake3KeyedFramingReason::MalformedContextEncoding,
                    actual_bytes: 0_usize,
                    max_bytes: BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES,
                })?;
            let group_view = ctx
                .group_index
                .decode_receipt(DecodeGroupIndexReceiptParams {
                    accepted_form: ctx.group_index.form(),
                })
                .map_err(|_| Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
                    stage: Blake3KeyedFramingStage::PublicTranscript,
                    reason: Blake3KeyedFramingReason::MalformedContextEncoding,
                    actual_bytes: 0_usize,
                    max_bytes: BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES,
                })?;
            let frame = encode_evm_abi_frame(
                Blake3KeyedFramingStage::PublicTranscript,
                vec![
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Bytes64,
                    FieldDescriptor::Uint64,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                    FieldDescriptor::Uint8,
                ],
                vec![
                    FieldValue::Uint8(KdfContextKind::SidecarParameterSetGroup.wire_code()),
                    FieldValue::Bytes64(dep_view.bytes),
                    FieldValue::Bytes64(digest_view.bytes),
                    FieldValue::Uint64(group_view.group_index.index()),
                    FieldValue::Uint8(ctx.counter_layout.wire_code()),
                    FieldValue::Uint8(ctx.credential_form.wire_code()),
                    FieldValue::Uint8(ctx.wrap_suite.wire_code()),
                ],
                BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES,
                BLAKE3_KEYED_SIDECAR_GROUP_FRAME_BYTES,
            )?;
            Ok(DecodedContext {
                frame,
                piece_group_binding: Some(DecodedPieceGroupBinding {
                    deployment_id: ctx.deployment_id.clone(),
                    group_index: group_view.group_index,
                    counter_layout: ctx.counter_layout,
                }),
            })
        }
        KdfContextInput::DualKemCapsuleTranscript(_)
        | KdfContextInput::PairwiseSessionTranscript(_) => {
            Err(Blake3KeyedKdfFailureDetail::ContextKindRefused {
                context_kind: context.kind(),
            })
        }
    }
}

/// Validates runtime primary-key byte bounds and prepends its big-endian `u64` byte length inside
/// a `Zeroizing<Vec<u8>>` buffer for `blake3::derive_key`.
pub(super) fn frame_primary_key_bytes(
    key_bytes: &[u8],
    min_key_bytes: usize,
    max_key_bytes: usize,
) -> InternalFramedKeyReturn {
    let actual_bytes = key_bytes.len();
    if actual_bytes < min_key_bytes || actual_bytes > max_key_bytes {
        return Err(Blake3KeyedKdfFailureDetail::PrimaryKeyLengthInvalid {
            actual_bytes,
            min_bytes: min_key_bytes,
            max_bytes: max_key_bytes,
        });
    }
    let key_len_u64 = u64::try_from(actual_bytes).map_err(|_| {
        Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
            stage: Blake3KeyedFramingStage::KeyMaterial,
            reason: Blake3KeyedFramingReason::LengthPrefixOverflow,
            actual_bytes,
            max_bytes: max_key_bytes,
        }
    })?;
    let total_len = KEY_LENGTH_PREFIX_BYTES.checked_add(actual_bytes).ok_or(
        Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
            stage: Blake3KeyedFramingStage::KeyMaterial,
            reason: Blake3KeyedFramingReason::LengthPrefixOverflow,
            actual_bytes,
            max_bytes: max_key_bytes,
        },
    )?;
    let mut framed_bytes = Zeroizing::new(Vec::with_capacity(total_len));
    framed_bytes.extend_from_slice(&key_len_u64.to_be_bytes());
    framed_bytes.extend_from_slice(key_bytes);
    Ok(FramedPrimaryKey { framed_bytes })
}

/// Non-consumingly inspects or decodes `primary_key`, validates byte bounds, and length-frames it.
pub(super) fn decode_and_frame_primary_key(
    primary_key: &KdfKeyInput,
    min_key_bytes: usize,
    max_key_bytes: usize,
) -> InternalFramedKeyReturn {
    match primary_key {
        KdfKeyInput::MultiUseSecret(secret) => {
            frame_primary_key_bytes(secret.expose_secret_bytes(), min_key_bytes, max_key_bytes)
        }
        KdfKeyInput::SingleUseSecret(wrapper) => {
            let borrowed = wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: wrapper.form_descriptor(),
                })
                .map_err(
                    |source| Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody { source },
                )?;
            frame_primary_key_bytes(borrowed, min_key_bytes, max_key_bytes)
        }
        KdfKeyInput::MultiUseEncapsulatedKey(product) => {
            let view = product
                .decode_receipt(EncapsulatedKeyProductReceiptParams {
                    accepted_form: product.form_descriptor(),
                })
                .map_err(|_| Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
                    stage: Blake3KeyedFramingStage::KeyMaterial,
                    reason: Blake3KeyedFramingReason::MalformedContextEncoding,
                    actual_bytes: product.form_descriptor().key_byte_length(),
                    max_bytes: max_key_bytes,
                })?;
            frame_primary_key_bytes(
                view.key_material.expose_secret_bytes(),
                min_key_bytes,
                max_key_bytes,
            )
        }
        KdfKeyInput::SingleUseEncapsulatedKey(product) => {
            let view = product
                .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                    accepted_form: product.form_descriptor(),
                })
                .map_err(|err| match err {
                    CapsuleAndKeyFormsError::SingleUseWrapper(source) => {
                        Blake3KeyedKdfFailureDetail::SingleUseBoundaryCustody { source }
                    }
                    CapsuleAndKeyFormsError::SecretWrapper(source) => {
                        Blake3KeyedKdfFailureDetail::SecretBoundaryCustody { source }
                    }
                    CapsuleAndKeyFormsError::CanonicalCodec(_)
                    | CapsuleAndKeyFormsError::DeploymentIdentity(_)
                    | CapsuleAndKeyFormsError::PieceGeometry(_)
                    | CapsuleAndKeyFormsError::CredentialForms(_)
                    | CapsuleAndKeyFormsError::EmptyProductEncoding
                    | CapsuleAndKeyFormsError::UnsupportedEncodingVersion { .. }
                    | CapsuleAndKeyFormsError::UnknownIdentifierName { .. }
                    | CapsuleAndKeyFormsError::UnknownWireCode { .. }
                    | CapsuleAndKeyFormsError::UnsupportedCredentialWrapSuiteCombination {
                        ..
                    }
                    | CapsuleAndKeyFormsError::DigestContextExceedsMaximum { .. }
                    | CapsuleAndKeyFormsError::DigestTranscriptLengthOverflow { .. }
                    | CapsuleAndKeyFormsError::CapsuleFormMismatch { .. }
                    | CapsuleAndKeyFormsError::EncapsulatedKeyFormMismatch { .. }
                    | CapsuleAndKeyFormsError::PieceGroupKeyFormMismatch { .. }
                    | CapsuleAndKeyFormsError::WrappedPieceGroupKeyFormMismatch { .. }
                    | CapsuleAndKeyFormsError::SidecarEntryFormMismatch { .. }
                    | CapsuleAndKeyFormsError::CredentialFormMismatch { .. }
                    | CapsuleAndKeyFormsError::IdentityScopeMismatch { .. }
                    | CapsuleAndKeyFormsError::WrapSuiteMismatch { .. }
                    | CapsuleAndKeyFormsError::CounterLayoutMismatch { .. }
                    | CapsuleAndKeyFormsError::ZeroCapsuleComponent
                    | CapsuleAndKeyFormsError::NonCanonicalEip2537CoordinatePadding
                    | CapsuleAndKeyFormsError::ZeroWrappedPieceGroupKey
                    | CapsuleAndKeyFormsError::EncapsulatedKeyMaterialMismatch { .. }
                    | CapsuleAndKeyFormsError::EncapsulatedKeyByteLengthMismatch { .. }
                    | CapsuleAndKeyFormsError::ZeroEncapsulatedKey
                    | CapsuleAndKeyFormsError::PieceGroupKeyMaterialMismatch { .. }
                    | CapsuleAndKeyFormsError::PieceGroupKeyByteLengthMismatch { .. }
                    | CapsuleAndKeyFormsError::ZeroPieceGroupKey => {
                        Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
                            stage: Blake3KeyedFramingStage::KeyMaterial,
                            reason: Blake3KeyedFramingReason::MalformedContextEncoding,
                            actual_bytes: product.form_descriptor().key_byte_length(),
                            max_bytes: max_key_bytes,
                        }
                    }
                })?;
            frame_primary_key_bytes(
                view.key_material.expose_secret_bytes(),
                min_key_bytes,
                max_key_bytes,
            )
        }
    }
}

/// Canonically frames `DomainCustomization` via `EvmAbiCodec`.
pub(super) fn frame_domain_customization(
    operation_mode: KdfOperationMode,
    domain_profile: KdfDomainProfile,
    customization_bytes: &[u8],
    min_customization_bytes: usize,
    max_customization_bytes: usize,
) -> InternalFrameBytesReturn {
    let actual_bytes = customization_bytes.len();
    if actual_bytes < min_customization_bytes || actual_bytes > max_customization_bytes {
        return Err(Blake3KeyedKdfFailureDetail::CustomizationLabelInvalid {
            actual_bytes,
            min_bytes: min_customization_bytes,
            max_bytes: max_customization_bytes,
        });
    }
    encode_evm_abi_frame(
        Blake3KeyedFramingStage::DomainCustomization,
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: min_customization_bytes,
                max_bytes: max_customization_bytes,
            }),
        ],
        vec![
            FieldValue::Uint8(operation_mode.wire_code()),
            FieldValue::Uint8(domain_profile.wire_code()),
            FieldValue::Bytes(customization_bytes.to_vec()),
        ],
        actual_bytes,
        BLAKE3_KEYED_DOMAIN_FRAME_MAX_BYTES,
    )
}

/// Canonically frames `OutputDescriptor` via `EvmAbiCodec`.
pub(super) fn frame_output_descriptor(
    output_width: KdfOutputWidthDescriptor,
    output_kind: KdfOutputKind,
    min_output_bytes: usize,
    max_output_bytes: usize,
) -> InternalFrameBytesReturn {
    let requested_bytes = output_width.byte_length();
    if requested_bytes < min_output_bytes || requested_bytes > max_output_bytes {
        return Err(Blake3KeyedKdfFailureDetail::OutputWidthInvalid {
            requested_bytes,
            expected_min_bytes: min_output_bytes,
            expected_max_bytes: max_output_bytes,
        });
    }
    let output_len_u64 = u64::try_from(requested_bytes).map_err(|_| {
        Blake3KeyedKdfFailureDetail::CanonicalFramingFailed {
            stage: Blake3KeyedFramingStage::OutputDescriptor,
            reason: Blake3KeyedFramingReason::LengthPrefixOverflow,
            actual_bytes: requested_bytes,
            max_bytes: BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES,
        }
    })?;
    encode_evm_abi_frame(
        Blake3KeyedFramingStage::OutputDescriptor,
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Uint64,
            FieldDescriptor::Uint8,
        ],
        vec![
            FieldValue::Uint8(output_width.kind().wire_code()),
            FieldValue::Uint64(output_len_u64),
            FieldValue::Uint8(output_kind.wire_code()),
        ],
        BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES,
        BLAKE3_KEYED_OUTPUT_DESCRIPTOR_FRAME_BYTES,
    )
}
