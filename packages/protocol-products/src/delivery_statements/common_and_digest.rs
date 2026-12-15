//! Shared `EvmAbiCodec` framing, upstream `deployment_identity`/`merkle_commitment`/`key_commitment` extraction and reconstruction, purpose-transition checks, and chunk-folded `KMAC256` keyed-digest helpers for [`super`].

use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams};
use canonical_codec::evm_abi::{EvmAbiCodec, EvmAbiCodecConstructorParams};
use canonical_codec::field_frame::{
    CanonicalCodecError, DecodeFrameParams, DecodeFramePayload, EncodeFrameParams,
    EncodeFramePayload, FieldFrame, FieldFrameConstructorParams, FieldFrameSchema, FieldValue,
    ICanonicalWordCodec,
};

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, ENCODING_VERSION_TAG_BYTES, EVM_PRINCIPAL_ID_BYTES,
    EVM_UINT256_ENTITLEMENT_ID_BYTES, EntitlementId, EntitlementIdConstructorParams,
    EntitlementIdFormDescriptor, EntitlementIdReceiptParams, EntitlementIdView,
    EvmBytes20PrincipalView, EvmUint256EntitlementView, IntervalIndex,
    IntervalIndexConstructorParams, IntervalIndexFormDescriptor, IntervalIndexReceiptParams,
    IntervalIndexView, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, ParameterSetDigestView,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProductKeyedDigestParams, ProtocolBytes64EntitlementView,
    ProtocolBytes64PrincipalView,
};
use crate::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
    SignatureSchemeId,
};
use crate::merkle_commitment::{CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams};

use super::interface::{
    DELIVERY_STATEMENTS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
    DELIVERY_STATEMENTS_KEYED_DIGEST_CUSTOMIZATION, DeliveryPurpose,
    DeliveryStatementsEncodingVersion, ExtractedInitialPqAnchorWire, InternalBytes64Return,
    InternalBytesReturn, InternalEntitlementIdReturn, InternalExtractedPqAnchorReturn,
    InternalFixedBytesReturn, InternalFrameReturn, InternalIntervalIndexReturn,
    InternalMerkleRootReturn, InternalParamDigestReturn, InternalPqCommitmentReturn,
    InternalPrincipalIdReturn, InternalPublicChunkDimensionsReturn,
    InternalPublicTranscriptDimensionsReturn, InternalSuiteIdReturn, InternalU64Return,
    InternalUnitReturn, PublicDigestChunkDimensions, PublicDigestTranscriptDimensions,
};
use super::interface_error::DeliveryStatementsError;
use super::interface_products::DeliveryKeyedDigestReturn;

pub(super) const PRODUCT_TAG_DELIVERY_STATEMENT: u8 = 1;
pub(super) const PRODUCT_TAG_DELIVERY_PROOF: u8 = 2;

pub(super) fn encode_evm_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let frame = FieldFrame::try_new(FieldFrameConstructorParams { fields })
        .map_err(DeliveryStatementsError::CanonicalCodec)?;
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    codec
        .encode_frame(
            EncodeFrameParams { schema },
            EncodeFramePayload { frame: &frame },
        )
        .map(|encoded| encoded.bytes)
        .map_err(DeliveryStatementsError::CanonicalCodec)
}

pub(super) fn decode_evm_frame(schema: FieldFrameSchema, bytes: &[u8]) -> InternalFrameReturn {
    let codec = EvmAbiCodec::new(EvmAbiCodecConstructorParams);
    codec
        .decode_frame(DecodeFrameParams { schema }, DecodeFramePayload { bytes })
        .map(|decoded| decoded.frame)
        .map_err(DeliveryStatementsError::CanonicalCodec)
}

pub(super) fn encode_versioned_evm_frame(
    schema: FieldFrameSchema,
    fields: Vec<FieldValue>,
) -> InternalBytesReturn {
    let abi_bytes = encode_evm_frame(schema, fields)?;
    let total_len = ENCODING_VERSION_TAG_BYTES
        .checked_add(abi_bytes.len())
        .ok_or(DeliveryStatementsError::DigestTranscriptLengthOverflow {
            context_bytes: 0,
            encoding_bytes: abi_bytes.len(),
        })?;
    let mut versioned = Vec::with_capacity(total_len);
    versioned.push(DeliveryStatementsEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&abi_bytes);
    Ok(versioned)
}

pub(super) fn decode_versioned_evm_frame(
    schema: FieldFrameSchema,
    bytes: &[u8],
) -> InternalFrameReturn {
    let Some((&leading_byte, abi_bytes)) = bytes.split_first() else {
        return Err(DeliveryStatementsError::EmptyProductEncoding);
    };
    let version =
        DeliveryStatementsEncodingVersion::try_from_wire_code(leading_byte).map_err(|_| {
            DeliveryStatementsError::UnsupportedEncodingVersion {
                wire_code: leading_byte,
            }
        })?;
    match version {
        DeliveryStatementsEncodingVersion::V1 => decode_evm_frame(schema, abi_bytes),
    }
}

pub(super) fn is_non_empty_all_zero(slice: &[u8]) -> bool {
    !slice.is_empty() && slice.iter().all(|&byte| byte == 0)
}

pub(super) fn copy_fixed_array<const N: usize>(
    slice: &[u8],
    expected_index: usize,
) -> InternalFixedBytesReturn<N> {
    <[u8; N]>::try_from(slice).map_err(|_| {
        DeliveryStatementsError::CanonicalCodec(CanonicalCodecError::FieldLengthOutOfBounds {
            index: expected_index,
            min_bytes: N,
            max_bytes: N,
            actual_bytes: slice.len(),
        })
    })
}

pub(super) const fn are_addressing_widths_compatible(
    principal_form: PrincipalIdFormDescriptor,
    entitlement_form: EntitlementIdFormDescriptor,
) -> bool {
    match (principal_form, entitlement_form) {
        (PrincipalIdFormDescriptor::EvmBytes20, EntitlementIdFormDescriptor::EvmUint256)
        | (
            PrincipalIdFormDescriptor::ProtocolBytes64,
            EntitlementIdFormDescriptor::ProtocolBytes64,
        ) => true,
        (PrincipalIdFormDescriptor::EvmBytes20, EntitlementIdFormDescriptor::ProtocolBytes64)
        | (PrincipalIdFormDescriptor::ProtocolBytes64, EntitlementIdFormDescriptor::EvmUint256) => {
            false
        }
    }
}

pub(super) fn extract_suite_id_bytes(suite_id: &CompatibilitySuiteId) -> InternalBytes64Return {
    suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(DeliveryStatementsError::DeploymentIdentity)
}

pub(super) fn decode_suite_id_product(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalSuiteIdReturn {
    CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes },
    })
    .map_err(DeliveryStatementsError::DeploymentIdentity)
}

pub(super) fn extract_param_digest_bytes(digest: &ParameterSetDigest) -> InternalBytes64Return {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(DeliveryStatementsError::DeploymentIdentity)
}

pub(super) fn decode_param_digest_product(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalParamDigestReturn {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .map_err(DeliveryStatementsError::DeploymentIdentity)
}

pub(super) fn extract_principal_bytes(
    principal: &PrincipalId,
    expected_form: PrincipalIdFormDescriptor,
) -> InternalBytesReturn {
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(DeliveryStatementsError::DeploymentIdentity)?;
    match view {
        PrincipalIdView::EvmBytes20(evm) => Ok(evm.bytes.to_vec()),
        PrincipalIdView::ProtocolBytes64(proto) => Ok(proto.bytes.to_vec()),
    }
}

pub(super) fn decode_principal_product(
    form_descriptor: PrincipalIdFormDescriptor,
    raw_bytes: &[u8],
) -> InternalPrincipalIdReturn {
    let view = match form_descriptor {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let bytes = <[u8; EVM_PRINCIPAL_ID_BYTES]>::try_from(raw_bytes).map_err(|_| {
                DeliveryStatementsError::InvalidPrincipalByteWidth {
                    form_descriptor,
                    actual_bytes: raw_bytes.len(),
                }
            })?;
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let bytes = <[u8; BYTES64_IDENTIFIER_BYTES]>::try_from(raw_bytes).map_err(|_| {
                DeliveryStatementsError::InvalidPrincipalByteWidth {
                    form_descriptor,
                    actual_bytes: raw_bytes.len(),
                }
            })?;
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes })
        }
    };
    PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(DeliveryStatementsError::DeploymentIdentity)
}

pub(super) fn extract_entitlement_bytes(
    entitlement: &EntitlementId,
    expected_form: EntitlementIdFormDescriptor,
) -> InternalBytesReturn {
    let view = entitlement
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(DeliveryStatementsError::DeploymentIdentity)?;
    match view {
        EntitlementIdView::EvmUint256(evm) => Ok(evm.bytes.to_vec()),
        EntitlementIdView::ProtocolBytes64(proto) => Ok(proto.bytes.to_vec()),
    }
}

pub(super) fn decode_entitlement_product(
    form_descriptor: EntitlementIdFormDescriptor,
    raw_bytes: &[u8],
) -> InternalEntitlementIdReturn {
    let view = match form_descriptor {
        EntitlementIdFormDescriptor::EvmUint256 => {
            let bytes =
                <[u8; EVM_UINT256_ENTITLEMENT_ID_BYTES]>::try_from(raw_bytes).map_err(|_| {
                    DeliveryStatementsError::InvalidEntitlementByteWidth {
                        form_descriptor,
                        actual_bytes: raw_bytes.len(),
                    }
                })?;
            EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes })
        }
        EntitlementIdFormDescriptor::ProtocolBytes64 => {
            let bytes = <[u8; BYTES64_IDENTIFIER_BYTES]>::try_from(raw_bytes).map_err(|_| {
                DeliveryStatementsError::InvalidEntitlementByteWidth {
                    form_descriptor,
                    actual_bytes: raw_bytes.len(),
                }
            })?;
            EntitlementIdView::ProtocolBytes64(ProtocolBytes64EntitlementView { bytes })
        }
    };
    EntitlementId::try_new(EntitlementIdConstructorParams {
        form_descriptor,
        view,
    })
    .map_err(DeliveryStatementsError::DeploymentIdentity)
}

pub(super) fn extract_interval_u64(interval: &IntervalIndex) -> InternalU64Return {
    interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: interval.form_descriptor(),
        })
        .map(|view| view.interval)
        .map_err(DeliveryStatementsError::DeploymentIdentity)
}

pub(super) fn decode_interval_product(interval: u64) -> InternalIntervalIndexReturn {
    let form_descriptor = if interval == 0 {
        IntervalIndexFormDescriptor::GenesisZero
    } else {
        IntervalIndexFormDescriptor::PostGenesisPositive
    };
    IntervalIndex::try_new(IntervalIndexConstructorParams {
        form_descriptor,
        view: IntervalIndexView { interval },
    })
    .map_err(DeliveryStatementsError::DeploymentIdentity)
}

pub(super) fn decode_asset_root(
    scheme_id: CommitmentSchemeId,
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalMerkleRootReturn {
    MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .map_err(DeliveryStatementsError::MerkleCommitment)
}

pub(super) fn extract_initial_pq_anchor(
    anchor: &PqKeyCommitment,
) -> InternalExtractedPqAnchorReturn {
    let actual_form = anchor.form_descriptor();
    match actual_form {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => {}
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            return Err(DeliveryStatementsError::NonInitialPqAnchorForm { actual_form });
        }
    }
    let decoded = anchor
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
        .map_err(DeliveryStatementsError::KeyCommitment)?;
    match decoded {
        PqKeyCommitmentView::InitialAnchor(initial) => Ok(ExtractedInitialPqAnchorWire {
            scheme_code: initial.scheme_id.wire_code(),
            commitment: initial.commitment,
        }),
        PqKeyCommitmentView::RotationGuarded(_) => {
            Err(DeliveryStatementsError::NonInitialPqAnchorForm {
                actual_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
            })
        }
    }
}

pub(super) fn decode_initial_pq_anchor(
    scheme_id: SignatureSchemeId,
    commitment: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalPqCommitmentReturn {
    PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        view: PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
            scheme_id,
            commitment,
        }),
    })
    .map_err(DeliveryStatementsError::KeyCommitment)
}

pub(super) fn validate_purpose_transitions(
    purpose: DeliveryPurpose,
    source_entitlement_bytes: &[u8],
    target_entitlement_bytes: &[u8],
    old_interval: u64,
    new_interval: u64,
    author_principal_bytes: &[u8],
    recipient_principal_bytes: &[u8],
) -> InternalUnitReturn {
    let entitlements_distinct = source_entitlement_bytes != target_entitlement_bytes;
    if entitlements_distinct != purpose.requires_distinct_entitlements() {
        return Err(DeliveryStatementsError::EntitlementRelationViolation { purpose });
    }
    let valid_interval = match purpose {
        DeliveryPurpose::Mint => {
            purpose.records_genesis_new_interval() && old_interval == 0 && new_interval == 0
        }
        DeliveryPurpose::Grant => purpose.records_genesis_new_interval() && new_interval == 0,
        DeliveryPurpose::Resale | DeliveryPurpose::Replacement => {
            !purpose.records_genesis_new_interval()
                && old_interval.checked_add(1) == Some(new_interval)
        }
    };
    if !valid_interval {
        return Err(DeliveryStatementsError::IntervalTransitionViolation {
            purpose,
            old_interval,
            new_interval,
        });
    }
    if purpose.requires_distinct_principals() && author_principal_bytes == recipient_principal_bytes
    {
        return Err(DeliveryStatementsError::SelfTransferPrincipalRefused { purpose });
    }
    Ok(())
}

pub(super) fn checked_public_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalPublicTranscriptDimensionsReturn {
    let overflow = || DeliveryStatementsError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    let outer_transcript_capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
        .ok_or_else(overflow)?;
    Ok(PublicDigestTranscriptDimensions {
        context_len_u32,
        encoding_len_u32,
        outer_transcript_capacity,
    })
}

pub(super) fn checked_public_chunk_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
    chunk_index: usize,
    chunk_bytes: usize,
) -> InternalPublicChunkDimensionsReturn {
    let overflow = || DeliveryStatementsError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let chunk_index_u32 = u32::try_from(chunk_index).map_err(|_| overflow())?;
    let chunk_capacity = PRODUCT_DIGEST_LENGTH_PREFIX_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(KEYED_DIGEST_BYTE_LENGTH))
        .and_then(|n| n.checked_add(chunk_bytes))
        .ok_or_else(overflow)?;
    Ok(PublicDigestChunkDimensions {
        chunk_index_u32,
        chunk_capacity,
    })
}

pub(super) fn compute_public_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: ProductKeyedDigestParams<'_>,
) -> DeliveryKeyedDigestReturn {
    let context_bytes = params.context.len();
    if context_bytes > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(DeliveryStatementsError::DigestContextExceedsMaximum {
            actual_bytes: context_bytes,
            max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
        });
    }
    let encoding_bytes = encoding.len();
    let dims = checked_public_transcript_dimensions(context_bytes, encoding_bytes)?;

    let mut prev_digest = [0_u8; KEYED_DIGEST_BYTE_LENGTH];
    for (chunk_index, chunk) in encoding
        .chunks(MAX_PRODUCT_DIGEST_CONTEXT_BYTES)
        .enumerate()
    {
        let chunk_dims = checked_public_chunk_dimensions(
            context_bytes,
            encoding_bytes,
            chunk_index,
            chunk.len(),
        )?;
        let mut chunk_ctx = Vec::with_capacity(chunk_dims.chunk_capacity);
        chunk_ctx.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
        chunk_ctx.extend_from_slice(&chunk_dims.chunk_index_u32.to_le_bytes());
        chunk_ctx.extend_from_slice(&prev_digest);
        chunk_ctx.extend_from_slice(chunk);
        let chunk_digest = params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: DELIVERY_STATEMENTS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
                context: &chunk_ctx,
            })
            .map_err(DeliveryStatementsError::SecretWrapper)?;
        prev_digest = chunk_digest.bytes;
    }

    let mut transcript = Vec::with_capacity(dims.outer_transcript_capacity);
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&dims.context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&dims.encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(&prev_digest);

    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: DELIVERY_STATEMENTS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(DeliveryStatementsError::SecretWrapper)
}
