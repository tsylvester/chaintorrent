//! Checked big-endian wire-cursor framing, upstream `protocol_products` extraction and reconstruction helpers, and chunk-folded `KMAC256` keyed-digest computation for [`super`].

use boundary_wrappers::secret_wrapper::{KEYED_DIGEST_BYTE_LENGTH, KeyedDigestParams};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteId, CompatibilitySuiteIdConstructorParams,
    CompatibilitySuiteIdFormDescriptor, CompatibilitySuiteIdReceiptParams,
    CompatibilitySuiteIdView, EVM_PRINCIPAL_ID_BYTES, EVM_UINT256_ENTITLEMENT_ID_BYTES,
    EntitlementId, EntitlementIdConstructorParams, EntitlementIdFormDescriptor,
    EntitlementIdReceiptParams, EntitlementIdView, EvmBytes20PrincipalView,
    EvmUint256EntitlementView, IntervalIndex, IntervalIndexConstructorParams,
    IntervalIndexFormDescriptor, IntervalIndexReceiptParams, IntervalIndexView,
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ParameterSetDigest, ParameterSetDigestConstructorParams,
    ParameterSetDigestFormDescriptor, ParameterSetDigestReceiptParams, ParameterSetDigestView,
    PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProductKeyedDigestParams, ProtocolBytes64EntitlementView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::key_commitment::{
    InitialPqKeyCommitmentView, PqKeyCommitment, PqKeyCommitmentConstructorParams,
    PqKeyCommitmentFormDescriptor, PqKeyCommitmentReceiptParams, PqKeyCommitmentView,
    SignatureSchemeId,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MerkleRoot, MerkleRootConstructorParams,
};

use super::interface::{
    CHAIN_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION, CHAIN_FORMS_KEYED_DIGEST_CUSTOMIZATION,
    ExtractedInitialPqAnchorWire, InternalBytes64Return, InternalBytesReturn,
    InternalEntitlementIdReturn, InternalExtractedPqAnchorReturn, InternalFixedBytesReturn,
    InternalIntervalIndexReturn, InternalMerkleRootReturn, InternalParamDigestReturn,
    InternalPqCommitmentReturn, InternalPrincipalIdReturn, InternalPublicChunkDimensionsReturn,
    InternalPublicTranscriptDimensionsReturn, InternalSliceReturn, InternalSuiteIdReturn,
    InternalU8Return, InternalU16Return, InternalU32Return, InternalU64Return, InternalUnitReturn,
    InternalUsizeReturn, PublicDigestChunkDimensions, PublicDigestTranscriptDimensions,
};
use super::interface_error::ChainFormsDeclarationError;
use super::interface_products::ChainFormsKeyedDigestReturn;

pub(super) const PRODUCT_TAG_STATEMENT_TRANSCRIPT: u8 = 1;
pub(super) const PRODUCT_TAG_INTENT_TRANSCRIPT: u8 = 2;

pub(super) fn is_all_zero(slice: &[u8]) -> bool {
    !slice.is_empty() && slice.iter().all(|&byte| byte == 0)
}

pub(super) fn checked_add_len(lhs: usize, rhs: usize) -> InternalUsizeReturn {
    lhs.checked_add(rhs)
        .ok_or(ChainFormsDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: 0,
            encoding_bytes: rhs,
        })
}

pub(super) fn checked_u32_len(len: usize) -> InternalU32Return {
    u32::try_from(len).map_err(
        |_| ChainFormsDeclarationError::DigestTranscriptLengthOverflow {
            context_bytes: 0,
            encoding_bytes: len,
        },
    )
}

pub(super) struct FrameCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> FrameCursor<'a> {
    pub(super) const fn new(bytes: &'a [u8], initial_offset: usize) -> Self {
        Self {
            bytes,
            offset: initial_offset,
        }
    }

    pub(super) fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    pub(super) fn read_slice(&mut self, len: usize) -> InternalSliceReturn<'a> {
        let remaining_bytes = self.remaining();
        let next_offset = self.offset.checked_add(len).ok_or(
            ChainFormsDeclarationError::TruncatedProductFrame {
                required_bytes: len,
                remaining_bytes,
            },
        )?;
        let slice = self.bytes.get(self.offset..next_offset).ok_or(
            ChainFormsDeclarationError::TruncatedProductFrame {
                required_bytes: len,
                remaining_bytes,
            },
        )?;
        self.offset = next_offset;
        Ok(slice)
    }

    pub(super) fn expect_domain_tag(&mut self, expected_tag: &[u8]) -> InternalUnitReturn {
        let actual = self.read_slice(expected_tag.len())?;
        if actual != expected_tag {
            return Err(ChainFormsDeclarationError::InvalidDomainTagPrefix);
        }
        Ok(())
    }

    pub(super) fn read_u8(&mut self) -> InternalU8Return {
        let slice = self.read_slice(1)?;
        slice
            .first()
            .copied()
            .ok_or(ChainFormsDeclarationError::TruncatedProductFrame {
                required_bytes: 1,
                remaining_bytes: 0,
            })
    }

    pub(super) fn read_fixed_bytes<const N: usize>(&mut self) -> InternalFixedBytesReturn<N> {
        let slice = self.read_slice(N)?;
        <[u8; N]>::try_from(slice).map_err(|_| ChainFormsDeclarationError::TruncatedProductFrame {
            required_bytes: N,
            remaining_bytes: slice.len(),
        })
    }

    pub(super) fn read_u16_be(&mut self) -> InternalU16Return {
        let bytes = self.read_fixed_bytes::<2>()?;
        Ok(u16::from_be_bytes(bytes))
    }

    pub(super) fn read_u32_be(&mut self) -> InternalU32Return {
        let bytes = self.read_fixed_bytes::<4>()?;
        Ok(u32::from_be_bytes(bytes))
    }

    pub(super) fn read_u64_be(&mut self) -> InternalU64Return {
        let bytes = self.read_fixed_bytes::<8>()?;
        Ok(u64::from_be_bytes(bytes))
    }

    pub(super) fn read_u32_prefixed_slice(&mut self) -> InternalSliceReturn<'a> {
        let len_u32 = self.read_u32_be()?;
        let remaining_bytes = self.remaining();
        let len = usize::try_from(len_u32).map_err(|_| {
            ChainFormsDeclarationError::TruncatedProductFrame {
                required_bytes: usize::MAX,
                remaining_bytes,
            }
        })?;
        self.read_slice(len)
    }

    pub(super) fn finish_no_trailing(self) -> InternalUnitReturn {
        let trailing_bytes = self.remaining();
        if trailing_bytes != 0 {
            return Err(ChainFormsDeclarationError::TrailingBytesAfterFrame { trailing_bytes });
        }
        Ok(())
    }
}

pub(super) fn extract_suite_id_bytes(suite_id: &CompatibilitySuiteId) -> InternalBytes64Return {
    suite_id
        .decode_receipt(CompatibilitySuiteIdReceiptParams {
            accepted_form: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(ChainFormsDeclarationError::DeploymentIdentity)
}

pub(super) fn decode_suite_id_product(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalSuiteIdReturn {
    CompatibilitySuiteId::try_new(CompatibilitySuiteIdConstructorParams {
        form_descriptor: CompatibilitySuiteIdFormDescriptor::CanonicalBytes64,
        view: CompatibilitySuiteIdView { bytes },
    })
    .map_err(ChainFormsDeclarationError::DeploymentIdentity)
}

pub(super) fn extract_param_digest_bytes(digest: &ParameterSetDigest) -> InternalBytes64Return {
    digest
        .decode_receipt(ParameterSetDigestReceiptParams {
            accepted_form: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        })
        .map(|view| view.bytes)
        .map_err(ChainFormsDeclarationError::DeploymentIdentity)
}

pub(super) fn decode_param_digest_product(
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalParamDigestReturn {
    ParameterSetDigest::try_new(ParameterSetDigestConstructorParams {
        form_descriptor: ParameterSetDigestFormDescriptor::CanonicalBytes64,
        view: ParameterSetDigestView { bytes },
    })
    .map_err(ChainFormsDeclarationError::DeploymentIdentity)
}

pub(super) fn extract_principal_bytes(
    principal: &PrincipalId,
    expected_form: PrincipalIdFormDescriptor,
) -> InternalBytesReturn {
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(ChainFormsDeclarationError::DeploymentIdentity)?;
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
                ChainFormsDeclarationError::InvalidPrincipalByteWidth {
                    form_descriptor,
                    actual_bytes: raw_bytes.len(),
                }
            })?;
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let bytes = <[u8; BYTES64_IDENTIFIER_BYTES]>::try_from(raw_bytes).map_err(|_| {
                ChainFormsDeclarationError::InvalidPrincipalByteWidth {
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
    .map_err(ChainFormsDeclarationError::DeploymentIdentity)
}

pub(super) fn extract_entitlement_bytes(
    entitlement: &EntitlementId,
    expected_form: EntitlementIdFormDescriptor,
) -> InternalBytesReturn {
    let view = entitlement
        .decode_receipt(EntitlementIdReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(ChainFormsDeclarationError::DeploymentIdentity)?;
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
                    ChainFormsDeclarationError::InvalidEntitlementByteWidth {
                        form_descriptor,
                        actual_bytes: raw_bytes.len(),
                    }
                })?;
            EntitlementIdView::EvmUint256(EvmUint256EntitlementView { bytes })
        }
        EntitlementIdFormDescriptor::ProtocolBytes64 => {
            let bytes = <[u8; BYTES64_IDENTIFIER_BYTES]>::try_from(raw_bytes).map_err(|_| {
                ChainFormsDeclarationError::InvalidEntitlementByteWidth {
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
    .map_err(ChainFormsDeclarationError::DeploymentIdentity)
}

pub(super) fn extract_interval_u64(interval: &IntervalIndex) -> InternalU64Return {
    interval
        .decode_receipt(IntervalIndexReceiptParams {
            accepted_form: interval.form_descriptor(),
        })
        .map(|view| view.interval)
        .map_err(ChainFormsDeclarationError::DeploymentIdentity)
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
    .map_err(ChainFormsDeclarationError::DeploymentIdentity)
}

pub(super) fn decode_asset_root(
    scheme_id: CommitmentSchemeId,
    bytes: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalMerkleRootReturn {
    MerkleRoot::try_new(MerkleRootConstructorParams { scheme_id, bytes })
        .map_err(ChainFormsDeclarationError::MerkleCommitment)
}

pub(super) fn extract_initial_pq_anchor(
    anchor: &PqKeyCommitment,
) -> InternalExtractedPqAnchorReturn {
    let actual_form = anchor.form_descriptor();
    match actual_form {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => {}
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            return Err(ChainFormsDeclarationError::NonInitialPqAnchorForm { actual_form });
        }
    }
    let decoded = anchor
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
        })
        .map_err(ChainFormsDeclarationError::KeyCommitment)?;
    match decoded {
        PqKeyCommitmentView::InitialAnchor(initial) => Ok(ExtractedInitialPqAnchorWire {
            scheme_code: initial.scheme_id.wire_code(),
            commitment: initial.commitment,
        }),
        PqKeyCommitmentView::RotationGuarded(_) => {
            Err(ChainFormsDeclarationError::NonInitialPqAnchorForm {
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
    .map_err(ChainFormsDeclarationError::KeyCommitment)
}

fn checked_public_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalPublicTranscriptDimensionsReturn {
    let overflow = || ChainFormsDeclarationError::DigestTranscriptLengthOverflow {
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

fn checked_public_chunk_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
    chunk_index: usize,
    chunk_bytes: usize,
) -> InternalPublicChunkDimensionsReturn {
    let overflow = || ChainFormsDeclarationError::DigestTranscriptLengthOverflow {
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
) -> ChainFormsKeyedDigestReturn {
    let context_bytes = params.context.len();
    if context_bytes > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(ChainFormsDeclarationError::DigestContextExceedsMaximum {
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
                customization: CHAIN_FORMS_ENCODING_CHUNK_DIGEST_CUSTOMIZATION,
                context: &chunk_ctx,
            })
            .map_err(ChainFormsDeclarationError::SecretWrapper)?;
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
            customization: CHAIN_FORMS_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(ChainFormsDeclarationError::SecretWrapper)
}
