//! Shared checked-offset binary slicing, canonical `PrincipalId` wire framing, and checked keyed-digest transcript helpers for [`super`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};

use super::descriptors::principal_encoded_byte_len;
use super::interface::{
    IPC_DIGEST_HEADER_BYTES, IPC_DIGEST_LENGTH_PREFIX_BYTES, IpcDeclarationError,
};
use super::interface_products::{
    CheckedDigestDimensions, DecodedFixedArray, DecodedPrincipal, DecodedSlice, DecodedU32,
    DecodedU64, InternalBoolReturn, InternalByteReturn, InternalBytesReturn,
    InternalDigestDimensionsReturn, InternalFixedArrayReadReturn, InternalPrincipalDecodeReturn,
    InternalSliceReadReturn, InternalU32ReadReturn, InternalU64ReadReturn,
};

pub(super) const PRODUCT_TAG_PRESENCE_NONCE: u8 = 1_u8;
pub(super) const PRODUCT_TAG_PRESENCE_RECEIPT: u8 = 2_u8;
pub(super) const PRODUCT_TAG_CONTROL_PRINCIPAL: u8 = 3_u8;

pub(super) fn parse_bool_flag(flag_byte: u8) -> InternalBoolReturn {
    match flag_byte {
        0_u8 => Ok(false),
        1_u8 => Ok(true),
        2_u8..=u8::MAX => Err(IpcDeclarationError::InvalidBooleanFlag { flag_byte }),
    }
}

pub(super) fn read_byte_at(bytes: &[u8], offset: usize) -> InternalByteReturn {
    let expected_min_bytes = offset
        .checked_add(1)
        .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
    bytes
        .get(offset)
        .copied()
        .ok_or(IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes,
            actual_bytes: bytes.len(),
        })
}

pub(super) fn read_slice_at(
    bytes: &[u8],
    offset: usize,
    len: usize,
) -> InternalSliceReadReturn<'_> {
    let end = offset
        .checked_add(len)
        .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
    let slice = bytes
        .get(offset..end)
        .ok_or(IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes: end,
            actual_bytes: bytes.len(),
        })?;
    Ok(DecodedSlice {
        slice,
        next_offset: end,
    })
}

pub(super) fn read_fixed_array<const N: usize>(
    bytes: &[u8],
    offset: usize,
) -> InternalFixedArrayReadReturn<N> {
    let decoded = read_slice_at(bytes, offset, N)?;
    let arr =
        <[u8; N]>::try_from(decoded.slice).map_err(|_| IpcDeclarationError::TruncatedEncoding {
            expected_min_bytes: decoded.next_offset,
            actual_bytes: bytes.len(),
        })?;
    Ok(DecodedFixedArray {
        bytes: arr,
        next_offset: decoded.next_offset,
    })
}

pub(super) fn read_u64_le_at(bytes: &[u8], offset: usize) -> InternalU64ReadReturn {
    let decoded = read_fixed_array::<8>(bytes, offset)?;
    Ok(DecodedU64 {
        value: u64::from_le_bytes(decoded.bytes),
        next_offset: decoded.next_offset,
    })
}

pub(super) fn read_u32_le_at(bytes: &[u8], offset: usize) -> InternalU32ReadReturn {
    let decoded = read_fixed_array::<4>(bytes, offset)?;
    Ok(DecodedU32 {
        value: u32::from_le_bytes(decoded.bytes),
        next_offset: decoded.next_offset,
    })
}

pub(super) fn checked_digest_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
    extra_tail_bytes: usize,
) -> InternalDigestDimensionsReturn {
    let context_len_u32 =
        u32::try_from(context_bytes).map_err(|_| IpcDeclarationError::ArithmeticOverflow)?;
    let encoding_len_u32 =
        u32::try_from(encoding_bytes).map_err(|_| IpcDeclarationError::ArithmeticOverflow)?;
    let capacity = IPC_DIGEST_HEADER_BYTES
        .checked_add(IPC_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(IPC_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding_bytes))
        .and_then(|n| n.checked_add(extra_tail_bytes))
        .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
    Ok(CheckedDigestDimensions {
        context_len_u32,
        encoding_len_u32,
        capacity,
    })
}

pub(super) fn encode_principal_canonical(
    principal: &PrincipalId,
    expected_form: PrincipalIdFormDescriptor,
) -> InternalBytesReturn {
    let actual_form = principal.form_descriptor();
    if actual_form != expected_form {
        return Err(IpcDeclarationError::PrincipalFormMismatch {
            expected: expected_form,
            actual: actual_form,
        });
    }
    let decoded = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(IpcDeclarationError::DeploymentIdentity)?;
    let raw_bytes: &[u8] = match &decoded {
        PrincipalIdView::EvmBytes20(view) => &view.bytes,
        PrincipalIdView::ProtocolBytes64(view) => &view.bytes,
    };
    let cap = 1_usize
        .checked_add(raw_bytes.len())
        .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
    let mut out = Vec::with_capacity(cap);
    out.push(expected_form.wire_code());
    out.extend_from_slice(raw_bytes);
    Ok(out)
}

pub(super) fn decode_principal_canonical(
    bytes: &[u8],
    offset: usize,
    expected_form: PrincipalIdFormDescriptor,
) -> InternalPrincipalDecodeReturn {
    let form_code = read_byte_at(bytes, offset)?;
    let next_after_code = offset
        .checked_add(1)
        .ok_or(IpcDeclarationError::ArithmeticOverflow)?;
    let actual_form = PrincipalIdFormDescriptor::try_from_wire_code(form_code)
        .map_err(IpcDeclarationError::DeploymentIdentity)?;
    if actual_form != expected_form {
        return Err(IpcDeclarationError::PrincipalFormMismatch {
            expected: expected_form,
            actual: actual_form,
        });
    }
    let principal_len = principal_encoded_byte_len(expected_form);
    let decoded = read_slice_at(bytes, next_after_code, principal_len)?;
    let view = match expected_form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            let arr = <[u8; EVM_PRINCIPAL_ID_BYTES]>::try_from(decoded.slice).map_err(|_| {
                IpcDeclarationError::TruncatedEncoding {
                    expected_min_bytes: decoded.next_offset,
                    actual_bytes: bytes.len(),
                }
            })?;
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: arr })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            let arr = <[u8; BYTES64_IDENTIFIER_BYTES]>::try_from(decoded.slice).map_err(|_| {
                IpcDeclarationError::TruncatedEncoding {
                    expected_min_bytes: decoded.next_offset,
                    actual_bytes: bytes.len(),
                }
            })?;
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: arr })
        }
    };
    let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: expected_form,
        view,
    })
    .map_err(IpcDeclarationError::DeploymentIdentity)?;
    Ok(DecodedPrincipal {
        principal,
        next_offset: decoded.next_offset,
    })
}
