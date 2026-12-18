//! Header validation and metadata parsers for canonical `PACKED_MATRIX_A_MAGIC` and `PACKED_HINT_ZPUB_MAGIC`
//! `C12-MP` public-parameter slices.

use protocol_products::credential_forms::CredentialForm;

use crate::mp12_trapdoor::{Mp12HintColumnKind, TRAPDOOR_SEED_A_BAR_BYTE_LENGTH};
use crate::ntt_ring::{MAX_SECRET_PACKED_BOUND, MAX_SIGNED_BIT_PACK_WIDTH};

use super::descriptors::{
    BYTES_PER_BIT_D256, PACKED_MATRIX_A_HEADER_BYTES, required_signed_bit_width_d256,
};
use super::interface::{
    C12MpComponentKind, C12MpKemError, C12MpParameterDescriptor, InternalHintHeaderReturn,
    InternalMatrixAHeaderReturn, PACKED_HINT_ZPUB_MAGIC, PACKED_MATRIX_A_MAGIC,
    ParsedHintZPubHeader, ParsedMatrixAHeader,
};

pub(super) const PACKED_HINT_ZPUB_HEADER_BYTES: usize = 53;

fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    let arr: [u8; 8] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(arr))
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let arr: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn hint_kind_from_tag(tag: u8) -> Option<Mp12HintColumnKind> {
    if tag == Mp12HintColumnKind::ErasedRzLinearHint.tag() {
        Some(Mp12HintColumnKind::ErasedRzLinearHint)
    } else if tag == Mp12HintColumnKind::PlantedBezoutHint.tag() {
        Some(Mp12HintColumnKind::PlantedBezoutHint)
    } else {
        None
    }
}

pub(super) fn parse_matrix_a_header(
    raw: &[u8],
    expected_descriptor: &C12MpParameterDescriptor,
) -> InternalMatrixAHeaderReturn {
    if raw.len() < PACKED_MATRIX_A_HEADER_BYTES {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::MatrixA,
        });
    }
    if raw.get(0..8) != Some(PACKED_MATRIX_A_MAGIC.as_slice()) {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::MatrixA,
        });
    }
    let deg_u64 = read_u64_le(raw, 8).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::MatrixA,
    })?;
    let modulus = read_u64_le(raw, 16).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::MatrixA,
    })?;
    let rank_u64 = read_u64_le(raw, 24).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::MatrixA,
    })?;
    let gadget_base = read_u64_le(raw, 32).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::MatrixA,
    })?;
    let hint_tag = *raw.get(40).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::MatrixA,
    })?;
    let cf_tag = *raw.get(41).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::MatrixA,
    })?;
    let seed_slice = raw.get(42..74).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::MatrixA,
    })?;
    let seed_a_bar: [u8; TRAPDOOR_SEED_A_BAR_BYTE_LENGTH] =
        seed_slice
            .try_into()
            .map_err(|_| C12MpKemError::PackedHeaderInvalid {
                component: C12MpComponentKind::MatrixA,
            })?;

    let Some(actual_hint_kind) = hint_kind_from_tag(hint_tag) else {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::MatrixA,
        });
    };
    let Ok(actual_cf) = CredentialForm::try_from_wire_code(cf_tag) else {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::MatrixA,
        });
    };

    let gad = expected_descriptor.gadget_descriptor();
    let expected_deg_u64 = u64::try_from(gad.degree().degree()).unwrap_or(0);
    let expected_rank_u64 = u64::try_from(gad.module_rank()).unwrap_or(0);
    if deg_u64 != expected_deg_u64
        || modulus != gad.ring().modulus()
        || rank_u64 != expected_rank_u64
        || gadget_base != gad.gadget_base()
        || actual_cf != expected_descriptor.credential_form()
    {
        return Err(C12MpKemError::ParameterDescriptorMismatch);
    }
    if actual_hint_kind != expected_descriptor.hint_kind() {
        return Err(C12MpKemError::HintKindMismatch {
            expected_kind: expected_descriptor.hint_kind(),
            actual_kind: actual_hint_kind,
        });
    }
    if raw.len() != expected_descriptor.packed_matrix_a_byte_length() {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::MatrixA,
        });
    }
    let mod_bits_usize = usize::try_from(gad.ring().modulus_bits()).unwrap_or(0);
    let per_poly_bytes = BYTES_PER_BIT_D256.saturating_mul(mod_bits_usize);
    Ok(ParsedMatrixAHeader {
        seed_a_bar,
        per_poly_bytes,
    })
}

pub(super) fn parse_hint_z_pub_header(
    raw: &[u8],
    expected_descriptor: &C12MpParameterDescriptor,
) -> InternalHintHeaderReturn {
    if raw.len() < PACKED_HINT_ZPUB_HEADER_BYTES {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::PublicHintZPub,
        });
    }
    if raw.get(0..8) != Some(PACKED_HINT_ZPUB_MAGIC.as_slice()) {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::PublicHintZPub,
        });
    }
    let deg_u64 = read_u64_le(raw, 8).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::PublicHintZPub,
    })?;
    let modulus = read_u64_le(raw, 16).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::PublicHintZPub,
    })?;
    let rank_u64 = read_u64_le(raw, 24).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::PublicHintZPub,
    })?;
    let gadget_base = read_u64_le(raw, 32).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::PublicHintZPub,
    })?;
    let hint_tag = *raw.get(40).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::PublicHintZPub,
    })?;
    let coeff_bound = read_u64_le(raw, 41).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::PublicHintZPub,
    })?;
    let bit_width = read_u32_le(raw, 49).ok_or(C12MpKemError::PackedHeaderInvalid {
        component: C12MpComponentKind::PublicHintZPub,
    })?;

    let Some(actual_hint_kind) = hint_kind_from_tag(hint_tag) else {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::PublicHintZPub,
        });
    };
    let gad = expected_descriptor.gadget_descriptor();
    let expected_deg_u64 = u64::try_from(gad.degree().degree()).unwrap_or(0);
    let expected_rank_u64 = u64::try_from(gad.module_rank()).unwrap_or(0);
    if deg_u64 != expected_deg_u64
        || modulus != gad.ring().modulus()
        || rank_u64 != expected_rank_u64
        || gadget_base != gad.gadget_base()
    {
        return Err(C12MpKemError::ParameterDescriptorMismatch);
    }
    if actual_hint_kind != expected_descriptor.hint_kind() {
        return Err(C12MpKemError::HintKindMismatch {
            expected_kind: expected_descriptor.hint_kind(),
            actual_kind: actual_hint_kind,
        });
    }
    if coeff_bound == 0 || coeff_bound > MAX_SECRET_PACKED_BOUND {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::PublicHintZPub,
        });
    }
    let min_bits = required_signed_bit_width_d256(coeff_bound);
    if bit_width < min_bits || bit_width > MAX_SIGNED_BIT_PACK_WIDTH {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::PublicHintZPub,
        });
    }

    let poly_count = match actual_hint_kind {
        Mp12HintColumnKind::ErasedRzLinearHint => gad.base_columns().saturating_add(1),
        Mp12HintColumnKind::PlantedBezoutHint => gad.base_columns().saturating_add(3),
    };
    let bits_usize = usize::try_from(bit_width).unwrap_or(0);
    let per_poly_bytes = BYTES_PER_BIT_D256.saturating_mul(bits_usize);
    let expected_len =
        PACKED_HINT_ZPUB_HEADER_BYTES.saturating_add(poly_count.saturating_mul(per_poly_bytes));
    if raw.len() != expected_len {
        return Err(C12MpKemError::PackedHeaderInvalid {
            component: C12MpComponentKind::PublicHintZPub,
        });
    }

    Ok(ParsedHintZPubHeader {
        hint_kind: actual_hint_kind,
        coeff_bound,
        bit_width,
        per_poly_bytes,
        poly_count,
    })
}
