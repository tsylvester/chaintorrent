//! Private borrow-only key receipt decoding, parameter-bound checks, dual-PRF key framing with immediate zeroization, and pure-Rust `NIST SP 800-185` `KMAC256` sponge mechanics for [`super`].

use boundary_wrappers::single_use_wrapper::ReceiptInspectionParams;
use canonical_codec::field_frame::CanonicalCodecError;
use kdf_port::declaration::{KdfDomainProfile, KdfInputSlot, KdfOperationMode};
use kdf_port::port::{KdfKeyInput, KdfPortParams};
use protocol_products::capsule_and_key_forms::{
    EncapsulatedKeyProductReceiptParams, SingleUseEncapsulatedKeyProductReceiptParams,
};
use tiny_keccak::{Hasher, Kmac};
use zeroize::Zeroizing;

use crate::declaration::{
    KMAC256_MAX_CUSTOMIZATION_BYTES, KMAC256_MAX_KEY_BYTES, KMAC256_MAX_OUTPUT_BITS,
    KMAC256_MAX_OUTPUT_BYTES, KMAC256_MIN_KEY_BYTES, KMAC256_MIN_OUTPUT_BYTES,
};
use crate::error::Kmac256Error;

use super::interface::{
    DecodedKeyMaterial, InternalDerivedBytesReturn, InternalKeyDecodeReturn,
    InternalOptionalKeyDecodeReturn, InternalUnitErrorReturn,
};

const DUAL_KEY_FRAME_MAX_ENCODED_BYTES: usize = 4_096;
const DUAL_KEY_FIELD_COUNT_BE: [u8; 2] = 2_u16.to_be_bytes();
const FIELD_FRAME_BYTES_WIRE_TAG: u8 = 0x0A_u8;
const DUAL_KEY_FRAME_HEADER_OVERHEAD_BYTES: usize = 12;

fn validate_key_length(
    slot: KdfInputSlot,
    key_input: &KdfKeyInput,
    actual_bytes: usize,
) -> InternalUnitErrorReturn {
    let key_kind = key_input.kind();
    if !(KMAC256_MIN_KEY_BYTES..=KMAC256_MAX_KEY_BYTES).contains(&actual_bytes) {
        return Err(Kmac256Error::KeyLengthOutOfBounds {
            slot,
            key_kind,
            actual_bytes,
            min_bytes: KMAC256_MIN_KEY_BYTES,
            max_bytes: KMAC256_MAX_KEY_BYTES,
        });
    }
    let declared_form_bytes = key_input.declared_key_byte_length();
    if actual_bytes != declared_form_bytes {
        return Err(Kmac256Error::KeyLengthFormMismatch {
            slot,
            key_kind,
            declared_form_bytes,
            actual_bytes,
        });
    }
    Ok(())
}

pub(super) fn decode_key_input<'a>(
    slot: KdfInputSlot,
    key_input: &'a KdfKeyInput,
) -> InternalKeyDecodeReturn<'a> {
    let decoded = match key_input {
        KdfKeyInput::MultiUseSecret(wrapper) => {
            DecodedKeyMaterial::Borrowed(wrapper.expose_secret_bytes())
        }
        KdfKeyInput::SingleUseSecret(wrapper) => {
            let bytes = wrapper
                .inspect_for_receipt(ReceiptInspectionParams {
                    accepted_form: wrapper.form_descriptor(),
                })
                .map_err(|err| Kmac256Error::InputDecode {
                    slot,
                    source: Box::new(err),
                })?;
            DecodedKeyMaterial::Borrowed(bytes)
        }
        KdfKeyInput::MultiUseEncapsulatedKey(product) => {
            let view = product
                .decode_receipt(EncapsulatedKeyProductReceiptParams {
                    accepted_form: product.form_descriptor(),
                })
                .map_err(|err| Kmac256Error::InputDecode {
                    slot,
                    source: Box::new(err),
                })?;
            DecodedKeyMaterial::Owned {
                secret: view.key_material,
                parameter_set_digest: view.parameter_set_digest,
            }
        }
        KdfKeyInput::SingleUseEncapsulatedKey(product) => {
            let view = product
                .decode_receipt(SingleUseEncapsulatedKeyProductReceiptParams {
                    accepted_form: product.form_descriptor(),
                })
                .map_err(|err| Kmac256Error::InputDecode {
                    slot,
                    source: Box::new(err),
                })?;
            DecodedKeyMaterial::Owned {
                secret: view.key_material,
                parameter_set_digest: view.parameter_set_digest,
            }
        }
    };
    validate_key_length(slot, key_input, decoded.as_bytes().len())?;
    Ok(decoded)
}

pub(super) fn decode_optional_secondary_key<'a>(
    secondary_key: Option<&'a KdfKeyInput>,
) -> InternalOptionalKeyDecodeReturn<'a> {
    match secondary_key {
        Some(key_input) => decode_key_input(KdfInputSlot::SecondaryKey, key_input).map(Some),
        None => Ok(None),
    }
}

fn validate_params_bounds(params: &KdfPortParams) -> InternalUnitErrorReturn {
    let domain_profile = params.domain_profile();
    let customization = params.effective_customization_bytes();
    if customization.is_empty() {
        return Err(Kmac256Error::EmptyCustomization { domain_profile });
    }
    if customization.len() > KMAC256_MAX_CUSTOMIZATION_BYTES {
        return Err(Kmac256Error::CustomizationExceedsMaximum {
            domain_profile,
            actual_bytes: customization.len(),
            max_bytes: KMAC256_MAX_CUSTOMIZATION_BYTES,
        });
    }
    let output_bytes = params.output_width().byte_length();
    if output_bytes < KMAC256_MIN_OUTPUT_BYTES {
        return Err(Kmac256Error::OutputWidthBelowMinimum {
            actual_bytes: output_bytes,
            min_bytes: KMAC256_MIN_OUTPUT_BYTES,
        });
    }
    if output_bytes > KMAC256_MAX_OUTPUT_BYTES {
        return Err(Kmac256Error::OutputWidthExceedsMaximum {
            actual_bytes: output_bytes,
            max_bytes: KMAC256_MAX_OUTPUT_BYTES,
        });
    }
    let Some(output_bits) = output_bytes.checked_mul(8_usize) else {
        return Err(Kmac256Error::OutputBitLengthOverflow {
            requested_bytes: output_bytes,
            max_bits: KMAC256_MAX_OUTPUT_BITS,
        });
    };
    if output_bits > KMAC256_MAX_OUTPUT_BITS {
        return Err(Kmac256Error::OutputBitLengthOverflow {
            requested_bytes: output_bytes,
            max_bits: KMAC256_MAX_OUTPUT_BITS,
        });
    }
    let declared_form_bytes = params.target_output_form().declared_output_byte_length();
    if output_bytes != declared_form_bytes {
        return Err(Kmac256Error::OutputWidthFormMismatch {
            domain_profile,
            requested_width: params.output_width(),
            output_kind: params.target_output_form().kind(),
            declared_form_bytes,
        });
    }
    Ok(())
}

fn frame_dual_prf_key(
    domain_profile: KdfDomainProfile,
    primary_key: &[u8],
    secondary_key: &[u8],
) -> InternalDerivedBytesReturn {
    let primary_len_u32 =
        u32::try_from(primary_key.len()).map_err(|_| Kmac256Error::TranscriptFraming {
            domain_profile,
            source: Box::new(CanonicalCodecError::FrameFieldBytesExceedMax {
                index: 0,
                max_bytes: KMAC256_MAX_KEY_BYTES,
                actual_bytes: primary_key.len(),
            }),
        })?;
    let secondary_len_u32 =
        u32::try_from(secondary_key.len()).map_err(|_| Kmac256Error::TranscriptFraming {
            domain_profile,
            source: Box::new(CanonicalCodecError::FrameFieldBytesExceedMax {
                index: 1,
                max_bytes: KMAC256_MAX_KEY_BYTES,
                actual_bytes: secondary_key.len(),
            }),
        })?;
    let Some(encoded_len) = DUAL_KEY_FRAME_HEADER_OVERHEAD_BYTES
        .checked_add(primary_key.len())
        .and_then(|acc| acc.checked_add(secondary_key.len()))
    else {
        return Err(Kmac256Error::TranscriptFraming {
            domain_profile,
            source: Box::new(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: DUAL_KEY_FRAME_MAX_ENCODED_BYTES,
                actual_bytes: usize::MAX,
            }),
        });
    };
    if encoded_len > DUAL_KEY_FRAME_MAX_ENCODED_BYTES {
        return Err(Kmac256Error::TranscriptFraming {
            domain_profile,
            source: Box::new(CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: DUAL_KEY_FRAME_MAX_ENCODED_BYTES,
                actual_bytes: encoded_len,
            }),
        });
    }
    let mut k_dual = Zeroizing::new(Vec::with_capacity(encoded_len));
    k_dual.extend_from_slice(&DUAL_KEY_FIELD_COUNT_BE);
    k_dual.push(FIELD_FRAME_BYTES_WIRE_TAG);
    k_dual.extend_from_slice(&primary_len_u32.to_be_bytes());
    k_dual.extend_from_slice(primary_key);
    k_dual.push(FIELD_FRAME_BYTES_WIRE_TAG);
    k_dual.extend_from_slice(&secondary_len_u32.to_be_bytes());
    k_dual.extend_from_slice(secondary_key);
    Ok(k_dual)
}

pub(super) fn evaluate_kmac256(
    params: &KdfPortParams,
    primary_key: &[u8],
    secondary_key: Option<&[u8]>,
    context_bytes: &[u8],
) -> InternalDerivedBytesReturn {
    validate_params_bounds(params)?;
    let customization = params.effective_customization_bytes();
    let output_bytes = params.output_width().byte_length();

    let mut kmac = match params.operation_mode() {
        KdfOperationMode::DomainSeparatedDerivation => Kmac::v256(primary_key, customization),
        KdfOperationMode::DualPrfCombine => {
            let Some(secondary_bytes) = secondary_key else {
                return Err(Kmac256Error::Declaration(
                    crate::declaration::Kmac256DeclarationError::MissingSecondaryKeySlot {
                        domain_profile: params.domain_profile(),
                    },
                ));
            };
            let k_dual = frame_dual_prf_key(params.domain_profile(), primary_key, secondary_bytes)?;
            let initialized = Kmac::v256(&k_dual, customization);
            drop(k_dual);
            initialized
        }
    };

    kmac.update(context_bytes);
    let mut derived = Zeroizing::new(vec![0_u8; output_bytes]);
    kmac.finalize(&mut derived);
    Ok(derived)
}
