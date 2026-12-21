//! Private `IdentityEncodingVersion::V1` deterministic little-endian binary framing, checked cursor readers, upstream product LE serialization/reconstruction, upstream attestation validation, and domain-separated `NIST SP 800-185` `KMAC256` product fingerprinting for [`super`].

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::compatibility_suite::{
    HashCardUpstreamAttestationView, MAX_ATTESTED_STATEMENT_BYTES, MAX_UPSTREAM_SIGNATURE_BYTES,
    MIN_ATTESTED_STATEMENT_BYTES, MIN_UPSTREAM_SIGNATURE_BYTES, ML_DSA_65_SIGNATURE_BYTES,
    SignedUpstreamAttestationView, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ENCODING_VERSION_TAG_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ProductKeyedDigestParams,
};
use protocol_products::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::interface::{
    DecodedFixed64, DecodedSlice, DecodedU8, DecodedU16, DecodedU32, DecodedU64, DecodedValue,
    IDENTITY_DECLARATION_KEYED_DIGEST_CUSTOMIZATION, IdentityEncodingVersion,
    InternalDecodedFixed64Return, InternalDecodedSliceReturn, InternalDecodedU8Return,
    InternalDecodedU16Return, InternalDecodedU32Return, InternalDecodedU64Return,
    InternalDecodedValueReturn, InternalU32Return, InternalUnitReturn, InternalUsizeReturn,
    MAX_IDENTITY_DIGEST_CONTEXT_BYTES,
};
use super::interface_error::IdentityDeclarationError;
use super::interface_products::IdentityDeclarationKeyedDigestReturn;

pub(super) const PRODUCT_TAG_PUBLISHER_AUTHORITY_BINDING: u8 = 1_u8;
pub(super) const PRODUCT_TAG_ESCROW_IDENTITY_COMMITMENT: u8 = 2_u8;
pub(super) const PRODUCT_TAG_DID_ANCHOR_RECORD: u8 = 3_u8;

pub(super) fn checked_add_len(left_bytes: usize, right_bytes: usize) -> InternalUsizeReturn {
    left_bytes
        .checked_add(right_bytes)
        .ok_or(IdentityDeclarationError::EncodingLengthOverflow {
            left_bytes,
            right_bytes,
        })
}

pub(super) fn checked_len_u32(len: usize) -> InternalU32Return {
    u32::try_from(len).map_err(|_| IdentityDeclarationError::EncodingLengthOverflow {
        left_bytes: len,
        right_bytes: 0,
    })
}

pub(super) fn push_len_prefixed_le(out: &mut Vec<u8>, bytes: &[u8]) -> InternalUnitReturn {
    let len_u32 = checked_len_u32(bytes.len())?;
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn read_version_and_check_ceiling(
    encoding: &[u8],
    max_bytes: usize,
) -> InternalUsizeReturn {
    let Some(&first) = encoding.first() else {
        return Err(IdentityDeclarationError::EmptyProductEncoding);
    };
    if encoding.len() > max_bytes {
        return Err(IdentityDeclarationError::ProductEncodingExceedsMaximum {
            actual_bytes: encoding.len(),
            max_bytes,
        });
    }
    if IdentityEncodingVersion::try_from_wire_code(first).is_err() {
        return Err(IdentityDeclarationError::UnsupportedEncodingVersion { wire_code: first });
    }
    Ok(ENCODING_VERSION_TAG_BYTES)
}

pub(super) fn read_u8(bytes: &[u8], cursor: usize) -> InternalDecodedU8Return {
    let next_cursor = checked_add_len(cursor, 1)?;
    let Some(&value) = bytes.get(cursor) else {
        return Err(IdentityDeclarationError::TruncatedProductEncoding {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    Ok(DecodedU8 { value, next_cursor })
}

pub(super) fn read_u16_le(bytes: &[u8], cursor: usize) -> InternalDecodedU16Return {
    let next_cursor = checked_add_len(cursor, 2)?;
    let Some(slice) = bytes.get(cursor..next_cursor) else {
        return Err(IdentityDeclarationError::TruncatedProductEncoding {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    let mut raw = [0_u8; 2];
    raw.copy_from_slice(slice);
    Ok(DecodedU16 {
        value: u16::from_le_bytes(raw),
        next_cursor,
    })
}

pub(super) fn read_u32_le(bytes: &[u8], cursor: usize) -> InternalDecodedU32Return {
    let next_cursor = checked_add_len(cursor, 4)?;
    let Some(slice) = bytes.get(cursor..next_cursor) else {
        return Err(IdentityDeclarationError::TruncatedProductEncoding {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    let mut raw = [0_u8; 4];
    raw.copy_from_slice(slice);
    Ok(DecodedU32 {
        value: u32::from_le_bytes(raw),
        next_cursor,
    })
}

pub(super) fn read_u64_le(bytes: &[u8], cursor: usize) -> InternalDecodedU64Return {
    let next_cursor = checked_add_len(cursor, 8)?;
    let Some(slice) = bytes.get(cursor..next_cursor) else {
        return Err(IdentityDeclarationError::TruncatedProductEncoding {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    let mut raw = [0_u8; 8];
    raw.copy_from_slice(slice);
    Ok(DecodedU64 {
        value: u64::from_le_bytes(raw),
        next_cursor,
    })
}

pub(super) fn read_fixed_64(bytes: &[u8], cursor: usize) -> InternalDecodedFixed64Return {
    let next_cursor = checked_add_len(cursor, BYTES64_IDENTIFIER_BYTES)?;
    let Some(slice) = bytes.get(cursor..next_cursor) else {
        return Err(IdentityDeclarationError::TruncatedProductEncoding {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    let mut fixed = [0_u8; BYTES64_IDENTIFIER_BYTES];
    fixed.copy_from_slice(slice);
    Ok(DecodedFixed64 {
        bytes: fixed,
        next_cursor,
    })
}

pub(super) fn read_len_prefixed_le(bytes: &[u8], cursor: usize) -> InternalDecodedSliceReturn<'_> {
    let len_field = read_u32_le(bytes, cursor)?;
    let len_usize = usize::try_from(len_field.value).map_err(|_| {
        IdentityDeclarationError::EncodingLengthOverflow {
            left_bytes: len_field.next_cursor,
            right_bytes: usize::MAX,
        }
    })?;
    let next_cursor = checked_add_len(len_field.next_cursor, len_usize)?;
    let Some(slice) = bytes.get(len_field.next_cursor..next_cursor) else {
        return Err(IdentityDeclarationError::TruncatedProductEncoding {
            expected_min_bytes: next_cursor,
            actual_bytes: bytes.len(),
        });
    };
    Ok(DecodedSlice { slice, next_cursor })
}

pub(super) fn ensure_exact_eof(bytes: &[u8], cursor: usize) -> InternalUnitReturn {
    if cursor != bytes.len() {
        return Err(IdentityDeclarationError::TrailingProductEncodingBytes {
            expected_bytes: cursor,
            actual_bytes: bytes.len(),
        });
    }
    Ok(())
}

fn signature_length_admitted_for_scheme(scheme: SignatureSchemeId, len: usize) -> bool {
    match scheme {
        SignatureSchemeId::Ed25519 => len == MIN_UPSTREAM_SIGNATURE_BYTES,
        SignatureSchemeId::Secp256k1 => (64..=65).contains(&len),
        SignatureSchemeId::EcdsaP256 => (64..=72).contains(&len),
        SignatureSchemeId::EcdsaP384 => (96..=104).contains(&len),
        SignatureSchemeId::MlDsa65 => len == ML_DSA_65_SIGNATURE_BYTES,
        SignatureSchemeId::MlDsa87 => len == ML_DSA_87_SIGNATURE_BYTES,
        SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512 => (3_405..=3_413).contains(&len),
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512 => {
            (4_723..=MAX_UPSTREAM_SIGNATURE_BYTES).contains(&len)
        }
    }
}

pub(super) fn validate_upstream_attestation(
    attestation: &HashCardUpstreamAttestationView,
) -> InternalUnitReturn {
    match attestation {
        HashCardUpstreamAttestationView::RecordedAbsence => Ok(()),
        HashCardUpstreamAttestationView::SignedSourceStatement(signed) => {
            if signed.source_key_id == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                return Err(IdentityDeclarationError::InvalidUpstreamAttestationSourceKeyId);
            }
            let stmt_len = signed.attested_statement_bytes.len();
            if !(MIN_ATTESTED_STATEMENT_BYTES..=MAX_ATTESTED_STATEMENT_BYTES).contains(&stmt_len) {
                return Err(
                    IdentityDeclarationError::InvalidUpstreamAttestationStatement {
                        actual_bytes: stmt_len,
                        max_bytes: MAX_ATTESTED_STATEMENT_BYTES,
                    },
                );
            }
            let sig_len = signed.signature_bytes.len();
            if !signature_length_admitted_for_scheme(signed.attestation_scheme, sig_len) {
                return Err(
                    IdentityDeclarationError::InvalidUpstreamAttestationSignatureLength {
                        scheme_id: signed.attestation_scheme,
                        actual_bytes: sig_len,
                    },
                );
            }
            if signed.signature_bytes.iter().all(|&b| b == 0_u8) {
                return Err(IdentityDeclarationError::ZeroUpstreamAttestationSignature);
            }
            Ok(())
        }
    }
}

pub(super) fn encode_upstream_attestation_le(
    out: &mut Vec<u8>,
    attestation: &HashCardUpstreamAttestationView,
) -> InternalUnitReturn {
    validate_upstream_attestation(attestation)?;
    match attestation {
        HashCardUpstreamAttestationView::RecordedAbsence => {
            out.push(UpstreamAttestationPresence::RecordedAbsence.wire_code());
            Ok(())
        }
        HashCardUpstreamAttestationView::SignedSourceStatement(signed) => {
            out.push(UpstreamAttestationPresence::SignedSourceStatement.wire_code());
            out.extend_from_slice(&signed.source_key_id);
            out.extend_from_slice(&signed.attestation_scheme.wire_code().to_le_bytes());
            push_len_prefixed_le(out, &signed.attested_statement_bytes)?;
            push_len_prefixed_le(out, &signed.signature_bytes)
        }
    }
}

pub(super) fn decode_upstream_attestation_le(
    bytes: &[u8],
    cursor: usize,
) -> InternalDecodedValueReturn<HashCardUpstreamAttestationView> {
    let presence_f = read_u8(bytes, cursor)?;
    let presence = UpstreamAttestationPresence::try_from_wire_code(presence_f.value)
        .map_err(IdentityDeclarationError::CompatibilitySuite)?;
    match presence {
        UpstreamAttestationPresence::RecordedAbsence => Ok(DecodedValue {
            value: HashCardUpstreamAttestationView::RecordedAbsence,
            next_cursor: presence_f.next_cursor,
        }),
        UpstreamAttestationPresence::SignedSourceStatement => {
            let key_f = read_fixed_64(bytes, presence_f.next_cursor)?;
            let scheme_f = read_u16_le(bytes, key_f.next_cursor)?;
            let attestation_scheme = SignatureSchemeId::try_from_wire_code(scheme_f.value)
                .map_err(IdentityDeclarationError::KeyCommitment)?;
            let stmt_f = read_len_prefixed_le(bytes, scheme_f.next_cursor)?;
            let sig_f = read_len_prefixed_le(bytes, stmt_f.next_cursor)?;
            let attestation = HashCardUpstreamAttestationView::SignedSourceStatement(
                SignedUpstreamAttestationView {
                    source_key_id: key_f.bytes,
                    attestation_scheme,
                    attested_statement_bytes: stmt_f.slice.to_vec(),
                    signature_bytes: sig_f.slice.to_vec(),
                },
            );
            validate_upstream_attestation(&attestation)?;
            Ok(DecodedValue {
                value: attestation,
                next_cursor: sig_f.next_cursor,
            })
        }
    }
}

pub(super) fn compute_product_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: ProductKeyedDigestParams<'_>,
) -> IdentityDeclarationKeyedDigestReturn {
    if params.context.len() > MAX_IDENTITY_DIGEST_CONTEXT_BYTES {
        return Err(IdentityDeclarationError::DigestContextExceedsMaximum {
            actual_bytes: params.context.len(),
            max_bytes: MAX_IDENTITY_DIGEST_CONTEXT_BYTES,
        });
    }
    let overflow = || IdentityDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes: params.context.len(),
        encoding_bytes: encoding.len(),
    };
    let context_len_u32 = u32::try_from(params.context.len()).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding.len()).map_err(|_| overflow())?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(params.context.len()))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding.len()))
        .ok_or_else(overflow)?;
    let mut transcript = Vec::with_capacity(capacity);
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(encoding);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: IDENTITY_DECLARATION_KEYED_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(IdentityDeclarationError::SecretWrapper)
}
