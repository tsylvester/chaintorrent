//! Upstream embedded product deterministic little-endian encoders and receipt-validating decoders (`PrincipalId`, `HandshakeKeyCommitment`, `PqKeyCommitment`, `DidDocumentAnchor`) for [`super`].

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId,
    PrincipalIdConstructorParams, PrincipalIdFormDescriptor, PrincipalIdReceiptParams,
    PrincipalIdView, ProtocolBytes64PrincipalView,
};
use protocol_products::key_commitment::{
    AkpDidDocumentAnchorView, DidDocumentAnchor, DidDocumentAnchorConstructorParams,
    DidDocumentAnchorFormDescriptor, DidDocumentAnchorReceiptParams, DidDocumentAnchorView,
    DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding, HandshakeKeyCommitment,
    HandshakeKeyCommitmentConstructorParams, HandshakeKeyCommitmentFormDescriptor,
    HandshakeKeyCommitmentReceiptParams, HandshakeKeyCommitmentView, InitialPqKeyCommitmentView,
    KeyCommitmentError, MultikeyDidDocumentAnchorView, OnChainDidDocumentAnchorView,
    PqKeyCommitment, PqKeyCommitmentConstructorParams, PqKeyCommitmentFormDescriptor,
    PqKeyCommitmentReceiptParams, PqKeyCommitmentView, RotationGuardedPqKeyCommitmentView,
    SignatureSchemeId,
};

use super::codec::{
    push_len_prefixed_le, read_fixed_64, read_len_prefixed_le, read_u8, read_u16_le, read_u64_le,
};
use super::interface::{
    DecodedDidAnchor, DecodedValue, InternalDecodedDidAnchorReturn, InternalDecodedValueReturn,
    InternalReturn, InternalUnitReturn,
};
use super::interface_error::IdentityDeclarationError;

pub(super) fn encode_principal_le(
    out: &mut Vec<u8>,
    principal: &PrincipalId,
) -> InternalUnitReturn {
    let form = principal.form_descriptor();
    let view = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: form,
        })
        .map_err(IdentityDeclarationError::DeploymentIdentity)?;
    out.push(form.wire_code());
    match view {
        PrincipalIdView::EvmBytes20(inner) => push_len_prefixed_le(out, &inner.bytes),
        PrincipalIdView::ProtocolBytes64(inner) => push_len_prefixed_le(out, &inner.bytes),
    }
}

pub(super) fn decode_principal_le(
    bytes: &[u8],
    cursor: usize,
) -> InternalDecodedValueReturn<PrincipalId> {
    let form_field = read_u8(bytes, cursor)?;
    let form = PrincipalIdFormDescriptor::try_from_wire_code(form_field.value)
        .map_err(IdentityDeclarationError::DeploymentIdentity)?;
    let slice_field = read_len_prefixed_le(bytes, form_field.next_cursor)?;
    let view = match form {
        PrincipalIdFormDescriptor::EvmBytes20 => {
            if slice_field.slice.len() != EVM_PRINCIPAL_ID_BYTES {
                return Err(IdentityDeclarationError::TruncatedProductEncoding {
                    expected_min_bytes: EVM_PRINCIPAL_ID_BYTES,
                    actual_bytes: slice_field.slice.len(),
                });
            }
            let mut raw = [0_u8; EVM_PRINCIPAL_ID_BYTES];
            raw.copy_from_slice(slice_field.slice);
            PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes: raw })
        }
        PrincipalIdFormDescriptor::ProtocolBytes64 => {
            if slice_field.slice.len() != BYTES64_IDENTIFIER_BYTES {
                return Err(IdentityDeclarationError::TruncatedProductEncoding {
                    expected_min_bytes: BYTES64_IDENTIFIER_BYTES,
                    actual_bytes: slice_field.slice.len(),
                });
            }
            let mut raw = [0_u8; BYTES64_IDENTIFIER_BYTES];
            raw.copy_from_slice(slice_field.slice);
            PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes: raw })
        }
    };
    let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(IdentityDeclarationError::DeploymentIdentity)?;
    Ok(DecodedValue {
        value: principal,
        next_cursor: slice_field.next_cursor,
    })
}

pub(super) fn encode_handshake_le(
    out: &mut Vec<u8>,
    handshake: &HandshakeKeyCommitment,
) -> InternalUnitReturn {
    let form = handshake.form_descriptor();
    let view = handshake
        .decode_receipt(HandshakeKeyCommitmentReceiptParams {
            accepted_form: form,
        })
        .map_err(IdentityDeclarationError::KeyCommitment)?;
    out.push(form.wire_code());
    out.extend_from_slice(&view.scheme_id.wire_code().to_le_bytes());
    out.extend_from_slice(&view.commitment);
    Ok(())
}

pub(super) fn decode_handshake_le(
    bytes: &[u8],
    cursor: usize,
) -> InternalDecodedValueReturn<HandshakeKeyCommitment> {
    let form_field = read_u8(bytes, cursor)?;
    let form = HandshakeKeyCommitmentFormDescriptor::try_from_wire_code(form_field.value)
        .map_err(IdentityDeclarationError::KeyCommitment)?;
    let scheme_field = read_u16_le(bytes, form_field.next_cursor)?;
    let scheme_id = SignatureSchemeId::try_from_wire_code(scheme_field.value)
        .map_err(IdentityDeclarationError::KeyCommitment)?;
    let commitment_field = read_fixed_64(bytes, scheme_field.next_cursor)?;
    let commitment = HandshakeKeyCommitment::try_new(HandshakeKeyCommitmentConstructorParams {
        form_descriptor: form,
        view: HandshakeKeyCommitmentView {
            scheme_id,
            commitment: commitment_field.bytes,
        },
    })
    .map_err(IdentityDeclarationError::KeyCommitment)?;
    Ok(DecodedValue {
        value: commitment,
        next_cursor: commitment_field.next_cursor,
    })
}

pub(super) fn encode_pq_commitment_le(
    out: &mut Vec<u8>,
    pq: &PqKeyCommitment,
) -> InternalUnitReturn {
    let form = pq.form_descriptor();
    let view = pq
        .decode_receipt(PqKeyCommitmentReceiptParams {
            accepted_form: form,
        })
        .map_err(IdentityDeclarationError::KeyCommitment)?;
    out.push(form.wire_code());
    match view {
        PqKeyCommitmentView::InitialAnchor(inner) => {
            out.extend_from_slice(&inner.scheme_id.wire_code().to_le_bytes());
            out.extend_from_slice(&inner.commitment);
            Ok(())
        }
        PqKeyCommitmentView::RotationGuarded(inner) => {
            out.extend_from_slice(&inner.scheme_id.wire_code().to_le_bytes());
            out.extend_from_slice(&inner.previous_commitment);
            out.extend_from_slice(&inner.new_commitment);
            out.extend_from_slice(&inner.explicit_rotation_nonce.to_le_bytes());
            push_len_prefixed_le(out, &inner.authorizing_mldsa87_public_key)?;
            push_len_prefixed_le(out, &inner.mldsa87_self_signature)
        }
    }
}

pub(super) fn decode_pq_commitment_le(
    bytes: &[u8],
    cursor: usize,
) -> InternalDecodedValueReturn<PqKeyCommitment> {
    let form_field = read_u8(bytes, cursor)?;
    let form = PqKeyCommitmentFormDescriptor::try_from_wire_code(form_field.value)
        .map_err(IdentityDeclarationError::KeyCommitment)?;
    let scheme_field = read_u16_le(bytes, form_field.next_cursor)?;
    let scheme_id = SignatureSchemeId::try_from_wire_code(scheme_field.value)
        .map_err(IdentityDeclarationError::KeyCommitment)?;
    let (view, next_cursor) = match form {
        PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor => {
            let comm = read_fixed_64(bytes, scheme_field.next_cursor)?;
            (
                PqKeyCommitmentView::InitialAnchor(InitialPqKeyCommitmentView {
                    scheme_id,
                    commitment: comm.bytes,
                }),
                comm.next_cursor,
            )
        }
        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87 => {
            let prev = read_fixed_64(bytes, scheme_field.next_cursor)?;
            let next_c = read_fixed_64(bytes, prev.next_cursor)?;
            let nonce = read_u64_le(bytes, next_c.next_cursor)?;
            let pk = read_len_prefixed_le(bytes, nonce.next_cursor)?;
            let sig = read_len_prefixed_le(bytes, pk.next_cursor)?;
            (
                PqKeyCommitmentView::RotationGuarded(RotationGuardedPqKeyCommitmentView {
                    scheme_id,
                    previous_commitment: prev.bytes,
                    new_commitment: next_c.bytes,
                    explicit_rotation_nonce: nonce.value,
                    authorizing_mldsa87_public_key: pk.slice.to_vec(),
                    mldsa87_self_signature: sig.slice.to_vec(),
                }),
                sig.next_cursor,
            )
        }
    };
    let pq = PqKeyCommitment::try_new(PqKeyCommitmentConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(IdentityDeclarationError::KeyCommitment)?;
    Ok(DecodedValue {
        value: pq,
        next_cursor,
    })
}

pub(super) fn encode_did_anchor_le(
    out: &mut Vec<u8>,
    anchor: &DidDocumentAnchor,
) -> InternalReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
    let form = anchor.form_descriptor();
    let view = anchor
        .decode_receipt(DidDocumentAnchorReceiptParams {
            accepted_form: form,
        })
        .map_err(IdentityDeclarationError::KeyCommitment)?;
    out.push(form.wire_code());
    match view {
        DidDocumentAnchorView::OnChainJcsDigest(inner) => {
            out.extend_from_slice(&inner.jcs_anchor_digest);
            Ok(inner.jcs_anchor_digest)
        }
        DidDocumentAnchorView::W3cCidRfc9964AkpProfile(inner) => {
            out.extend_from_slice(&inner.jcs_anchor_digest);
            out.extend_from_slice(&inner.authentication_scheme.wire_code().to_le_bytes());
            out.push(inner.verification_method_encoding.wire_code());
            out.extend_from_slice(&inner.akp_sha512_thumbprint);
            out.push(inner.key_agreement_suite.wire_code());
            push_len_prefixed_le(out, inner.jcs_canonical_utf8_json.as_bytes())?;
            Ok(inner.jcs_anchor_digest)
        }
        DidDocumentAnchorView::W3cCidMultikeyDocument(inner) => {
            out.extend_from_slice(&inner.jcs_anchor_digest);
            out.extend_from_slice(&inner.authentication_scheme.wire_code().to_le_bytes());
            out.push(inner.verification_method_encoding.wire_code());
            out.extend_from_slice(&inner.multicodec_prefix.to_le_bytes());
            out.push(inner.key_agreement_suite.wire_code());
            push_len_prefixed_le(out, inner.jcs_canonical_utf8_json.as_bytes())?;
            Ok(inner.jcs_anchor_digest)
        }
    }
}

pub(super) fn decode_did_anchor_le(bytes: &[u8], cursor: usize) -> InternalDecodedDidAnchorReturn {
    let form_field = read_u8(bytes, cursor)?;
    let form = DidDocumentAnchorFormDescriptor::try_from_wire_code(form_field.value)
        .map_err(IdentityDeclarationError::KeyCommitment)?;
    let digest_field = read_fixed_64(bytes, form_field.next_cursor)?;
    let (view, next_cursor) = match form {
        DidDocumentAnchorFormDescriptor::OnChainJcsDigest => (
            DidDocumentAnchorView::OnChainJcsDigest(OnChainDidDocumentAnchorView {
                jcs_anchor_digest: digest_field.bytes,
            }),
            digest_field.next_cursor,
        ),
        DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile => {
            let scheme_f = read_u16_le(bytes, digest_field.next_cursor)?;
            let authentication_scheme = SignatureSchemeId::try_from_wire_code(scheme_f.value)
                .map_err(IdentityDeclarationError::KeyCommitment)?;
            let vm_f = read_u8(bytes, scheme_f.next_cursor)?;
            let verification_method_encoding =
                DidVerificationMethodEncoding::try_from_wire_code(vm_f.value)
                    .map_err(IdentityDeclarationError::KeyCommitment)?;
            let thumb_f = read_fixed_64(bytes, vm_f.next_cursor)?;
            let ka_f = read_u8(bytes, thumb_f.next_cursor)?;
            let key_agreement_suite =
                DidKeyAgreementSuiteIdentifier::try_from_wire_code(ka_f.value)
                    .map_err(IdentityDeclarationError::KeyCommitment)?;
            let json_f = read_len_prefixed_le(bytes, ka_f.next_cursor)?;
            let jcs_canonical_utf8_json = std::str::from_utf8(json_f.slice)
                .map(str::to_owned)
                .map_err(|_| {
                    IdentityDeclarationError::KeyCommitment(
                        KeyCommitmentError::NonCanonicalDidDocumentJcs {
                            byte_length: json_f.slice.len(),
                        },
                    )
                })?;
            (
                DidDocumentAnchorView::W3cCidRfc9964AkpProfile(AkpDidDocumentAnchorView {
                    jcs_anchor_digest: digest_field.bytes,
                    authentication_scheme,
                    verification_method_encoding,
                    akp_sha512_thumbprint: thumb_f.bytes,
                    key_agreement_suite,
                    jcs_canonical_utf8_json,
                }),
                json_f.next_cursor,
            )
        }
        DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument => {
            let scheme_f = read_u16_le(bytes, digest_field.next_cursor)?;
            let authentication_scheme = SignatureSchemeId::try_from_wire_code(scheme_f.value)
                .map_err(IdentityDeclarationError::KeyCommitment)?;
            let vm_f = read_u8(bytes, scheme_f.next_cursor)?;
            let verification_method_encoding =
                DidVerificationMethodEncoding::try_from_wire_code(vm_f.value)
                    .map_err(IdentityDeclarationError::KeyCommitment)?;
            let mc_f = read_u16_le(bytes, vm_f.next_cursor)?;
            let ka_f = read_u8(bytes, mc_f.next_cursor)?;
            let key_agreement_suite =
                DidKeyAgreementSuiteIdentifier::try_from_wire_code(ka_f.value)
                    .map_err(IdentityDeclarationError::KeyCommitment)?;
            let json_f = read_len_prefixed_le(bytes, ka_f.next_cursor)?;
            let jcs_canonical_utf8_json = std::str::from_utf8(json_f.slice)
                .map(str::to_owned)
                .map_err(|_| {
                    IdentityDeclarationError::KeyCommitment(
                        KeyCommitmentError::NonCanonicalDidDocumentJcs {
                            byte_length: json_f.slice.len(),
                        },
                    )
                })?;
            (
                DidDocumentAnchorView::W3cCidMultikeyDocument(MultikeyDidDocumentAnchorView {
                    jcs_anchor_digest: digest_field.bytes,
                    authentication_scheme,
                    verification_method_encoding,
                    multicodec_prefix: mc_f.value,
                    key_agreement_suite,
                    jcs_canonical_utf8_json,
                }),
                json_f.next_cursor,
            )
        }
    };
    let anchor = DidDocumentAnchor::try_new(DidDocumentAnchorConstructorParams {
        form_descriptor: form,
        view,
    })
    .map_err(IdentityDeclarationError::KeyCommitment)?;
    Ok(DecodedDidAnchor {
        anchor,
        jcs_anchor_digest: digest_field.bytes,
        next_cursor,
    })
}
