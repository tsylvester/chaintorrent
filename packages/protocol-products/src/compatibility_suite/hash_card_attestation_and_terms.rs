//! Canonical `EvmAbiCodec` serialization and validation for upstream source attestations, advisory metadata backlinks, and `LI-01` content-terms sub-frames inside [`super::DeploymentHashCardProduct`].

use canonical_codec::evm_abi::EVM_ABI_WORD_BYTES;
use canonical_codec::field_frame::{
    ByteLengthBounds, CanonicalCodecError, FieldDescriptor, FieldValue,
};

use crate::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, ContentTermsFormDescriptor, ContentTermsPolicyIdentifier,
    ContentTermsProduct, ContentTermsProductConstructorParams, ContentTermsProductReceiptParams,
    ContentTermsView, DeploymentIdentityEncodingVersion, DeploymentIdentityError,
    ENCODING_VERSION_TAG_BYTES, MAX_CONTENT_TERMS_ENCODED_BYTES,
};
use crate::key_commitment::{ML_DSA_87_SIGNATURE_BYTES, SignatureSchemeId};

use super::descriptors_and_views::build_schema;
use super::interface::{
    AdvisoryBacklinkPresence, CompatibilitySuiteSchemaReturn, InternalAdmissionReturn,
    InternalBytesReturn, InternalUnitReturn, MAX_ATTESTED_STATEMENT_BYTES,
    MAX_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES, MAX_UPSTREAM_SIGNATURE_BYTES,
    MIN_ATTESTED_STATEMENT_BYTES, MIN_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES,
    MIN_UPSTREAM_SIGNATURE_BYTES, ML_DSA_65_SIGNATURE_BYTES, UpstreamAttestationPresence,
};
use super::interface_error::CompatibilitySuiteError;
use super::interface_products::{
    HashCardAdvisoryBacklinkView, HashCardUpstreamAttestationView, SignedUpstreamAttestationView,
};
use super::products_statement_and_release::{decode_subframe_strict, encode_evm_frame};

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
                return Err(CompatibilitySuiteError::ZeroUpstreamSourceKeyId);
            }
            let payload_len = signed.attested_statement_bytes.len();
            if !(MIN_ATTESTED_STATEMENT_BYTES..=MAX_ATTESTED_STATEMENT_BYTES).contains(&payload_len)
                || signed.attested_statement_bytes.iter().all(|&b| b == 0)
            {
                return Err(CompatibilitySuiteError::InvalidUpstreamAttestationPayload {
                    byte_length: payload_len,
                });
            }
            let sig_len = signed.signature_bytes.len();
            if !signature_length_admitted_for_scheme(signed.attestation_scheme, sig_len) {
                return Err(CompatibilitySuiteError::InvalidUpstreamSignatureLength {
                    scheme_id: signed.attestation_scheme,
                    actual_bytes: sig_len,
                });
            }
            if signed.signature_bytes.iter().all(|&b| b == 0) {
                return Err(CompatibilitySuiteError::ZeroUpstreamAttestationSignature);
            }
            Ok(())
        }
    }
}

fn signed_attestation_schema() -> CompatibilitySuiteSchemaReturn {
    build_schema(
        vec![
            FieldDescriptor::Uint8,
            FieldDescriptor::Bytes64,
            FieldDescriptor::Uint16,
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_ATTESTED_STATEMENT_BYTES,
                max_bytes: MAX_ATTESTED_STATEMENT_BYTES,
            }),
            FieldDescriptor::Bytes(ByteLengthBounds {
                min_bytes: MIN_UPSTREAM_SIGNATURE_BYTES,
                max_bytes: MAX_UPSTREAM_SIGNATURE_BYTES,
            }),
        ],
        MAX_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES,
    )
}

pub(super) fn encode_upstream_attestation_subframe(
    attestation: &HashCardUpstreamAttestationView,
) -> InternalBytesReturn {
    validate_upstream_attestation(attestation)?;
    match attestation {
        HashCardUpstreamAttestationView::RecordedAbsence => {
            let schema = build_schema(
                vec![FieldDescriptor::Uint8],
                MIN_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES,
            )?;
            encode_evm_frame(
                schema,
                vec![FieldValue::Uint8(
                    UpstreamAttestationPresence::RecordedAbsence.wire_code(),
                )],
            )
        }
        HashCardUpstreamAttestationView::SignedSourceStatement(signed) => {
            let schema = signed_attestation_schema()?;
            encode_evm_frame(
                schema,
                vec![
                    FieldValue::Uint8(
                        UpstreamAttestationPresence::SignedSourceStatement.wire_code(),
                    ),
                    FieldValue::Bytes64(signed.source_key_id),
                    FieldValue::Uint16(signed.attestation_scheme.wire_code()),
                    FieldValue::Bytes(signed.attested_statement_bytes.clone()),
                    FieldValue::Bytes(signed.signature_bytes.clone()),
                ],
            )
        }
    }
}

pub(super) fn decode_upstream_attestation_subframe(
    raw_subframe: &[u8],
) -> InternalAdmissionReturn<HashCardUpstreamAttestationView> {
    if raw_subframe.len() < EVM_ABI_WORD_BYTES
        || !raw_subframe.len().is_multiple_of(EVM_ABI_WORD_BYTES)
        || raw_subframe[..31] != [0_u8; 31]
    {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    }
    let presence = UpstreamAttestationPresence::try_from_wire_code(raw_subframe[31])?;
    match presence {
        UpstreamAttestationPresence::RecordedAbsence => {
            let schema = build_schema(
                vec![FieldDescriptor::Uint8],
                MIN_UPSTREAM_ATTESTATION_SUBFRAME_ENCODED_BYTES,
            )?;
            let _ = decode_subframe_strict(schema, raw_subframe)?;
            Ok(HashCardUpstreamAttestationView::RecordedAbsence)
        }
        UpstreamAttestationPresence::SignedSourceStatement => {
            let schema = signed_attestation_schema()?;
            let frame = decode_subframe_strict(schema, raw_subframe)?;
            let [
                FieldValue::Uint8(_),
                FieldValue::Bytes64(source_key_id),
                FieldValue::Uint16(raw_scheme),
                FieldValue::Bytes(attested_statement_bytes),
                FieldValue::Bytes(signature_bytes),
            ] = frame.fields()
            else {
                return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
            };
            let attestation_scheme = SignatureSchemeId::try_from_wire_code(*raw_scheme)
                .map_err(CompatibilitySuiteError::KeyCommitment)?;
            let candidate = HashCardUpstreamAttestationView::SignedSourceStatement(
                SignedUpstreamAttestationView {
                    source_key_id: *source_key_id,
                    attestation_scheme,
                    attested_statement_bytes: attested_statement_bytes.clone(),
                    signature_bytes: signature_bytes.clone(),
                },
            );
            validate_upstream_attestation(&candidate)?;
            Ok(candidate)
        }
    }
}

pub(super) fn validate_advisory_backlink(
    advisory: &HashCardAdvisoryBacklinkView,
) -> InternalUnitReturn {
    if let HashCardAdvisoryBacklinkView::Anchored { advisory_root } = advisory
        && *advisory_root == [0_u8; BYTES64_IDENTIFIER_BYTES]
    {
        return Err(CompatibilitySuiteError::ZeroAnchoredAdvisoryRoot);
    }
    Ok(())
}

pub(super) fn decode_advisory_backlink_wire(
    raw_presence: u8,
    raw_root: [u8; BYTES64_IDENTIFIER_BYTES],
) -> InternalAdmissionReturn<HashCardAdvisoryBacklinkView> {
    let presence = AdvisoryBacklinkPresence::try_from_wire_code(raw_presence)?;
    match presence {
        AdvisoryBacklinkPresence::Unanchored => {
            if raw_root != [0_u8; BYTES64_IDENTIFIER_BYTES] {
                return Err(CompatibilitySuiteError::NonZeroUnanchoredAdvisoryRoot);
            }
            Ok(HashCardAdvisoryBacklinkView::Unanchored)
        }
        AdvisoryBacklinkPresence::Anchored => {
            if raw_root == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                return Err(CompatibilitySuiteError::ZeroAnchoredAdvisoryRoot);
            }
            Ok(HashCardAdvisoryBacklinkView::Anchored {
                advisory_root: raw_root,
            })
        }
    }
}

pub(super) fn encode_content_terms_subframe(product: &ContentTermsProduct) -> InternalBytesReturn {
    let terms_form = product.form_descriptor();
    let terms_view = product
        .decode_receipt(ContentTermsProductReceiptParams {
            accepted_form: terms_form,
        })
        .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
    let schema = terms_form
        .schema()
        .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
    let abi_bytes = encode_evm_frame(
        schema,
        vec![
            FieldValue::Uint8(terms_view.policy.wire_code()),
            FieldValue::Bytes(terms_view.spdx_or_license_id.into_bytes()),
            FieldValue::Bytes64(terms_view.terms_digest),
            FieldValue::Bytes(terms_view.terms_text.into_bytes()),
            FieldValue::Bool(terms_view.obligates_entitlement_for_use),
            FieldValue::Bool(terms_view.obligates_license_per_distributed_copy),
        ],
    )?;
    let Some(versioned_len) = ENCODING_VERSION_TAG_BYTES.checked_add(abi_bytes.len()) else {
        return Err(CompatibilitySuiteError::CanonicalCodec(
            CanonicalCodecError::EncodedFrameExceedsLimit {
                max_encoded_bytes: MAX_CONTENT_TERMS_ENCODED_BYTES,
                actual_bytes: abi_bytes.len(),
            },
        ));
    };
    let mut versioned = Vec::with_capacity(versioned_len);
    versioned.push(DeploymentIdentityEncodingVersion::V1.wire_code());
    versioned.extend_from_slice(&abi_bytes);
    Ok(versioned)
}

pub(super) fn decode_content_terms_subframe(
    terms_form: ContentTermsFormDescriptor,
    raw_subframe: &[u8],
) -> InternalAdmissionReturn<ContentTermsProduct> {
    let Some((&wire_code, abi_slice)) = raw_subframe.split_first() else {
        return Err(CompatibilitySuiteError::DeploymentIdentity(
            DeploymentIdentityError::EmptyProductEncoding,
        ));
    };
    let version =
        DeploymentIdentityEncodingVersion::try_from_wire_code(wire_code).map_err(|_| {
            CompatibilitySuiteError::DeploymentIdentity(
                DeploymentIdentityError::UnsupportedEncodingVersion { wire_code },
            )
        })?;
    let DeploymentIdentityEncodingVersion::V1 = version;
    let schema = terms_form
        .schema()
        .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
    let frame = decode_subframe_strict(schema, abi_slice)?;
    let [
        FieldValue::Uint8(raw_policy),
        FieldValue::Bytes(raw_license),
        FieldValue::Bytes64(terms_digest),
        FieldValue::Bytes(raw_text),
        FieldValue::Bool(obligates_entitlement_for_use),
        FieldValue::Bool(obligates_license_per_distributed_copy),
    ] = frame.fields()
    else {
        return Err(CompatibilitySuiteError::NonCanonicalEmbeddedSubframe);
    };
    let policy = ContentTermsPolicyIdentifier::try_from_wire_code(*raw_policy)
        .map_err(CompatibilitySuiteError::DeploymentIdentity)?;
    let spdx_or_license_id = std::str::from_utf8(raw_license)
        .map(str::to_owned)
        .map_err(|_| {
            CompatibilitySuiteError::DeploymentIdentity(
                DeploymentIdentityError::InvalidLicenseIdentifier {
                    byte_length: raw_license.len(),
                },
            )
        })?;
    let terms_text = std::str::from_utf8(raw_text)
        .map(str::to_owned)
        .map_err(|_| {
            CompatibilitySuiteError::DeploymentIdentity(
                DeploymentIdentityError::InvalidContentTermsText {
                    byte_length: raw_text.len(),
                },
            )
        })?;
    ContentTermsProduct::try_new(ContentTermsProductConstructorParams {
        form_descriptor: terms_form,
        view: ContentTermsView {
            policy,
            spdx_or_license_id,
            terms_digest: *terms_digest,
            terms_text,
            obligates_entitlement_for_use: *obligates_entitlement_for_use,
            obligates_license_per_distributed_copy: *obligates_license_per_distributed_copy,
        },
    })
    .map_err(CompatibilitySuiteError::DeploymentIdentity)
}
