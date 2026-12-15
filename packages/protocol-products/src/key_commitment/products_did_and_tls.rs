//! Form encoder (`try_new`), form-descriptor reader (`form_descriptor`), receipt-decoder conformance check (`decode_receipt`), and `KMAC256` fingerprinter (`keyed_digest`) for [`DidDocumentAnchor`].

use canonical_codec::field_frame::{CanonicalCodecError, FieldValue};

use crate::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};

use super::interface::{
    DidDocumentAnchorFormDescriptor, DidKeyAgreementSuiteIdentifier, DidVerificationMethodEncoding,
    InternalAdmissionReturn, InternalUnitReturn, MULTICODEC_MLDSA65_PUB_CODE,
    MULTICODEC_MLDSA87_PUB_CODE, RFC9964_AKP_THUMBPRINT_BYTES, SignatureSchemeId,
};
use super::interface_error::KeyCommitmentError;
use super::interface_products::{
    AkpDidDocumentAnchorView, DidDocumentAnchor, DidDocumentAnchorConstructorParams,
    DidDocumentAnchorDecodeReceiptReturn, DidDocumentAnchorReceiptParams,
    DidDocumentAnchorTryNewReturn, DidDocumentAnchorView, KeyCommitmentKeyedDigestReturn,
    MultikeyDidDocumentAnchorView, OnChainDidDocumentAnchorView,
};
use super::jcs_validate::validate_did_document_jcs;
use super::products_commitments::{
    PRODUCT_TAG_DID_DOCUMENT_ANCHOR, compute_product_keyed_digest, decode_versioned_evm_frame,
    encode_versioned_evm_frame,
};

fn validate_did_auth_scheme(scheme_id: SignatureSchemeId) -> InternalAdmissionReturn<u16> {
    match scheme_id {
        SignatureSchemeId::MlDsa87 => Ok(MULTICODEC_MLDSA87_PUB_CODE),
        SignatureSchemeId::MlDsa65 => Ok(MULTICODEC_MLDSA65_PUB_CODE),
        SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::Secp256k1
        | SignatureSchemeId::EcdsaP256
        | SignatureSchemeId::EcdsaP384 => {
            Err(KeyCommitmentError::InvalidDidAuthenticationScheme { scheme_id })
        }
    }
}

fn validate_did_encoding_and_suite(
    expected_encoding: DidVerificationMethodEncoding,
    actual_encoding: DidVerificationMethodEncoding,
    key_agreement_suite: DidKeyAgreementSuiteIdentifier,
    check_suite: bool,
) -> InternalUnitReturn {
    if actual_encoding != expected_encoding {
        return Err(KeyCommitmentError::DidVerificationMethodEncodingMismatch {
            expected_encoding,
            actual_encoding,
        });
    }
    if check_suite
        && key_agreement_suite
            != DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026
    {
        return Err(KeyCommitmentError::UnsupportedDidKeyAgreementSuite {
            actual_suite: key_agreement_suite,
        });
    }
    Ok(())
}

impl DidDocumentAnchor {
    /// Validates and canonically ABI-encodes a [`DidDocumentAnchorView`] (`IW-03`, `S42`, `XA-01`).
    pub fn try_new(params: DidDocumentAnchorConstructorParams) -> DidDocumentAnchorTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(KeyCommitmentError::DidDocumentAnchorFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let schema = params.form_descriptor.schema()?;
        let encoding = match params.view {
            DidDocumentAnchorView::OnChainJcsDigest(on_chain) => {
                if on_chain.jcs_anchor_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroDidDocumentAnchorDigest);
                }
                encode_versioned_evm_frame(
                    schema,
                    vec![FieldValue::Bytes64(on_chain.jcs_anchor_digest)],
                )?
            }
            DidDocumentAnchorView::W3cCidRfc9964AkpProfile(akp) => {
                if akp.jcs_anchor_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroDidDocumentAnchorDigest);
                }
                let _ = validate_did_auth_scheme(akp.authentication_scheme)?;
                validate_did_encoding_and_suite(
                    DidVerificationMethodEncoding::JsonWebKeyAkp,
                    akp.verification_method_encoding,
                    akp.key_agreement_suite,
                    false,
                )?;
                if akp.akp_sha512_thumbprint == [0_u8; RFC9964_AKP_THUMBPRINT_BYTES] {
                    return Err(KeyCommitmentError::ZeroRfc9964AkpThumbprint);
                }
                if akp.key_agreement_suite
                    != DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026
                {
                    return Err(KeyCommitmentError::UnsupportedDidKeyAgreementSuite {
                        actual_suite: akp.key_agreement_suite,
                    });
                }
                validate_did_document_jcs(
                    params.form_descriptor,
                    akp.authentication_scheme,
                    akp.key_agreement_suite,
                    &akp.jcs_canonical_utf8_json,
                )?;
                encode_versioned_evm_frame(
                    schema,
                    vec![
                        FieldValue::Bytes64(akp.jcs_anchor_digest),
                        FieldValue::Uint16(akp.authentication_scheme.wire_code()),
                        FieldValue::Uint8(akp.verification_method_encoding.wire_code()),
                        FieldValue::Bytes64(akp.akp_sha512_thumbprint),
                        FieldValue::Uint8(akp.key_agreement_suite.wire_code()),
                        FieldValue::Bytes(akp.jcs_canonical_utf8_json.into_bytes()),
                    ],
                )?
            }
            DidDocumentAnchorView::W3cCidMultikeyDocument(multikey) => {
                if multikey.jcs_anchor_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroDidDocumentAnchorDigest);
                }
                let expected_prefix = validate_did_auth_scheme(multikey.authentication_scheme)?;
                validate_did_encoding_and_suite(
                    DidVerificationMethodEncoding::Multikey,
                    multikey.verification_method_encoding,
                    multikey.key_agreement_suite,
                    false,
                )?;
                if multikey.multicodec_prefix != expected_prefix {
                    return Err(KeyCommitmentError::InvalidMultikeyMulticodecPrefix {
                        scheme_id: multikey.authentication_scheme,
                        expected_prefix,
                        actual_prefix: multikey.multicodec_prefix,
                    });
                }
                if multikey.key_agreement_suite
                    != DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026
                {
                    return Err(KeyCommitmentError::UnsupportedDidKeyAgreementSuite {
                        actual_suite: multikey.key_agreement_suite,
                    });
                }
                validate_did_document_jcs(
                    params.form_descriptor,
                    multikey.authentication_scheme,
                    multikey.key_agreement_suite,
                    &multikey.jcs_canonical_utf8_json,
                )?;
                encode_versioned_evm_frame(
                    schema,
                    vec![
                        FieldValue::Bytes64(multikey.jcs_anchor_digest),
                        FieldValue::Uint16(multikey.authentication_scheme.wire_code()),
                        FieldValue::Uint8(multikey.verification_method_encoding.wire_code()),
                        FieldValue::Uint16(multikey.multicodec_prefix),
                        FieldValue::Uint8(multikey.key_agreement_suite.wire_code()),
                        FieldValue::Bytes(multikey.jcs_canonical_utf8_json.into_bytes()),
                    ],
                )?
            }
        };
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed [`DidDocumentAnchorFormDescriptor`] without exposing private `encoding` bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> DidDocumentAnchorFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check returning [`DidDocumentAnchorView`].
    pub fn decode_receipt(
        &self,
        params: DidDocumentAnchorReceiptParams,
    ) -> DidDocumentAnchorDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(KeyCommitmentError::DidDocumentAnchorFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let frame = decode_versioned_evm_frame(params.accepted_form.schema()?, &self.encoding)?;
        match params.accepted_form {
            DidDocumentAnchorFormDescriptor::OnChainJcsDigest => {
                let [FieldValue::Bytes64(digest)] = frame.fields() else {
                    return Err(KeyCommitmentError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 1,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                if *digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroDidDocumentAnchorDigest);
                }
                Ok(DidDocumentAnchorView::OnChainJcsDigest(
                    OnChainDidDocumentAnchorView {
                        jcs_anchor_digest: *digest,
                    },
                ))
            }
            DidDocumentAnchorFormDescriptor::W3cCidRfc9964AkpProfile => {
                let [
                    FieldValue::Bytes64(digest),
                    FieldValue::Uint16(scheme_code),
                    FieldValue::Uint8(encoding_code),
                    FieldValue::Bytes64(thumbprint),
                    FieldValue::Uint8(suite_code),
                    FieldValue::Bytes(jcs_bytes),
                ] = frame.fields()
                else {
                    return Err(KeyCommitmentError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 6,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let authentication_scheme = SignatureSchemeId::try_from_wire_code(*scheme_code)?;
                let verification_method_encoding =
                    DidVerificationMethodEncoding::try_from_wire_code(*encoding_code)?;
                let key_agreement_suite =
                    DidKeyAgreementSuiteIdentifier::try_from_wire_code(*suite_code)?;
                if *digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroDidDocumentAnchorDigest);
                }
                let _ = validate_did_auth_scheme(authentication_scheme)?;
                validate_did_encoding_and_suite(
                    DidVerificationMethodEncoding::JsonWebKeyAkp,
                    verification_method_encoding,
                    key_agreement_suite,
                    false,
                )?;
                if *thumbprint == [0_u8; RFC9964_AKP_THUMBPRINT_BYTES] {
                    return Err(KeyCommitmentError::ZeroRfc9964AkpThumbprint);
                }
                if key_agreement_suite
                    != DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026
                {
                    return Err(KeyCommitmentError::UnsupportedDidKeyAgreementSuite {
                        actual_suite: key_agreement_suite,
                    });
                }
                let byte_length = jcs_bytes.len();
                let jcs_canonical_utf8_json = String::from_utf8(jcs_bytes.clone())
                    .map_err(|_| KeyCommitmentError::InvalidDidDocumentJcsUtf8 { byte_length })?;
                validate_did_document_jcs(
                    params.accepted_form,
                    authentication_scheme,
                    key_agreement_suite,
                    &jcs_canonical_utf8_json,
                )?;
                Ok(DidDocumentAnchorView::W3cCidRfc9964AkpProfile(
                    AkpDidDocumentAnchorView {
                        jcs_anchor_digest: *digest,
                        authentication_scheme,
                        verification_method_encoding,
                        akp_sha512_thumbprint: *thumbprint,
                        key_agreement_suite,
                        jcs_canonical_utf8_json,
                    },
                ))
            }
            DidDocumentAnchorFormDescriptor::W3cCidMultikeyDocument => {
                let [
                    FieldValue::Bytes64(digest),
                    FieldValue::Uint16(scheme_code),
                    FieldValue::Uint8(encoding_code),
                    FieldValue::Uint16(multicodec_prefix),
                    FieldValue::Uint8(suite_code),
                    FieldValue::Bytes(jcs_bytes),
                ] = frame.fields()
                else {
                    return Err(KeyCommitmentError::CanonicalCodec(
                        CanonicalCodecError::FieldCountMismatch {
                            expected_fields: 6,
                            actual_fields: frame.field_count(),
                        },
                    ));
                };
                let authentication_scheme = SignatureSchemeId::try_from_wire_code(*scheme_code)?;
                let verification_method_encoding =
                    DidVerificationMethodEncoding::try_from_wire_code(*encoding_code)?;
                let key_agreement_suite =
                    DidKeyAgreementSuiteIdentifier::try_from_wire_code(*suite_code)?;
                if *digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
                    return Err(KeyCommitmentError::ZeroDidDocumentAnchorDigest);
                }
                let expected_prefix = validate_did_auth_scheme(authentication_scheme)?;
                validate_did_encoding_and_suite(
                    DidVerificationMethodEncoding::Multikey,
                    verification_method_encoding,
                    key_agreement_suite,
                    false,
                )?;
                if *multicodec_prefix != expected_prefix {
                    return Err(KeyCommitmentError::InvalidMultikeyMulticodecPrefix {
                        scheme_id: authentication_scheme,
                        expected_prefix,
                        actual_prefix: *multicodec_prefix,
                    });
                }
                if key_agreement_suite
                    != DidKeyAgreementSuiteIdentifier::ChainTorrentModuleLweEnvelopeKey2026
                {
                    return Err(KeyCommitmentError::UnsupportedDidKeyAgreementSuite {
                        actual_suite: key_agreement_suite,
                    });
                }
                let byte_length = jcs_bytes.len();
                let jcs_canonical_utf8_json = String::from_utf8(jcs_bytes.clone())
                    .map_err(|_| KeyCommitmentError::InvalidDidDocumentJcsUtf8 { byte_length })?;
                validate_did_document_jcs(
                    params.accepted_form,
                    authentication_scheme,
                    key_agreement_suite,
                    &jcs_canonical_utf8_json,
                )?;
                Ok(DidDocumentAnchorView::W3cCidMultikeyDocument(
                    MultikeyDidDocumentAnchorView {
                        jcs_anchor_digest: *digest,
                        authentication_scheme,
                        verification_method_encoding,
                        multicodec_prefix: *multicodec_prefix,
                        key_agreement_suite,
                        jcs_canonical_utf8_json,
                    },
                ))
            }
        }
    }

    /// Computes a domain-separated `64`-byte `KMAC256` fingerprint without exposing raw secret or private encoding bytes.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> KeyCommitmentKeyedDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_DID_DOCUMENT_ANCHOR,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
