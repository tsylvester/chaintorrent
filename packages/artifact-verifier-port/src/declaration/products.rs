//! Form encoders (`try_new`), pre-decode descriptor readers (`form_descriptor`), receipt decoders (`decode_receipt`), and `KMAC256` fingerprinters (`keyed_digest`) for `SignedArtifactBundle` and `ArtifactProvenanceBundle`, plus shared framing and digest helpers.

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, ProductKeyedDigestParams,
};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    ARTIFACT_PROVENANCE_HEADER_BYTES, ARTIFACT_VERIFIER_PRODUCT_DIGEST_CUSTOMIZATION,
    ArtifactProvenanceFormDescriptor, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierEncodingVersion, CheckedTranscriptDimensions,
    InternalAdmissionReturn, InternalTranscriptDimensionsReturn,
    MAX_ARTIFACT_PROVENANCE_ENCODED_BYTES, MAX_PROVENANCE_PAYLOAD_BYTES,
    MAX_SIGNATURE_BUNDLE_BYTES, MAX_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES,
    MAX_VERIFIED_ARTIFACT_BYTES, MIN_PROVENANCE_PAYLOAD_BYTES, MIN_SIGNATURE_BUNDLE_BYTES,
    MIN_VERIFIED_ARTIFACT_BYTES, NativeArtifactRole, SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES,
    SignedArtifactBundleFormDescriptor,
};
use super::interface_error::ArtifactVerifierDeclarationError;
use super::interface_products::{
    ArtifactProvenanceBundle, ArtifactProvenanceBundleConstructorParams,
    ArtifactProvenanceBundleDecodeReceiptReturn, ArtifactProvenanceBundleReceiptParams,
    ArtifactProvenanceBundleTryNewReturn, ArtifactProvenanceBundleView, ArtifactReleaseVersion,
    ArtifactReleaseVersionConstructorParams, ArtifactVerifierProductDigestReturn,
    SignedArtifactBundle, SignedArtifactBundleConstructorParams,
    SignedArtifactBundleDecodeReceiptReturn, SignedArtifactBundleReceiptParams,
    SignedArtifactBundleTryNewReturn, SignedArtifactBundleView,
};

const PRODUCT_TAG_SIGNED_ARTIFACT_BUNDLE: u8 = 1_u8;
const PRODUCT_TAG_ARTIFACT_PROVENANCE_BUNDLE: u8 = 2_u8;
pub(super) const PRODUCT_TAG_VERIFIED_ARTIFACT_ATTESTATION: u8 = 3_u8;

pub(super) struct FrameCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> FrameCursor<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    pub(super) fn take_exact(&mut self, len: usize) -> InternalAdmissionReturn<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        let Some(slice) = self.bytes.get(self.offset..end) else {
            return Err(ArtifactVerifierDeclarationError::TruncatedEncodingFrame {
                expected_min_bytes: end,
                actual_bytes: self.bytes.len(),
            });
        };
        self.offset = end;
        Ok(slice)
    }

    pub(super) fn take_u8(&mut self) -> InternalAdmissionReturn<u8> {
        let slice = self.take_exact(1)?;
        Ok(slice[0])
    }

    pub(super) fn take_u16_be(&mut self) -> InternalAdmissionReturn<u16> {
        let slice = self.take_exact(2)?;
        let arr: [u8; 2] = slice
            .try_into()
            .map_err(|_| ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        Ok(u16::from_be_bytes(arr))
    }

    pub(super) fn take_u32_be(&mut self) -> InternalAdmissionReturn<u32> {
        let slice = self.take_exact(4)?;
        let arr: [u8; 4] = slice
            .try_into()
            .map_err(|_| ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        Ok(u32::from_be_bytes(arr))
    }

    pub(super) fn take_u64_be(&mut self) -> InternalAdmissionReturn<u64> {
        let slice = self.take_exact(8)?;
        let arr: [u8; 8] = slice
            .try_into()
            .map_err(|_| ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        Ok(u64::from_be_bytes(arr))
    }

    pub(super) fn take_bytes64(
        &mut self,
    ) -> InternalAdmissionReturn<[u8; BYTES64_IDENTIFIER_BYTES]> {
        let slice = self.take_exact(BYTES64_IDENTIFIER_BYTES)?;
        let arr: [u8; BYTES64_IDENTIFIER_BYTES] = slice
            .try_into()
            .map_err(|_| ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        Ok(arr)
    }

    pub(super) fn take_release_version(
        &mut self,
    ) -> InternalAdmissionReturn<ArtifactReleaseVersion> {
        let major = self.take_u32_be()?;
        let minor = self.take_u32_be()?;
        let patch = self.take_u32_be()?;
        let build_sequence = self.take_u64_be()?;
        ArtifactReleaseVersion::try_new(ArtifactReleaseVersionConstructorParams {
            major,
            minor,
            patch,
            build_sequence,
        })
    }
}

pub(super) fn push_release_version(out: &mut Vec<u8>, version: ArtifactReleaseVersion) {
    out.extend_from_slice(&version.major().to_be_bytes());
    out.extend_from_slice(&version.minor().to_be_bytes());
    out.extend_from_slice(&version.patch().to_be_bytes());
    out.extend_from_slice(&version.build_sequence().to_be_bytes());
}

pub(super) fn validate_leading_v1(
    bytes: &[u8],
) -> InternalAdmissionReturn<ArtifactVerifierEncodingVersion> {
    let Some(&leading) = bytes.first() else {
        return Err(ArtifactVerifierDeclarationError::EmptyProductEncoding);
    };
    ArtifactVerifierEncodingVersion::try_from_wire_code(leading).map_err(|_| {
        ArtifactVerifierDeclarationError::UnsupportedEncodingVersion { wire_code: leading }
    })
}

pub(super) fn checked_transcript_dimensions(
    context_bytes: usize,
    encoding_bytes: usize,
) -> InternalTranscriptDimensionsReturn {
    let overflow = || ArtifactVerifierDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes,
        encoding_bytes,
    };
    let context_len_u32 = u32::try_from(context_bytes).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding_bytes).map_err(|_| overflow())?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context_bytes))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding_bytes))
        .ok_or_else(overflow)?;
    Ok(CheckedTranscriptDimensions {
        context_len_u32,
        encoding_len_u32,
        capacity,
    })
}

pub(super) fn compute_product_keyed_digest(
    product_kind_tag: u8,
    form_wire_code: u8,
    encoding: &[u8],
    params: ProductKeyedDigestParams<'_>,
) -> ArtifactVerifierProductDigestReturn {
    if params.context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(
            ArtifactVerifierDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: params.context.len(),
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            },
        );
    }
    let dimensions = checked_transcript_dimensions(params.context.len(), encoding.len())?;
    let mut transcript = Vec::with_capacity(dimensions.capacity);
    transcript.push(product_kind_tag);
    transcript.push(form_wire_code);
    transcript.extend_from_slice(&dimensions.context_len_u32.to_le_bytes());
    transcript.extend_from_slice(params.context);
    transcript.extend_from_slice(&dimensions.encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(encoding);
    params
        .secret
        .keyed_digest(KeyedDigestParams {
            digest_key: params.digest_key,
            customization: ARTIFACT_VERIFIER_PRODUCT_DIGEST_CUSTOMIZATION,
            context: &transcript,
        })
        .map_err(ArtifactVerifierDeclarationError::SecretWrapper)
}

fn validate_signed_bundle_view(
    form_descriptor: SignedArtifactBundleFormDescriptor,
    view: &SignedArtifactBundleView,
) -> InternalAdmissionReturn<()> {
    if !form_descriptor.admits_target_os(view.target_os) {
        return Err(
            ArtifactVerifierDeclarationError::TargetOsUnsupportedByVerifier {
                verifier: form_descriptor.required_verifier(),
                target_os: view.target_os,
            },
        );
    }
    if view.artifact_byte_length < MIN_VERIFIED_ARTIFACT_BYTES
        || view.artifact_byte_length > MAX_VERIFIED_ARTIFACT_BYTES
    {
        return Err(
            ArtifactVerifierDeclarationError::ArtifactByteLengthOutOfBounds {
                min_bytes: MIN_VERIFIED_ARTIFACT_BYTES,
                max_bytes: MAX_VERIFIED_ARTIFACT_BYTES,
                actual_bytes: view.artifact_byte_length,
            },
        );
    }
    if view.artifact_sha512_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(ArtifactVerifierDeclarationError::ZeroArtifactDigest);
    }
    if view.signer_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(ArtifactVerifierDeclarationError::ZeroBundleSignerCommitment);
    }
    if view.signature_bundle_bytes.len() < MIN_SIGNATURE_BUNDLE_BYTES
        || view.signature_bundle_bytes.len() > MAX_SIGNATURE_BUNDLE_BYTES
    {
        return Err(
            ArtifactVerifierDeclarationError::SignatureBundleLengthOutOfBounds {
                min_bytes: MIN_SIGNATURE_BUNDLE_BYTES,
                max_bytes: MAX_SIGNATURE_BUNDLE_BYTES,
                actual_bytes: view.signature_bundle_bytes.len(),
            },
        );
    }
    Ok(())
}

fn validate_provenance_view(view: &ArtifactProvenanceBundleView) -> InternalAdmissionReturn<()> {
    if view.bundle_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(ArtifactVerifierDeclarationError::ZeroProvenanceBundleDigest);
    }
    if view.compatibility_suite_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(ArtifactVerifierDeclarationError::ZeroCompatibilitySuiteDigest);
    }
    if view.signed_at_unix_millis == 0 {
        return Err(ArtifactVerifierDeclarationError::ZeroSigningTimestamp);
    }
    if view.transparency_or_ticket_sequence == 0 {
        return Err(ArtifactVerifierDeclarationError::ZeroProvenanceSequence);
    }
    if view.provenance_payload_bytes.len() < MIN_PROVENANCE_PAYLOAD_BYTES
        || view.provenance_payload_bytes.len() > MAX_PROVENANCE_PAYLOAD_BYTES
    {
        return Err(
            ArtifactVerifierDeclarationError::ProvenancePayloadLengthOutOfBounds {
                min_bytes: MIN_PROVENANCE_PAYLOAD_BYTES,
                max_bytes: MAX_PROVENANCE_PAYLOAD_BYTES,
                actual_bytes: view.provenance_payload_bytes.len(),
            },
        );
    }
    Ok(())
}

impl SignedArtifactBundle {
    /// Validates every domain and size bound and encodes a versioned `V1` canonical [`SignedArtifactBundle`].
    pub fn try_new(
        params: SignedArtifactBundleConstructorParams,
    ) -> SignedArtifactBundleTryNewReturn {
        validate_signed_bundle_view(params.form_descriptor, &params.view)?;
        let sig_len_u32 = u32::try_from(params.view.signature_bundle_bytes.len())
            .map_err(|_| ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        let total_len = SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES
            .checked_add(params.view.signature_bundle_bytes.len())
            .ok_or(ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        let mut encoding = Vec::with_capacity(total_len);
        encoding.push(ArtifactVerifierEncodingVersion::V1.wire_code());
        encoding.push(params.view.target_os.wire_code());
        encoding.push(params.view.target_arch.wire_code());
        encoding.push(params.view.artifact_role.wire_code());
        encoding.push(params.view.update_channel.wire_code());
        push_release_version(&mut encoding, params.view.release_version);
        encoding.extend_from_slice(&params.view.artifact_byte_length.to_be_bytes());
        encoding.extend_from_slice(&params.view.artifact_sha512_digest);
        encoding.extend_from_slice(&params.view.signer_scheme.wire_code().to_be_bytes());
        encoding.extend_from_slice(&params.view.signer_key_commitment);
        encoding.extend_from_slice(&sig_len_u32.to_be_bytes());
        encoding.extend_from_slice(&params.view.signature_bundle_bytes);
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed form descriptor without decoding private canonical bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> SignedArtifactBundleFormDescriptor {
        self.form_descriptor
    }

    /// Conformance-checks `accepted_form`, `V1` framing, wire codes, and all domain invariants, returning [`SignedArtifactBundleView`].
    pub fn decode_receipt(
        &self,
        params: SignedArtifactBundleReceiptParams,
    ) -> SignedArtifactBundleDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(ArtifactVerifierDeclarationError::SignedBundleFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        if self.encoding.is_empty() {
            return Err(ArtifactVerifierDeclarationError::EmptyProductEncoding);
        }
        if self.encoding.len() > MAX_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES {
            return Err(
                ArtifactVerifierDeclarationError::ProductEncodingExceedsMaximum {
                    max_bytes: MAX_SIGNED_ARTIFACT_BUNDLE_ENCODED_BYTES,
                    actual_bytes: self.encoding.len(),
                },
            );
        }
        match validate_leading_v1(&self.encoding)? {
            ArtifactVerifierEncodingVersion::V1 => {}
        }
        if self.encoding.len() < SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES {
            return Err(ArtifactVerifierDeclarationError::TruncatedEncodingFrame {
                expected_min_bytes: SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES,
                actual_bytes: self.encoding.len(),
            });
        }
        let mut cursor = FrameCursor::new(&self.encoding);
        let _version = cursor.take_u8()?;
        let target_os = ArtifactTargetOs::try_from_wire_code(cursor.take_u8()?)?;
        let target_arch = ArtifactTargetArchitecture::try_from_wire_code(cursor.take_u8()?)?;
        let artifact_role = NativeArtifactRole::try_from_wire_code(cursor.take_u8()?)?;
        let update_channel = ArtifactUpdateChannel::try_from_wire_code(cursor.take_u8()?)?;
        let release_version = cursor.take_release_version()?;
        let artifact_byte_length = cursor.take_u64_be()?;
        let artifact_sha512_digest = cursor.take_bytes64()?;
        let signer_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16_be()?)
            .map_err(ArtifactVerifierDeclarationError::KeyCommitment)?;
        let signer_key_commitment = cursor.take_bytes64()?;
        let sig_len = usize::try_from(cursor.take_u32_be()?)
            .map_err(|_| ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        let expected_total = SIGNED_ARTIFACT_BUNDLE_HEADER_BYTES
            .checked_add(sig_len)
            .ok_or(ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        if self.encoding.len() < expected_total {
            return Err(ArtifactVerifierDeclarationError::TruncatedEncodingFrame {
                expected_min_bytes: expected_total,
                actual_bytes: self.encoding.len(),
            });
        }
        if self.encoding.len() > expected_total {
            return Err(ArtifactVerifierDeclarationError::TrailingEncodingBytes {
                expected_bytes: expected_total,
                actual_bytes: self.encoding.len(),
            });
        }
        let signature_bundle_bytes = cursor.take_exact(sig_len)?.to_vec();
        let view = SignedArtifactBundleView {
            target_os,
            target_arch,
            artifact_role,
            update_channel,
            release_version,
            artifact_byte_length,
            artifact_sha512_digest,
            signer_scheme,
            signer_key_commitment,
            signature_bundle_bytes,
        };
        validate_signed_bundle_view(self.form_descriptor, &view)?;
        Ok(view)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` digest without exposing raw secret bytes or private canonical encodings.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> ArtifactVerifierProductDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_SIGNED_ARTIFACT_BUNDLE,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}

impl ArtifactProvenanceBundle {
    /// Validates every domain and size bound and encodes a versioned `V1` canonical [`ArtifactProvenanceBundle`].
    pub fn try_new(
        params: ArtifactProvenanceBundleConstructorParams,
    ) -> ArtifactProvenanceBundleTryNewReturn {
        validate_provenance_view(&params.view)?;
        let payload_len_u32 = u32::try_from(params.view.provenance_payload_bytes.len())
            .map_err(|_| ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        let total_len = ARTIFACT_PROVENANCE_HEADER_BYTES
            .checked_add(params.view.provenance_payload_bytes.len())
            .ok_or(ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        let mut encoding = Vec::with_capacity(total_len);
        encoding.push(ArtifactVerifierEncodingVersion::V1.wire_code());
        encoding.extend_from_slice(&params.view.bundle_digest);
        encoding.extend_from_slice(&params.view.compatibility_suite_digest);
        encoding.extend_from_slice(&params.view.signed_at_unix_millis.to_be_bytes());
        encoding.extend_from_slice(&params.view.transparency_or_ticket_sequence.to_be_bytes());
        encoding.extend_from_slice(&payload_len_u32.to_be_bytes());
        encoding.extend_from_slice(&params.view.provenance_payload_bytes);
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed form descriptor without decoding private canonical bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> ArtifactProvenanceFormDescriptor {
        self.form_descriptor
    }

    /// Conformance-checks `accepted_form`, `V1` framing, and all domain invariants, returning [`ArtifactProvenanceBundleView`].
    pub fn decode_receipt(
        &self,
        params: ArtifactProvenanceBundleReceiptParams,
    ) -> ArtifactProvenanceBundleDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(ArtifactVerifierDeclarationError::ProvenanceFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        if self.encoding.is_empty() {
            return Err(ArtifactVerifierDeclarationError::EmptyProductEncoding);
        }
        if self.encoding.len() > MAX_ARTIFACT_PROVENANCE_ENCODED_BYTES {
            return Err(
                ArtifactVerifierDeclarationError::ProductEncodingExceedsMaximum {
                    max_bytes: MAX_ARTIFACT_PROVENANCE_ENCODED_BYTES,
                    actual_bytes: self.encoding.len(),
                },
            );
        }
        match validate_leading_v1(&self.encoding)? {
            ArtifactVerifierEncodingVersion::V1 => {}
        }
        if self.encoding.len() < ARTIFACT_PROVENANCE_HEADER_BYTES {
            return Err(ArtifactVerifierDeclarationError::TruncatedEncodingFrame {
                expected_min_bytes: ARTIFACT_PROVENANCE_HEADER_BYTES,
                actual_bytes: self.encoding.len(),
            });
        }
        let mut cursor = FrameCursor::new(&self.encoding);
        let _version = cursor.take_u8()?;
        let bundle_digest = cursor.take_bytes64()?;
        let compatibility_suite_digest = cursor.take_bytes64()?;
        let signed_at_unix_millis = cursor.take_u64_be()?;
        let transparency_or_ticket_sequence = cursor.take_u64_be()?;
        let payload_len = usize::try_from(cursor.take_u32_be()?)
            .map_err(|_| ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        let expected_total = ARTIFACT_PROVENANCE_HEADER_BYTES
            .checked_add(payload_len)
            .ok_or(ArtifactVerifierDeclarationError::EncodingLengthOverflow)?;
        if self.encoding.len() < expected_total {
            return Err(ArtifactVerifierDeclarationError::TruncatedEncodingFrame {
                expected_min_bytes: expected_total,
                actual_bytes: self.encoding.len(),
            });
        }
        if self.encoding.len() > expected_total {
            return Err(ArtifactVerifierDeclarationError::TrailingEncodingBytes {
                expected_bytes: expected_total,
                actual_bytes: self.encoding.len(),
            });
        }
        let provenance_payload_bytes = cursor.take_exact(payload_len)?.to_vec();
        let view = ArtifactProvenanceBundleView {
            bundle_digest,
            compatibility_suite_digest,
            signed_at_unix_millis,
            transparency_or_ticket_sequence,
            provenance_payload_bytes,
        };
        validate_provenance_view(&view)?;
        Ok(view)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` digest without exposing raw secret bytes or private canonical encodings.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> ArtifactVerifierProductDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_ARTIFACT_PROVENANCE_BUNDLE,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
