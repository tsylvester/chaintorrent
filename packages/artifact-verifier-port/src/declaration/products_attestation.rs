//! Form encoder (`try_new`), pre-decode descriptor reader (`form_descriptor`), receipt decoder (`decode_receipt`), and `KMAC256` fingerprinter (`keyed_digest`) for `VerifiedArtifactAttestation`.

use protocol_products::deployment_identity::{BYTES64_IDENTIFIER_BYTES, ProductKeyedDigestParams};
use protocol_products::key_commitment::SignatureSchemeId;

use super::interface::{
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierEncodingVersion, ArtifactVerifierIdentifier, InternalAdmissionReturn,
    MAX_VERIFIED_ARTIFACT_BYTES, MIN_VERIFIED_ARTIFACT_BYTES, NativeArtifactRole,
    SigningKeyLifecycleState, VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES,
    VerifiedArtifactAttestationFormDescriptor,
};
use super::interface_error::ArtifactVerifierDeclarationError;
use super::interface_products::{
    ArtifactVerifierProductDigestReturn, VerifiedArtifactAttestation,
    VerifiedArtifactAttestationConstructorParams, VerifiedArtifactAttestationDecodeReceiptReturn,
    VerifiedArtifactAttestationReceiptParams, VerifiedArtifactAttestationTryNewReturn,
    VerifiedArtifactAttestationView,
};
use super::products::{
    FrameCursor, PRODUCT_TAG_VERIFIED_ARTIFACT_ATTESTATION, compute_product_keyed_digest,
    push_release_version, validate_leading_v1,
};

fn validate_attestation_view(
    form_descriptor: VerifiedArtifactAttestationFormDescriptor,
    view: &VerifiedArtifactAttestationView,
) -> InternalAdmissionReturn<()> {
    if !view.verifier.admits_target_os(view.target_os) {
        return Err(
            ArtifactVerifierDeclarationError::TargetOsUnsupportedByVerifier {
                verifier: view.verifier,
                target_os: view.target_os,
            },
        );
    }
    if !form_descriptor.admits_artifact_role(view.artifact_role) {
        return Err(
            ArtifactVerifierDeclarationError::ArtifactRoleDisallowedForAttestationForm {
                form_descriptor,
                artifact_role: view.artifact_role,
            },
        );
    }
    if !view
        .signer_lifecycle_state
        .is_admitted_in_verified_attestation()
    {
        return Err(ArtifactVerifierDeclarationError::RevokedSignerInVerifiedAttestation);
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
    if view.verified_signer_key_commitment == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(ArtifactVerifierDeclarationError::ZeroBundleSignerCommitment);
    }
    if view.compatibility_suite_digest == [0_u8; BYTES64_IDENTIFIER_BYTES] {
        return Err(ArtifactVerifierDeclarationError::ZeroCompatibilitySuiteDigest);
    }
    if view.verified_at_unix_millis == 0 {
        return Err(ArtifactVerifierDeclarationError::ZeroVerificationTimestamp);
    }
    Ok(())
}

impl VerifiedArtifactAttestation {
    /// Validates every domain invariant and encodes a fixed-width `237`-byte `V1` canonical [`VerifiedArtifactAttestation`].
    pub fn try_new(
        params: VerifiedArtifactAttestationConstructorParams,
    ) -> VerifiedArtifactAttestationTryNewReturn {
        validate_attestation_view(params.form_descriptor, &params.view)?;
        let mut encoding = Vec::with_capacity(VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES);
        encoding.push(ArtifactVerifierEncodingVersion::V1.wire_code());
        encoding.push(params.view.verifier.wire_code());
        encoding.push(params.view.target_os.wire_code());
        encoding.push(params.view.target_arch.wire_code());
        encoding.push(params.view.artifact_role.wire_code());
        encoding.push(params.view.update_channel.wire_code());
        push_release_version(&mut encoding, params.view.release_version);
        encoding.extend_from_slice(&params.view.artifact_byte_length.to_be_bytes());
        encoding.extend_from_slice(&params.view.artifact_sha512_digest);
        encoding.extend_from_slice(&params.view.verified_signer_scheme.wire_code().to_be_bytes());
        encoding.extend_from_slice(&params.view.verified_signer_key_commitment);
        encoding.push(params.view.signer_lifecycle_state.wire_code());
        encoding.extend_from_slice(&params.view.compatibility_suite_digest);
        encoding.extend_from_slice(&params.view.verified_at_unix_millis.to_be_bytes());
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Reads the closed form descriptor without decoding private canonical bytes.
    #[must_use]
    pub const fn form_descriptor(&self) -> VerifiedArtifactAttestationFormDescriptor {
        self.form_descriptor
    }

    /// Conformance-checks `accepted_form`, `237`-byte `V1` framing, wire codes, and all domain invariants, returning [`VerifiedArtifactAttestationView`].
    pub fn decode_receipt(
        &self,
        params: VerifiedArtifactAttestationReceiptParams,
    ) -> VerifiedArtifactAttestationDecodeReceiptReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(
                ArtifactVerifierDeclarationError::VerifiedAttestationFormMismatch {
                    expected_form: params.accepted_form,
                    actual_form: self.form_descriptor,
                },
            );
        }
        if self.encoding.is_empty() {
            return Err(ArtifactVerifierDeclarationError::EmptyProductEncoding);
        }
        if self.encoding.len() > VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES {
            return Err(ArtifactVerifierDeclarationError::TrailingEncodingBytes {
                expected_bytes: VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES,
                actual_bytes: self.encoding.len(),
            });
        }
        match validate_leading_v1(&self.encoding)? {
            ArtifactVerifierEncodingVersion::V1 => {}
        }
        if self.encoding.len() < VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES {
            return Err(ArtifactVerifierDeclarationError::TruncatedEncodingFrame {
                expected_min_bytes: VERIFIED_ARTIFACT_ATTESTATION_ENCODED_BYTES,
                actual_bytes: self.encoding.len(),
            });
        }
        let mut cursor = FrameCursor::new(&self.encoding);
        let _version = cursor.take_u8()?;
        let verifier = ArtifactVerifierIdentifier::try_from_wire_code(cursor.take_u8()?)?;
        let target_os = ArtifactTargetOs::try_from_wire_code(cursor.take_u8()?)?;
        let target_arch = ArtifactTargetArchitecture::try_from_wire_code(cursor.take_u8()?)?;
        let artifact_role = NativeArtifactRole::try_from_wire_code(cursor.take_u8()?)?;
        let update_channel = ArtifactUpdateChannel::try_from_wire_code(cursor.take_u8()?)?;
        let release_version = cursor.take_release_version()?;
        let artifact_byte_length = cursor.take_u64_be()?;
        let artifact_sha512_digest = cursor.take_bytes64()?;
        let verified_signer_scheme = SignatureSchemeId::try_from_wire_code(cursor.take_u16_be()?)
            .map_err(ArtifactVerifierDeclarationError::KeyCommitment)?;
        let verified_signer_key_commitment = cursor.take_bytes64()?;
        let signer_lifecycle_state =
            SigningKeyLifecycleState::try_from_wire_code(cursor.take_u8()?)?;
        let compatibility_suite_digest = cursor.take_bytes64()?;
        let verified_at_unix_millis = cursor.take_u64_be()?;
        let view = VerifiedArtifactAttestationView {
            verifier,
            target_os,
            target_arch,
            artifact_role,
            update_channel,
            release_version,
            artifact_byte_length,
            artifact_sha512_digest,
            verified_signer_scheme,
            verified_signer_key_commitment,
            signer_lifecycle_state,
            compatibility_suite_digest,
            verified_at_unix_millis,
        };
        validate_attestation_view(self.form_descriptor, &view)?;
        Ok(view)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` digest without exposing raw secret bytes or private canonical encodings.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> ArtifactVerifierProductDigestReturn {
        compute_product_keyed_digest(
            PRODUCT_TAG_VERIFIED_ARTIFACT_ATTESTATION,
            self.form_descriptor.wire_code(),
            &self.encoding,
            params,
        )
    }
}
