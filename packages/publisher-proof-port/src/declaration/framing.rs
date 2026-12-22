//! Checked private canonical binary framing helpers, domain-invariant validators, and keyed-digest transcript builders for [`super`].

use boundary_wrappers::secret_wrapper::{SecretFormDescriptor, SecretWrapper};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView,
    MAX_PRODUCT_DIGEST_CONTEXT_BYTES, PRODUCT_DIGEST_HEADER_BYTES,
    PRODUCT_DIGEST_LENGTH_PREFIX_BYTES, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdReceiptParams, PrincipalIdView,
    ProtocolBytes64PrincipalView,
};
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH,
};

use super::interface::{
    MAX_COVERED_VERSION_COUNT, MAX_OAUTH_TOKEN_BYTES, MAX_PACKAGE_NAME_BYTES,
    MAX_PACKAGE_NAMESPACE_BYTES, MAX_PROOF_VALIDITY_WINDOW_SECONDS, MAX_REPOSITORY_URI_BYTES,
    MIN_COVERED_VERSION_COUNT, MIN_OAUTH_TOKEN_BYTES, MIN_PACKAGE_NAME_BYTES,
    MIN_PACKAGE_NAMESPACE_BYTES, MIN_PROOF_VALIDITY_WINDOW_SECONDS, MIN_REPOSITORY_URI_BYTES,
    PublisherProofPurpose, PublisherProofUtf8Field,
};
use super::interface_error::PublisherProofDeclarationError;

pub(super) const EVIDENCE_DIGEST_PRODUCT_TAG: u8 = 1_u8;
pub(super) const VERDICT_DIGEST_PRODUCT_TAG: u8 = 2_u8;

pub(super) struct FrameReader<'a> {
    remaining: &'a [u8],
}

impl<'a> FrameReader<'a> {
    pub(super) const fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, PublisherProofDeclarationError> {
        let Some((&byte, rest)) = self.remaining.split_first() else {
            return Err(PublisherProofDeclarationError::TruncatedEncodingFrame {
                expected_remaining_bytes: 1,
                actual_remaining_bytes: 0,
            });
        };
        self.remaining = rest;
        Ok(byte)
    }

    pub(super) fn read_exact<const N: usize>(
        &mut self,
    ) -> Result<[u8; N], PublisherProofDeclarationError> {
        if self.remaining.len() < N {
            return Err(PublisherProofDeclarationError::TruncatedEncodingFrame {
                expected_remaining_bytes: N,
                actual_remaining_bytes: self.remaining.len(),
            });
        }
        let (head, rest) = self.remaining.split_at(N);
        self.remaining = rest;
        let mut out = [0_u8; N];
        out.copy_from_slice(head);
        Ok(out)
    }

    pub(super) fn read_u16_be(&mut self) -> Result<u16, PublisherProofDeclarationError> {
        Ok(u16::from_be_bytes(self.read_exact::<2>()?))
    }

    pub(super) fn read_u32_be(&mut self) -> Result<u32, PublisherProofDeclarationError> {
        Ok(u32::from_be_bytes(self.read_exact::<4>()?))
    }

    pub(super) fn read_u64_be(&mut self) -> Result<u64, PublisherProofDeclarationError> {
        Ok(u64::from_be_bytes(self.read_exact::<8>()?))
    }

    pub(super) fn read_len_prefixed_slice(
        &mut self,
    ) -> Result<&'a [u8], PublisherProofDeclarationError> {
        let len_u32 = self.read_u32_be()?;
        let len = usize::try_from(len_u32)
            .map_err(|_| PublisherProofDeclarationError::EncodingLengthOverflow)?;
        if self.remaining.len() < len {
            return Err(PublisherProofDeclarationError::TruncatedEncodingFrame {
                expected_remaining_bytes: len,
                actual_remaining_bytes: self.remaining.len(),
            });
        }
        let (slice, rest) = self.remaining.split_at(len);
        self.remaining = rest;
        Ok(slice)
    }

    pub(super) fn read_utf8_string(
        &mut self,
        field: PublisherProofUtf8Field,
    ) -> Result<String, PublisherProofDeclarationError> {
        let slice = self.read_len_prefixed_slice()?;
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|_| PublisherProofDeclarationError::InvalidUtf8Field { field })
    }

    pub(super) fn read_principal(
        &mut self,
        principal_form: PrincipalIdFormDescriptor,
    ) -> Result<PrincipalId, PublisherProofDeclarationError> {
        let view = match principal_form {
            PrincipalIdFormDescriptor::EvmBytes20 => {
                let bytes = self.read_exact::<EVM_PRINCIPAL_ID_BYTES>()?;
                PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView { bytes })
            }
            PrincipalIdFormDescriptor::ProtocolBytes64 => {
                let bytes = self.read_exact::<BYTES64_IDENTIFIER_BYTES>()?;
                PrincipalIdView::ProtocolBytes64(ProtocolBytes64PrincipalView { bytes })
            }
        };
        PrincipalId::try_new(PrincipalIdConstructorParams {
            form_descriptor: principal_form,
            view,
        })
        .map_err(PublisherProofDeclarationError::DeploymentIdentity)
    }

    pub(super) fn read_ct_root(
        &mut self,
    ) -> Result<CtMerkle512Root, PublisherProofDeclarationError> {
        let bytes = self.read_exact::<MERKLE_ROOT_BYTE_LENGTH>()?;
        CtMerkle512Root::try_new(CtMerkle512RootConstructorParams { bytes })
            .map_err(PublisherProofDeclarationError::MerkleCommitment)
    }

    pub(super) fn finish(&self) -> Result<(), PublisherProofDeclarationError> {
        if !self.remaining.is_empty() {
            return Err(PublisherProofDeclarationError::TrailingEncodingBytes {
                trailing_bytes: self.remaining.len(),
            });
        }
        Ok(())
    }
}

pub(super) fn checked_sum(parts: &[usize]) -> Result<usize, PublisherProofDeclarationError> {
    let mut total: usize = 0;
    for &part in parts {
        total = total
            .checked_add(part)
            .ok_or(PublisherProofDeclarationError::EncodingLengthOverflow)?;
    }
    Ok(total)
}

pub(super) fn push_len_prefixed(
    out: &mut Vec<u8>,
    bytes: &[u8],
) -> Result<(), PublisherProofDeclarationError> {
    let len_u32 = u32::try_from(bytes.len())
        .map_err(|_| PublisherProofDeclarationError::EncodingLengthOverflow)?;
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

pub(super) fn extract_principal_bytes(
    principal: &PrincipalId,
    expected_form: PrincipalIdFormDescriptor,
) -> Result<Vec<u8>, PublisherProofDeclarationError> {
    let actual_form = principal.form_descriptor();
    if actual_form != expected_form {
        return Err(PublisherProofDeclarationError::PrincipalFormMismatch {
            expected_form,
            actual_form,
        });
    }
    let decoded = principal
        .decode_receipt(PrincipalIdReceiptParams {
            accepted_form: expected_form,
        })
        .map_err(PublisherProofDeclarationError::DeploymentIdentity)?;
    match (expected_form, decoded) {
        (PrincipalIdFormDescriptor::EvmBytes20, PrincipalIdView::EvmBytes20(view)) => {
            Ok(view.bytes.to_vec())
        }
        (PrincipalIdFormDescriptor::ProtocolBytes64, PrincipalIdView::ProtocolBytes64(view)) => {
            Ok(view.bytes.to_vec())
        }
        (PrincipalIdFormDescriptor::EvmBytes20, PrincipalIdView::ProtocolBytes64(_)) => {
            Err(PublisherProofDeclarationError::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                actual_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            })
        }
        (PrincipalIdFormDescriptor::ProtocolBytes64, PrincipalIdView::EvmBytes20(_)) => {
            Err(PublisherProofDeclarationError::PrincipalFormMismatch {
                expected_form: PrincipalIdFormDescriptor::ProtocolBytes64,
                actual_form: PrincipalIdFormDescriptor::EvmBytes20,
            })
        }
    }
}

pub(super) fn validate_package_namespace(
    value: &str,
) -> Result<(), PublisherProofDeclarationError> {
    let bytes = value.as_bytes();
    if !(MIN_PACKAGE_NAMESPACE_BYTES..=MAX_PACKAGE_NAMESPACE_BYTES).contains(&bytes.len())
        || !bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
    {
        return Err(PublisherProofDeclarationError::InvalidPackageNamespace {
            byte_length: bytes.len(),
        });
    }
    Ok(())
}

pub(super) fn validate_package_name(value: &str) -> Result<(), PublisherProofDeclarationError> {
    let bytes = value.as_bytes();
    if !(MIN_PACKAGE_NAME_BYTES..=MAX_PACKAGE_NAME_BYTES).contains(&bytes.len())
        || !bytes.iter().all(|b| (0x21_u8..=0x7E_u8).contains(b))
    {
        return Err(PublisherProofDeclarationError::InvalidPackageName {
            byte_length: bytes.len(),
        });
    }
    Ok(())
}

pub(super) fn validate_repository_uri(value: &str) -> Result<(), PublisherProofDeclarationError> {
    let bytes = value.as_bytes();
    if !(MIN_REPOSITORY_URI_BYTES..=MAX_REPOSITORY_URI_BYTES).contains(&bytes.len())
        || !value.starts_with("https://")
        || !bytes.iter().all(|b| (0x21_u8..=0x7E_u8).contains(b))
    {
        return Err(PublisherProofDeclarationError::InvalidRepositoryUri {
            byte_length: bytes.len(),
        });
    }
    Ok(())
}

pub(super) fn validate_sigstore_scheme(
    scheme_id: SignatureSchemeId,
) -> Result<(), PublisherProofDeclarationError> {
    match scheme_id {
        SignatureSchemeId::EcdsaP256
        | SignatureSchemeId::EcdsaP384
        | SignatureSchemeId::Ed25519
        | SignatureSchemeId::MlDsa87 => Ok(()),
        SignatureSchemeId::MlDsa65
        | SignatureSchemeId::CompositeMlDsa87EcdsaP384Sha512
        | SignatureSchemeId::CompositeMlDsa65EcdsaP384Sha512
        | SignatureSchemeId::Secp256k1 => {
            Err(PublisherProofDeclarationError::UnadmittedSigstoreSignatureScheme { scheme_id })
        }
    }
}

pub(super) fn validate_oauth_token(
    wrapper: &SecretWrapper,
) -> Result<&[u8], PublisherProofDeclarationError> {
    let form = wrapper.form_descriptor();
    match form {
        SecretFormDescriptor::VerificationSecret { .. } => {}
        SecretFormDescriptor::IdentitySigningKey { .. }
        | SecretFormDescriptor::PostQuantumAnchorKey { .. }
        | SecretFormDescriptor::RecipientEnvelopeSecret { .. }
        | SecretFormDescriptor::IssuanceSecret { .. }
        | SecretFormDescriptor::HolderSeed { .. }
        | SecretFormDescriptor::PublisherDerivationSeed { .. }
        | SecretFormDescriptor::WrappingKey { .. }
        | SecretFormDescriptor::DecryptedCredential { .. }
        | SecretFormDescriptor::PieceGroupKey { .. }
        | SecretFormDescriptor::CipherState { .. }
        | SecretFormDescriptor::EphemeralPairingSecret { .. }
        | SecretFormDescriptor::TrapdoorSetupIntermediate { .. }
        | SecretFormDescriptor::ProtocolWitness { .. }
        | SecretFormDescriptor::DerivedKeyMaterial { .. }
        | SecretFormDescriptor::EntropyDraw { .. } => {
            return Err(
                PublisherProofDeclarationError::InvalidOAuthTokenSecretForm { actual_form: form },
            );
        }
    }
    let bytes = wrapper.expose_secret_bytes();
    if !(MIN_OAUTH_TOKEN_BYTES..=MAX_OAUTH_TOKEN_BYTES).contains(&bytes.len()) {
        return Err(
            PublisherProofDeclarationError::OAuthTokenLengthOutOfBounds {
                actual_bytes: bytes.len(),
                min_bytes: MIN_OAUTH_TOKEN_BYTES,
                max_bytes: MAX_OAUTH_TOKEN_BYTES,
            },
        );
    }
    Ok(bytes)
}

pub(super) fn validate_covered_versions(
    purpose: PublisherProofPurpose,
    actual_count: u32,
) -> Result<(), PublisherProofDeclarationError> {
    let (min_count, max_count) = match purpose {
        PublisherProofPurpose::ExplicitPublishing => (MIN_COVERED_VERSION_COUNT, 1_u32),
        PublisherProofPurpose::EscrowClaim => {
            (MIN_COVERED_VERSION_COUNT, MAX_COVERED_VERSION_COUNT)
        }
    };
    if !(min_count..=max_count).contains(&actual_count) {
        return Err(
            PublisherProofDeclarationError::CoveredVersionCountOutOfBounds {
                purpose,
                actual_count,
                min_count,
                max_count,
            },
        );
    }
    Ok(())
}

pub(super) fn validate_verdict_timestamps(
    verified_at_unix_seconds: u64,
    expires_at_unix_seconds: u64,
) -> Result<(), PublisherProofDeclarationError> {
    if verified_at_unix_seconds == 0 {
        return Err(PublisherProofDeclarationError::ZeroTimestamp);
    }
    let valid_span = expires_at_unix_seconds
        .checked_sub(verified_at_unix_seconds)
        .is_some_and(|span| {
            (MIN_PROOF_VALIDITY_WINDOW_SECONDS..=MAX_PROOF_VALIDITY_WINDOW_SECONDS).contains(&span)
        });
    if !valid_span {
        return Err(
            PublisherProofDeclarationError::InvalidVerdictValidityWindow {
                verified_at_unix_seconds,
                expires_at_unix_seconds,
            },
        );
    }
    Ok(())
}

pub(super) fn frame_evidence_digest_context(
    variant_wire_code: u8,
    context: &[u8],
) -> Result<Vec<u8>, PublisherProofDeclarationError> {
    if context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(
            PublisherProofDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: context.len(),
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            },
        );
    }
    let overflow = || PublisherProofDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes: context.len(),
    };
    let context_len_u32 = u32::try_from(context.len()).map_err(|_| overflow())?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context.len()))
        .ok_or_else(overflow)?;
    let mut framed = Vec::with_capacity(capacity);
    framed.push(EVIDENCE_DIGEST_PRODUCT_TAG);
    framed.push(variant_wire_code);
    framed.extend_from_slice(&context_len_u32.to_le_bytes());
    framed.extend_from_slice(context);
    Ok(framed)
}

pub(super) fn frame_verdict_digest_transcript(
    variant_wire_code: u8,
    context: &[u8],
    encoding: &[u8],
) -> Result<Vec<u8>, PublisherProofDeclarationError> {
    if context.len() > MAX_PRODUCT_DIGEST_CONTEXT_BYTES {
        return Err(
            PublisherProofDeclarationError::DigestContextExceedsMaximum {
                actual_bytes: context.len(),
                max_bytes: MAX_PRODUCT_DIGEST_CONTEXT_BYTES,
            },
        );
    }
    let overflow = || PublisherProofDeclarationError::DigestTranscriptLengthOverflow {
        context_bytes: context.len(),
    };
    let context_len_u32 = u32::try_from(context.len()).map_err(|_| overflow())?;
    let encoding_len_u32 = u32::try_from(encoding.len()).map_err(|_| overflow())?;
    let capacity = PRODUCT_DIGEST_HEADER_BYTES
        .checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES)
        .and_then(|n| n.checked_add(context.len()))
        .and_then(|n| n.checked_add(PRODUCT_DIGEST_LENGTH_PREFIX_BYTES))
        .and_then(|n| n.checked_add(encoding.len()))
        .ok_or_else(overflow)?;
    let mut transcript = Vec::with_capacity(capacity);
    transcript.push(VERDICT_DIGEST_PRODUCT_TAG);
    transcript.push(variant_wire_code);
    transcript.extend_from_slice(&context_len_u32.to_le_bytes());
    transcript.extend_from_slice(context);
    transcript.extend_from_slice(&encoding_len_u32.to_le_bytes());
    transcript.extend_from_slice(encoding);
    Ok(transcript)
}
