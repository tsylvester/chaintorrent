//! Secret-wrapped [`PublisherProofEvidenceProduct`] encoder, receipt decoder, keyed-digest fingerprinter, form-descriptor-only formatters, and `test-support` constant-time equality in [`super`].

use std::fmt::{Debug, Display, Formatter};

use boundary_wrappers::secret_wrapper::{
    KeyedDigestParams, SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::compatibility_suite::UpstreamAttestationPresence;
use protocol_products::deployment_identity::{
    ENCODING_VERSION_TAG_BYTES, PrincipalIdFormDescriptor,
};
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::MERKLE_ROOT_BYTE_LENGTH;
#[cfg(any(test, feature = "test-support"))]
use subtle::{Choice, ConstantTimeEq};

use super::framing::{
    FrameReader, checked_sum, extract_principal_bytes, frame_evidence_digest_context,
    push_len_prefixed, validate_oauth_token, validate_package_name, validate_package_namespace,
    validate_repository_uri, validate_sigstore_scheme,
};
use super::interface::{
    MAX_OAUTH_TOKEN_BYTES, MAX_SIGSTORE_BUNDLE_BYTES, MIN_OAUTH_TOKEN_BYTES,
    MIN_SIGSTORE_BUNDLE_BYTES, OAuthProviderScope, PUBLISHER_PROOF_KEYED_DIGEST_CUSTOMIZATION,
    PublisherProofDomain, PublisherProofEncodingVersion, PublisherProofEvidenceFormDescriptor,
    PublisherProofPurpose, PublisherProofUtf8Field, SigstoreTransparencyPolicy,
};
use super::interface_error::PublisherProofDeclarationError;
use super::interface_products::{
    MaintainerOauthEvidenceView, PublisherProofEvidenceConstructorParams,
    PublisherProofEvidenceDecodeReceiptReturn, PublisherProofEvidenceKeyedDigestParams,
    PublisherProofEvidenceProduct, PublisherProofEvidenceReceiptParams,
    PublisherProofEvidenceTryNewReturn, PublisherProofEvidenceView,
    PublisherProofKeyedDigestReturn, SigstoreProvenanceEvidenceView,
};

impl PublisherProofEvidenceView {
    /// Projects the closed [`PublisherProofEvidenceFormDescriptor`] described by this view.
    #[must_use]
    pub fn form_descriptor(&self) -> PublisherProofEvidenceFormDescriptor {
        match self {
            Self::SigstoreProvenance(view) => {
                PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                    purpose: view.purpose,
                    principal_form: view.claimant_principal.form_descriptor(),
                    transparency_policy: view.transparency_policy,
                }
            }
            Self::MaintainerOauth(view) => {
                PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                    purpose: view.purpose,
                    principal_form: view.claimant_principal.form_descriptor(),
                }
            }
        }
    }
}

fn encode_provenance_evidence(
    form: PublisherProofEvidenceFormDescriptor,
    view: &SigstoreProvenanceEvidenceView,
) -> Result<SecretWrapper, PublisherProofDeclarationError> {
    let principal_bytes = extract_principal_bytes(&view.claimant_principal, form.principal_form())?;
    validate_package_namespace(&view.package_namespace)?;
    validate_package_name(&view.package_name)?;
    if view.upstream_attestation_presence != UpstreamAttestationPresence::SignedSourceStatement {
        return Err(
            PublisherProofDeclarationError::ProvenanceRequiresSignedSourceStatement {
                actual_presence: view.upstream_attestation_presence,
            },
        );
    }
    validate_sigstore_scheme(view.sigstore_signature_scheme)?;
    if !(MIN_SIGSTORE_BUNDLE_BYTES..=MAX_SIGSTORE_BUNDLE_BYTES)
        .contains(&view.sigstore_bundle_bytes.len())
    {
        return Err(
            PublisherProofDeclarationError::SigstoreBundleLengthOutOfBounds {
                actual_bytes: view.sigstore_bundle_bytes.len(),
                min_bytes: MIN_SIGSTORE_BUNDLE_BYTES,
                max_bytes: MAX_SIGSTORE_BUNDLE_BYTES,
            },
        );
    }
    validate_repository_uri(&view.repository_uri)?;
    let token_bytes = validate_oauth_token(&view.github_oauth_token)?;
    if view.presented_at_unix_seconds == 0 {
        return Err(PublisherProofDeclarationError::ZeroTimestamp);
    }

    let total_len = checked_sum(&[
        ENCODING_VERSION_TAG_BYTES,
        4,
        principal_bytes.len(),
        4,
        view.package_namespace.len(),
        4,
        view.package_name.len(),
        MERKLE_ROOT_BYTE_LENGTH,
        1,
        2,
        4,
        view.sigstore_bundle_bytes.len(),
        4,
        view.repository_uri.len(),
        4,
        token_bytes.len(),
        8,
    ])?;
    let max_bytes = form.max_encoded_bytes();
    if total_len > max_bytes {
        return Err(
            PublisherProofDeclarationError::EncodingLengthExceedsMaximum {
                actual_bytes: total_len,
                max_bytes,
            },
        );
    }

    let mut buf = Vec::with_capacity(total_len);
    buf.push(PublisherProofEncodingVersion::V1.wire_code());
    buf.push(form.variant_wire_code());
    buf.push(view.purpose.wire_code());
    buf.push(form.principal_form().wire_code());
    buf.push(view.transparency_policy.wire_code());
    buf.extend_from_slice(&principal_bytes);
    push_len_prefixed(&mut buf, view.package_namespace.as_bytes())?;
    push_len_prefixed(&mut buf, view.package_name.as_bytes())?;
    buf.extend_from_slice(view.target_version_range_digest.as_bytes());
    buf.push(view.upstream_attestation_presence.wire_code());
    buf.extend_from_slice(&view.sigstore_signature_scheme.wire_code().to_be_bytes());
    push_len_prefixed(&mut buf, &view.sigstore_bundle_bytes)?;
    push_len_prefixed(&mut buf, view.repository_uri.as_bytes())?;
    push_len_prefixed(&mut buf, token_bytes)?;
    buf.extend_from_slice(&view.presented_at_unix_seconds.to_be_bytes());

    let declared_byte_length = buf.len();
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        secret_bytes: buf,
    })
    .map_err(PublisherProofDeclarationError::SecretWrapper)
}

fn encode_maintainer_oauth_evidence(
    form: PublisherProofEvidenceFormDescriptor,
    view: &MaintainerOauthEvidenceView,
) -> Result<SecretWrapper, PublisherProofDeclarationError> {
    let principal_bytes = extract_principal_bytes(&view.claimant_principal, form.principal_form())?;
    validate_package_namespace(&view.package_namespace)?;
    validate_package_name(&view.package_name)?;
    if view.oauth_provider_scope != OAuthProviderScope::NpmMaintainerListing {
        return Err(PublisherProofDeclarationError::InvalidOAuthProviderScope {
            expected_scope: OAuthProviderScope::NpmMaintainerListing,
            actual_scope: view.oauth_provider_scope,
        });
    }
    let token_bytes = validate_oauth_token(&view.maintainer_oauth_token)?;
    if view.presented_at_unix_seconds == 0 {
        return Err(PublisherProofDeclarationError::ZeroTimestamp);
    }

    let total_len = checked_sum(&[
        ENCODING_VERSION_TAG_BYTES,
        3,
        principal_bytes.len(),
        4,
        view.package_namespace.len(),
        4,
        view.package_name.len(),
        MERKLE_ROOT_BYTE_LENGTH,
        1,
        1,
        4,
        token_bytes.len(),
        8,
    ])?;
    let max_bytes = form.max_encoded_bytes();
    if total_len > max_bytes {
        return Err(
            PublisherProofDeclarationError::EncodingLengthExceedsMaximum {
                actual_bytes: total_len,
                max_bytes,
            },
        );
    }

    let mut buf = Vec::with_capacity(total_len);
    buf.push(PublisherProofEncodingVersion::V1.wire_code());
    buf.push(form.variant_wire_code());
    buf.push(view.purpose.wire_code());
    buf.push(form.principal_form().wire_code());
    buf.extend_from_slice(&principal_bytes);
    push_len_prefixed(&mut buf, view.package_namespace.as_bytes())?;
    push_len_prefixed(&mut buf, view.package_name.as_bytes())?;
    buf.extend_from_slice(view.target_version_range_digest.as_bytes());
    buf.push(view.upstream_attestation_presence.wire_code());
    buf.push(view.oauth_provider_scope.wire_code());
    push_len_prefixed(&mut buf, token_bytes)?;
    buf.extend_from_slice(&view.presented_at_unix_seconds.to_be_bytes());

    let declared_byte_length = buf.len();
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length,
        },
        secret_bytes: buf,
    })
    .map_err(PublisherProofDeclarationError::SecretWrapper)
}

fn encode_evidence_secret(
    form: PublisherProofEvidenceFormDescriptor,
    view: &PublisherProofEvidenceView,
) -> Result<SecretWrapper, PublisherProofDeclarationError> {
    match view {
        PublisherProofEvidenceView::SigstoreProvenance(inner) => {
            encode_provenance_evidence(form, inner)
        }
        PublisherProofEvidenceView::MaintainerOauth(inner) => {
            encode_maintainer_oauth_evidence(form, inner)
        }
    }
}

fn wrap_decoded_oauth_token(
    token_slice: &[u8],
) -> Result<SecretWrapper, PublisherProofDeclarationError> {
    if !(MIN_OAUTH_TOKEN_BYTES..=MAX_OAUTH_TOKEN_BYTES).contains(&token_slice.len()) {
        return Err(
            PublisherProofDeclarationError::OAuthTokenLengthOutOfBounds {
                actual_bytes: token_slice.len(),
                min_bytes: MIN_OAUTH_TOKEN_BYTES,
                max_bytes: MAX_OAUTH_TOKEN_BYTES,
            },
        );
    }
    SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::VerificationSecret {
            declared_byte_length: token_slice.len(),
        },
        secret_bytes: token_slice.to_vec(),
    })
    .map_err(PublisherProofDeclarationError::SecretWrapper)
}

fn decode_evidence_header(
    reader: &mut FrameReader<'_>,
) -> Result<PublisherProofEvidenceFormDescriptor, PublisherProofDeclarationError> {
    let variant_code = reader.read_u8()?;
    let purpose = PublisherProofPurpose::try_from_wire_code(reader.read_u8()?)?;
    let principal_form = PrincipalIdFormDescriptor::try_from_wire_code(reader.read_u8()?)
        .map_err(PublisherProofDeclarationError::DeploymentIdentity)?;
    match variant_code {
        1_u8 => {
            let transparency_policy =
                SigstoreTransparencyPolicy::try_from_wire_code(reader.read_u8()?)?;
            Ok(PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose,
                principal_form,
                transparency_policy,
            })
        }
        2_u8 => Ok(PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
            purpose,
            principal_form,
        }),
        _ => Err(PublisherProofDeclarationError::UnknownU8WireCode {
            domain: PublisherProofDomain::EvidenceForm,
            wire_code: variant_code,
        }),
    }
}

fn decode_provenance_body(
    purpose: PublisherProofPurpose,
    principal_form: PrincipalIdFormDescriptor,
    transparency_policy: SigstoreTransparencyPolicy,
    reader: &mut FrameReader<'_>,
) -> PublisherProofEvidenceDecodeReceiptReturn {
    let claimant_principal = reader.read_principal(principal_form)?;
    let package_namespace = reader.read_utf8_string(PublisherProofUtf8Field::PackageNamespace)?;
    let package_name = reader.read_utf8_string(PublisherProofUtf8Field::PackageName)?;
    let target_version_range_digest = reader.read_ct_root()?;
    let upstream_attestation_presence =
        UpstreamAttestationPresence::try_from_wire_code(reader.read_u8()?)
            .map_err(PublisherProofDeclarationError::CompatibilitySuite)?;
    let sigstore_signature_scheme = SignatureSchemeId::try_from_wire_code(reader.read_u16_be()?)
        .map_err(PublisherProofDeclarationError::KeyCommitment)?;
    let sigstore_bundle_bytes = reader.read_len_prefixed_slice()?.to_vec();
    let repository_uri = reader.read_utf8_string(PublisherProofUtf8Field::RepositoryUri)?;
    let token_slice = reader.read_len_prefixed_slice()?;
    let presented_at_unix_seconds = reader.read_u64_be()?;
    reader.finish()?;

    validate_package_namespace(&package_namespace)?;
    validate_package_name(&package_name)?;
    if upstream_attestation_presence != UpstreamAttestationPresence::SignedSourceStatement {
        return Err(
            PublisherProofDeclarationError::ProvenanceRequiresSignedSourceStatement {
                actual_presence: upstream_attestation_presence,
            },
        );
    }
    validate_sigstore_scheme(sigstore_signature_scheme)?;
    if !(MIN_SIGSTORE_BUNDLE_BYTES..=MAX_SIGSTORE_BUNDLE_BYTES)
        .contains(&sigstore_bundle_bytes.len())
    {
        return Err(
            PublisherProofDeclarationError::SigstoreBundleLengthOutOfBounds {
                actual_bytes: sigstore_bundle_bytes.len(),
                min_bytes: MIN_SIGSTORE_BUNDLE_BYTES,
                max_bytes: MAX_SIGSTORE_BUNDLE_BYTES,
            },
        );
    }
    validate_repository_uri(&repository_uri)?;
    let github_oauth_token = wrap_decoded_oauth_token(token_slice)?;
    if presented_at_unix_seconds == 0 {
        return Err(PublisherProofDeclarationError::ZeroTimestamp);
    }

    Ok(PublisherProofEvidenceView::SigstoreProvenance(
        SigstoreProvenanceEvidenceView {
            purpose,
            transparency_policy,
            claimant_principal,
            package_namespace,
            package_name,
            target_version_range_digest,
            upstream_attestation_presence,
            sigstore_signature_scheme,
            sigstore_bundle_bytes,
            repository_uri,
            github_oauth_token,
            presented_at_unix_seconds,
        },
    ))
}

fn decode_maintainer_oauth_body(
    purpose: PublisherProofPurpose,
    principal_form: PrincipalIdFormDescriptor,
    reader: &mut FrameReader<'_>,
) -> PublisherProofEvidenceDecodeReceiptReturn {
    let claimant_principal = reader.read_principal(principal_form)?;
    let package_namespace = reader.read_utf8_string(PublisherProofUtf8Field::PackageNamespace)?;
    let package_name = reader.read_utf8_string(PublisherProofUtf8Field::PackageName)?;
    let target_version_range_digest = reader.read_ct_root()?;
    let upstream_attestation_presence =
        UpstreamAttestationPresence::try_from_wire_code(reader.read_u8()?)
            .map_err(PublisherProofDeclarationError::CompatibilitySuite)?;
    let oauth_provider_scope = OAuthProviderScope::try_from_wire_code(reader.read_u8()?)?;
    let token_slice = reader.read_len_prefixed_slice()?;
    let presented_at_unix_seconds = reader.read_u64_be()?;
    reader.finish()?;

    validate_package_namespace(&package_namespace)?;
    validate_package_name(&package_name)?;
    if oauth_provider_scope != OAuthProviderScope::NpmMaintainerListing {
        return Err(PublisherProofDeclarationError::InvalidOAuthProviderScope {
            expected_scope: OAuthProviderScope::NpmMaintainerListing,
            actual_scope: oauth_provider_scope,
        });
    }
    let maintainer_oauth_token = wrap_decoded_oauth_token(token_slice)?;
    if presented_at_unix_seconds == 0 {
        return Err(PublisherProofDeclarationError::ZeroTimestamp);
    }

    Ok(PublisherProofEvidenceView::MaintainerOauth(
        MaintainerOauthEvidenceView {
            purpose,
            claimant_principal,
            package_namespace,
            package_name,
            target_version_range_digest,
            upstream_attestation_presence,
            oauth_provider_scope,
            maintainer_oauth_token,
            presented_at_unix_seconds,
        },
    ))
}

impl PublisherProofEvidenceProduct {
    /// Validates form alignment and domain invariants, canonically encoding the evidence view into `MemoryOnly` [`SecretWrapper`] custody.
    pub fn try_new(
        params: PublisherProofEvidenceConstructorParams,
    ) -> PublisherProofEvidenceTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(PublisherProofDeclarationError::EvidenceFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let encoding = encode_evidence_secret(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Closed evidence form descriptor carried by this product.
    #[must_use]
    pub const fn form_descriptor(&self) -> PublisherProofEvidenceFormDescriptor {
        self.form_descriptor
    }

    /// Fail-closed receipt decoder enforcing form match, version tag, canonical framing, re-encoding identity, and every domain invariant.
    pub fn decode_receipt(
        &self,
        params: PublisherProofEvidenceReceiptParams,
    ) -> PublisherProofEvidenceDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(PublisherProofDeclarationError::EvidenceFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let raw = self.encoding.expose_secret_bytes();
        let Some((&version_byte, frame_body)) = raw.split_first() else {
            return Err(PublisherProofDeclarationError::EmptyProductEncoding);
        };
        let max_bytes = params.accepted_form.max_encoded_bytes();
        if raw.len() > max_bytes {
            return Err(
                PublisherProofDeclarationError::EncodingLengthExceedsMaximum {
                    actual_bytes: raw.len(),
                    max_bytes,
                },
            );
        }
        let version =
            PublisherProofEncodingVersion::try_from_wire_code(version_byte).map_err(|_| {
                PublisherProofDeclarationError::UnsupportedEncodingVersion {
                    wire_code: version_byte,
                }
            })?;
        match version {
            PublisherProofEncodingVersion::V1 => {}
        }

        let mut reader = FrameReader::new(frame_body);
        let decoded_form = decode_evidence_header(&mut reader)?;
        if decoded_form != params.accepted_form {
            return Err(PublisherProofDeclarationError::EvidenceFormMismatch {
                expected_form: params.accepted_form,
                actual_form: decoded_form,
            });
        }

        let view = match decoded_form {
            PublisherProofEvidenceFormDescriptor::SigstoreProvenance {
                purpose,
                principal_form,
                transparency_policy,
            } => decode_provenance_body(purpose, principal_form, transparency_policy, &mut reader)?,
            PublisherProofEvidenceFormDescriptor::NpmMaintainerOauth {
                purpose,
                principal_form,
            } => decode_maintainer_oauth_body(purpose, principal_form, &mut reader)?,
        };

        let reencoded = encode_evidence_secret(params.accepted_form, &view)?;
        if reencoded.expose_secret_bytes() != raw {
            return Err(PublisherProofDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` keyed digest directly over the private `SecretWrapper` without exposing secret bytes.
    pub fn keyed_digest(
        &self,
        params: PublisherProofEvidenceKeyedDigestParams<'_>,
    ) -> PublisherProofKeyedDigestReturn {
        let framed_context = frame_evidence_digest_context(
            self.form_descriptor.variant_wire_code(),
            params.context,
        )?;
        self.encoding
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: PUBLISHER_PROOF_KEYED_DIGEST_CUSTOMIZATION,
                context: &framed_context,
            })
            .map_err(PublisherProofDeclarationError::SecretWrapper)
    }
}

impl Debug for PublisherProofEvidenceProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublisherProofEvidenceProduct")
            .field("form_descriptor", &self.form_descriptor)
            .finish()
    }
}

impl Display for PublisherProofEvidenceProduct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PublisherProofEvidenceProduct({}:{}:{})",
            self.form_descriptor.variant_name(),
            self.form_descriptor.purpose().name(),
            self.form_descriptor.principal_form().name()
        )
    }
}

#[cfg(any(test, feature = "test-support"))]
impl ConstantTimeEq for PublisherProofEvidenceProduct {
    fn ct_eq(&self, other: &Self) -> Choice {
        let form_eq = Choice::from(u8::from(self.form_descriptor == other.form_descriptor));
        form_eq & self.encoding.ct_eq(&other.encoding)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl PartialEq for PublisherProofEvidenceProduct {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Eq for PublisherProofEvidenceProduct {}
