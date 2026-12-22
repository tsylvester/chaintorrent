//! Non-secret [`PublisherProofVerdictProduct`] encoder, receipt decoder, keyed-digest fingerprinter, and [`PublisherProofVerdictView`] projections in [`super`].

use boundary_wrappers::secret_wrapper::KeyedDigestParams;
use protocol_products::compatibility_suite::{
    DeploymentAuthorityPosture, UpstreamAttestationPresence,
};
use protocol_products::deployment_identity::{
    ENCODING_VERSION_TAG_BYTES, PrincipalId, PrincipalIdFormDescriptor, ProductKeyedDigestParams,
};
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;
use protocol_products::merkle_commitment::{CtMerkle512Root, MERKLE_ROOT_BYTE_LENGTH};

use super::framing::{
    FrameReader, checked_sum, extract_principal_bytes, frame_verdict_digest_transcript,
    push_len_prefixed, validate_covered_versions, validate_package_name,
    validate_package_namespace, validate_repository_uri, validate_verdict_timestamps,
};
use super::interface::{
    PUBLISHER_PROOF_KEYED_DIGEST_CUSTOMIZATION, PublisherProofDomain,
    PublisherProofEncodingVersion, PublisherProofPurpose, PublisherProofUtf8Field,
    PublisherProofVerdictFormDescriptor, SigstoreTransparencyPolicy,
};
use super::interface_error::PublisherProofDeclarationError;
use super::interface_products::{
    PublisherProofKeyedDigestReturn, PublisherProofVerdictConstructorParams,
    PublisherProofVerdictDecodeReceiptReturn, PublisherProofVerdictProduct,
    PublisherProofVerdictReceiptParams, PublisherProofVerdictTryNewReturn,
    PublisherProofVerdictView, VerifiedMaintainerOauthVerdictView, VerifiedProvenanceVerdictView,
};

impl PublisherProofVerdictView {
    /// Projects the closed [`PublisherProofVerdictFormDescriptor`] described by this verdict view.
    #[must_use]
    pub fn form_descriptor(&self) -> PublisherProofVerdictFormDescriptor {
        match self {
            Self::Provenance(view) => PublisherProofVerdictFormDescriptor::Provenance {
                purpose: view.purpose,
                principal_form: view.claimant_principal.form_descriptor(),
                transparency_policy: view.transparency_policy,
            },
            Self::MaintainerOauth(view) => PublisherProofVerdictFormDescriptor::MaintainerOauth {
                purpose: view.purpose,
                principal_form: view.claimant_principal.form_descriptor(),
            },
        }
    }

    /// Projects the [`ClaimProofClassIdentifier`] carried by this verdict view.
    #[must_use]
    pub const fn proof_class(&self) -> ClaimProofClassIdentifier {
        match self {
            Self::Provenance(view) => view.proof_class,
            Self::MaintainerOauth(view) => view.proof_class,
        }
    }

    /// Projects the canonical proof-class strength rank (`2` for provenance, `1` for maintainer OAuth).
    #[must_use]
    pub const fn strength_rank(&self) -> u8 {
        self.proof_class().strength_rank()
    }

    /// Projects the [`PublisherProofPurpose`] carried by this verdict view.
    #[must_use]
    pub const fn purpose(&self) -> PublisherProofPurpose {
        match self {
            Self::Provenance(view) => view.purpose,
            Self::MaintainerOauth(view) => view.purpose,
        }
    }

    /// Borrows the verified claimant [`PrincipalId`].
    #[must_use]
    pub fn claimant_principal(&self) -> &PrincipalId {
        match self {
            Self::Provenance(view) => &view.claimant_principal,
            Self::MaintainerOauth(view) => &view.claimant_principal,
        }
    }

    /// Projects the verified `CT-MERKLE-512-4K-V1` `claim_set_root`.
    #[must_use]
    pub const fn claim_set_root(&self) -> CtMerkle512Root {
        match self {
            Self::Provenance(view) => view.claim_set_root,
            Self::MaintainerOauth(view) => view.claim_set_root,
        }
    }
}

fn validate_posture_and_class(
    purpose: PublisherProofPurpose,
    authority_posture: DeploymentAuthorityPosture,
    expected_class: ClaimProofClassIdentifier,
    actual_class: ClaimProofClassIdentifier,
) -> Result<(), PublisherProofDeclarationError> {
    let expected_posture = purpose.required_authority_posture();
    if authority_posture != expected_posture {
        return Err(PublisherProofDeclarationError::AuthorityPostureMismatch {
            purpose,
            expected_posture,
            actual_posture: authority_posture,
        });
    }
    if actual_class != expected_class {
        return Err(PublisherProofDeclarationError::ProofClassMismatch {
            expected_class,
            actual_class,
        });
    }
    Ok(())
}

fn encode_provenance_verdict(
    form: PublisherProofVerdictFormDescriptor,
    view: &VerifiedProvenanceVerdictView,
) -> Result<Vec<u8>, PublisherProofDeclarationError> {
    validate_posture_and_class(
        view.purpose,
        view.authority_posture,
        ClaimProofClassIdentifier::Provenance,
        view.proof_class,
    )?;
    let principal_bytes = extract_principal_bytes(&view.claimant_principal, form.principal_form())?;
    validate_package_namespace(&view.package_namespace)?;
    validate_package_name(&view.package_name)?;
    validate_covered_versions(view.purpose, view.covered_version_count)?;
    if view.upstream_attestation_presence != UpstreamAttestationPresence::SignedSourceStatement {
        return Err(
            PublisherProofDeclarationError::ProvenanceRequiresSignedSourceStatement {
                actual_presence: view.upstream_attestation_presence,
            },
        );
    }
    validate_repository_uri(&view.verified_repository_uri)?;
    validate_verdict_timestamps(view.verified_at_unix_seconds, view.expires_at_unix_seconds)?;

    let total_len = checked_sum(&[
        ENCODING_VERSION_TAG_BYTES,
        6,
        principal_bytes.len(),
        4,
        view.package_namespace.len(),
        4,
        view.package_name.len(),
        MERKLE_ROOT_BYTE_LENGTH,
        4,
        1,
        4,
        view.verified_repository_uri.len(),
        MERKLE_ROOT_BYTE_LENGTH,
        8,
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
    buf.push(view.authority_posture.wire_code());
    buf.push(view.proof_class.wire_code());
    buf.extend_from_slice(&principal_bytes);
    push_len_prefixed(&mut buf, view.package_namespace.as_bytes())?;
    push_len_prefixed(&mut buf, view.package_name.as_bytes())?;
    buf.extend_from_slice(view.claim_set_root.as_bytes());
    buf.extend_from_slice(&view.covered_version_count.to_be_bytes());
    buf.push(view.upstream_attestation_presence.wire_code());
    push_len_prefixed(&mut buf, view.verified_repository_uri.as_bytes())?;
    buf.extend_from_slice(view.sigstore_bundle_digest.as_bytes());
    buf.extend_from_slice(&view.verified_at_unix_seconds.to_be_bytes());
    buf.extend_from_slice(&view.expires_at_unix_seconds.to_be_bytes());
    Ok(buf)
}

fn encode_maintainer_oauth_verdict(
    form: PublisherProofVerdictFormDescriptor,
    view: &VerifiedMaintainerOauthVerdictView,
) -> Result<Vec<u8>, PublisherProofDeclarationError> {
    validate_posture_and_class(
        view.purpose,
        view.authority_posture,
        ClaimProofClassIdentifier::MaintainerOauth,
        view.proof_class,
    )?;
    let principal_bytes = extract_principal_bytes(&view.claimant_principal, form.principal_form())?;
    validate_package_namespace(&view.package_namespace)?;
    validate_package_name(&view.package_name)?;
    validate_covered_versions(view.purpose, view.covered_version_count)?;
    validate_verdict_timestamps(view.verified_at_unix_seconds, view.expires_at_unix_seconds)?;

    let total_len = checked_sum(&[
        ENCODING_VERSION_TAG_BYTES,
        5,
        principal_bytes.len(),
        4,
        view.package_namespace.len(),
        4,
        view.package_name.len(),
        MERKLE_ROOT_BYTE_LENGTH,
        4,
        1,
        MERKLE_ROOT_BYTE_LENGTH,
        8,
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
    buf.push(view.authority_posture.wire_code());
    buf.push(view.proof_class.wire_code());
    buf.extend_from_slice(&principal_bytes);
    push_len_prefixed(&mut buf, view.package_namespace.as_bytes())?;
    push_len_prefixed(&mut buf, view.package_name.as_bytes())?;
    buf.extend_from_slice(view.claim_set_root.as_bytes());
    buf.extend_from_slice(&view.covered_version_count.to_be_bytes());
    buf.push(view.upstream_attestation_presence.wire_code());
    buf.extend_from_slice(view.maintainer_verification_digest.as_bytes());
    buf.extend_from_slice(&view.verified_at_unix_seconds.to_be_bytes());
    buf.extend_from_slice(&view.expires_at_unix_seconds.to_be_bytes());
    Ok(buf)
}

fn encode_verdict_bytes(
    form: PublisherProofVerdictFormDescriptor,
    view: &PublisherProofVerdictView,
) -> Result<Vec<u8>, PublisherProofDeclarationError> {
    match view {
        PublisherProofVerdictView::Provenance(inner) => encode_provenance_verdict(form, inner),
        PublisherProofVerdictView::MaintainerOauth(inner) => {
            encode_maintainer_oauth_verdict(form, inner)
        }
    }
}

struct DecodedVerdictHeader {
    form: PublisherProofVerdictFormDescriptor,
    authority_posture: DeploymentAuthorityPosture,
    proof_class: ClaimProofClassIdentifier,
}

fn decode_verdict_header(
    reader: &mut FrameReader<'_>,
) -> Result<DecodedVerdictHeader, PublisherProofDeclarationError> {
    let variant_code = reader.read_u8()?;
    let purpose = PublisherProofPurpose::try_from_wire_code(reader.read_u8()?)?;
    let principal_form = PrincipalIdFormDescriptor::try_from_wire_code(reader.read_u8()?)
        .map_err(PublisherProofDeclarationError::DeploymentIdentity)?;
    let form = match variant_code {
        1_u8 => {
            let transparency_policy =
                SigstoreTransparencyPolicy::try_from_wire_code(reader.read_u8()?)?;
            PublisherProofVerdictFormDescriptor::Provenance {
                purpose,
                principal_form,
                transparency_policy,
            }
        }
        2_u8 => PublisherProofVerdictFormDescriptor::MaintainerOauth {
            purpose,
            principal_form,
        },
        _ => {
            return Err(PublisherProofDeclarationError::UnknownU8WireCode {
                domain: PublisherProofDomain::VerdictForm,
                wire_code: variant_code,
            });
        }
    };
    let authority_posture = DeploymentAuthorityPosture::try_from_wire_code(reader.read_u8()?)
        .map_err(PublisherProofDeclarationError::CompatibilitySuite)?;
    let proof_class = ClaimProofClassIdentifier::try_from_wire_code(reader.read_u8()?)
        .map_err(PublisherProofDeclarationError::IntentAndVoucherForms)?;
    Ok(DecodedVerdictHeader {
        form,
        authority_posture,
        proof_class,
    })
}

fn decode_provenance_verdict_body(
    header: DecodedVerdictHeader,
    purpose: PublisherProofPurpose,
    principal_form: PrincipalIdFormDescriptor,
    transparency_policy: SigstoreTransparencyPolicy,
    reader: &mut FrameReader<'_>,
) -> PublisherProofVerdictDecodeReceiptReturn {
    let claimant_principal = reader.read_principal(principal_form)?;
    let package_namespace = reader.read_utf8_string(PublisherProofUtf8Field::PackageNamespace)?;
    let package_name = reader.read_utf8_string(PublisherProofUtf8Field::PackageName)?;
    let claim_set_root = reader.read_ct_root()?;
    let covered_version_count = reader.read_u32_be()?;
    let upstream_attestation_presence =
        UpstreamAttestationPresence::try_from_wire_code(reader.read_u8()?)
            .map_err(PublisherProofDeclarationError::CompatibilitySuite)?;
    let verified_repository_uri =
        reader.read_utf8_string(PublisherProofUtf8Field::RepositoryUri)?;
    let sigstore_bundle_digest = reader.read_ct_root()?;
    let verified_at_unix_seconds = reader.read_u64_be()?;
    let expires_at_unix_seconds = reader.read_u64_be()?;
    reader.finish()?;

    validate_posture_and_class(
        purpose,
        header.authority_posture,
        ClaimProofClassIdentifier::Provenance,
        header.proof_class,
    )?;
    validate_package_namespace(&package_namespace)?;
    validate_package_name(&package_name)?;
    validate_covered_versions(purpose, covered_version_count)?;
    if upstream_attestation_presence != UpstreamAttestationPresence::SignedSourceStatement {
        return Err(
            PublisherProofDeclarationError::ProvenanceRequiresSignedSourceStatement {
                actual_presence: upstream_attestation_presence,
            },
        );
    }
    validate_repository_uri(&verified_repository_uri)?;
    validate_verdict_timestamps(verified_at_unix_seconds, expires_at_unix_seconds)?;

    Ok(PublisherProofVerdictView::Provenance(
        VerifiedProvenanceVerdictView {
            purpose,
            transparency_policy,
            authority_posture: header.authority_posture,
            proof_class: header.proof_class,
            claimant_principal,
            package_namespace,
            package_name,
            claim_set_root,
            covered_version_count,
            upstream_attestation_presence,
            verified_repository_uri,
            sigstore_bundle_digest,
            verified_at_unix_seconds,
            expires_at_unix_seconds,
        },
    ))
}

fn decode_maintainer_oauth_verdict_body(
    header: DecodedVerdictHeader,
    purpose: PublisherProofPurpose,
    principal_form: PrincipalIdFormDescriptor,
    reader: &mut FrameReader<'_>,
) -> PublisherProofVerdictDecodeReceiptReturn {
    let claimant_principal = reader.read_principal(principal_form)?;
    let package_namespace = reader.read_utf8_string(PublisherProofUtf8Field::PackageNamespace)?;
    let package_name = reader.read_utf8_string(PublisherProofUtf8Field::PackageName)?;
    let claim_set_root = reader.read_ct_root()?;
    let covered_version_count = reader.read_u32_be()?;
    let upstream_attestation_presence =
        UpstreamAttestationPresence::try_from_wire_code(reader.read_u8()?)
            .map_err(PublisherProofDeclarationError::CompatibilitySuite)?;
    let maintainer_verification_digest = reader.read_ct_root()?;
    let verified_at_unix_seconds = reader.read_u64_be()?;
    let expires_at_unix_seconds = reader.read_u64_be()?;
    reader.finish()?;

    validate_posture_and_class(
        purpose,
        header.authority_posture,
        ClaimProofClassIdentifier::MaintainerOauth,
        header.proof_class,
    )?;
    validate_package_namespace(&package_namespace)?;
    validate_package_name(&package_name)?;
    validate_covered_versions(purpose, covered_version_count)?;
    validate_verdict_timestamps(verified_at_unix_seconds, expires_at_unix_seconds)?;

    Ok(PublisherProofVerdictView::MaintainerOauth(
        VerifiedMaintainerOauthVerdictView {
            purpose,
            authority_posture: header.authority_posture,
            proof_class: header.proof_class,
            claimant_principal,
            package_namespace,
            package_name,
            claim_set_root,
            covered_version_count,
            upstream_attestation_presence,
            maintainer_verification_digest,
            verified_at_unix_seconds,
            expires_at_unix_seconds,
        },
    ))
}

impl PublisherProofVerdictProduct {
    /// Validates form alignment and domain invariants, canonically encoding the non-secret verdict view.
    pub fn try_new(
        params: PublisherProofVerdictConstructorParams,
    ) -> PublisherProofVerdictTryNewReturn {
        let actual_form = params.view.form_descriptor();
        if params.form_descriptor != actual_form {
            return Err(PublisherProofDeclarationError::VerdictFormMismatch {
                expected_form: params.form_descriptor,
                actual_form,
            });
        }
        let encoding = encode_verdict_bytes(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            encoding,
        })
    }

    /// Closed verdict form descriptor carried by this product.
    #[must_use]
    pub const fn form_descriptor(&self) -> PublisherProofVerdictFormDescriptor {
        self.form_descriptor
    }

    /// Fail-closed receipt decoder enforcing form match, version tag, canonical framing, re-encoding identity, and every domain invariant.
    pub fn decode_receipt(
        &self,
        params: PublisherProofVerdictReceiptParams,
    ) -> PublisherProofVerdictDecodeReceiptReturn {
        if params.accepted_form != self.form_descriptor {
            return Err(PublisherProofDeclarationError::VerdictFormMismatch {
                expected_form: params.accepted_form,
                actual_form: self.form_descriptor,
            });
        }
        let Some((&version_byte, frame_body)) = self.encoding.split_first() else {
            return Err(PublisherProofDeclarationError::EmptyProductEncoding);
        };
        let max_bytes = params.accepted_form.max_encoded_bytes();
        if self.encoding.len() > max_bytes {
            return Err(
                PublisherProofDeclarationError::EncodingLengthExceedsMaximum {
                    actual_bytes: self.encoding.len(),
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
        let header = decode_verdict_header(&mut reader)?;
        if header.form != params.accepted_form {
            return Err(PublisherProofDeclarationError::VerdictFormMismatch {
                expected_form: params.accepted_form,
                actual_form: header.form,
            });
        }

        let view = match header.form {
            PublisherProofVerdictFormDescriptor::Provenance {
                purpose,
                principal_form,
                transparency_policy,
            } => decode_provenance_verdict_body(
                header,
                purpose,
                principal_form,
                transparency_policy,
                &mut reader,
            )?,
            PublisherProofVerdictFormDescriptor::MaintainerOauth {
                purpose,
                principal_form,
            } => {
                decode_maintainer_oauth_verdict_body(header, purpose, principal_form, &mut reader)?
            }
        };

        let reencoded = encode_verdict_bytes(params.accepted_form, &view)?;
        if reencoded != self.encoding {
            return Err(PublisherProofDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Computes a domain-separated `64`-byte `KMAC256` keyed digest over the framed verdict transcript without exposing private canonical bytes.
    pub fn keyed_digest(
        &self,
        params: ProductKeyedDigestParams<'_>,
    ) -> PublisherProofKeyedDigestReturn {
        let transcript = frame_verdict_digest_transcript(
            self.form_descriptor.variant_wire_code(),
            params.context,
            &self.encoding,
        )?;
        params
            .secret
            .keyed_digest(KeyedDigestParams {
                digest_key: params.digest_key,
                customization: PUBLISHER_PROOF_KEYED_DIGEST_CUSTOMIZATION,
                context: &transcript,
            })
            .map_err(PublisherProofDeclarationError::SecretWrapper)
    }
}
