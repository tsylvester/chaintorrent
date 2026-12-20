//! Implementation of [`UpstreamTarballProduct`] and [`TarballFetchRequestView::admit_fetched_tarball`].

use package_host_port::declaration::{
    CanonicalTarballUrl, CanonicalTarballUrlFromAliasParams, PackageNamespaceIdentifier,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorReceiptParams,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::codec::{FrameReader, FrameWriter};
use super::fingerprint::compute_product_fingerprint;
use super::interface::{
    AdmitFetchedTarballParams, AdmitFetchedTarballReturn, AdmitTarballBytesParams,
    DecodeUpstreamTarballParams, DecodeUpstreamTarballReturn, IngestDeclarationError,
    IngestProductFingerprintParams, IngestProductFingerprintReturn,
    MAX_UPSTREAM_TARBALL_ENCODED_BYTES, TarballFetchRequestView, TarballMutabilityPosture,
    UpstreamTarballFormDescriptor, UpstreamTarballProduct, UpstreamTarballProductConstructorParams,
    UpstreamTarballTryNewReturn, UpstreamTarballView, VerifiedUpstreamTarballView,
};

const TARBALL_PRODUCT_KIND_TAG: u8 = 1_u8;

fn validate_tarball_form(
    form_descriptor: UpstreamTarballFormDescriptor,
) -> Result<(), IngestDeclarationError> {
    if form_descriptor.source_id().namespace() != form_descriptor.namespace() {
        return Err(IngestDeclarationError::SourceNamespaceMismatch {
            source_id: form_descriptor.source_id(),
            namespace: form_descriptor.namespace(),
        });
    }
    match form_descriptor {
        UpstreamTarballFormDescriptor::FetchRequest {
            tls_profile_form, ..
        } => match tls_profile_form {
            TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint => Ok(()),
            TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel => {
                Err(IngestDeclarationError::InvalidUpstreamTlsProfileForm {
                    actual_form: tls_profile_form,
                })
            }
        },
        UpstreamTarballFormDescriptor::VerifiedTarball {
            commitment_scheme, ..
        } => match commitment_scheme {
            CommitmentSchemeId::CtMerkle512_4kV1 => Ok(()),
            CommitmentSchemeId::Blake3Bao1k => {
                Err(IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                    actual_scheme: commitment_scheme,
                })
            }
        },
    }
}

fn verify_canonical_tarball_url_matches_alias(
    url: &CanonicalTarballUrl,
    alias_key: &package_host_port::declaration::PackageAliasKey,
) -> Result<(), IngestDeclarationError> {
    let expected = CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
        canonical_host: url.canonical_host(),
        alias_key,
    });
    if url != &expected {
        return Err(IngestDeclarationError::CanonicalTarballUrlDisagreesWithAlias);
    }
    Ok(())
}

fn encode_tarball_view(
    form_descriptor: UpstreamTarballFormDescriptor,
    view: &UpstreamTarballView,
) -> Result<Vec<u8>, IngestDeclarationError> {
    validate_tarball_form(form_descriptor)?;
    let namespace: PackageNamespaceIdentifier = form_descriptor.namespace();
    let mut writer = FrameWriter::new_v1(MAX_UPSTREAM_TARBALL_ENCODED_BYTES)?;
    match (form_descriptor, view) {
        (
            UpstreamTarballFormDescriptor::FetchRequest { .. },
            UpstreamTarballView::FetchRequest(request),
        ) => {
            if request.alias_key.namespace() != namespace {
                return Err(IngestDeclarationError::ViewDoesNotMatchForm);
            }
            verify_canonical_tarball_url_matches_alias(
                &request.canonical_tarball_url,
                &request.alias_key,
            )?;
            writer.push_u8(1_u8)?;
            writer.push_alias_key(&request.alias_key)?;
            writer.push_str(request.canonical_tarball_url.as_str())?;
            match request.expected_lockfile_integrity {
                None => writer.push_u8(0_u8)?,
                Some(digest) => {
                    writer.push_u8(1_u8)?;
                    writer.push_integrity(digest)?;
                }
            }
            writer.push_webpki_tls_profile(&request.tls_profile)?;
        }
        (
            UpstreamTarballFormDescriptor::VerifiedTarball {
                tarball_ceiling, ..
            },
            UpstreamTarballView::VerifiedTarball(verified),
        ) => {
            if verified.alias_key.namespace() != namespace {
                return Err(IngestDeclarationError::ViewDoesNotMatchForm);
            }
            verify_canonical_tarball_url_matches_alias(
                &verified.canonical_tarball_url,
                &verified.alias_key,
            )?;
            let _ = tarball_ceiling.admit_tarball_bytes(AdmitTarballBytesParams {
                raw_bytes: &verified.tarball_bytes,
                declared_content_length: None,
            })?;
            writer.push_u8(2_u8)?;
            writer.push_alias_key(&verified.alias_key)?;
            writer.push_str(verified.canonical_tarball_url.as_str())?;
            writer.push_ct_root(verified.asset_root)?;
            writer.push_integrity(verified.integrity)?;
            writer.push_len_prefixed(&verified.tarball_bytes)?;
        }
        (
            UpstreamTarballFormDescriptor::FetchRequest { .. },
            UpstreamTarballView::VerifiedTarball(_),
        )
        | (
            UpstreamTarballFormDescriptor::VerifiedTarball { .. },
            UpstreamTarballView::FetchRequest(_),
        ) => {
            return Err(IngestDeclarationError::ViewDoesNotMatchForm);
        }
    }
    Ok(writer.finish())
}

fn descriptor_fingerprint_params(form_descriptor: UpstreamTarballFormDescriptor) -> Vec<u8> {
    match form_descriptor {
        UpstreamTarballFormDescriptor::FetchRequest {
            source_id,
            namespace,
            tarball_ceiling,
            call_budget,
            mutability_posture,
            tls_profile_form,
        } => {
            let mut out = Vec::with_capacity(25);
            out.push(source_id.wire_code());
            out.push(namespace.wire_code());
            out.extend_from_slice(&tarball_ceiling.max_bytes().to_le_bytes());
            out.extend_from_slice(&call_budget.deadline_millis().to_le_bytes());
            out.push(call_budget.max_attempts());
            out.extend_from_slice(&call_budget.base_backoff_millis().to_le_bytes());
            out.push(mutability_posture.wire_code());
            out.push(tls_profile_form.wire_code());
            out
        }
        UpstreamTarballFormDescriptor::VerifiedTarball {
            source_id,
            namespace,
            tarball_ceiling,
            mutability_posture,
            commitment_scheme,
        } => {
            let mut out = Vec::with_capacity(8);
            out.push(source_id.wire_code());
            out.push(namespace.wire_code());
            out.extend_from_slice(&tarball_ceiling.max_bytes().to_le_bytes());
            out.push(mutability_posture.wire_code());
            out.push(commitment_scheme.wire_code());
            out
        }
    }
}

impl UpstreamTarballProduct {
    /// Validates and encodes a typed [`UpstreamTarballView`] into an owned `V1`-versioned [`UpstreamTarballProduct`].
    pub fn try_new(params: UpstreamTarballProductConstructorParams) -> UpstreamTarballTryNewReturn {
        let canonical_bytes = encode_tarball_view(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            canonical_bytes,
        })
    }

    /// Returns the closed bounded [`UpstreamTarballFormDescriptor`] carried by this product.
    #[must_use]
    pub const fn form_descriptor(&self) -> UpstreamTarballFormDescriptor {
        self.form_descriptor
    }

    /// Validates descriptor equality, `V1` framing, domain invariants, and canonical re-encoding, projecting [`UpstreamTarballView`].
    pub fn decode_receipt(
        &self,
        params: DecodeUpstreamTarballParams,
    ) -> DecodeUpstreamTarballReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(IngestDeclarationError::FormDescriptorMismatch);
        }
        validate_tarball_form(params.accepted_form)?;
        let mut reader =
            FrameReader::new_v1(&self.canonical_bytes, MAX_UPSTREAM_TARBALL_ENCODED_BYTES)?;
        let arm_tag = reader.read_u8()?;
        let view = match (params.accepted_form, arm_tag) {
            (UpstreamTarballFormDescriptor::FetchRequest { .. }, 1_u8) => {
                let alias_key = reader.read_alias_key()?;
                let canonical_tarball_url = reader.read_canonical_tarball_url()?;
                let expected_lockfile_integrity = match reader.read_u8()? {
                    0_u8 => None,
                    1_u8 => Some(reader.read_integrity()?),
                    _ => return Err(IngestDeclarationError::MalformedCanonicalFrame),
                };
                let tls_profile = reader.read_webpki_tls_profile()?;
                reader.finish_exact()?;
                UpstreamTarballView::FetchRequest(TarballFetchRequestView {
                    alias_key,
                    canonical_tarball_url,
                    expected_lockfile_integrity,
                    tls_profile,
                })
            }
            (UpstreamTarballFormDescriptor::VerifiedTarball { .. }, 2_u8) => {
                let alias_key = reader.read_alias_key()?;
                let canonical_tarball_url = reader.read_canonical_tarball_url()?;
                let asset_root = reader.read_ct_root()?;
                let integrity = reader.read_integrity()?;
                let tarball_bytes = reader.read_len_prefixed()?.to_vec();
                reader.finish_exact()?;
                UpstreamTarballView::VerifiedTarball(VerifiedUpstreamTarballView {
                    alias_key,
                    canonical_tarball_url,
                    asset_root,
                    integrity,
                    tarball_bytes,
                })
            }
            (
                UpstreamTarballFormDescriptor::FetchRequest { .. }
                | UpstreamTarballFormDescriptor::VerifiedTarball { .. },
                _,
            ) => return Err(IngestDeclarationError::MalformedCanonicalFrame),
        };
        let reencoded = encode_tarball_view(params.accepted_form, &view)?;
        if reencoded != self.canonical_bytes {
            return Err(IngestDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Computes a deterministic secret-safe [`boundary_wrappers::idempotency_primitives::InputFingerprint`] over this product.
    pub fn fingerprint(
        &self,
        params: IngestProductFingerprintParams<'_>,
    ) -> IngestProductFingerprintReturn {
        let descriptor_params = descriptor_fingerprint_params(self.form_descriptor);
        compute_product_fingerprint(
            TARBALL_PRODUCT_KIND_TAG,
            self.form_descriptor.wire_code(),
            &descriptor_params,
            &self.canonical_bytes,
            params,
        )
    }
}

impl TarballFetchRequestView {
    /// Validates request hygiene, upstream tarball byte ceiling, `Content-Length`, and lockfile digest, wrapping immutable bytes into [`UpstreamTarballProduct`] (`FF-01`).
    pub fn admit_fetched_tarball(
        &self,
        params: AdmitFetchedTarballParams<'_>,
    ) -> AdmitFetchedTarballReturn {
        if params.source_id.namespace() != params.namespace {
            return Err(IngestDeclarationError::SourceNamespaceMismatch {
                source_id: params.source_id,
                namespace: params.namespace,
            });
        }
        if self.alias_key.namespace() != params.namespace {
            return Err(IngestDeclarationError::SourceNamespaceMismatch {
                source_id: params.source_id,
                namespace: self.alias_key.namespace(),
            });
        }
        verify_canonical_tarball_url_matches_alias(&self.canonical_tarball_url, &self.alias_key)?;
        self.tls_profile
            .decode_receipt(TlsProfileDescriptorReceiptParams {
                accepted_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            })
            .map_err(IngestDeclarationError::KeyCommitment)?;
        let admitted_slice =
            params
                .tarball_ceiling
                .admit_tarball_bytes(AdmitTarballBytesParams {
                    raw_bytes: params.raw_tarball_bytes,
                    declared_content_length: params.declared_content_length,
                })?;
        if let Some(expected) = self.expected_lockfile_integrity
            && expected != params.computed_integrity
        {
            return Err(IngestDeclarationError::TarballIntegrityMismatch);
        }
        UpstreamTarballProduct::try_new(UpstreamTarballProductConstructorParams {
            form_descriptor: UpstreamTarballFormDescriptor::VerifiedTarball {
                source_id: params.source_id,
                namespace: params.namespace,
                tarball_ceiling: params.tarball_ceiling,
                mutability_posture: TarballMutabilityPosture::ImmutableBytesRequired,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            view: UpstreamTarballView::VerifiedTarball(VerifiedUpstreamTarballView {
                alias_key: self.alias_key.clone(),
                canonical_tarball_url: self.canonical_tarball_url.clone(),
                asset_root: params.computed_asset_root,
                integrity: params.computed_integrity,
                tarball_bytes: admitted_slice.to_vec(),
            }),
        })
    }
}
