//! Implementation of [`PortablePackumentProduct`] and [`PackumentSynthesisInputView::synthesize_portable_packument`].

use std::collections::BTreeMap;

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use super::codec::{FrameReader, FrameWriter, validate_package_json_bytes};
use super::fingerprint::compute_product_fingerprint;
use super::interface::{
    AliasStatementRecord, AssembledPackumentView, CanonicalTarballUrl,
    CanonicalTarballUrlFromAliasParams, DecodePortablePackumentParams,
    DecodePortablePackumentReturn, DistTagName, DistTagsTrustClass, MAX_PACKUMENT_DIST_TAGS,
    MAX_PACKUMENT_VERSIONS, MAX_PORTABLE_PACKUMENT_ENCODED_BYTES, MetadataStorePolicy,
    PackageAliasKey, PackageHostDeclarationError, PackageName, PackageNamespaceIdentifier,
    PackageVersion, PackumentSynthesisInputView, PackumentVersionInput, PackumentVersionRecord,
    PortablePackumentFormDescriptor, PortablePackumentProduct,
    PortablePackumentProductConstructorParams, PortablePackumentTryNewReturn,
    PortablePackumentView, ProductFingerprintParams, ProductFingerprintReturn,
    SynthesizePortablePackumentParams, SynthesizePortablePackumentReturn,
    UpstreamRegistryAvailability, ValidatedPackageAliasKeyParams,
};

const PACKUMENT_PRODUCT_KIND_TAG: u8 = 3_u8;

fn validate_packument_form(
    form_descriptor: PortablePackumentFormDescriptor,
) -> Result<PackageNamespaceIdentifier, PackageHostDeclarationError> {
    let (namespace, metadata_store_policy, dist_tags_trust, commitment_scheme, deployment_id_form) =
        match form_descriptor {
            PortablePackumentFormDescriptor::SynthesisInput {
                namespace,
                metadata_store_policy,
                dist_tags_trust,
                commitment_scheme,
                deployment_id_form,
                ..
            }
            | PortablePackumentFormDescriptor::AssembledPackument {
                namespace,
                metadata_store_policy,
                dist_tags_trust,
                commitment_scheme,
                deployment_id_form,
                ..
            } => (
                namespace,
                metadata_store_policy,
                dist_tags_trust,
                commitment_scheme,
                deployment_id_form,
            ),
        };
    match metadata_store_policy {
        MetadataStorePolicy::ZeroLocalMetadataStore => {}
    }
    match dist_tags_trust {
        DistTagsTrustClass::BestEffortMutableSourceState => {}
    }
    match commitment_scheme {
        CommitmentSchemeId::CtMerkle512_4kV1 => {}
        CommitmentSchemeId::Blake3Bao1k => {
            return Err(
                PackageHostDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                    actual_scheme: commitment_scheme,
                },
            );
        }
    }
    match deployment_id_form {
        DeploymentIdFormDescriptor::CanonicalBytes64 => {}
    }
    Ok(namespace)
}

fn validate_version_statement(
    package_name: &PackageName,
    version: &PackageVersion,
    integrity: super::interface::PackageIntegrityDigest,
    statement: &AliasStatementRecord,
) -> Result<(), PackageHostDeclarationError> {
    let expected_alias = PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
        namespace: package_name.namespace(),
        package_name: package_name.clone(),
        version: version.clone(),
    });
    match statement {
        AliasStatementRecord::SignedStatement(signed) => {
            if signed.covered_alias() != &expected_alias {
                return Err(PackageHostDeclarationError::AliasStatementKeyMismatch {
                    expected_alias,
                    covered_alias: signed.covered_alias().clone(),
                });
            }
            if signed.covered_integrity() != integrity {
                return Err(PackageHostDeclarationError::AliasStatementIntegrityMismatch);
            }
            Ok(())
        }
        AliasStatementRecord::RecordedAbsence => Ok(()),
    }
}

fn encode_packument_view(
    form_descriptor: PortablePackumentFormDescriptor,
    view: &PortablePackumentView,
) -> Result<Vec<u8>, PackageHostDeclarationError> {
    let namespace = validate_packument_form(form_descriptor)?;
    let mut writer = FrameWriter::new_v1(MAX_PORTABLE_PACKUMENT_ENCODED_BYTES)?;
    match (form_descriptor, view) {
        (
            PortablePackumentFormDescriptor::SynthesisInput { .. },
            PortablePackumentView::SynthesisInput(input),
        ) => {
            if input.package_name.namespace() != namespace {
                return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
            }
            if input.decryptable_versions.is_empty() {
                return Err(PackageHostDeclarationError::EmptyPackumentVersions);
            }
            if input.decryptable_versions.len() > MAX_PACKUMENT_VERSIONS {
                return Err(PackageHostDeclarationError::TooManyPackumentVersions {
                    actual_count: input.decryptable_versions.len(),
                    max_count: MAX_PACKUMENT_VERSIONS,
                });
            }
            if input.source_dist_tags.len() > MAX_PACKUMENT_DIST_TAGS {
                return Err(PackageHostDeclarationError::TooManyPackumentDistTags {
                    actual_count: input.source_dist_tags.len(),
                    max_count: MAX_PACKUMENT_DIST_TAGS,
                });
            }
            writer.push_u8(1_u8)?;
            writer.push_str(input.package_name.as_str())?;
            writer.push_str(input.canonical_registry_host.as_str())?;
            writer.push_count(input.decryptable_versions.len())?;
            for (version, entry) in &input.decryptable_versions {
                entry
                    .deployment_id
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(PackageHostDeclarationError::DeploymentIdentity)?;
                validate_package_json_bytes(&entry.package_json_bytes)?;
                validate_version_statement(
                    &input.package_name,
                    version,
                    entry.integrity,
                    &entry.statement,
                )?;
                writer.push_str(version.as_str())?;
                writer.push_ct_root(entry.asset_root)?;
                writer.push_deployment_id(&entry.deployment_id)?;
                writer.push_integrity(entry.integrity)?;
                writer.push_len_prefixed(&entry.package_json_bytes)?;
                writer.push_statement_record(&entry.statement)?;
            }
            writer.push_count(input.source_dist_tags.len())?;
            for (tag, target_version) in &input.source_dist_tags {
                writer.push_str(tag.as_str())?;
                writer.push_str(target_version.as_str())?;
            }
        }
        (
            PortablePackumentFormDescriptor::AssembledPackument { .. },
            PortablePackumentView::AssembledPackument(assembled),
        ) => {
            if assembled.package_name.namespace() != namespace {
                return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
            }
            if assembled.versions.is_empty() {
                return Err(PackageHostDeclarationError::EmptyPackumentVersions);
            }
            if assembled.versions.len() > MAX_PACKUMENT_VERSIONS {
                return Err(PackageHostDeclarationError::TooManyPackumentVersions {
                    actual_count: assembled.versions.len(),
                    max_count: MAX_PACKUMENT_VERSIONS,
                });
            }
            if assembled.dist_tags.len() > MAX_PACKUMENT_DIST_TAGS {
                return Err(PackageHostDeclarationError::TooManyPackumentDistTags {
                    actual_count: assembled.dist_tags.len(),
                    max_count: MAX_PACKUMENT_DIST_TAGS,
                });
            }
            for (tag, referenced_version) in &assembled.dist_tags {
                if !assembled.versions.contains_key(referenced_version) {
                    return Err(
                        PackageHostDeclarationError::DistTagReferencesMissingVersion {
                            dist_tag: tag.clone(),
                            referenced_version: referenced_version.clone(),
                        },
                    );
                }
            }
            writer.push_u8(2_u8)?;
            writer.push_str(assembled.package_name.as_str())?;
            writer.push_str(assembled.canonical_registry_host.as_str())?;
            writer.push_count(assembled.versions.len())?;
            for (version, record) in &assembled.versions {
                record
                    .deployment_id
                    .decode_receipt(DeploymentIdReceiptParams {
                        accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
                    })
                    .map_err(PackageHostDeclarationError::DeploymentIdentity)?;
                validate_package_json_bytes(&record.package_json_bytes)?;
                validate_version_statement(
                    &assembled.package_name,
                    version,
                    record.integrity,
                    &record.statement,
                )?;
                let alias_key = PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
                    namespace: assembled.package_name.namespace(),
                    package_name: assembled.package_name.clone(),
                    version: version.clone(),
                });
                let expected_url =
                    CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
                        canonical_host: &assembled.canonical_registry_host,
                        alias_key: &alias_key,
                    });
                if record.canonical_tarball_url != expected_url {
                    return Err(PackageHostDeclarationError::TarballUrlMismatch);
                }
                writer.push_str(version.as_str())?;
                writer.push_ct_root(record.asset_root)?;
                writer.push_deployment_id(&record.deployment_id)?;
                writer.push_integrity(record.integrity)?;
                writer.push_str(record.canonical_tarball_url.as_str())?;
                writer.push_len_prefixed(&record.package_json_bytes)?;
                writer.push_statement_record(&record.statement)?;
            }
            writer.push_count(assembled.dist_tags.len())?;
            for (tag, target_version) in &assembled.dist_tags {
                writer.push_str(tag.as_str())?;
                writer.push_str(target_version.as_str())?;
            }
        }
        (
            PortablePackumentFormDescriptor::SynthesisInput { .. },
            PortablePackumentView::AssembledPackument(_),
        )
        | (
            PortablePackumentFormDescriptor::AssembledPackument { .. },
            PortablePackumentView::SynthesisInput(_),
        ) => {
            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
        }
    }
    Ok(writer.finish())
}

fn read_dist_tags(
    reader: &mut FrameReader<'_>,
) -> Result<BTreeMap<DistTagName, PackageVersion>, PackageHostDeclarationError> {
    let count = reader.read_count()?;
    if count > MAX_PACKUMENT_DIST_TAGS {
        return Err(PackageHostDeclarationError::TooManyPackumentDistTags {
            actual_count: count,
            max_count: MAX_PACKUMENT_DIST_TAGS,
        });
    }
    let mut tags = BTreeMap::new();
    let mut prev_tag: Option<DistTagName> = None;
    for _ in 0..count {
        let tag = reader.read_dist_tag_name()?;
        if let Some(prev) = &prev_tag
            && &tag <= prev
        {
            return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
        }
        let version = reader.read_package_version()?;
        prev_tag = Some(tag.clone());
        tags.insert(tag, version);
    }
    Ok(tags)
}

impl PortablePackumentProduct {
    /// Validates and encodes a [`PortablePackumentView`] into a `V1`-prefixed canonical [`PortablePackumentProduct`].
    pub fn try_new(
        params: PortablePackumentProductConstructorParams,
    ) -> PortablePackumentTryNewReturn {
        let canonical_bytes = encode_packument_view(params.form_descriptor, &params.view)?;
        Ok(Self {
            form_descriptor: params.form_descriptor,
            canonical_bytes,
        })
    }

    /// Returns the carried closed [`PortablePackumentFormDescriptor`].
    #[must_use]
    pub const fn form_descriptor(&self) -> PortablePackumentFormDescriptor {
        self.form_descriptor
    }

    /// Receipt-decoder conformance check enforcing descriptor match, Option C1, `V1` canonical ordering, portability invariants, and re-encoding equality.
    pub fn decode_receipt(
        &self,
        params: DecodePortablePackumentParams,
    ) -> DecodePortablePackumentReturn {
        if self.form_descriptor != params.accepted_form {
            return Err(PackageHostDeclarationError::FormDescriptorMismatch);
        }
        let _namespace = validate_packument_form(params.accepted_form)?;
        let mut reader =
            FrameReader::new_v1(&self.canonical_bytes, MAX_PORTABLE_PACKUMENT_ENCODED_BYTES)?;
        let arm_tag = reader.read_u8()?;
        let view = match params.accepted_form {
            PortablePackumentFormDescriptor::SynthesisInput { .. } => {
                if arm_tag != 1_u8 {
                    return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
                }
                let package_name = reader.read_package_name()?;
                let canonical_registry_host = reader.read_canonical_host()?;
                let ver_count = reader.read_count()?;
                if ver_count == 0 {
                    return Err(PackageHostDeclarationError::EmptyPackumentVersions);
                }
                if ver_count > MAX_PACKUMENT_VERSIONS {
                    return Err(PackageHostDeclarationError::TooManyPackumentVersions {
                        actual_count: ver_count,
                        max_count: MAX_PACKUMENT_VERSIONS,
                    });
                }
                let mut decryptable_versions = BTreeMap::new();
                let mut prev_ver: Option<PackageVersion> = None;
                for _ in 0..ver_count {
                    let version = reader.read_package_version()?;
                    if let Some(prev) = &prev_ver
                        && &version <= prev
                    {
                        return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
                    }
                    let asset_root = reader.read_ct_root()?;
                    let deployment_id = reader.read_deployment_id()?;
                    let integrity = reader.read_integrity()?;
                    let package_json_bytes = reader.read_len_prefixed()?.to_vec();
                    validate_package_json_bytes(&package_json_bytes)?;
                    let statement = reader.read_statement_record()?;
                    validate_version_statement(&package_name, &version, integrity, &statement)?;
                    prev_ver = Some(version.clone());
                    decryptable_versions.insert(
                        version,
                        PackumentVersionInput {
                            asset_root,
                            deployment_id,
                            integrity,
                            package_json_bytes,
                            statement,
                        },
                    );
                }
                let source_dist_tags = read_dist_tags(&mut reader)?;
                PortablePackumentView::SynthesisInput(PackumentSynthesisInputView {
                    package_name,
                    canonical_registry_host,
                    decryptable_versions,
                    source_dist_tags,
                })
            }
            PortablePackumentFormDescriptor::AssembledPackument { .. } => {
                if arm_tag != 2_u8 {
                    return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
                }
                let package_name = reader.read_package_name()?;
                let canonical_registry_host = reader.read_canonical_host()?;
                let ver_count = reader.read_count()?;
                if ver_count == 0 {
                    return Err(PackageHostDeclarationError::EmptyPackumentVersions);
                }
                if ver_count > MAX_PACKUMENT_VERSIONS {
                    return Err(PackageHostDeclarationError::TooManyPackumentVersions {
                        actual_count: ver_count,
                        max_count: MAX_PACKUMENT_VERSIONS,
                    });
                }
                let mut versions = BTreeMap::new();
                let mut prev_ver: Option<PackageVersion> = None;
                for _ in 0..ver_count {
                    let version = reader.read_package_version()?;
                    if let Some(prev) = &prev_ver
                        && &version <= prev
                    {
                        return Err(PackageHostDeclarationError::MalformedCanonicalFrame);
                    }
                    let asset_root = reader.read_ct_root()?;
                    let deployment_id = reader.read_deployment_id()?;
                    let integrity = reader.read_integrity()?;
                    let canonical_tarball_url = reader.read_canonical_tarball_url()?;
                    let package_json_bytes = reader.read_len_prefixed()?.to_vec();
                    validate_package_json_bytes(&package_json_bytes)?;
                    let statement = reader.read_statement_record()?;
                    validate_version_statement(&package_name, &version, integrity, &statement)?;
                    prev_ver = Some(version.clone());
                    versions.insert(
                        version,
                        PackumentVersionRecord {
                            asset_root,
                            deployment_id,
                            integrity,
                            canonical_tarball_url,
                            package_json_bytes,
                            statement,
                        },
                    );
                }
                let dist_tags = read_dist_tags(&mut reader)?;
                PortablePackumentView::AssembledPackument(AssembledPackumentView {
                    package_name,
                    canonical_registry_host,
                    versions,
                    dist_tags,
                })
            }
        };
        reader.finish_exact()?;
        let reencoded = encode_packument_view(params.accepted_form, &view)?;
        if reencoded != self.canonical_bytes {
            return Err(PackageHostDeclarationError::NonCanonicalReencoding);
        }
        Ok(view)
    }

    /// Computes a secret-safe `InputFingerprint` binding product kind `3_u8`, form descriptor parameters, caller context, and canonical encoding.
    pub fn fingerprint(&self, params: ProductFingerprintParams<'_>) -> ProductFingerprintReturn {
        let (
            namespace,
            metadata_store_policy,
            dist_tags_trust,
            upstream_availability,
            commitment_scheme,
            deployment_id_form,
        ) = match self.form_descriptor {
            PortablePackumentFormDescriptor::SynthesisInput {
                namespace,
                metadata_store_policy,
                dist_tags_trust,
                upstream_availability,
                commitment_scheme,
                deployment_id_form,
            }
            | PortablePackumentFormDescriptor::AssembledPackument {
                namespace,
                metadata_store_policy,
                dist_tags_trust,
                upstream_availability,
                commitment_scheme,
                deployment_id_form,
            } => (
                namespace,
                metadata_store_policy,
                dist_tags_trust,
                upstream_availability,
                commitment_scheme,
                deployment_id_form,
            ),
        };
        let desc_params = [
            namespace.wire_code(),
            metadata_store_policy.wire_code(),
            dist_tags_trust.wire_code(),
            upstream_availability.wire_code(),
            commitment_scheme.wire_code(),
            deployment_id_form.wire_code(),
        ];
        compute_product_fingerprint(
            PACKUMENT_PRODUCT_KIND_TAG,
            self.form_descriptor.wire_code(),
            &desc_params,
            &self.canonical_bytes,
            params,
        )
    }
}

impl PackumentSynthesisInputView {
    /// Synthesizes a portable zero-metadata-store [`PortablePackumentProduct`] deriving canonical HTTPS tarball URLs and applying `Available` vs `Outage` `dist-tags` policy (`PR-09`).
    pub fn synthesize_portable_packument(
        &self,
        params: SynthesizePortablePackumentParams,
    ) -> SynthesizePortablePackumentReturn {
        if self.package_name.namespace() != params.namespace {
            return Err(PackageHostDeclarationError::ViewDoesNotMatchForm);
        }
        if self.decryptable_versions.is_empty() {
            return Err(PackageHostDeclarationError::EmptyPackumentVersions);
        }
        if self.decryptable_versions.len() > MAX_PACKUMENT_VERSIONS {
            return Err(PackageHostDeclarationError::TooManyPackumentVersions {
                actual_count: self.decryptable_versions.len(),
                max_count: MAX_PACKUMENT_VERSIONS,
            });
        }
        if self.source_dist_tags.len() > MAX_PACKUMENT_DIST_TAGS {
            return Err(PackageHostDeclarationError::TooManyPackumentDistTags {
                actual_count: self.source_dist_tags.len(),
                max_count: MAX_PACKUMENT_DIST_TAGS,
            });
        }

        let mut versions = BTreeMap::new();
        for (version, entry) in &self.decryptable_versions {
            let alias_key = PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
                namespace: self.package_name.namespace(),
                package_name: self.package_name.clone(),
                version: version.clone(),
            });
            let canonical_tarball_url =
                CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
                    canonical_host: &self.canonical_registry_host,
                    alias_key: &alias_key,
                });
            versions.insert(
                version.clone(),
                PackumentVersionRecord {
                    asset_root: entry.asset_root,
                    deployment_id: entry.deployment_id.clone(),
                    integrity: entry.integrity,
                    canonical_tarball_url,
                    package_json_bytes: entry.package_json_bytes.clone(),
                    statement: entry.statement.clone(),
                },
            );
        }

        let mut dist_tags = BTreeMap::new();
        for (tag, target_version) in &self.source_dist_tags {
            if versions.contains_key(target_version) {
                dist_tags.insert(tag.clone(), target_version.clone());
            } else {
                match params.upstream_availability {
                    UpstreamRegistryAvailability::Available => {
                        return Err(
                            PackageHostDeclarationError::DistTagReferencesMissingVersion {
                                dist_tag: tag.clone(),
                                referenced_version: target_version.clone(),
                            },
                        );
                    }
                    UpstreamRegistryAvailability::Outage => {}
                }
            }
        }

        let form_descriptor = PortablePackumentFormDescriptor::AssembledPackument {
            namespace: params.namespace,
            metadata_store_policy: MetadataStorePolicy::ZeroLocalMetadataStore,
            dist_tags_trust: DistTagsTrustClass::BestEffortMutableSourceState,
            upstream_availability: params.upstream_availability,
            commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        };
        PortablePackumentProduct::try_new(PortablePackumentProductConstructorParams {
            form_descriptor,
            view: PortablePackumentView::AssembledPackument(AssembledPackumentView {
                package_name: self.package_name.clone(),
                canonical_registry_host: self.canonical_registry_host.clone(),
                versions,
                dist_tags,
            }),
        })
    }
}
