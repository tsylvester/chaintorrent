//! `test-support` builders for typed views and operation parameter structs in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretWrapper;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use super::interface::{
    AliasEvidencePolicy, AliasLookupQueryView, AliasStatementRecord, AssembledPackumentView,
    CanonicalRegistryHost, CanonicalTarballUrl, CanonicalTarballUrlFromAliasParams,
    ClientHeldAliasEvidence, DistTagName, EvaluateAliasCandidatesParams, LedgerAliasCandidate,
    LoopbackHttpMethod, LoopbackInboundRequestView, LoopbackRegistryFormDescriptor,
    LoopbackRegistryRoute, PackageAliasKey, PackageHostAuthorityScope, PackageIntegrityDigest,
    PackageName, PackageNamespaceIdentifier, PackageVersion, PackumentSynthesisInputView,
    PackumentVersionInput, PackumentVersionRecord, ProductFingerprintParams,
    RawLoopbackRequestParams, SynthesizePortablePackumentParams, UpstreamRegistryAvailability,
    ValidatedPackageAliasKeyParams,
};
use super::mock_values::{
    CanonicalRegistryHostConstructorParamsOverrides, CanonicalTarballUrlConstructorParamsOverrides,
    DistTagNameConstructorParamsOverrides, PackageIntegrityDigestConstructorParamsOverrides,
    PackageNameConstructorParamsOverrides, PackageVersionConstructorParamsOverrides,
    PreParseRequestCeilingConstructorParamsOverrides,
    SignedAliasStatementConstructorParamsOverrides, ValidatedPackageAliasKeyParamsOverrides,
    build_canonical_registry_host, build_canonical_tarball_url, build_dist_tag_name,
    build_package_alias_key, build_package_integrity_digest, build_package_name,
    build_package_version, build_pre_parse_request_ceiling, build_signed_alias_statement,
};

const DEFAULT_SOURCE_KEY_BYTE: u8 = 0x3C;
const DEFAULT_PACKAGE_JSON: &[u8] = br#"{"name":"@chaintorrent/example-pkg","version":"1.0.0"}"#;
const DEFAULT_FINGERPRINT_KEY: &[u8] = b"package-host-default-fingerprint-key";
const DEFAULT_FINGERPRINT_CONTEXT: &[u8] = b"package-host-default-fingerprint-context";

/// Optional field overrides for [`build_loopback_inbound_request_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoopbackInboundRequestViewOverrides {
    /// Optional replacement read-only HTTP method.
    pub method: Option<LoopbackHttpMethod>,
    /// Optional replacement loopback route.
    pub route: Option<LoopbackRegistryRoute>,
    /// Optional replacement raw byte length.
    pub raw_byte_length: Option<u32>,
}

/// Builds a valid [`LoopbackInboundRequestView`].
#[must_use]
pub fn build_loopback_inbound_request_view(
    overrides: LoopbackInboundRequestViewOverrides,
) -> LoopbackInboundRequestView {
    LoopbackInboundRequestView {
        method: overrides.method.unwrap_or(LoopbackHttpMethod::Get),
        route: overrides
            .route
            .unwrap_or(LoopbackRegistryRoute::ReadinessPing),
        raw_byte_length: overrides.raw_byte_length.unwrap_or(32),
    }
}

/// Optional field overrides for [`build_raw_loopback_request_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct RawLoopbackRequestParamsOverrides {
    /// Optional replacement loopback form descriptor.
    pub form_descriptor: Option<LoopbackRegistryFormDescriptor>,
}

/// Builds [`RawLoopbackRequestParams`] taking the handed `raw_bytes` borrow ahead of overrides.
#[must_use]
pub fn build_raw_loopback_request_params<'a>(
    raw_bytes: &'a [u8],
    overrides: RawLoopbackRequestParamsOverrides,
) -> RawLoopbackRequestParams<'a> {
    RawLoopbackRequestParams {
        form_descriptor: overrides.form_descriptor.unwrap_or_else(|| {
            LoopbackRegistryFormDescriptor::InboundRequest {
                namespace: PackageNamespaceIdentifier::Npm,
                authority_scope: PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe,
                pre_parse_ceiling: build_pre_parse_request_ceiling(
                    PreParseRequestCeilingConstructorParamsOverrides::default(),
                ),
            }
        }),
        raw_bytes,
    }
}

/// Optional field overrides for [`build_product_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProductFingerprintParamsOverrides<'a> {
    /// Optional replacement `digest_key` byte slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement `context` byte slice.
    pub context: Option<&'a [u8]>,
}

/// Builds [`ProductFingerprintParams`] taking the handed `secret` borrow ahead of overrides.
#[must_use]
pub fn build_product_fingerprint_params<'a>(
    secret: Option<&'a SecretWrapper>,
    overrides: ProductFingerprintParamsOverrides<'a>,
) -> ProductFingerprintParams<'a> {
    ProductFingerprintParams {
        secret,
        digest_key: overrides.digest_key.unwrap_or(DEFAULT_FINGERPRINT_KEY),
        context: overrides.context.unwrap_or(DEFAULT_FINGERPRINT_CONTEXT),
    }
}

/// Optional field overrides for [`build_ledger_alias_candidate`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LedgerAliasCandidateOverrides {
    /// Optional replacement Option C1 asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement canonical deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement alias statement record.
    pub statement: Option<AliasStatementRecord>,
}

/// Builds a valid [`LedgerAliasCandidate`].
#[must_use]
pub fn build_ledger_alias_candidate(
    overrides: LedgerAliasCandidateOverrides,
) -> LedgerAliasCandidate {
    LedgerAliasCandidate {
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        statement: overrides.statement.unwrap_or_else(|| {
            AliasStatementRecord::SignedStatement(build_signed_alias_statement(
                SignedAliasStatementConstructorParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_client_held_alias_evidence`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHeldAliasEvidenceOverrides {
    /// Optional replacement lockfile integrity.
    pub lockfile_integrity: Option<Option<PackageIntegrityDigest>>,
    /// Optional replacement trusted source key set.
    pub verified_source_key_ids: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement decrypted-root integrity map.
    pub decrypted_root_integrities: Option<BTreeMap<CtMerkle512Root, PackageIntegrityDigest>>,
}

/// Builds a valid [`ClientHeldAliasEvidence`].
#[must_use]
pub fn build_client_held_alias_evidence(
    overrides: ClientHeldAliasEvidenceOverrides,
) -> ClientHeldAliasEvidence {
    let default_integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default());
    let mut default_keys = BTreeSet::new();
    default_keys.insert([DEFAULT_SOURCE_KEY_BYTE; BYTES64_IDENTIFIER_BYTES]);
    ClientHeldAliasEvidence {
        lockfile_integrity: overrides
            .lockfile_integrity
            .unwrap_or(Some(default_integrity)),
        verified_source_key_ids: overrides.verified_source_key_ids.unwrap_or(default_keys),
        decrypted_root_integrities: overrides.decrypted_root_integrities.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_alias_lookup_query_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AliasLookupQueryViewOverrides {
    /// Optional replacement alias key.
    pub alias_key: Option<PackageAliasKey>,
    /// Optional replacement ledger candidate vector.
    pub ledger_candidates: Option<Vec<LedgerAliasCandidate>>,
    /// Optional replacement client-held evidence.
    pub client_evidence: Option<ClientHeldAliasEvidence>,
}

/// Builds a valid [`AliasLookupQueryView`].
#[must_use]
pub fn build_alias_lookup_query_view(
    overrides: AliasLookupQueryViewOverrides,
) -> AliasLookupQueryView {
    let alias_key = overrides.alias_key.unwrap_or_else(|| {
        build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
    });
    let ledger_candidates = overrides.ledger_candidates.unwrap_or_else(|| {
        vec![build_ledger_alias_candidate(
            LedgerAliasCandidateOverrides {
                statement: Some(AliasStatementRecord::SignedStatement(
                    build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
                        covered_alias: Some(alias_key.clone()),
                        ..SignedAliasStatementConstructorParamsOverrides::default()
                    }),
                )),
                ..LedgerAliasCandidateOverrides::default()
            },
        )]
    });
    let client_evidence = overrides.client_evidence.unwrap_or_else(|| {
        build_client_held_alias_evidence(ClientHeldAliasEvidenceOverrides::default())
    });
    AliasLookupQueryView {
        alias_key,
        ledger_candidates,
        client_evidence,
    }
}

/// Optional field overrides for [`build_evaluate_alias_candidates_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvaluateAliasCandidatesParamsOverrides {
    /// Optional replacement package namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement alias evidence policy.
    pub evidence_policy: Option<AliasEvidencePolicy>,
}

/// Builds valid [`EvaluateAliasCandidatesParams`].
#[must_use]
pub fn build_evaluate_alias_candidates_params(
    overrides: EvaluateAliasCandidatesParamsOverrides,
) -> EvaluateAliasCandidatesParams {
    EvaluateAliasCandidatesParams {
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        evidence_policy: overrides
            .evidence_policy
            .unwrap_or(AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity),
    }
}

/// Optional field overrides for [`build_packument_version_input`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackumentVersionInputOverrides {
    /// Optional replacement Option C1 asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement canonical deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement SRI integrity digest.
    pub integrity: Option<PackageIntegrityDigest>,
    /// Optional replacement `package.json` manifest bytes.
    pub package_json_bytes: Option<Vec<u8>>,
    /// Optional replacement alias statement record.
    pub statement: Option<AliasStatementRecord>,
}

/// Builds a valid [`PackumentVersionInput`].
#[must_use]
pub fn build_packument_version_input(
    overrides: PackumentVersionInputOverrides,
) -> PackumentVersionInput {
    let integrity = overrides.integrity.unwrap_or_else(|| {
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default())
    });
    PackumentVersionInput {
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        integrity,
        package_json_bytes: overrides
            .package_json_bytes
            .unwrap_or_else(|| DEFAULT_PACKAGE_JSON.to_vec()),
        statement: overrides.statement.unwrap_or_else(|| {
            AliasStatementRecord::SignedStatement(build_signed_alias_statement(
                SignedAliasStatementConstructorParamsOverrides {
                    covered_integrity: Some(integrity),
                    ..SignedAliasStatementConstructorParamsOverrides::default()
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_packument_synthesis_input_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackumentSynthesisInputViewOverrides {
    /// Optional replacement package name.
    pub package_name: Option<PackageName>,
    /// Optional replacement canonical registry host.
    pub canonical_registry_host: Option<CanonicalRegistryHost>,
    /// Optional replacement decryptable versions map.
    pub decryptable_versions: Option<BTreeMap<PackageVersion, PackumentVersionInput>>,
    /// Optional replacement source `dist-tags` map.
    pub source_dist_tags: Option<BTreeMap<DistTagName, PackageVersion>>,
}

/// Builds a valid [`PackumentSynthesisInputView`].
#[must_use]
pub fn build_packument_synthesis_input_view(
    overrides: PackumentSynthesisInputViewOverrides,
) -> PackumentSynthesisInputView {
    let package_name = overrides
        .package_name
        .unwrap_or_else(|| build_package_name(PackageNameConstructorParamsOverrides::default()));
    let canonical_registry_host = overrides.canonical_registry_host.unwrap_or_else(|| {
        build_canonical_registry_host(CanonicalRegistryHostConstructorParamsOverrides::default())
    });
    let default_version =
        build_package_version(PackageVersionConstructorParamsOverrides::default());
    let decryptable_versions = overrides.decryptable_versions.unwrap_or_else(|| {
        let mut versions = BTreeMap::new();
        let alias_key = PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
            namespace: package_name.namespace(),
            package_name: package_name.clone(),
            version: default_version.clone(),
        });
        versions.insert(
            default_version.clone(),
            build_packument_version_input(PackumentVersionInputOverrides {
                statement: Some(AliasStatementRecord::SignedStatement(
                    build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
                        covered_alias: Some(alias_key),
                        ..SignedAliasStatementConstructorParamsOverrides::default()
                    }),
                )),
                ..PackumentVersionInputOverrides::default()
            }),
        );
        versions
    });
    let source_dist_tags = overrides.source_dist_tags.unwrap_or_else(|| {
        let mut tags = BTreeMap::new();
        if let Some(first_version) = decryptable_versions.keys().next().cloned() {
            tags.insert(
                build_dist_tag_name(DistTagNameConstructorParamsOverrides::default()),
                first_version,
            );
        }
        tags
    });
    PackumentSynthesisInputView {
        package_name,
        canonical_registry_host,
        decryptable_versions,
        source_dist_tags,
    }
}

/// Optional field overrides for [`build_synthesize_portable_packument_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct SynthesizePortablePackumentParamsOverrides {
    /// Optional replacement package namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement upstream availability mode.
    pub upstream_availability: Option<UpstreamRegistryAvailability>,
}

/// Builds valid [`SynthesizePortablePackumentParams`].
#[must_use]
pub fn build_synthesize_portable_packument_params(
    overrides: SynthesizePortablePackumentParamsOverrides,
) -> SynthesizePortablePackumentParams {
    SynthesizePortablePackumentParams {
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        upstream_availability: overrides
            .upstream_availability
            .unwrap_or(UpstreamRegistryAvailability::Available),
    }
}

/// Optional field overrides for [`build_packument_version_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackumentVersionRecordOverrides {
    /// Optional replacement Option C1 asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement canonical deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement SRI integrity digest.
    pub integrity: Option<PackageIntegrityDigest>,
    /// Optional replacement portable canonical tarball URL.
    pub canonical_tarball_url: Option<CanonicalTarballUrl>,
    /// Optional replacement `package.json` manifest bytes.
    pub package_json_bytes: Option<Vec<u8>>,
    /// Optional replacement alias statement record.
    pub statement: Option<AliasStatementRecord>,
}

/// Builds a valid [`PackumentVersionRecord`].
#[must_use]
pub fn build_packument_version_record(
    overrides: PackumentVersionRecordOverrides,
) -> PackumentVersionRecord {
    let integrity = overrides.integrity.unwrap_or_else(|| {
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default())
    });
    PackumentVersionRecord {
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        integrity,
        canonical_tarball_url: overrides.canonical_tarball_url.unwrap_or_else(|| {
            build_canonical_tarball_url(CanonicalTarballUrlConstructorParamsOverrides::default())
        }),
        package_json_bytes: overrides
            .package_json_bytes
            .unwrap_or_else(|| DEFAULT_PACKAGE_JSON.to_vec()),
        statement: overrides.statement.unwrap_or_else(|| {
            AliasStatementRecord::SignedStatement(build_signed_alias_statement(
                SignedAliasStatementConstructorParamsOverrides {
                    covered_integrity: Some(integrity),
                    ..SignedAliasStatementConstructorParamsOverrides::default()
                },
            ))
        }),
    }
}

/// Optional field overrides for [`build_assembled_packument_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssembledPackumentViewOverrides {
    /// Optional replacement package name.
    pub package_name: Option<PackageName>,
    /// Optional replacement canonical registry host.
    pub canonical_registry_host: Option<CanonicalRegistryHost>,
    /// Optional replacement assembled versions map.
    pub versions: Option<BTreeMap<PackageVersion, PackumentVersionRecord>>,
    /// Optional replacement validated `dist-tags` map.
    pub dist_tags: Option<BTreeMap<DistTagName, PackageVersion>>,
}

/// Builds a valid [`AssembledPackumentView`].
#[must_use]
pub fn build_assembled_packument_view(
    overrides: AssembledPackumentViewOverrides,
) -> AssembledPackumentView {
    let package_name = overrides
        .package_name
        .unwrap_or_else(|| build_package_name(PackageNameConstructorParamsOverrides::default()));
    let canonical_registry_host = overrides.canonical_registry_host.unwrap_or_else(|| {
        build_canonical_registry_host(CanonicalRegistryHostConstructorParamsOverrides::default())
    });
    let default_version =
        build_package_version(PackageVersionConstructorParamsOverrides::default());
    let versions = overrides.versions.unwrap_or_else(|| {
        let mut map = BTreeMap::new();
        let alias_key = PackageAliasKey::from_validated(ValidatedPackageAliasKeyParams {
            namespace: package_name.namespace(),
            package_name: package_name.clone(),
            version: default_version.clone(),
        });
        let tarball_url =
            CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
                canonical_host: &canonical_registry_host,
                alias_key: &alias_key,
            });
        map.insert(
            default_version.clone(),
            build_packument_version_record(PackumentVersionRecordOverrides {
                canonical_tarball_url: Some(tarball_url),
                statement: Some(AliasStatementRecord::SignedStatement(
                    build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
                        covered_alias: Some(alias_key),
                        ..SignedAliasStatementConstructorParamsOverrides::default()
                    }),
                )),
                ..PackumentVersionRecordOverrides::default()
            }),
        );
        map
    });
    let dist_tags = overrides.dist_tags.unwrap_or_else(|| {
        let mut tags = BTreeMap::new();
        if let Some(first_version) = versions.keys().next().cloned() {
            tags.insert(
                build_dist_tag_name(DistTagNameConstructorParamsOverrides::default()),
                first_version,
            );
        }
        tags
    });
    AssembledPackumentView {
        package_name,
        canonical_registry_host,
        versions,
        dist_tags,
    }
}
