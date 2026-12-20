//! `test-support` builders for typed views and operation parameter structs in [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::secret_wrapper::SecretWrapper;
use package_host_port::declaration::{
    CanonicalRegistryHostConstructorParamsOverrides, CanonicalTarballUrl,
    CanonicalTarballUrlFromAliasParams, PackageAliasKey, PackageIntegrityDigest,
    PackageIntegrityDigestConstructorParamsOverrides, PackageNamespaceIdentifier,
    SignedAliasStatementConstructorParamsOverrides, ValidatedPackageAliasKeyParamsOverrides,
    build_canonical_registry_host, build_package_alias_key, build_package_integrity_digest,
    build_signed_alias_statement,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    ParameterSetDigest, ParameterSetDigestConstructorParamsOverrides, build_deployment_id,
    build_parameter_set_digest,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitment, HandshakeKeyCommitmentConstructorParamsOverrides,
    HandshakeKeyCommitmentFormDescriptor, HandshakeKeyCommitmentViewOverrides, SignatureSchemeId,
    TlsProfileDescriptor, TlsProfileDescriptorConstructorParamsOverrides,
    TlsProfileDescriptorFormDescriptor, TlsProfileDescriptorView, WebPkiTlsProfileViewOverrides,
    build_handshake_key_commitment, build_tls_profile_descriptor, build_webpki_tls_profile_view,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    build_ct_merkle_512_root,
};

use super::interface::{
    AdmitFetchedTarballParams, AttestationStatementFromPartsParams, AttestationStatementPreimage,
    AttestationVerificationQueryView, BindEscrowProvenanceParams, CandidateUpstreamAttestation,
    EscrowProvenanceInputView, EscrowProvenanceRecordView, EvaluateAttestationParams,
    IngestAttestationSchemePolicy, IngestIdentifier, IngestProductFingerprintParams,
    MIN_ECDSA_SIGNATURE_BYTES, PublishedSourceKey, ReleaseAttestationFormDescriptor,
    ReleaseAttestationProduct, ReleaseAttestationProductConstructorParams, ReleaseAttestationView,
    TarballFetchRequestView, UpstreamReleaseAttestation, UpstreamTarballSizeCeiling,
    ValidatedReleaseAttestationView, VerifiedUpstreamTarballView,
};
use super::mock_values::{
    DEFAULT_OBSERVED_AT_UNIX_MILLIS, DEFAULT_SOURCE_KEY_ID_BYTE,
    PublishedSourceKeyConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_published_source_key,
    build_upstream_tarball_size_ceiling,
};

const DEFAULT_FINGERPRINT_KEY: &[u8] = b"ingest-port-default-fingerprint-key";
const DEFAULT_FINGERPRINT_CONTEXT: &[u8] = b"ingest-port-default-fingerprint-context";
const DEFAULT_TARBALL_BYTES: &[u8] = b"\x1f\x8b\x08\x00chaintorrent-default-tarball-payload";
const DEFAULT_ECDSA_SIG_BYTE: u8 = 0x7A;

pub(super) fn build_default_webpki_tls_profile() -> TlsProfileDescriptor {
    build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
        form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
        view: Some(TlsProfileDescriptorView::WebPkiBrowserEndpoint(
            build_webpki_tls_profile_view(WebPkiTlsProfileViewOverrides::default()),
        )),
    })
}

pub(super) fn build_default_ecdsa_signed_statement(
    alias_key: PackageAliasKey,
    covered_integrity: PackageIntegrityDigest,
    source_key_id: [u8; BYTES64_IDENTIFIER_BYTES],
) -> package_host_port::declaration::SignedAliasStatement {
    build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
        source_key_id: Some(source_key_id),
        covered_alias: Some(alias_key),
        covered_integrity: Some(covered_integrity),
        signature_bytes: Some(vec![DEFAULT_ECDSA_SIG_BYTE; MIN_ECDSA_SIGNATURE_BYTES]),
    })
}

/// Optional field overrides for [`build_ingest_product_fingerprint_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IngestProductFingerprintParamsOverrides<'a> {
    /// Optional replacement `digest_key` byte slice.
    pub digest_key: Option<&'a [u8]>,
    /// Optional replacement `context` byte slice.
    pub context: Option<&'a [u8]>,
}

/// Builds [`IngestProductFingerprintParams`] taking the handed `secret` borrow ahead of overrides.
#[must_use]
pub fn build_ingest_product_fingerprint_params<'a>(
    secret: Option<&'a SecretWrapper>,
    overrides: IngestProductFingerprintParamsOverrides<'a>,
) -> IngestProductFingerprintParams<'a> {
    IngestProductFingerprintParams {
        secret,
        digest_key: overrides.digest_key.unwrap_or(DEFAULT_FINGERPRINT_KEY),
        context: overrides.context.unwrap_or(DEFAULT_FINGERPRINT_CONTEXT),
    }
}

/// Optional field overrides for [`build_tarball_fetch_request_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TarballFetchRequestViewOverrides {
    /// Optional replacement target alias key.
    pub alias_key: Option<PackageAliasKey>,
    /// Optional replacement canonical tarball URL.
    pub canonical_tarball_url: Option<CanonicalTarballUrl>,
    /// Optional replacement expected lockfile integrity.
    pub expected_lockfile_integrity: Option<Option<PackageIntegrityDigest>>,
    /// Optional replacement WebPKI TLS 1.3 profile descriptor.
    pub tls_profile: Option<TlsProfileDescriptor>,
}

/// Builds a valid [`TarballFetchRequestView`].
#[must_use]
pub fn build_tarball_fetch_request_view(
    overrides: TarballFetchRequestViewOverrides,
) -> TarballFetchRequestView {
    let alias_key = overrides.alias_key.unwrap_or_else(|| {
        build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
    });
    let canonical_tarball_url = overrides.canonical_tarball_url.unwrap_or_else(|| {
        let host = build_canonical_registry_host(
            CanonicalRegistryHostConstructorParamsOverrides::default(),
        );
        CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
            canonical_host: &host,
            alias_key: &alias_key,
        })
    });
    TarballFetchRequestView {
        alias_key,
        canonical_tarball_url,
        expected_lockfile_integrity: overrides.expected_lockfile_integrity.unwrap_or_else(|| {
            Some(build_package_integrity_digest(
                PackageIntegrityDigestConstructorParamsOverrides::default(),
            ))
        }),
        tls_profile: overrides
            .tls_profile
            .unwrap_or_else(build_default_webpki_tls_profile),
    }
}

/// Optional field overrides for [`build_admit_fetched_tarball_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AdmitFetchedTarballParamsOverrides {
    /// Optional replacement upstream ingest source identifier.
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement target package namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement upstream tarball byte ceiling.
    pub tarball_ceiling: Option<UpstreamTarballSizeCeiling>,
    /// Optional replacement HTTP `Content-Length` header value.
    pub declared_content_length: Option<Option<u64>>,
    /// Optional replacement computed Option C1 plaintext asset root.
    pub computed_asset_root: Option<CtMerkle512Root>,
    /// Optional replacement computed W3C SRI `sha512` tarball integrity.
    pub computed_integrity: Option<PackageIntegrityDigest>,
}

/// Builds [`AdmitFetchedTarballParams`] taking the handed `raw_tarball_bytes` borrow ahead of overrides.
#[must_use]
pub fn build_admit_fetched_tarball_params<'a>(
    raw_tarball_bytes: &'a [u8],
    overrides: AdmitFetchedTarballParamsOverrides,
) -> AdmitFetchedTarballParams<'a> {
    AdmitFetchedTarballParams {
        source_id: overrides.source_id.unwrap_or(IngestIdentifier::Npm),
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        tarball_ceiling: overrides.tarball_ceiling.unwrap_or_else(|| {
            build_upstream_tarball_size_ceiling(
                UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
            )
        }),
        declared_content_length: overrides
            .declared_content_length
            .unwrap_or_else(|| u64::try_from(raw_tarball_bytes.len()).ok()),
        raw_tarball_bytes,
        computed_asset_root: overrides.computed_asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        computed_integrity: overrides.computed_integrity.unwrap_or_else(|| {
            build_package_integrity_digest(
                PackageIntegrityDigestConstructorParamsOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_verified_upstream_tarball_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifiedUpstreamTarballViewOverrides {
    /// Optional replacement target alias key.
    pub alias_key: Option<PackageAliasKey>,
    /// Optional replacement canonical tarball URL.
    pub canonical_tarball_url: Option<CanonicalTarballUrl>,
    /// Optional replacement Option C1 plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement W3C SRI `sha512` integrity digest.
    pub integrity: Option<PackageIntegrityDigest>,
    /// Optional replacement immutable tarball payload bytes.
    pub tarball_bytes: Option<Vec<u8>>,
}

/// Builds a valid [`VerifiedUpstreamTarballView`].
#[must_use]
pub fn build_verified_upstream_tarball_view(
    overrides: VerifiedUpstreamTarballViewOverrides,
) -> VerifiedUpstreamTarballView {
    let alias_key = overrides.alias_key.unwrap_or_else(|| {
        build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
    });
    let canonical_tarball_url = overrides.canonical_tarball_url.unwrap_or_else(|| {
        let host = build_canonical_registry_host(
            CanonicalRegistryHostConstructorParamsOverrides::default(),
        );
        CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
            canonical_host: &host,
            alias_key: &alias_key,
        })
    });
    VerifiedUpstreamTarballView {
        alias_key,
        canonical_tarball_url,
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        integrity: overrides.integrity.unwrap_or_else(|| {
            build_package_integrity_digest(
                PackageIntegrityDigestConstructorParamsOverrides::default(),
            )
        }),
        tarball_bytes: overrides
            .tarball_bytes
            .unwrap_or_else(|| DEFAULT_TARBALL_BYTES.to_vec()),
    }
}

/// Optional field overrides for [`build_attestation_verification_query_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttestationVerificationQueryViewOverrides {
    /// Optional replacement target alias key.
    pub alias_key: Option<PackageAliasKey>,
    /// Optional replacement Option C1 plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement W3C SRI `sha512` tarball integrity.
    pub tarball_integrity: Option<PackageIntegrityDigest>,
    /// Optional replacement observation timestamp in Unix milliseconds.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement governance-published `SourceKey` map.
    pub published_source_keys: Option<BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], PublishedSourceKey>>,
    /// Optional replacement candidate upstream attestation.
    pub candidate_attestation: Option<CandidateUpstreamAttestation>,
}

/// Builds a valid [`AttestationVerificationQueryView`].
#[must_use]
pub fn build_attestation_verification_query_view(
    overrides: AttestationVerificationQueryViewOverrides,
) -> AttestationVerificationQueryView {
    let alias_key = overrides.alias_key.unwrap_or_else(|| {
        build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
    });
    let tarball_integrity = overrides.tarball_integrity.unwrap_or_else(|| {
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default())
    });
    let published_source_keys = overrides.published_source_keys.unwrap_or_else(|| {
        let key =
            build_published_source_key(PublishedSourceKeyConstructorParamsOverrides::default());
        let mut map = BTreeMap::new();
        map.insert(*key.key_id(), key);
        map
    });
    let candidate_attestation =
        overrides
            .candidate_attestation
            .unwrap_or_else(|| CandidateUpstreamAttestation::Signed {
                scheme_id: SignatureSchemeId::EcdsaP256,
                signed_statement: build_default_ecdsa_signed_statement(
                    alias_key.clone(),
                    tarball_integrity,
                    [DEFAULT_SOURCE_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES],
                ),
                signature_verified_by_cryptography: true,
            });
    AttestationVerificationQueryView {
        alias_key,
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        tarball_integrity,
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
        published_source_keys,
        candidate_attestation,
    }
}

/// Optional field overrides for [`build_evaluate_attestation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EvaluateAttestationParamsOverrides {
    /// Optional replacement upstream ingest source identifier.
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement target package namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement upstream signature-scheme policy.
    pub scheme_policy: Option<IngestAttestationSchemePolicy>,
}

/// Builds valid [`EvaluateAttestationParams`].
#[must_use]
pub fn build_evaluate_attestation_params(
    overrides: EvaluateAttestationParamsOverrides,
) -> EvaluateAttestationParams {
    EvaluateAttestationParams {
        source_id: overrides.source_id.unwrap_or(IngestIdentifier::Npm),
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        scheme_policy: overrides
            .scheme_policy
            .unwrap_or(IngestAttestationSchemePolicy::EcdsaP256Only),
    }
}

/// Optional field overrides for [`build_validated_release_attestation_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ValidatedReleaseAttestationViewOverrides {
    /// Optional replacement target alias key.
    pub alias_key: Option<PackageAliasKey>,
    /// Optional replacement Option C1 plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement W3C SRI `sha512` tarball integrity.
    pub tarball_integrity: Option<PackageIntegrityDigest>,
    /// Optional replacement canonical statement preimage.
    pub statement_preimage: Option<AttestationStatementPreimage>,
    /// Optional replacement sealed upstream release attestation.
    pub attestation: Option<UpstreamReleaseAttestation>,
    /// Optional replacement verifying key commitment.
    pub verifying_key_commitment: Option<Option<HandshakeKeyCommitment>>,
}

/// Builds a valid [`ValidatedReleaseAttestationView`].
#[must_use]
pub fn build_validated_release_attestation_view(
    overrides: ValidatedReleaseAttestationViewOverrides,
) -> ValidatedReleaseAttestationView {
    let alias_key = overrides.alias_key.unwrap_or_else(|| {
        build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
    });
    let tarball_integrity = overrides.tarball_integrity.unwrap_or_else(|| {
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default())
    });
    let statement_preimage = overrides.statement_preimage.unwrap_or_else(|| {
        AttestationStatementPreimage::from_alias_and_integrity(
            AttestationStatementFromPartsParams {
                alias_key: alias_key.clone(),
                covered_integrity: tarball_integrity,
            },
        )
    });
    let attestation =
        overrides
            .attestation
            .unwrap_or_else(|| UpstreamReleaseAttestation::VerifiedSignature {
                scheme_id: SignatureSchemeId::EcdsaP256,
                signed_statement: build_default_ecdsa_signed_statement(
                    alias_key.clone(),
                    tarball_integrity,
                    [DEFAULT_SOURCE_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES],
                ),
            });
    let verifying_key_commitment =
        overrides
            .verifying_key_commitment
            .unwrap_or_else(|| match &attestation {
                UpstreamReleaseAttestation::RecordedAbsence => None,
                UpstreamReleaseAttestation::VerifiedSignature {
                    scheme_id,
                    signed_statement,
                } => Some(build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides {
                        form_descriptor: Some(
                            HandshakeKeyCommitmentFormDescriptor::AnySchemeSigner,
                        ),
                        view: Some(
                            protocol_products::key_commitment::build_handshake_key_commitment_view(
                                HandshakeKeyCommitmentViewOverrides {
                                    scheme_id: Some(*scheme_id),
                                    commitment: Some(*signed_statement.source_key_id()),
                                },
                            ),
                        ),
                    },
                )),
            });
    ValidatedReleaseAttestationView {
        alias_key,
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        tarball_integrity,
        statement_preimage,
        attestation,
        verifying_key_commitment,
    }
}

/// Optional field overrides for [`build_escrow_provenance_input_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EscrowProvenanceInputViewOverrides {
    /// Optional replacement canonical `DeploymentId`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement canonical `ParameterSetDigest`.
    pub escrow_parameter_set: Option<ParameterSetDigest>,
    /// Optional replacement canonical tarball URL.
    pub canonical_tarball_url: Option<CanonicalTarballUrl>,
    /// Optional replacement validated release-attestation product.
    pub validated_attestation: Option<ReleaseAttestationProduct>,
    /// Optional replacement superseded dead roots set.
    pub superseded_dead_roots: Option<BTreeSet<CtMerkle512Root>>,
}

/// Builds a valid [`EscrowProvenanceInputView`].
#[must_use]
pub fn build_escrow_provenance_input_view(
    overrides: EscrowProvenanceInputViewOverrides,
) -> EscrowProvenanceInputView {
    let validated_view = build_validated_release_attestation_view(
        ValidatedReleaseAttestationViewOverrides::default(),
    );
    let default_alias = validated_view.alias_key.clone();
    let validated_attestation = overrides.validated_attestation.unwrap_or_else(|| {
        ReleaseAttestationProduct::try_new(ReleaseAttestationProductConstructorParams {
            form_descriptor: ReleaseAttestationFormDescriptor::ValidatedAttestation {
                source_id: IngestIdentifier::Npm,
                namespace: PackageNamespaceIdentifier::Npm,
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
            view: ReleaseAttestationView::ValidatedAttestation(validated_view),
        })
        .expect("built ValidatedReleaseAttestationView satisfies product invariants")
    });
    let canonical_tarball_url = overrides.canonical_tarball_url.unwrap_or_else(|| {
        let host = build_canonical_registry_host(
            CanonicalRegistryHostConstructorParamsOverrides::default(),
        );
        CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
            canonical_host: &host,
            alias_key: &default_alias,
        })
    });
    EscrowProvenanceInputView {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        escrow_parameter_set: overrides.escrow_parameter_set.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        canonical_tarball_url,
        validated_attestation,
        superseded_dead_roots: overrides.superseded_dead_roots.unwrap_or_default(),
    }
}

/// Optional field overrides for [`build_bind_escrow_provenance_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct BindEscrowProvenanceParamsOverrides {
    /// Optional replacement upstream ingest source identifier.
    pub source_id: Option<IngestIdentifier>,
    /// Optional replacement target package namespace.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement upstream signature-scheme policy.
    pub scheme_policy: Option<IngestAttestationSchemePolicy>,
}

/// Builds valid [`BindEscrowProvenanceParams`].
#[must_use]
pub fn build_bind_escrow_provenance_params(
    overrides: BindEscrowProvenanceParamsOverrides,
) -> BindEscrowProvenanceParams {
    BindEscrowProvenanceParams {
        source_id: overrides.source_id.unwrap_or(IngestIdentifier::Npm),
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        scheme_policy: overrides
            .scheme_policy
            .unwrap_or(IngestAttestationSchemePolicy::EcdsaP256Only),
    }
}

/// Optional field overrides for [`build_escrow_provenance_record_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EscrowProvenanceRecordViewOverrides {
    /// Optional replacement canonical `DeploymentId`.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement Option C1 plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement target alias key.
    pub alias_key: Option<PackageAliasKey>,
    /// Optional replacement canonical tarball URL.
    pub canonical_tarball_url: Option<CanonicalTarballUrl>,
    /// Optional replacement W3C SRI `sha512` tarball integrity.
    pub tarball_integrity: Option<PackageIntegrityDigest>,
    /// Optional replacement sealed upstream release attestation.
    pub attestation: Option<UpstreamReleaseAttestation>,
    /// Optional replacement canonical `ParameterSetDigest`.
    pub escrow_parameter_set: Option<ParameterSetDigest>,
    /// Optional replacement superseded dead roots set.
    pub superseded_dead_roots: Option<BTreeSet<CtMerkle512Root>>,
}

/// Builds a valid [`EscrowProvenanceRecordView`].
#[must_use]
pub fn build_escrow_provenance_record_view(
    overrides: EscrowProvenanceRecordViewOverrides,
) -> EscrowProvenanceRecordView {
    let alias_key = overrides.alias_key.unwrap_or_else(|| {
        build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
    });
    let tarball_integrity = overrides.tarball_integrity.unwrap_or_else(|| {
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default())
    });
    let canonical_tarball_url = overrides.canonical_tarball_url.unwrap_or_else(|| {
        let host = build_canonical_registry_host(
            CanonicalRegistryHostConstructorParamsOverrides::default(),
        );
        CanonicalTarballUrl::from_host_and_alias(CanonicalTarballUrlFromAliasParams {
            canonical_host: &host,
            alias_key: &alias_key,
        })
    });
    let attestation =
        overrides
            .attestation
            .unwrap_or_else(|| UpstreamReleaseAttestation::VerifiedSignature {
                scheme_id: SignatureSchemeId::EcdsaP256,
                signed_statement: build_default_ecdsa_signed_statement(
                    alias_key.clone(),
                    tarball_integrity,
                    [DEFAULT_SOURCE_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES],
                ),
            });
    EscrowProvenanceRecordView {
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        alias_key,
        canonical_tarball_url,
        tarball_integrity,
        attestation,
        escrow_parameter_set: overrides.escrow_parameter_set.unwrap_or_else(|| {
            build_parameter_set_digest(ParameterSetDigestConstructorParamsOverrides::default())
        }),
        superseded_dead_roots: overrides.superseded_dead_roots.unwrap_or_default(),
    }
}
