//! Reusable `test-support` `*Overrides` structs, `build_*` builders, and standalone function mock for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};

use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParamsOverrides,
    DeploymentIdView, build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH,
    build_ct_merkle_512_root,
};

use crate::call::{
    DEFAULT_CONTRACT_CASES_PER_FORM, PackageHostCallDeps, PackageHostConsumerContractReport,
    PackageHostConsumerContractReportOverrides, PackageHostConsumerRegressionCase,
    PackageHostConsumerRegressionCaseOverrides, PackageHostContractSeedCorpus,
    PackageHostContractSeedCorpusOverrides, PackageHostProducerContractReport,
    PackageHostProducerContractReportOverrides, SharedPackageHostPort,
    SinglePackageHostMemberDepsParamsOverrides, build_package_host_consumer_contract_report,
    build_package_host_consumer_regression_case, build_package_host_contract_seed_corpus,
    build_package_host_producer_contract_report, build_single_package_host_member_deps_params,
};
use crate::declaration::{
    AliasLookupQueryView, AliasLookupQueryViewOverrides, AliasStatementRecord,
    CanonicalRegistryHost, CanonicalRegistryHostConstructorParamsOverrides,
    ClientHeldAliasEvidence, DistTagNameConstructorParamsOverrides, LedgerAliasCandidate,
    LedgerAliasCandidateOverrides, PackageAliasKey, PackageHostAuthorityScope,
    PackageHostIdentifier, PackageHostOperationKind, PackageIntegrityDigest,
    PackageIntegrityDigestConstructorParamsOverrides, PackageName,
    PackageNameConstructorParamsOverrides, PackageNamespaceIdentifier,
    PackageVersionConstructorParamsOverrides, PackumentSynthesisInputView,
    PackumentSynthesisInputViewOverrides, SignedAliasStatementConstructorParamsOverrides,
    UpstreamRegistryAvailability, ValidatedPackageAliasKeyParamsOverrides,
    build_alias_lookup_query_view, build_canonical_registry_host, build_dist_tag_name,
    build_ledger_alias_candidate, build_package_alias_key, build_package_integrity_digest,
    build_package_name, build_package_version, build_packument_synthesis_input_view,
    build_signed_alias_statement,
};

use super::interface::{
    InMemoryPackageHostPortSubstitute, PackageDistTagMap, PackageHostPortContractCheck,
    PackageHostPortContractDeps, PackageHostPortContractFuture, PackageHostPortContractParams,
    PackageHostPortContractPayload, PackageHostPortContractReport,
    PackageHostSubstituteConstructorParams, PackageHostSubstituteOuterEdgeRefusal,
    PackageHostSubstituteSnapshot, SeededAliasCandidateMap, SeededDistTagMap,
    SeededPackageTarballRecord, SeededTarballMap, SubstituteMemberAdapterError,
    UpsertSeededAliasCandidatesParams, UpsertSeededDistTagsParams, UpsertSeededTarballParams,
};

const DEFAULT_MEMBER_ERROR_MESSAGE: &str = "simulated package-host member transport failure";
const DEFAULT_PACKAGE_JSON_BYTES: &[u8] =
    br#"{"name":"@chaintorrent/example-pkg","version":"1.0.0"}"#;
const DEFAULT_TARBALL_BYTES: &[u8] = b"chaintorrent-verified-npm-tarball-fixture-v1";
const DEFAULT_PROPTEST_SEED: [u8; 32] = [0x5A_u8; 32];
const SECONDARY_ROOT_BYTE: u8 = 0x44;
const SECONDARY_DEPLOYMENT_BYTE: u8 = 0x66;

/// Optional field overrides for [`build_substitute_member_adapter_error`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubstituteMemberAdapterErrorOverrides {
    /// Optional replacement secret-free diagnostic message.
    pub message: Option<String>,
}

/// Builds a valid [`SubstituteMemberAdapterError`].
#[must_use]
pub fn build_substitute_member_adapter_error(
    overrides: SubstituteMemberAdapterErrorOverrides,
) -> SubstituteMemberAdapterError {
    SubstituteMemberAdapterError {
        message: overrides
            .message
            .unwrap_or_else(|| DEFAULT_MEMBER_ERROR_MESSAGE.to_owned()),
    }
}

/// Optional field overrides for [`build_seeded_package_tarball_record`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeededPackageTarballRecordOverrides {
    /// Optional replacement Option C1 plaintext asset root.
    pub asset_root: Option<CtMerkle512Root>,
    /// Optional replacement canonical deployment identifier.
    pub deployment_id: Option<DeploymentId>,
    /// Optional replacement verified W3C SRI `sha512` tarball integrity digest.
    pub integrity: Option<PackageIntegrityDigest>,
    /// Optional replacement valid UTF-8 `{...}` `package.json` bytes.
    pub package_json_bytes: Option<Vec<u8>>,
    /// Optional replacement inline verified tarball bytes.
    pub tarball_bytes: Option<Vec<u8>>,
    /// Optional replacement signed alias statement or recorded absence.
    pub statement: Option<AliasStatementRecord>,
    /// Optional replacement root-mismatch simulation toggle.
    pub simulate_root_mismatch: Option<bool>,
}

/// Builds a valid [`SeededPackageTarballRecord`] aligned with default declaration fixtures.
#[must_use]
pub fn build_seeded_package_tarball_record(
    overrides: SeededPackageTarballRecordOverrides,
) -> SeededPackageTarballRecord {
    let integrity = overrides.integrity.unwrap_or_else(|| {
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default())
    });
    SeededPackageTarballRecord {
        asset_root: overrides.asset_root.unwrap_or_else(|| {
            build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default())
        }),
        deployment_id: overrides.deployment_id.unwrap_or_else(|| {
            build_deployment_id(DeploymentIdConstructorParamsOverrides::default())
        }),
        integrity,
        package_json_bytes: overrides
            .package_json_bytes
            .unwrap_or_else(|| DEFAULT_PACKAGE_JSON_BYTES.to_vec()),
        tarball_bytes: overrides
            .tarball_bytes
            .unwrap_or_else(|| DEFAULT_TARBALL_BYTES.to_vec()),
        statement: overrides.statement.unwrap_or_else(|| {
            AliasStatementRecord::SignedStatement(build_signed_alias_statement(
                SignedAliasStatementConstructorParamsOverrides {
                    covered_integrity: Some(integrity),
                    ..SignedAliasStatementConstructorParamsOverrides::default()
                },
            ))
        }),
        simulate_root_mismatch: overrides.simulate_root_mismatch.unwrap_or(false),
    }
}

/// Optional field overrides for [`build_package_host_substitute_constructor_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageHostSubstituteConstructorParamsOverrides {
    /// Optional replacement package namespace identifier.
    pub namespace: Option<PackageNamespaceIdentifier>,
    /// Optional replacement read-only authority scope.
    pub authority_scope: Option<PackageHostAuthorityScope>,
    /// Optional replacement canonical HTTPS registry host origin.
    pub canonical_registry_host: Option<CanonicalRegistryHost>,
    /// Optional replacement initial upstream availability mode.
    pub upstream_availability: Option<UpstreamRegistryAvailability>,
    /// Optional replacement seeded tarball map.
    pub seeded_tarballs: Option<SeededTarballMap>,
    /// Optional replacement seeded package dist-tag map.
    pub seeded_dist_tags: Option<SeededDistTagMap>,
    /// Optional replacement seeded alias candidate map.
    pub seeded_alias_candidates: Option<SeededAliasCandidateMap>,
    /// Optional replacement initial outer-edge refusal state.
    pub outer_edge_refusal: Option<Option<PackageHostSubstituteOuterEdgeRefusal>>,
}

/// Builds valid [`PackageHostSubstituteConstructorParams`] aligned with `build_package_host_contract_seed_corpus`.
#[must_use]
pub fn build_package_host_substitute_constructor_params(
    overrides: PackageHostSubstituteConstructorParamsOverrides,
) -> PackageHostSubstituteConstructorParams {
    let default_alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let default_pkg = build_package_name(PackageNameConstructorParamsOverrides::default());
    let default_ver = build_package_version(PackageVersionConstructorParamsOverrides::default());
    let default_tag = build_dist_tag_name(DistTagNameConstructorParamsOverrides::default());

    PackageHostSubstituteConstructorParams {
        namespace: overrides
            .namespace
            .unwrap_or(PackageNamespaceIdentifier::Npm),
        authority_scope: overrides
            .authority_scope
            .unwrap_or(PackageHostAuthorityScope::ReadOnlyResolutionAndCasServe),
        canonical_registry_host:
            overrides.canonical_registry_host.unwrap_or_else(|| {
                build_canonical_registry_host(
                    CanonicalRegistryHostConstructorParamsOverrides::default(),
                )
            }),
        upstream_availability: overrides
            .upstream_availability
            .unwrap_or(UpstreamRegistryAvailability::Available),
        seeded_tarballs: overrides.seeded_tarballs.unwrap_or_else(|| {
            BTreeMap::from([(
                default_alias,
                build_seeded_package_tarball_record(SeededPackageTarballRecordOverrides::default()),
            )])
        }),
        seeded_dist_tags: overrides.seeded_dist_tags.unwrap_or_else(|| {
            BTreeMap::from([(default_pkg, BTreeMap::from([(default_tag, default_ver)]))])
        }),
        seeded_alias_candidates: overrides.seeded_alias_candidates.unwrap_or_default(),
        outer_edge_refusal: overrides.outer_edge_refusal.unwrap_or(None),
    }
}

/// Optional field overrides for [`build_in_memory_package_host_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InMemoryPackageHostPortSubstituteOverrides {
    /// Optional replacement constructor parameters.
    pub constructor_params: Option<PackageHostSubstituteConstructorParams>,
}

/// Builds a valid [`InMemoryPackageHostPortSubstitute`] via [`InMemoryPackageHostPortSubstitute::try_new`].
#[must_use]
pub fn build_in_memory_package_host_port_substitute(
    overrides: InMemoryPackageHostPortSubstituteOverrides,
) -> InMemoryPackageHostPortSubstitute {
    let params = overrides.constructor_params.unwrap_or_else(|| {
        build_package_host_substitute_constructor_params(
            PackageHostSubstituteConstructorParamsOverrides::default(),
        )
    });
    InMemoryPackageHostPortSubstitute::try_new(params)
        .expect("built PackageHostSubstituteConstructorParams satisfy substitute invariants")
}

/// Optional field overrides for [`build_upsert_seeded_tarball_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpsertSeededTarballParamsOverrides {
    /// Optional replacement target alias key.
    pub alias_key: Option<PackageAliasKey>,
    /// Optional replacement seeded tarball record.
    pub record: Option<SeededPackageTarballRecord>,
}

/// Builds valid [`UpsertSeededTarballParams`].
#[must_use]
pub fn build_upsert_seeded_tarball_params(
    overrides: UpsertSeededTarballParamsOverrides,
) -> UpsertSeededTarballParams {
    UpsertSeededTarballParams {
        alias_key: overrides.alias_key.unwrap_or_else(|| {
            build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
        }),
        record: overrides.record.unwrap_or_else(|| {
            build_seeded_package_tarball_record(SeededPackageTarballRecordOverrides::default())
        }),
    }
}

/// Optional field overrides for [`build_upsert_seeded_alias_candidates_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpsertSeededAliasCandidatesParamsOverrides {
    /// Optional replacement target alias key.
    pub alias_key: Option<PackageAliasKey>,
    /// Optional replacement ledger alias candidates list.
    pub candidates: Option<Vec<LedgerAliasCandidate>>,
}

/// Builds valid [`UpsertSeededAliasCandidatesParams`].
#[must_use]
pub fn build_upsert_seeded_alias_candidates_params(
    overrides: UpsertSeededAliasCandidatesParamsOverrides,
) -> UpsertSeededAliasCandidatesParams {
    UpsertSeededAliasCandidatesParams {
        alias_key: overrides.alias_key.unwrap_or_else(|| {
            build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default())
        }),
        candidates: overrides.candidates.unwrap_or_else(|| {
            vec![build_ledger_alias_candidate(
                LedgerAliasCandidateOverrides::default(),
            )]
        }),
    }
}

/// Optional field overrides for [`build_upsert_seeded_dist_tags_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpsertSeededDistTagsParamsOverrides {
    /// Optional replacement package name.
    pub package_name: Option<PackageName>,
    /// Optional replacement package dist-tags map.
    pub dist_tags: Option<PackageDistTagMap>,
}

/// Builds valid [`UpsertSeededDistTagsParams`].
#[must_use]
pub fn build_upsert_seeded_dist_tags_params(
    overrides: UpsertSeededDistTagsParamsOverrides,
) -> UpsertSeededDistTagsParams {
    UpsertSeededDistTagsParams {
        package_name: overrides.package_name.unwrap_or_else(|| {
            build_package_name(PackageNameConstructorParamsOverrides::default())
        }),
        dist_tags: overrides.dist_tags.unwrap_or_else(|| {
            BTreeMap::from([(
                build_dist_tag_name(DistTagNameConstructorParamsOverrides::default()),
                build_package_version(PackageVersionConstructorParamsOverrides::default()),
            )])
        }),
    }
}

/// Optional field overrides for [`build_package_host_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageHostSubstituteSnapshotOverrides {
    /// Optional replacement upstream availability mode.
    pub upstream_availability: Option<UpstreamRegistryAvailability>,
    /// Optional replacement outer-edge refusal active flag.
    pub outer_edge_refusal_active: Option<bool>,
    /// Optional replacement invocation counter.
    pub invocation_count: Option<u64>,
    /// Optional replacement served loopback counter.
    pub served_loopback_count: Option<u64>,
    /// Optional replacement resolved alias counter.
    pub resolved_alias_count: Option<u64>,
    /// Optional replacement synthesized packument counter.
    pub synthesized_packument_count: Option<u64>,
    /// Optional replacement refused counter.
    pub refused_count: Option<u64>,
    /// Optional replacement observed operations sequence.
    pub observed_operations: Option<Vec<PackageHostOperationKind>>,
}

/// Builds a valid [`PackageHostSubstituteSnapshot`].
#[must_use]
pub fn build_package_host_substitute_snapshot(
    overrides: PackageHostSubstituteSnapshotOverrides,
) -> PackageHostSubstituteSnapshot {
    PackageHostSubstituteSnapshot {
        upstream_availability: overrides
            .upstream_availability
            .unwrap_or(UpstreamRegistryAvailability::Available),
        outer_edge_refusal_active: overrides.outer_edge_refusal_active.unwrap_or(false),
        invocation_count: overrides.invocation_count.unwrap_or(0),
        served_loopback_count: overrides.served_loopback_count.unwrap_or(0),
        resolved_alias_count: overrides.resolved_alias_count.unwrap_or(0),
        synthesized_packument_count: overrides.synthesized_packument_count.unwrap_or(0),
        refused_count: overrides.refused_count.unwrap_or(0),
        observed_operations: overrides.observed_operations.unwrap_or_default(),
    }
}

fn default_unsigned_decrypted_alias_query() -> AliasLookupQueryView {
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let primary_root =
        build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let secondary_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([SECONDARY_ROOT_BYTE; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let secondary_deployment = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(DeploymentIdView {
            bytes: [SECONDARY_DEPLOYMENT_BYTE; BYTES64_IDENTIFIER_BYTES],
        }),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    let integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default());
    let unsigned_primary = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(primary_root),
        statement: Some(AliasStatementRecord::RecordedAbsence),
        ..LedgerAliasCandidateOverrides::default()
    });
    let unsigned_secondary = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(secondary_root),
        deployment_id: Some(secondary_deployment),
        statement: Some(AliasStatementRecord::RecordedAbsence),
    });

    build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        alias_key: Some(alias_key),
        ledger_candidates: Some(vec![unsigned_primary, unsigned_secondary]),
        client_evidence: Some(ClientHeldAliasEvidence {
            lockfile_integrity: Some(integrity),
            verified_source_key_ids: BTreeSet::new(),
            decrypted_root_integrities: BTreeMap::from([(primary_root, integrity)]),
        }),
    })
}

fn default_offline_packument_input() -> PackumentSynthesisInputView {
    let base =
        build_packument_synthesis_input_view(PackumentSynthesisInputViewOverrides::default());
    let missing_version = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("2.0.0".to_owned()),
    });
    let next_tag = build_dist_tag_name(DistTagNameConstructorParamsOverrides {
        tag: Some("next".to_owned()),
    });
    let mut source_dist_tags = base.source_dist_tags;
    source_dist_tags.insert(next_tag, missing_version);
    PackumentSynthesisInputView {
        package_name: base.package_name,
        canonical_registry_host: base.canonical_registry_host,
        decryptable_versions: base.decryptable_versions,
        source_dist_tags,
    }
}

/// Optional field overrides for [`build_package_host_port_contract_deps`].
#[derive(Clone, Default)]
pub struct PackageHostPortContractDepsOverrides {
    /// Optional replacement registered-member call dependency table.
    pub call_deps: Option<PackageHostCallDeps>,
}

/// Builds valid [`PackageHostPortContractDeps`] taking the handed `port` handle ahead of `overrides`.
#[must_use]
pub fn build_package_host_port_contract_deps(
    port: SharedPackageHostPort,
    overrides: PackageHostPortContractDepsOverrides,
) -> PackageHostPortContractDeps {
    PackageHostPortContractDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
                port,
                SinglePackageHostMemberDepsParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_package_host_port_contract_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostPortContractParamsOverrides {
    /// Optional replacement target member identifier.
    pub identifier: Option<PackageHostIdentifier>,
    /// Optional replacement sample count per form.
    pub cases_per_form: Option<u16>,
    /// Optional replacement deterministic `proptest` seed.
    pub proptest_seed: Option<[u8; 32]>,
}

/// Builds valid [`PackageHostPortContractParams`].
#[must_use]
pub fn build_package_host_port_contract_params(
    overrides: PackageHostPortContractParamsOverrides,
) -> PackageHostPortContractParams {
    PackageHostPortContractParams {
        identifier: overrides.identifier.unwrap_or(PackageHostIdentifier::Npm),
        cases_per_form: overrides
            .cases_per_form
            .unwrap_or(DEFAULT_CONTRACT_CASES_PER_FORM),
        proptest_seed: overrides.proptest_seed.unwrap_or(DEFAULT_PROPTEST_SEED),
    }
}

/// Optional field overrides for [`build_package_host_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageHostPortContractPayloadOverrides {
    /// Optional replacement shared seed corpus.
    pub corpus: Option<PackageHostContractSeedCorpus>,
    /// Optional replacement persisted malformed consumer regression fixtures.
    pub persisted_regressions: Option<Vec<PackageHostConsumerRegressionCase>>,
    /// Optional replacement absent alias key.
    pub absent_alias_key: Option<PackageAliasKey>,
    /// Optional replacement unregistered tarball alias key.
    pub unregistered_tarball_alias: Option<PackageAliasKey>,
    /// Optional replacement unsigned decrypted-integrity alias query.
    pub unsigned_decrypted_alias_query: Option<AliasLookupQueryView>,
    /// Optional replacement online (`Available`) packument synthesis input.
    pub online_packument_input: Option<PackumentSynthesisInputView>,
    /// Optional replacement offline (`Outage`) packument synthesis input.
    pub offline_packument_input: Option<PackumentSynthesisInputView>,
}

/// Builds a valid self-consistent [`PackageHostPortContractPayload`] aligned with `build_in_memory_package_host_port_substitute`.
#[must_use]
pub fn build_package_host_port_contract_payload(
    overrides: PackageHostPortContractPayloadOverrides,
) -> PackageHostPortContractPayload {
    let absent_alias_key = overrides.absent_alias_key.unwrap_or_else(|| {
        build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
            package_name: Some(build_package_name(PackageNameConstructorParamsOverrides {
                name: Some("@chaintorrent/absent-pkg".to_owned()),
            })),
            version: Some(build_package_version(
                PackageVersionConstructorParamsOverrides {
                    version: Some("9.9.9".to_owned()),
                },
            )),
            ..ValidatedPackageAliasKeyParamsOverrides::default()
        })
    });
    let unregistered_tarball_alias = overrides.unregistered_tarball_alias.unwrap_or_else(|| {
        build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
            package_name: Some(build_package_name(PackageNameConstructorParamsOverrides {
                name: Some("@chaintorrent/unregistered-pkg".to_owned()),
            })),
            version: Some(build_package_version(
                PackageVersionConstructorParamsOverrides {
                    version: Some("9.9.9".to_owned()),
                },
            )),
            ..ValidatedPackageAliasKeyParamsOverrides::default()
        })
    });
    PackageHostPortContractPayload {
        corpus: overrides.corpus.unwrap_or_else(|| {
            build_package_host_contract_seed_corpus(
                PackageHostContractSeedCorpusOverrides::default(),
            )
        }),
        persisted_regressions: overrides.persisted_regressions.unwrap_or_else(|| {
            vec![build_package_host_consumer_regression_case(
                PackageHostConsumerRegressionCaseOverrides::default(),
            )]
        }),
        absent_alias_key,
        unregistered_tarball_alias,
        unsigned_decrypted_alias_query: overrides
            .unsigned_decrypted_alias_query
            .unwrap_or_else(default_unsigned_decrypted_alias_query),
        online_packument_input: overrides.online_packument_input.unwrap_or_else(|| {
            build_packument_synthesis_input_view(PackumentSynthesisInputViewOverrides::default())
        }),
        offline_packument_input: overrides
            .offline_packument_input
            .unwrap_or_else(default_offline_packument_input),
    }
}

/// Optional field overrides for [`build_package_host_port_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostPortContractReportOverrides {
    /// Optional replacement verified member identifier.
    pub identifier: Option<PackageHostIdentifier>,
    /// Optional replacement producer-contract report.
    pub producer_report: Option<PackageHostProducerContractReport>,
    /// Optional replacement consumer-contract report.
    pub consumer_report: Option<PackageHostConsumerContractReport>,
    /// Optional replacement verified port case count.
    pub port_cases_verified: Option<usize>,
    /// Optional replacement verified port-contract check set.
    pub verified_checks: Option<BTreeSet<PackageHostPortContractCheck>>,
}

/// Builds a valid [`PackageHostPortContractReport`].
#[must_use]
pub fn build_package_host_port_contract_report(
    overrides: PackageHostPortContractReportOverrides,
) -> PackageHostPortContractReport {
    let identifier = overrides.identifier.unwrap_or(PackageHostIdentifier::Npm);
    PackageHostPortContractReport {
        identifier,
        producer_report: overrides.producer_report.unwrap_or_else(|| {
            build_package_host_producer_contract_report(
                PackageHostProducerContractReportOverrides {
                    identifier: Some(identifier),
                    ..PackageHostProducerContractReportOverrides::default()
                },
            )
        }),
        consumer_report: overrides.consumer_report.unwrap_or_else(|| {
            build_package_host_consumer_contract_report(
                PackageHostConsumerContractReportOverrides {
                    identifier: Some(identifier),
                    ..PackageHostConsumerContractReportOverrides::default()
                },
            )
        }),
        port_cases_verified: overrides.port_cases_verified.unwrap_or(1),
        verified_checks: overrides
            .verified_checks
            .unwrap_or_else(|| PackageHostPortContractCheck::ALL.into_iter().collect()),
    }
}

/// Standalone function mock implementing [`super::RunPackageHostPortContractFn`] with identical signature, zero extra parameters, and zero call-recording state.
pub fn mock_run_package_host_port_contract<'a>(
    _deps: &'a PackageHostPortContractDeps,
    params: PackageHostPortContractParams,
    _payload: PackageHostPortContractPayload,
) -> PackageHostPortContractFuture<'a> {
    let report = build_package_host_port_contract_report(PackageHostPortContractReportOverrides {
        identifier: Some(params.identifier),
        ..PackageHostPortContractReportOverrides::default()
    });
    Box::pin(async move { Ok(report) })
}
