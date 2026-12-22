//! Reusable `test-support` builders and standalone function mocks for contract runner types in [`super`].

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKey, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    StageIdempotencyKey, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretWrapper, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdView,
    build_deployment_id,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::declaration::{
    AliasEvidencePolicy, AliasLookupQueryView, AliasLookupQueryViewOverrides, AliasStatementRecord,
    ClientHeldAliasEvidence, ClientHeldAliasEvidenceOverrides,
    DistTagNameConstructorParamsOverrides, LedgerAliasCandidateOverrides, LoopbackHttpMethod,
    LoopbackInboundRequestView, LoopbackInboundRequestViewOverrides,
    LoopbackRegistryFormDescriptor, LoopbackRegistryRoute, PackageHostIdentifier,
    PackageHostStagePlanParams, PackageHostStagePlanParamsOverrides,
    PackageIntegrityDigestConstructorParamsOverrides, PackageNameConstructorParamsOverrides,
    PackageVersionConstructorParamsOverrides, PackumentSynthesisInputView,
    PackumentSynthesisInputViewOverrides, SignedAliasStatementConstructorParamsOverrides,
    UpstreamRegistryAvailability, ValidatedPackageAliasKeyParamsOverrides,
    build_alias_lookup_query_view, build_client_held_alias_evidence, build_dist_tag_name,
    build_ledger_alias_candidate, build_loopback_inbound_request_view, build_package_alias_key,
    build_package_host_stage_plan_params, build_package_integrity_digest, build_package_name,
    build_package_version, build_packument_synthesis_input_view, build_signed_alias_statement,
};
use crate::port::PackageHostInput;

use super::interface::{
    DEFAULT_CONTRACT_CASES_PER_FORM, PackageHostAliasCorpusMap, PackageHostCallDeps,
    PackageHostConsumerContractCheck, PackageHostConsumerContractFuture,
    PackageHostConsumerContractPayload, PackageHostConsumerContractReport,
    PackageHostConsumerRegressionCase, PackageHostContractRunnerDeps,
    PackageHostContractRunnerParams, PackageHostContractSeedCorpus, PackageHostPackumentCorpusMap,
    PackageHostProducerContractCheck, PackageHostProducerContractFuture,
    PackageHostProducerContractPayload, PackageHostProducerContractReport, SharedPackageHostPort,
};
use super::mock::{
    SinglePackageHostMemberDepsParamsOverrides, build_single_package_host_member_deps_params,
};

const DEFAULT_OBSERVED_AT_UNIX_MILLIS: u64 = 1_700_000_001_000;
const DEFAULT_PROPTEST_SEED: [u8; 32] = [0x5A_u8; 32];
const DEFAULT_FINGERPRINT_DIGEST_KEY: &[u8] = b"package-host-contract-fingerprint-key-01";
const SECONDARY_ROOT_BYTE: u8 = 0x44;
const SECONDARY_DEPLOYMENT_BYTE: u8 = 0x66;
const DEFAULT_SOURCE_KEY_BYTE: u8 = 0x3C;

fn default_loopback_requests() -> Vec<LoopbackInboundRequestView> {
    let package_name = build_package_name(PackageNameConstructorParamsOverrides::default());
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    vec![
        build_loopback_inbound_request_view(LoopbackInboundRequestViewOverrides {
            method: Some(LoopbackHttpMethod::Get),
            route: Some(LoopbackRegistryRoute::ReadinessPing),
            raw_byte_length: Some(41),
        }),
        build_loopback_inbound_request_view(LoopbackInboundRequestViewOverrides {
            method: Some(LoopbackHttpMethod::Get),
            route: Some(LoopbackRegistryRoute::Packument { package_name }),
            raw_byte_length: Some(64),
        }),
        build_loopback_inbound_request_view(LoopbackInboundRequestViewOverrides {
            method: Some(LoopbackHttpMethod::Get),
            route: Some(LoopbackRegistryRoute::Tarball { alias_key }),
            raw_byte_length: Some(96),
        }),
    ]
}

fn default_alias_queries() -> PackageHostAliasCorpusMap {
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

    let signed_candidate = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(primary_root),
        statement: Some(AliasStatementRecord::SignedStatement(
            build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
                covered_alias: Some(alias_key.clone()),
                covered_integrity: Some(integrity),
                ..SignedAliasStatementConstructorParamsOverrides::default()
            }),
        )),
        ..LedgerAliasCandidateOverrides::default()
    });
    let unsigned_secondary = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(secondary_root),
        deployment_id: Some(secondary_deployment.clone()),
        statement: Some(AliasStatementRecord::RecordedAbsence),
    });
    let unsigned_primary = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(primary_root),
        statement: Some(AliasStatementRecord::RecordedAbsence),
        ..LedgerAliasCandidateOverrides::default()
    });

    let signed_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        alias_key: Some(alias_key.clone()),
        ledger_candidates: Some(vec![signed_candidate, unsigned_secondary.clone()]),
        client_evidence: Some(build_client_held_alias_evidence(
            ClientHeldAliasEvidenceOverrides {
                lockfile_integrity: Some(Some(integrity)),
                ..ClientHeldAliasEvidenceOverrides::default()
            },
        )),
    });
    let absent_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        alias_key: Some(alias_key.clone()),
        ledger_candidates: Some(Vec::new()),
        ..AliasLookupQueryViewOverrides::default()
    });
    let decrypted_integrity_query = build_alias_lookup_query_view(AliasLookupQueryViewOverrides {
        alias_key: Some(alias_key),
        ledger_candidates: Some(vec![unsigned_primary, unsigned_secondary]),
        client_evidence: Some(ClientHeldAliasEvidence {
            lockfile_integrity: Some(integrity),
            verified_source_key_ids: BTreeSet::new(),
            decrypted_root_integrities: BTreeMap::from([(primary_root, integrity)]),
        }),
    });

    BTreeMap::from([
        (
            AliasEvidencePolicy::SignedStatementOnly,
            vec![signed_query, absent_query.clone()],
        ),
        (
            AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            vec![decrypted_integrity_query, absent_query],
        ),
    ])
}

fn default_competing_alias_queries() -> PackageHostAliasCorpusMap {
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
    let statement = build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
        source_key_id: Some([DEFAULT_SOURCE_KEY_BYTE; BYTES64_IDENTIFIER_BYTES]),
        covered_alias: Some(alias_key.clone()),
        covered_integrity: Some(integrity),
        ..SignedAliasStatementConstructorParamsOverrides::default()
    });

    let cand_a = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(primary_root),
        statement: Some(AliasStatementRecord::SignedStatement(statement.clone())),
        ..LedgerAliasCandidateOverrides::default()
    });
    let cand_b = build_ledger_alias_candidate(LedgerAliasCandidateOverrides {
        asset_root: Some(secondary_root),
        deployment_id: Some(secondary_deployment),
        statement: Some(AliasStatementRecord::SignedStatement(statement)),
    });
    let competing_query = AliasLookupQueryView {
        alias_key,
        ledger_candidates: vec![cand_a, cand_b],
        client_evidence: ClientHeldAliasEvidence {
            lockfile_integrity: Some(integrity),
            verified_source_key_ids: BTreeSet::from([
                [DEFAULT_SOURCE_KEY_BYTE; BYTES64_IDENTIFIER_BYTES]
            ]),
            decrypted_root_integrities: BTreeMap::from([
                (primary_root, integrity),
                (secondary_root, integrity),
            ]),
        },
    };

    BTreeMap::from([
        (
            AliasEvidencePolicy::SignedStatementOnly,
            vec![competing_query.clone()],
        ),
        (
            AliasEvidencePolicy::SignedStatementOrDecryptedIntegrity,
            vec![competing_query],
        ),
    ])
}

fn default_dangling_packument_input() -> PackumentSynthesisInputView {
    let base =
        build_packument_synthesis_input_view(PackumentSynthesisInputViewOverrides::default());
    let missing_version = build_package_version(PackageVersionConstructorParamsOverrides {
        version: Some("2.0.0".to_owned()),
    });
    let next_tag = build_dist_tag_name(DistTagNameConstructorParamsOverrides {
        tag: Some("next".to_owned()),
    });
    let mut dist_tags = base.source_dist_tags;
    dist_tags.insert(next_tag, missing_version);
    PackumentSynthesisInputView {
        package_name: base.package_name,
        canonical_registry_host: base.canonical_registry_host,
        decryptable_versions: base.decryptable_versions,
        source_dist_tags: dist_tags,
    }
}

fn default_packument_inputs() -> PackageHostPackumentCorpusMap {
    let online_input =
        build_packument_synthesis_input_view(PackumentSynthesisInputViewOverrides::default());
    let outage_input = default_dangling_packument_input();
    BTreeMap::from([
        (UpstreamRegistryAvailability::Available, vec![online_input]),
        (UpstreamRegistryAvailability::Outage, vec![outage_input]),
    ])
}

/// Optional field overrides for [`build_package_host_contract_runner_deps`].
#[derive(Clone, Default)]
pub struct PackageHostContractRunnerDepsOverrides {
    /// Optional replacement registered-member call dependency table.
    pub call_deps: Option<PackageHostCallDeps>,
}

/// Builds valid [`PackageHostContractRunnerDeps`] taking the handed `port` handle ahead of `overrides`.
#[must_use]
pub fn build_package_host_contract_runner_deps(
    port: SharedPackageHostPort,
    overrides: PackageHostContractRunnerDepsOverrides,
) -> PackageHostContractRunnerDeps {
    PackageHostContractRunnerDeps {
        call_deps: overrides.call_deps.unwrap_or_else(|| {
            PackageHostCallDeps::from_single_member(build_single_package_host_member_deps_params(
                port,
                SinglePackageHostMemberDepsParamsOverrides::default(),
            ))
        }),
    }
}

/// Optional field overrides for [`build_package_host_contract_seed_corpus`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PackageHostContractSeedCorpusOverrides {
    /// Optional replacement loopback inbound request view list.
    pub loopback_requests: Option<Vec<LoopbackInboundRequestView>>,
    /// Optional replacement valid alias lookup corpus map.
    pub alias_queries: Option<PackageHostAliasCorpusMap>,
    /// Optional replacement competing alias lookup corpus map.
    pub competing_alias_queries: Option<PackageHostAliasCorpusMap>,
    /// Optional replacement valid packument synthesis input corpus map.
    pub packument_inputs: Option<PackageHostPackumentCorpusMap>,
    /// Optional replacement online dangling-dist-tags packument input list.
    pub dangling_online_packument_inputs: Option<Vec<PackumentSynthesisInputView>>,
    /// Optional replacement base execution idempotency key.
    pub base_execution_key: Option<ExecutionStageIdempotencyKey>,
    /// Optional replacement non-zero observation timestamp.
    pub observed_at_unix_millis: Option<u64>,
    /// Optional replacement optional fingerprint secret wrapper.
    pub fingerprint_secret: Option<Option<SecretWrapper>>,
    /// Optional replacement fingerprint digest key bytes.
    pub fingerprint_digest_key: Option<Vec<u8>>,
}

/// Builds a valid self-consistent [`PackageHostContractSeedCorpus`].
#[must_use]
pub fn build_package_host_contract_seed_corpus(
    overrides: PackageHostContractSeedCorpusOverrides,
) -> PackageHostContractSeedCorpus {
    PackageHostContractSeedCorpus {
        loopback_requests: overrides
            .loopback_requests
            .unwrap_or_else(default_loopback_requests),
        alias_queries: overrides
            .alias_queries
            .unwrap_or_else(default_alias_queries),
        competing_alias_queries: overrides
            .competing_alias_queries
            .unwrap_or_else(default_competing_alias_queries),
        packument_inputs: overrides
            .packument_inputs
            .unwrap_or_else(default_packument_inputs),
        dangling_online_packument_inputs: overrides
            .dangling_online_packument_inputs
            .unwrap_or_else(|| vec![default_dangling_packument_input()]),
        base_execution_key: overrides.base_execution_key.unwrap_or_else(|| {
            build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides::default(),
            )
        }),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
        fingerprint_secret: overrides.fingerprint_secret.unwrap_or_else(|| {
            Some(build_secret_wrapper(
                SecretWrapperConstructorParamsOverrides::default(),
            ))
        }),
        fingerprint_digest_key: overrides
            .fingerprint_digest_key
            .unwrap_or_else(|| DEFAULT_FINGERPRINT_DIGEST_KEY.to_vec()),
    }
}

/// Optional field overrides for [`build_package_host_consumer_regression_case`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackageHostConsumerRegressionCaseOverrides {
    /// Optional replacement stage plan parameters.
    pub plan_params: Option<PackageHostStagePlanParams>,
    /// Optional replacement malformed boundary input product sum.
    pub malformed_input: Option<PackageHostInput>,
    /// Optional replacement stage idempotency key.
    pub idempotency_key: Option<StageIdempotencyKey>,
    /// Optional replacement observation timestamp in Unix milliseconds.
    pub observed_at_unix_millis: Option<u64>,
}

/// Builds a valid [`PackageHostConsumerRegressionCase`] targeting a malformed outbound-descriptor loopback input.
#[must_use]
pub fn build_package_host_consumer_regression_case(
    overrides: PackageHostConsumerRegressionCaseOverrides,
) -> PackageHostConsumerRegressionCase {
    let plan_params = overrides.plan_params.unwrap_or_else(|| {
        build_package_host_stage_plan_params(PackageHostStagePlanParamsOverrides::default())
    });
    let malformed_input = overrides.malformed_input.unwrap_or_else(|| {
        let wrong_dir = LoopbackRegistryFormDescriptor::OutboundResponse {
            namespace: plan_params.namespace,
            authority_scope: plan_params.authority_scope,
        };
        let product = crate::declaration::build_loopback_registry_product(
            crate::declaration::LoopbackRegistryProductConstructorParamsOverrides {
                form_descriptor: Some(wrong_dir),
                view: Some(crate::declaration::LoopbackRegistryView::OutboundResponse(
                    crate::declaration::LoopbackOutboundResponseView::ReadinessAck {
                        namespace: plan_params.namespace,
                        authority_scope: plan_params.authority_scope,
                    },
                )),
            },
        );
        PackageHostInput::ServeLoopbackRequest {
            loopback_request: product,
        }
    });
    PackageHostConsumerRegressionCase {
        plan_params,
        malformed_input,
        idempotency_key: overrides.idempotency_key.unwrap_or_else(|| {
            build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default())
        }),
        observed_at_unix_millis: overrides
            .observed_at_unix_millis
            .unwrap_or(DEFAULT_OBSERVED_AT_UNIX_MILLIS),
    }
}

/// Optional field overrides for [`build_package_host_contract_runner_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostContractRunnerParamsOverrides {
    /// Optional replacement target member identifier.
    pub identifier: Option<PackageHostIdentifier>,
    /// Optional replacement sample count per form.
    pub cases_per_form: Option<u16>,
    /// Optional replacement deterministic `proptest` seed.
    pub proptest_seed: Option<[u8; 32]>,
}

/// Builds valid [`PackageHostContractRunnerParams`].
#[must_use]
pub fn build_package_host_contract_runner_params(
    overrides: PackageHostContractRunnerParamsOverrides,
) -> PackageHostContractRunnerParams {
    PackageHostContractRunnerParams {
        identifier: overrides.identifier.unwrap_or(PackageHostIdentifier::Npm),
        cases_per_form: overrides
            .cases_per_form
            .unwrap_or(DEFAULT_CONTRACT_CASES_PER_FORM),
        proptest_seed: overrides.proptest_seed.unwrap_or(DEFAULT_PROPTEST_SEED),
    }
}

/// Optional field overrides for [`build_package_host_producer_contract_payload`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PackageHostProducerContractPayloadOverrides {
    /// Optional replacement seed corpus.
    pub corpus: Option<PackageHostContractSeedCorpus>,
}

/// Builds valid [`PackageHostProducerContractPayload`].
#[must_use]
pub fn build_package_host_producer_contract_payload(
    overrides: PackageHostProducerContractPayloadOverrides,
) -> PackageHostProducerContractPayload {
    PackageHostProducerContractPayload {
        corpus: overrides.corpus.unwrap_or_else(|| {
            build_package_host_contract_seed_corpus(
                PackageHostContractSeedCorpusOverrides::default(),
            )
        }),
    }
}

/// Optional field overrides for [`build_package_host_consumer_contract_payload`].
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PackageHostConsumerContractPayloadOverrides {
    /// Optional replacement seed corpus.
    pub corpus: Option<PackageHostContractSeedCorpus>,
    /// Optional replacement persisted malformed regression fixtures.
    pub persisted_regressions: Option<Vec<PackageHostConsumerRegressionCase>>,
}

/// Builds valid [`PackageHostConsumerContractPayload`].
#[must_use]
pub fn build_package_host_consumer_contract_payload(
    overrides: PackageHostConsumerContractPayloadOverrides,
) -> PackageHostConsumerContractPayload {
    PackageHostConsumerContractPayload {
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
    }
}

/// Optional field overrides for [`build_package_host_producer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostProducerContractReportOverrides {
    /// Optional replacement verified member identifier.
    pub identifier: Option<PackageHostIdentifier>,
    /// Optional replacement verified producer case count.
    pub cases_verified: Option<usize>,
    /// Optional replacement verified producer check set.
    pub verified_checks: Option<BTreeSet<PackageHostProducerContractCheck>>,
}

/// Builds a valid [`PackageHostProducerContractReport`].
#[must_use]
pub fn build_package_host_producer_contract_report(
    overrides: PackageHostProducerContractReportOverrides,
) -> PackageHostProducerContractReport {
    PackageHostProducerContractReport {
        identifier: overrides.identifier.unwrap_or(PackageHostIdentifier::Npm),
        cases_verified: overrides.cases_verified.unwrap_or(1),
        verified_checks: overrides
            .verified_checks
            .unwrap_or_else(|| PackageHostProducerContractCheck::ALL.into_iter().collect()),
    }
}

/// Optional field overrides for [`build_package_host_consumer_contract_report`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PackageHostConsumerContractReportOverrides {
    /// Optional replacement verified member identifier.
    pub identifier: Option<PackageHostIdentifier>,
    /// Optional replacement accepted case count.
    pub accepted_cases_verified: Option<usize>,
    /// Optional replacement refusal case count.
    pub refusal_cases_verified: Option<usize>,
    /// Optional replacement recovered single-use case count.
    pub recovered_single_use_cases: Option<usize>,
    /// Optional replacement verified consumer check set.
    pub verified_checks: Option<BTreeSet<PackageHostConsumerContractCheck>>,
}

/// Builds a valid [`PackageHostConsumerContractReport`].
#[must_use]
pub fn build_package_host_consumer_contract_report(
    overrides: PackageHostConsumerContractReportOverrides,
) -> PackageHostConsumerContractReport {
    PackageHostConsumerContractReport {
        identifier: overrides.identifier.unwrap_or(PackageHostIdentifier::Npm),
        accepted_cases_verified: overrides.accepted_cases_verified.unwrap_or(1),
        refusal_cases_verified: overrides.refusal_cases_verified.unwrap_or(1),
        recovered_single_use_cases: overrides.recovered_single_use_cases.unwrap_or(2),
        verified_checks: overrides
            .verified_checks
            .unwrap_or_else(|| PackageHostConsumerContractCheck::ALL.into_iter().collect()),
    }
}

/// Standalone function mock implementing [`super::RunPackageHostProducerContractFn`] with identical signature, zero extra parameters, and zero call-recording state.
pub fn mock_run_package_host_producer_contract<'a>(
    _deps: &'a PackageHostContractRunnerDeps,
    params: PackageHostContractRunnerParams,
    _payload: PackageHostProducerContractPayload,
) -> PackageHostProducerContractFuture<'a> {
    let report =
        build_package_host_producer_contract_report(PackageHostProducerContractReportOverrides {
            identifier: Some(params.identifier),
            ..PackageHostProducerContractReportOverrides::default()
        });
    Box::pin(async move { Ok(report) })
}

/// Standalone function mock implementing [`super::RunPackageHostConsumerContractFn`] with identical signature, zero extra parameters, and zero call-recording state.
pub fn mock_run_package_host_consumer_contract<'a>(
    _deps: &'a PackageHostContractRunnerDeps,
    params: PackageHostContractRunnerParams,
    _payload: PackageHostConsumerContractPayload,
) -> PackageHostConsumerContractFuture<'a> {
    let report =
        build_package_host_consumer_contract_report(PackageHostConsumerContractReportOverrides {
            identifier: Some(params.identifier),
            ..PackageHostConsumerContractReportOverrides::default()
        });
    Box::pin(async move { Ok(report) })
}
