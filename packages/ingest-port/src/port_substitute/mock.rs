//! Reusable `test-support` builders (`*Overrides` and `build_*`) and standalone function mock implementing [`super::RunIngestPortContractFn`] for [`super`].

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::ExecutionStageIdempotencyKey;
use package_host_port::declaration::{
    INTEGRITY_SHA512_BYTE_LENGTH, PackageIntegrityDigestConstructorParamsOverrides,
    PackageNameConstructorParamsOverrides, SignedAliasStatementConstructorParamsOverrides,
    ValidatedPackageAliasKeyParamsOverrides, build_package_alias_key,
    build_package_integrity_digest, build_package_name, build_signed_alias_statement,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdConstructorParamsOverrides, DeploymentIdViewOverrides,
    build_deployment_id, build_deployment_id_view,
};
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512Root, CtMerkle512RootConstructorParamsOverrides,
    build_ct_merkle_512_root,
};

use crate::call::{
    IngestConsumerRegressionCase, IngestConsumerRegressionCaseOverrides, IngestContractSeedCorpus,
    IngestContractSeedCorpusOverrides, build_ingest_consumer_regression_case,
    build_ingest_contract_seed_corpus,
};
use crate::declaration::{
    AttestationVerificationQueryView, AttestationVerificationQueryViewOverrides,
    CandidateUpstreamAttestation, EscrowProvenanceInputView, EscrowProvenanceInputViewOverrides,
    IngestAttestationSchemePolicy, IngestIdentifier, IngestMemberDeclaration,
    IngestMemberDeclarationConstructorParamsOverrides, IngestTransientFailureKind,
    MIN_ECDSA_SIGNATURE_BYTES, PublishedSourceKeyConstructorParamsOverrides,
    ReleaseAttestationFormDescriptor, ReleaseAttestationProductConstructorParamsOverrides,
    ReleaseAttestationView, TarballFetchRequestView, TarballFetchRequestViewOverrides,
    ValidatedReleaseAttestationViewOverrides, VerifiedUpstreamTarballView,
    VerifiedUpstreamTarballViewOverrides, build_attestation_verification_query_view,
    build_escrow_provenance_input_view, build_ingest_member_declaration,
    build_published_source_key, build_release_attestation_product,
    build_tarball_fetch_request_view, build_validated_release_attestation_view,
    build_verified_upstream_tarball_view,
};
use crate::port::IIngestPort;

use super::interface::{
    ApplyIngestSubstituteMutationParams, InMemoryIngestPortSubstitute,
    InMemoryIngestPortSubstituteConstructorParams, IngestPortContractCheck, IngestPortContractDeps,
    IngestPortContractFuture, IngestPortContractParams, IngestPortContractPayload,
    IngestPortContractSuccess, IngestSubstituteServiceState, IngestSubstituteSnapshot,
    IngestSubstituteTarballBehavior, IngestSubstituteTarballFixture, IngestUpstreamFaultScenario,
};

const DEFAULT_PORT_CONTRACT_CASES_PER_FORM: u32 = 2;
const DEFAULT_PORT_CONTRACT_MALFORMED_CASES_PER_FORM: u32 = 2;
const DEFAULT_PORT_CONTRACT_SEED: [u8; 32] = [0x6C_u8; 32];
const DEFAULT_P384_KEY_ID_BYTE: u8 = 0x4E;
const DEFAULT_P384_SIG_BYTE: u8 = 0x8B;
const DEFAULT_FORGED_SIG_BYTE: u8 = 0x9C;
const DEFAULT_COEXISTING_DEPLOYMENT_BYTE: u8 = 0x44;
const DEFAULT_RECOVERY_DEPLOYMENT_BYTE: u8 = 0x55;
const DEFAULT_CONFLICT_DEPLOYMENT_BYTE: u8 = 0x77;
const DEFAULT_RECOVERY_ASSET_ROOT_BYTE: u8 = 0x66;
const DEFAULT_DEAD_ASSET_ROOT_BYTE: u8 = 0xDD;

fn build_default_p384_attestation_query() -> AttestationVerificationQueryView {
    let p384_key_id = [DEFAULT_P384_KEY_ID_BYTE; BYTES64_IDENTIFIER_BYTES];
    let p384_key = build_published_source_key(PublishedSourceKeyConstructorParamsOverrides {
        scheme_id: Some(SignatureSchemeId::EcdsaP384),
        key_id: Some(p384_key_id),
        ..PublishedSourceKeyConstructorParamsOverrides::default()
    });
    let alias_key = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides::default());
    let tarball_integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default());
    let signed_statement =
        build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
            source_key_id: Some(p384_key_id),
            covered_alias: Some(alias_key.clone()),
            covered_integrity: Some(tarball_integrity),
            signature_bytes: Some(vec![DEFAULT_P384_SIG_BYTE; MIN_ECDSA_SIGNATURE_BYTES]),
        });
    build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
        alias_key: Some(alias_key),
        tarball_integrity: Some(tarball_integrity),
        published_source_keys: Some(BTreeMap::from([(p384_key_id, p384_key)])),
        candidate_attestation: Some(CandidateUpstreamAttestation::Signed {
            scheme_id: SignatureSchemeId::EcdsaP384,
            signed_statement,
            signature_verified_by_cryptography: true,
        }),
        ..AttestationVerificationQueryViewOverrides::default()
    })
}

fn build_default_hosted_tarballs() -> Vec<IngestSubstituteTarballFixture> {
    let default_corpus =
        build_ingest_contract_seed_corpus(IngestContractSeedCorpusOverrides::default());
    let default_integrity =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides::default());
    default_corpus
        .tarball_requests
        .into_iter()
        .map(|req| {
            let tarball =
                build_verified_upstream_tarball_view(VerifiedUpstreamTarballViewOverrides {
                    alias_key: Some(req.alias_key),
                    canonical_tarball_url: Some(req.canonical_tarball_url),
                    integrity: Some(req.expected_lockfile_integrity.unwrap_or(default_integrity)),
                    ..VerifiedUpstreamTarballViewOverrides::default()
                });
            IngestSubstituteTarballFixture {
                tarball,
                behavior: IngestSubstituteTarballBehavior::ServeImmutable,
            }
        })
        .collect()
}

fn build_escrow_input_with_root_and_deployment(
    deployment_byte: u8,
    asset_root: CtMerkle512Root,
    superseded_dead_roots: BTreeSet<CtMerkle512Root>,
) -> EscrowProvenanceInputView {
    let validated_view =
        build_validated_release_attestation_view(ValidatedReleaseAttestationViewOverrides {
            asset_root: Some(asset_root),
            ..ValidatedReleaseAttestationViewOverrides::default()
        });
    let validated_attestation =
        build_release_attestation_product(ReleaseAttestationProductConstructorParamsOverrides {
            form_descriptor: Some(ReleaseAttestationFormDescriptor::ValidatedAttestation {
                source_id: IngestIdentifier::Npm,
                namespace: IngestIdentifier::Npm.namespace(),
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            }),
            view: Some(ReleaseAttestationView::ValidatedAttestation(validated_view)),
        });
    let deployment_id = build_deployment_id(DeploymentIdConstructorParamsOverrides {
        view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
            bytes: Some([deployment_byte; BYTES64_IDENTIFIER_BYTES]),
        })),
        ..DeploymentIdConstructorParamsOverrides::default()
    });
    build_escrow_provenance_input_view(EscrowProvenanceInputViewOverrides {
        deployment_id: Some(deployment_id),
        validated_attestation: Some(validated_attestation),
        superseded_dead_roots: Some(superseded_dead_roots),
        ..EscrowProvenanceInputViewOverrides::default()
    })
}

/// Fieldless overrides struct for [`build_ingest_port_contract_deps`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IngestPortContractDepsOverrides {}

/// Builds [`IngestPortContractDeps`] taking the handed `operational_member` and `fault_members` ahead of `overrides`.
#[must_use]
pub fn build_ingest_port_contract_deps(
    operational_member: Arc<dyn IIngestPort>,
    fault_members: BTreeMap<IngestUpstreamFaultScenario, Arc<dyn IIngestPort>>,
    overrides: IngestPortContractDepsOverrides,
) -> IngestPortContractDeps {
    let IngestPortContractDepsOverrides {} = overrides;
    IngestPortContractDeps {
        operational_member,
        fault_members,
    }
}

/// Optional field overrides for [`build_ingest_substitute_tarball_fixture`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestSubstituteTarballFixtureOverrides {
    /// Optional replacement hosted [`VerifiedUpstreamTarballView`].
    pub tarball: Option<VerifiedUpstreamTarballView>,
    /// Optional replacement serving [`IngestSubstituteTarballBehavior`].
    pub behavior: Option<IngestSubstituteTarballBehavior>,
}

/// Builds a valid `ServeImmutable` [`IngestSubstituteTarballFixture`].
#[must_use]
pub fn build_ingest_substitute_tarball_fixture(
    overrides: IngestSubstituteTarballFixtureOverrides,
) -> IngestSubstituteTarballFixture {
    IngestSubstituteTarballFixture {
        tarball: overrides.tarball.unwrap_or_else(|| {
            build_verified_upstream_tarball_view(VerifiedUpstreamTarballViewOverrides::default())
        }),
        behavior: overrides
            .behavior
            .unwrap_or(IngestSubstituteTarballBehavior::ServeImmutable),
    }
}

/// Optional field overrides for [`build_in_memory_ingest_port_substitute_constructor_params`] and [`build_in_memory_ingest_port_substitute`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InMemoryIngestPortSubstituteConstructorParamsOverrides {
    /// Optional replacement validated member declaration.
    pub declaration: Option<IngestMemberDeclaration>,
    /// Optional replacement initial service state.
    pub initial_service_state: Option<IngestSubstituteServiceState>,
    /// Optional replacement FIFO transient upstream failure queue.
    pub transient_failure_sequence: Option<Vec<IngestTransientFailureKind>>,
    /// Optional replacement duplicate-free hosted tarball fixture catalog.
    pub hosted_tarballs: Option<Vec<IngestSubstituteTarballFixture>>,
    /// Optional replacement set of revoked `SourceKey` identifiers.
    pub revoked_source_key_ids: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement set of forged-signature `SourceKey` identifiers.
    pub forged_signature_key_ids: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement initial dead-root set.
    pub initial_dead_roots: Option<BTreeSet<CtMerkle512Root>>,
}

/// Builds valid [`InMemoryIngestPortSubstituteConstructorParams`] aligned with [`build_ingest_contract_seed_corpus`] tarball requests within `min_tarball_ceiling`.
#[must_use]
pub fn build_in_memory_ingest_port_substitute_constructor_params(
    overrides: InMemoryIngestPortSubstituteConstructorParamsOverrides,
) -> InMemoryIngestPortSubstituteConstructorParams {
    InMemoryIngestPortSubstituteConstructorParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ingest_member_declaration(
                IngestMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        initial_service_state: overrides
            .initial_service_state
            .unwrap_or(IngestSubstituteServiceState::Operational),
        transient_failure_sequence: overrides.transient_failure_sequence.unwrap_or_default(),
        hosted_tarballs: overrides
            .hosted_tarballs
            .unwrap_or_else(build_default_hosted_tarballs),
        revoked_source_key_ids: overrides.revoked_source_key_ids.unwrap_or_default(),
        forged_signature_key_ids: overrides.forged_signature_key_ids.unwrap_or_default(),
        initial_dead_roots: overrides.initial_dead_roots.unwrap_or_default(),
    }
}

/// Builds a valid [`InMemoryIngestPortSubstitute`] via [`InMemoryIngestPortSubstitute::try_new`].
#[must_use]
pub fn build_in_memory_ingest_port_substitute(
    overrides: InMemoryIngestPortSubstituteConstructorParamsOverrides,
) -> InMemoryIngestPortSubstitute {
    InMemoryIngestPortSubstitute::try_new(
        build_in_memory_ingest_port_substitute_constructor_params(overrides),
    )
    .expect("built InMemoryIngestPortSubstituteConstructorParams satisfy substitute invariants")
}

/// Optional field overrides for [`build_ingest_substitute_snapshot`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestSubstituteSnapshotOverrides {
    /// Optional replacement service state.
    pub service_state: Option<IngestSubstituteServiceState>,
    /// Optional replacement remaining FIFO transient failures.
    pub remaining_transient_failures: Option<Vec<IngestTransientFailureKind>>,
    /// Optional replacement hosted tarball count.
    pub hosted_tarball_count: Option<usize>,
    /// Optional replacement revoked `SourceKey` identifiers.
    pub revoked_source_key_ids: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement forged-signature `SourceKey` identifiers.
    pub forged_signature_key_ids: Option<BTreeSet<[u8; BYTES64_IDENTIFIER_BYTES]>>,
    /// Optional replacement recorded dead roots.
    pub recorded_dead_roots: Option<BTreeSet<CtMerkle512Root>>,
    /// Optional replacement bound escrow deployments map.
    pub bound_escrow_deployments: Option<BTreeMap<[u8; BYTES64_IDENTIFIER_BYTES], CtMerkle512Root>>,
    /// Optional replacement cumulative invocation count.
    pub total_invocations: Option<u64>,
    /// Optional replacement cumulative upstream attempt count.
    pub total_upstream_attempts: Option<u64>,
    /// Optional replacement last admitted execution idempotency key.
    pub last_admitted_execution_key: Option<Option<ExecutionStageIdempotencyKey>>,
}

/// Builds a valid [`IngestSubstituteSnapshot`].
#[must_use]
pub fn build_ingest_substitute_snapshot(
    overrides: IngestSubstituteSnapshotOverrides,
) -> IngestSubstituteSnapshot {
    IngestSubstituteSnapshot {
        service_state: overrides
            .service_state
            .unwrap_or(IngestSubstituteServiceState::Operational),
        remaining_transient_failures: overrides.remaining_transient_failures.unwrap_or_default(),
        hosted_tarball_count: overrides.hosted_tarball_count.unwrap_or(1),
        revoked_source_key_ids: overrides.revoked_source_key_ids.unwrap_or_default(),
        forged_signature_key_ids: overrides.forged_signature_key_ids.unwrap_or_default(),
        recorded_dead_roots: overrides.recorded_dead_roots.unwrap_or_default(),
        bound_escrow_deployments: overrides.bound_escrow_deployments.unwrap_or_default(),
        total_invocations: overrides.total_invocations.unwrap_or(0),
        total_upstream_attempts: overrides.total_upstream_attempts.unwrap_or(0),
        last_admitted_execution_key: overrides.last_admitted_execution_key.unwrap_or(None),
    }
}

/// Fieldless overrides struct for [`build_apply_ingest_substitute_mutation_params`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyIngestSubstituteMutationParamsOverrides {}

/// Builds [`ApplyIngestSubstituteMutationParams`].
#[must_use]
pub fn build_apply_ingest_substitute_mutation_params(
    overrides: ApplyIngestSubstituteMutationParamsOverrides,
) -> ApplyIngestSubstituteMutationParams {
    let ApplyIngestSubstituteMutationParamsOverrides {} = overrides;
    ApplyIngestSubstituteMutationParams {}
}

/// Optional field overrides for [`build_ingest_port_contract_params`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestPortContractParamsOverrides {
    /// Optional replacement validated member declaration.
    pub declaration: Option<IngestMemberDeclaration>,
    /// Optional replacement producer interior cases per form.
    pub cases_per_form: Option<u32>,
    /// Optional replacement consumer malformed cases per form.
    pub malformed_cases_per_form: Option<u32>,
    /// Optional replacement deterministic `32`-byte `proptest` seed.
    pub proptest_seed: Option<[u8; 32]>,
}

/// Builds valid [`IngestPortContractParams`].
#[must_use]
pub fn build_ingest_port_contract_params(
    overrides: IngestPortContractParamsOverrides,
) -> IngestPortContractParams {
    IngestPortContractParams {
        declaration: overrides.declaration.unwrap_or_else(|| {
            build_ingest_member_declaration(
                IngestMemberDeclarationConstructorParamsOverrides::default(),
            )
        }),
        cases_per_form: overrides
            .cases_per_form
            .unwrap_or(DEFAULT_PORT_CONTRACT_CASES_PER_FORM),
        malformed_cases_per_form: overrides
            .malformed_cases_per_form
            .unwrap_or(DEFAULT_PORT_CONTRACT_MALFORMED_CASES_PER_FORM),
        proptest_seed: overrides
            .proptest_seed
            .unwrap_or(DEFAULT_PORT_CONTRACT_SEED),
    }
}

/// Optional field overrides for [`build_ingest_port_contract_payload`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestPortContractPayloadOverrides {
    /// Optional replacement seed corpus.
    pub corpus: Option<IngestContractSeedCorpus>,
    /// Optional replacement persisted consumer regression cases.
    pub persisted_regressions: Option<Vec<IngestConsumerRegressionCase>>,
    /// Optional replacement unhosted tarball fetch request view.
    pub unhosted_tarball_request: Option<TarballFetchRequestView>,
    /// Optional replacement mismatched lockfile integrity request view.
    pub mismatched_integrity_request: Option<TarballFetchRequestView>,
    /// Optional replacement recorded-absence attestation query view.
    pub recorded_absence_query: Option<AttestationVerificationQueryView>,
    /// Optional replacement disallowed-scheme attestation query view.
    pub disallowed_scheme_query: Option<AttestationVerificationQueryView>,
    /// Optional replacement untrusted/revoked key attestation query view.
    pub untrusted_or_revoked_key_query: Option<AttestationVerificationQueryView>,
    /// Optional replacement forged/mismatched signature attestation query view.
    pub forged_or_mismatched_signature_query: Option<AttestationVerificationQueryView>,
    /// Optional replacement coexisting escrow provenance input view.
    pub coexisting_escrow_input: Option<EscrowProvenanceInputView>,
    /// Optional replacement dead-root recovery escrow provenance input view.
    pub dead_root_recovery_escrow_input: Option<EscrowProvenanceInputView>,
    /// Optional replacement dead-root conflict escrow provenance input view.
    pub dead_root_conflict_escrow_input: Option<EscrowProvenanceInputView>,
}

/// Builds a complete [`IngestPortContractPayload`] aligned with the default [`InMemoryIngestPortSubstitute`] covering `ECDSA P-256`, `ECDSA P-384`, `RecordedAbsence`, and `PC-02` escrow coexistence and dead-root isolation.
#[must_use]
pub fn build_ingest_port_contract_payload(
    overrides: IngestPortContractPayloadOverrides,
) -> IngestPortContractPayload {
    let corpus = overrides.corpus.unwrap_or_else(|| {
        let mut base =
            build_ingest_contract_seed_corpus(IngestContractSeedCorpusOverrides::default());
        base.attestation_queries
            .entry(IngestAttestationSchemePolicy::EcdsaP256OrP384)
            .or_default()
            .push(build_default_p384_attestation_query());
        base
    });
    let persisted_regressions = overrides.persisted_regressions.unwrap_or_else(|| {
        vec![build_ingest_consumer_regression_case(
            IngestConsumerRegressionCaseOverrides::default(),
        )]
    });
    let unhosted_tarball_request = overrides.unhosted_tarball_request.unwrap_or_else(|| {
        let unhosted_alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
            package_name: Some(build_package_name(PackageNameConstructorParamsOverrides {
                name: Some("unhosted-absent-pkg".to_owned()),
            })),
            ..ValidatedPackageAliasKeyParamsOverrides::default()
        });
        build_tarball_fetch_request_view(TarballFetchRequestViewOverrides {
            alias_key: Some(unhosted_alias),
            ..TarballFetchRequestViewOverrides::default()
        })
    });
    let mismatched_integrity_request =
        overrides.mismatched_integrity_request.unwrap_or_else(|| {
            let default_digest = build_package_integrity_digest(
                PackageIntegrityDigestConstructorParamsOverrides::default(),
            );
            let mut flipped = [0xEF_u8; INTEGRITY_SHA512_BYTE_LENGTH];
            if default_digest.as_bytes() == &flipped {
                flipped[0] ^= 0xFF_u8;
            }
            let mismatched_digest =
                build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides {
                    digest_bytes: Some(flipped),
                    ..PackageIntegrityDigestConstructorParamsOverrides::default()
                });
            build_tarball_fetch_request_view(TarballFetchRequestViewOverrides {
                expected_lockfile_integrity: Some(Some(mismatched_digest)),
                ..TarballFetchRequestViewOverrides::default()
            })
        });
    let recorded_absence_query = overrides.recorded_absence_query.unwrap_or_else(|| {
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            candidate_attestation: Some(CandidateUpstreamAttestation::Absent),
            ..AttestationVerificationQueryViewOverrides::default()
        })
    });
    let disallowed_scheme_query = overrides
        .disallowed_scheme_query
        .unwrap_or_else(build_default_p384_attestation_query);
    let untrusted_or_revoked_key_query =
        overrides.untrusted_or_revoked_key_query.unwrap_or_else(|| {
            build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
                published_source_keys: Some(BTreeMap::new()),
                ..AttestationVerificationQueryViewOverrides::default()
            })
        });
    let forged_or_mismatched_signature_query = overrides
        .forged_or_mismatched_signature_query
        .unwrap_or_else(|| {
            let base = build_attestation_verification_query_view(
                AttestationVerificationQueryViewOverrides::default(),
            );
            let forged_statement =
                build_signed_alias_statement(SignedAliasStatementConstructorParamsOverrides {
                    covered_alias: Some(base.alias_key.clone()),
                    covered_integrity: Some(base.tarball_integrity),
                    signature_bytes: Some(vec![DEFAULT_FORGED_SIG_BYTE; MIN_ECDSA_SIGNATURE_BYTES]),
                    ..SignedAliasStatementConstructorParamsOverrides::default()
                });
            AttestationVerificationQueryView {
                candidate_attestation: CandidateUpstreamAttestation::Signed {
                    scheme_id: SignatureSchemeId::EcdsaP256,
                    signed_statement: forged_statement,
                    signature_verified_by_cryptography: false,
                },
                ..base
            }
        });

    let default_live_root =
        build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides::default());
    let recovery_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([DEFAULT_RECOVERY_ASSET_ROOT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    });
    let dead_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([DEFAULT_DEAD_ASSET_ROOT_BYTE; BYTES64_IDENTIFIER_BYTES]),
    });

    let coexisting_escrow_input = overrides.coexisting_escrow_input.unwrap_or_else(|| {
        build_escrow_input_with_root_and_deployment(
            DEFAULT_COEXISTING_DEPLOYMENT_BYTE,
            default_live_root,
            BTreeSet::new(),
        )
    });
    let dead_root_recovery_escrow_input =
        overrides
            .dead_root_recovery_escrow_input
            .unwrap_or_else(|| {
                build_escrow_input_with_root_and_deployment(
                    DEFAULT_RECOVERY_DEPLOYMENT_BYTE,
                    recovery_root,
                    BTreeSet::from([dead_root]),
                )
            });
    let dead_root_conflict_escrow_input =
        overrides
            .dead_root_conflict_escrow_input
            .unwrap_or_else(|| {
                build_escrow_input_with_root_and_deployment(
                    DEFAULT_CONFLICT_DEPLOYMENT_BYTE,
                    dead_root,
                    BTreeSet::new(),
                )
            });

    IngestPortContractPayload {
        corpus,
        persisted_regressions,
        unhosted_tarball_request,
        mismatched_integrity_request,
        recorded_absence_query,
        disallowed_scheme_query,
        untrusted_or_revoked_key_query,
        forged_or_mismatched_signature_query,
        coexisting_escrow_input,
        dead_root_recovery_escrow_input,
        dead_root_conflict_escrow_input,
    }
}

/// Optional field overrides for [`build_ingest_port_contract_success`].
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IngestPortContractSuccessOverrides {
    /// Optional replacement verified producer case count.
    pub producer_cases_verified: Option<usize>,
    /// Optional replacement verified consumer accepted case count.
    pub consumer_accepted_cases_verified: Option<usize>,
    /// Optional replacement verified consumer refusal case count.
    pub consumer_refusal_cases_verified: Option<usize>,
    /// Optional replacement verified scenario case count.
    pub scenario_cases_verified: Option<usize>,
    /// Optional replacement set of verified port-contract checks.
    pub verified_checks: Option<BTreeSet<IngestPortContractCheck>>,
}

/// Builds a valid [`IngestPortContractSuccess`] recording all 12 port-contract checks verified.
#[must_use]
pub fn build_ingest_port_contract_success(
    overrides: IngestPortContractSuccessOverrides,
) -> IngestPortContractSuccess {
    IngestPortContractSuccess {
        producer_cases_verified: overrides.producer_cases_verified.unwrap_or(1),
        consumer_accepted_cases_verified: overrides.consumer_accepted_cases_verified.unwrap_or(1),
        consumer_refusal_cases_verified: overrides.consumer_refusal_cases_verified.unwrap_or(1),
        scenario_cases_verified: overrides.scenario_cases_verified.unwrap_or(1),
        verified_checks: overrides.verified_checks.unwrap_or_else(|| {
            BTreeSet::from([
                IngestPortContractCheck::ProducerAndConsumerContracts,
                IngestPortContractCheck::FamilyCallEntrypointDispatch,
                IngestPortContractCheck::VerifiedImmutableTarballFetch,
                IngestPortContractCheck::UpstreamAbsenceNotFound,
                IngestPortContractCheck::TransientRetryAndOutageExhaustion,
                IngestPortContractCheck::TarballMutabilityAndByteBounds,
                IngestPortContractCheck::CorruptedTarballRootRefusal,
                IngestPortContractCheck::VerifiedP256AndP384Attestations,
                IngestPortContractCheck::AttestationPolicyAndKeyWindow,
                IngestPortContractCheck::ForgedOrMismatchedPreimageSignature,
                IngestPortContractCheck::EscrowCoexistenceAndDeadRootIsolation,
                IngestPortContractCheck::OpaqueMemberSourcePreservation,
            ])
        }),
    }
}

/// Standalone function mock implementing [`super::RunIngestPortContractFn`] with zero extra parameters.
pub fn mock_run_ingest_port_contract<'a>(
    _deps: &'a IngestPortContractDeps,
    _params: IngestPortContractParams,
    _payload: IngestPortContractPayload,
) -> IngestPortContractFuture<'a> {
    Box::pin(async move {
        Ok(build_ingest_port_contract_success(
            IngestPortContractSuccessOverrides::default(),
        ))
    })
}
