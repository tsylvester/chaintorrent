//! Unit tests for [`super::run_ingest_port_contract`] preconditions, end-to-end 12-check verification, [`super::IngestPortContractError`], and [`super::mock_run_ingest_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::sync::Arc;

use package_host_port::declaration::{
    SignedAliasStatementConstructorParamsOverrides, build_signed_alias_statement,
};
use protocol_products::key_commitment::SignatureSchemeId;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::call::{
    IngestConsumerContractError, IngestContractSeedCorpusOverrides, IngestProducerContractError,
    build_ingest_contract_seed_corpus,
};
use crate::declaration::{
    AttestationVerificationQueryViewOverrides, CandidateUpstreamAttestation,
    IngestAttestationSchemePolicy, IngestDeclarationError, IngestIdentifier, IngestOperationKind,
    IngestOutputSlot, MIN_ECDSA_SIGNATURE_BYTES, build_attestation_verification_query_view,
};
use crate::error::{
    IngestDisposition, IngestError, RecoverableIngestRefusalDetail,
    RecoverableRefusalIngestErrorParams,
};
use crate::port::IIngestPort;

use super::interface::{
    IngestPortContractCheck, IngestPortContractError, IngestUpstreamFaultScenario,
    RunIngestPortContractFn,
};
use super::mock::{
    InMemoryIngestPortSubstituteConstructorParamsOverrides, IngestPortContractDepsOverrides,
    IngestPortContractParamsOverrides, IngestPortContractPayloadOverrides,
    build_in_memory_ingest_port_substitute, build_ingest_port_contract_deps,
    build_ingest_port_contract_params, build_ingest_port_contract_payload,
    mock_run_ingest_port_contract,
};
use super::run_ingest_port_contract;
use super::test::{assert_send_sync_static, build_full_fault_members, poll_send_future};

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-PORT-CONTRACT-MISSING-FAULT-MEMBER-OR-CORPUS
/// Contract: `run_ingest_port_contract` fails closed when any `IngestUpstreamFaultScenario::ALL` member is missing, when `payload.corpus` omits coverage for any operation, or when a fixture fails product `try_new` encoding.
/// Arrange: deps omitting `CorruptedTarballCommitment`, three payloads each emptying one operation from `corpus`, and a payload whose `disallowed_scheme_query` carries protocol-owned `MlDsa87`.
/// Act: invoke `run_ingest_port_contract` on each defective input.
/// Assert: returns exact `MissingFaultScenarioMember`, `EmptyVerificationCorpus` for each operation, and `CorpusProductConstruction(DisallowedAttestationScheme { .. })`.
#[test]
fn port_contract_refuses_missing_fault_member_empty_corpus_and_unencodable_fixture()
-> Result<(), String> {
    // Arrange
    let operational: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
    ));
    let mut incomplete_faults = build_full_fault_members();
    incomplete_faults.remove(&IngestUpstreamFaultScenario::CorruptedTarballCommitment);
    let missing_deps = build_ingest_port_contract_deps(
        Arc::clone(&operational),
        incomplete_faults,
        IngestPortContractDepsOverrides::default(),
    );
    let full_deps = build_ingest_port_contract_deps(
        operational,
        build_full_fault_members(),
        IngestPortContractDepsOverrides::default(),
    );
    let params = build_ingest_port_contract_params(IngestPortContractParamsOverrides {
        cases_per_form: Some(1),
        malformed_cases_per_form: Some(1),
        ..IngestPortContractParamsOverrides::default()
    });

    let bad_query =
        build_attestation_verification_query_view(AttestationVerificationQueryViewOverrides {
            candidate_attestation: Some(CandidateUpstreamAttestation::Signed {
                scheme_id: SignatureSchemeId::MlDsa87,
                signed_statement: build_signed_alias_statement(
                    SignedAliasStatementConstructorParamsOverrides {
                        signature_bytes: Some(vec![0x55_u8; MIN_ECDSA_SIGNATURE_BYTES]),
                        ..SignedAliasStatementConstructorParamsOverrides::default()
                    },
                ),
                signature_verified_by_cryptography: true,
            }),
            ..AttestationVerificationQueryViewOverrides::default()
        });

    // Act
    let missing_err = poll_send_future(run_ingest_port_contract(
        &missing_deps,
        params.clone(),
        build_ingest_port_contract_payload(IngestPortContractPayloadOverrides::default()),
    ))?
    .unwrap_err();
    let empty_tarball_err = poll_send_future(run_ingest_port_contract(
        &full_deps,
        params.clone(),
        build_ingest_port_contract_payload(IngestPortContractPayloadOverrides {
            corpus: Some(build_ingest_contract_seed_corpus(
                IngestContractSeedCorpusOverrides {
                    tarball_requests: Some(Vec::new()),
                    ..IngestContractSeedCorpusOverrides::default()
                },
            )),
            ..IngestPortContractPayloadOverrides::default()
        }),
    ))?
    .unwrap_err();
    let empty_att_err = poll_send_future(run_ingest_port_contract(
        &full_deps,
        params.clone(),
        build_ingest_port_contract_payload(IngestPortContractPayloadOverrides {
            corpus: Some(build_ingest_contract_seed_corpus(
                IngestContractSeedCorpusOverrides {
                    attestation_queries: Some(BTreeMap::new()),
                    ..IngestContractSeedCorpusOverrides::default()
                },
            )),
            ..IngestPortContractPayloadOverrides::default()
        }),
    ))?
    .unwrap_err();
    let empty_escrow_err = poll_send_future(run_ingest_port_contract(
        &full_deps,
        params.clone(),
        build_ingest_port_contract_payload(IngestPortContractPayloadOverrides {
            corpus: Some(build_ingest_contract_seed_corpus(
                IngestContractSeedCorpusOverrides {
                    escrow_inputs: Some(BTreeMap::new()),
                    ..IngestContractSeedCorpusOverrides::default()
                },
            )),
            ..IngestPortContractPayloadOverrides::default()
        }),
    ))?
    .unwrap_err();
    let construct_err = poll_send_future(run_ingest_port_contract(
        &full_deps,
        params,
        build_ingest_port_contract_payload(IngestPortContractPayloadOverrides {
            disallowed_scheme_query: Some(bad_query),
            ..IngestPortContractPayloadOverrides::default()
        }),
    ))?
    .unwrap_err();

    // Assert
    assert_eq!(
        missing_err,
        IngestPortContractError::MissingFaultScenarioMember {
            scenario: IngestUpstreamFaultScenario::CorruptedTarballCommitment,
        }
    );
    assert_eq!(
        empty_tarball_err,
        IngestPortContractError::EmptyVerificationCorpus {
            missing_operation: IngestOperationKind::FetchUpstreamTarball,
        }
    );
    assert_eq!(
        empty_att_err,
        IngestPortContractError::EmptyVerificationCorpus {
            missing_operation: IngestOperationKind::VerifyReleaseAttestation,
        }
    );
    assert_eq!(
        empty_escrow_err,
        IngestPortContractError::EmptyVerificationCorpus {
            missing_operation: IngestOperationKind::BindEscrowProvenance,
        }
    );
    assert_eq!(
        construct_err,
        IngestPortContractError::CorpusProductConstruction(
            IngestDeclarationError::DisallowedAttestationScheme {
                policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
                scheme_id: SignatureSchemeId::MlDsa87,
            }
        )
    );
    Ok(())
} // port_contract_refuses_missing_fault_member_empty_corpus_and_unencodable_fixture

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-PORT-CONTRACT-ALL-CHECKS-VERIFIED
/// Contract: `run_ingest_port_contract` executes all 12 `IngestPortContractCheck::ALL` obligations end-to-end against `InMemoryIngestPortSubstitute` and `mock_run_ingest_port_contract` conforms to `RunIngestPortContractFn`.
/// Arrange: an operational `InMemoryIngestPortSubstitute`, all 7 fault-scenario `InMemoryIngestPortSubstitute` handles, default contract params, and default contract payload.
/// Act: coerce both `run_ingest_port_contract` and `mock_run_ingest_port_contract` to `RunIngestPortContractFn` and execute both.
/// Assert: `run_ingest_port_contract` succeeds with positive producer, consumer, and scenario counts and `verified_checks == IngestPortContractCheck::ALL`, and `mock_run_ingest_port_contract` succeeds with all 12 checks.
#[test]
fn port_contract_verifies_all_twelve_checks_against_in_memory_substitute() -> Result<(), String> {
    // Arrange
    assert_send_sync_static::<IngestPortContractError>();
    let runner_fn: RunIngestPortContractFn = run_ingest_port_contract;
    let mock_fn: RunIngestPortContractFn = mock_run_ingest_port_contract;
    let operational: Arc<dyn IIngestPort> = Arc::new(build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
    ));
    let deps = build_ingest_port_contract_deps(
        operational,
        build_full_fault_members(),
        IngestPortContractDepsOverrides::default(),
    );
    let params = build_ingest_port_contract_params(IngestPortContractParamsOverrides::default());
    let payload = build_ingest_port_contract_payload(IngestPortContractPayloadOverrides::default());

    // Act
    let success = poll_send_future(runner_fn(&deps, params.clone(), payload.clone()))?
        .map_err(|e| e.to_string())?;
    let mock_success =
        poll_send_future(mock_fn(&deps, params, payload))?.map_err(|e| e.to_string())?;
    let expected_checks: BTreeSet<_> = IngestPortContractCheck::ALL.into_iter().collect();

    // Assert
    assert!(success.producer_cases_verified > 0);
    assert!(success.consumer_accepted_cases_verified > 0);
    assert!(success.consumer_refusal_cases_verified > 0);
    assert!(success.scenario_cases_verified >= 15);
    assert_eq!(success.verified_checks, expected_checks);
    assert_eq!(mock_success.verified_checks, expected_checks);
    Ok(())
} // port_contract_verifies_all_twelve_checks_against_in_memory_substitute

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-PORT-CONTRACT-ERROR-DISPLAY-AND-SOURCE
/// Contract: every `IngestPortContractError` variant formats canonical `.name()` spellings and secret-free inner diagnostics via `Display` and returns `Some(inner)` from `Error::source` only on wrapping variants.
/// Arrange: one instance of each of the 9 `IngestPortContractError` variants.
/// Act: format each variant via `to_string()` and inspect `Error::source()`.
/// Assert: each `Display` string contains its canonical `.name()` spelling and `Error::source().is_some()` matches each variant's wrapping contract.
#[test]
fn port_contract_error_display_and_source_cover_all_nine_variants() {
    // Arrange
    let sample_ingest_err =
        IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
            source_id: IngestIdentifier::Npm,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            stage_idempotency_key: None,
            detail: RecoverableIngestRefusalDetail::UpstreamPackageNotFound {
                source_id: IngestIdentifier::Npm,
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
    let sample_ingest_err_2 =
        IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
            source_id: IngestIdentifier::Npm,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            stage_idempotency_key: None,
            detail: RecoverableIngestRefusalDetail::UpstreamPackageNotFound {
                source_id: IngestIdentifier::Npm,
            },
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
    let dead_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xBB_u8; 64]),
    });
    let cases = [
        (
            IngestPortContractError::MissingFaultScenarioMember {
                scenario: IngestUpstreamFaultScenario::PersistentOutageExhausted,
            },
            false,
            IngestUpstreamFaultScenario::PersistentOutageExhausted.name(),
        ),
        (
            IngestPortContractError::EmptyVerificationCorpus {
                missing_operation: IngestOperationKind::BindEscrowProvenance,
            },
            false,
            IngestOperationKind::BindEscrowProvenance.name(),
        ),
        (
            IngestPortContractError::CorpusProductConstruction(
                IngestDeclarationError::LiveAssetRootListedAsDead {
                    asset_root: dead_root,
                },
            ),
            true,
            "corpus",
        ),
        (
            IngestPortContractError::ProducerContract(
                IngestProducerContractError::OutputRelationViolated {
                    operation_kind: IngestOperationKind::FetchUpstreamTarball,
                    expected_output_slot: IngestOutputSlot::VerifiedUpstreamTarball,
                },
            ),
            true,
            IngestOutputSlot::VerifiedUpstreamTarball.name(),
        ),
        (
            IngestPortContractError::ConsumerContract(
                IngestConsumerContractError::OutOfBoundsPlanAdmitted {
                    operation_kind: IngestOperationKind::VerifyReleaseAttestation,
                },
            ),
            true,
            IngestOperationKind::VerifyReleaseAttestation.name(),
        ),
        (
            IngestPortContractError::UnexpectedInvocationFailure {
                check: IngestPortContractCheck::VerifiedImmutableTarballFetch,
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                error: Box::new(sample_ingest_err),
            },
            true,
            IngestPortContractCheck::VerifiedImmutableTarballFetch.name(),
        ),
        (
            IngestPortContractError::ExpectedRefusalAdmitted {
                check: IngestPortContractCheck::UpstreamAbsenceNotFound,
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                output_slot: IngestOutputSlot::VerifiedUpstreamTarball,
            },
            false,
            IngestOutputSlot::VerifiedUpstreamTarball.name(),
        ),
        (
            IngestPortContractError::WrongFailureClassification {
                check: IngestPortContractCheck::OpaqueMemberSourcePreservation,
                expected_disposition: IngestDisposition::PreEffectFailure,
                actual_disposition: IngestDisposition::ValueRefusal,
                error: Box::new(sample_ingest_err_2),
            },
            true,
            IngestDisposition::PreEffectFailure.name(),
        ),
        (
            IngestPortContractError::OutputConformanceViolation {
                check: IngestPortContractCheck::VerifiedP256AndP384Attestations,
                operation_kind: IngestOperationKind::VerifyReleaseAttestation,
            },
            false,
            IngestPortContractCheck::VerifiedP256AndP384Attestations.name(),
        ),
    ];

    // Act
    let results: Vec<(String, bool, bool, &str)> = cases
        .iter()
        .map(|(err, expect_source, expected_token)| {
            (
                err.to_string(),
                err.source().is_some(),
                *expect_source,
                *expected_token,
            )
        })
        .collect();

    // Assert
    for (rendered, has_source, expect_source, expected_token) in results {
        assert!(
            rendered.contains(expected_token),
            "expected '{expected_token}' in '{rendered}'"
        );
        assert_eq!(has_source, expect_source);
    }
} // port_contract_error_display_and_source_cover_all_nine_variants
