//! Unit tests for `<InMemoryIngestPortSubstitute as IIngestPort>::invoke` transient retry exhaustion, tarball fetch refusal, and immutable-serve branches.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use package_host_port::declaration::{
    INTEGRITY_SHA512_BYTE_LENGTH, PackageIntegrityDigestConstructorParamsOverrides,
    PackageNameConstructorParamsOverrides, ValidatedPackageAliasKeyParamsOverrides,
    build_package_alias_key, build_package_integrity_digest, build_package_name,
};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, CtMerkle512RootConstructorParamsOverrides, build_ct_merkle_512_root,
};

use crate::declaration::{
    DecodeUpstreamTarballParams, IngestCallBudgetConstructorParamsOverrides,
    IngestDeclarationError, IngestIdentifier, IngestOperationKind, IngestStagePlanParamsOverrides,
    IngestTransientFailureKind, TarballFetchRequestViewOverrides, UpstreamTarballFormDescriptor,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, UpstreamTarballView,
    VerifiedUpstreamTarballViewOverrides, build_ingest_call_budget,
    build_upstream_tarball_size_ceiling, build_verified_upstream_tarball_view,
};
use crate::error::{
    IngestError, RecoverableIngestRefusalDetail, RecoverableRefusalIngestErrorParams,
};
use crate::port::{IIngestPort, IngestOutput};

use super::interface::IngestSubstituteTarballBehavior;
use super::mock::{
    InMemoryIngestPortSubstituteConstructorParamsOverrides,
    IngestSubstituteTarballFixtureOverrides, build_in_memory_ingest_port_substitute,
    build_ingest_substitute_tarball_fixture,
};
use super::test::poll_send_future;
use super::test_invoke::{build_tarball_call, expected_recoverable_error};

/// Covers: FF-01, PC-02, BRANCH-INVOKE-TARBALL-FETCH-NOT-FOUND-OR-FAULT
/// Contract: tarball fetch refuses unhosted aliases (`UpstreamPackageNotFound`), per-fixture faults (`MutableHeaders`, `ZeroByteBody`, `TruncatedStream`, `OversizedPayload`, `CorruptedCommitment`), dead-marked roots (`TarballCommitmentMismatch`), over-ceiling `ServeImmutable` (`TarballByteBoundViolation`), and mismatched lockfile `sha512` (`TarballIntegrityMismatch`) with `ValueRefusal`.
/// Arrange: substitutes covering unhosted alias, all 5 fault behaviors, dead-marked root, over-ceiling tarball bytes, and mismatched expected lockfile integrity.
/// Act: invoke `FetchUpstreamTarball` against each configuration.
/// Assert: every case returns its exact expected whole `IngestError`.
#[test]
fn invoke_refuses_tarball_not_found_faults_dead_root_ceiling_and_integrity_mismatch()
-> Result<(), String> {
    // Arrange
    let base_fixture =
        build_ingest_substitute_tarball_fixture(IngestSubstituteTarballFixtureOverrides::default());
    let corrupted_root = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0xCC_u8; BYTES64_IDENTIFIER_BYTES]),
    });
    let default_ceiling = build_upstream_tarball_size_ceiling(
        UpstreamTarballSizeCeilingConstructorParamsOverrides::default(),
    );
    let small_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(1_024),
        });
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let absent_alias = build_package_alias_key(ValidatedPackageAliasKeyParamsOverrides {
        package_name: Some(build_package_name(PackageNameConstructorParamsOverrides {
            name: Some("missing-pkg".to_owned()),
        })),
        ..ValidatedPackageAliasKeyParamsOverrides::default()
    });
    let bad_digest =
        build_package_integrity_digest(PackageIntegrityDigestConstructorParamsOverrides {
            digest_bytes: Some([0xF1_u8; INTEGRITY_SHA512_BYTE_LENGTH]),
            ..PackageIntegrityDigestConstructorParamsOverrides::default()
        });

    let cases = [
        (
            "unhosted_alias",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
            ),
            build_tarball_call(
                IngestStagePlanParamsOverrides::default(),
                TarballFetchRequestViewOverrides {
                    alias_key: Some(absent_alias),
                    ..TarballFetchRequestViewOverrides::default()
                },
                IdempotencyScopeKind::StageExecution,
            ),
            RecoverableIngestRefusalDetail::UpstreamPackageNotFound {
                source_id: IngestIdentifier::Npm,
            },
        ),
        (
            "mutable_headers",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides {
                    hosted_tarballs: Some(vec![build_ingest_substitute_tarball_fixture(
                        IngestSubstituteTarballFixtureOverrides {
                            behavior: Some(IngestSubstituteTarballBehavior::MutableHeaders),
                            ..IngestSubstituteTarballFixtureOverrides::default()
                        },
                    )]),
                    ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
                },
            ),
            build_tarball_call(
                IngestStagePlanParamsOverrides::default(),
                TarballFetchRequestViewOverrides::default(),
                IdempotencyScopeKind::StageExecution,
            ),
            RecoverableIngestRefusalDetail::MutableUpstreamResponse {
                source_id: IngestIdentifier::Npm,
            },
        ),
        (
            "zero_byte_body",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides {
                    hosted_tarballs: Some(vec![build_ingest_substitute_tarball_fixture(
                        IngestSubstituteTarballFixtureOverrides {
                            behavior: Some(IngestSubstituteTarballBehavior::ZeroByteBody),
                            ..IngestSubstituteTarballFixtureOverrides::default()
                        },
                    )]),
                    ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
                },
            ),
            build_tarball_call(
                IngestStagePlanParamsOverrides::default(),
                TarballFetchRequestViewOverrides::default(),
                IdempotencyScopeKind::StageExecution,
            ),
            RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                actual_bytes: 0,
                declared_content_length: Some(0),
                ceiling: default_ceiling,
            },
        ),
        (
            "truncated_stream",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides {
                    hosted_tarballs: Some(vec![build_ingest_substitute_tarball_fixture(
                        IngestSubstituteTarballFixtureOverrides {
                            behavior: Some(IngestSubstituteTarballBehavior::TruncatedStream {
                                delivered_bytes: 4,
                                declared_content_length: 64,
                            }),
                            ..IngestSubstituteTarballFixtureOverrides::default()
                        },
                    )]),
                    ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
                },
            ),
            build_tarball_call(
                IngestStagePlanParamsOverrides::default(),
                TarballFetchRequestViewOverrides::default(),
                IdempotencyScopeKind::StageExecution,
            ),
            RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                actual_bytes: 4,
                declared_content_length: Some(64),
                ceiling: default_ceiling,
            },
        ),
        (
            "oversized_payload",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides {
                    hosted_tarballs: Some(vec![build_ingest_substitute_tarball_fixture(
                        IngestSubstituteTarballFixtureOverrides {
                            behavior: Some(IngestSubstituteTarballBehavior::OversizedPayload {
                                declared_bytes: 999_999,
                            }),
                            ..IngestSubstituteTarballFixtureOverrides::default()
                        },
                    )]),
                    ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
                },
            ),
            build_tarball_call(
                IngestStagePlanParamsOverrides::default(),
                TarballFetchRequestViewOverrides::default(),
                IdempotencyScopeKind::StageExecution,
            ),
            RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                actual_bytes: 999_999,
                declared_content_length: Some(999_999),
                ceiling: default_ceiling,
            },
        ),
        (
            "corrupted_commitment",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides {
                    hosted_tarballs: Some(vec![build_ingest_substitute_tarball_fixture(
                        IngestSubstituteTarballFixtureOverrides {
                            behavior: Some(IngestSubstituteTarballBehavior::CorruptedCommitment {
                                corrupted_root,
                                expected_root: Some(base_fixture.tarball.asset_root),
                            }),
                            ..IngestSubstituteTarballFixtureOverrides::default()
                        },
                    )]),
                    ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
                },
            ),
            build_tarball_call(
                IngestStagePlanParamsOverrides::default(),
                TarballFetchRequestViewOverrides::default(),
                IdempotencyScopeKind::StageExecution,
            ),
            RecoverableIngestRefusalDetail::TarballCommitmentMismatch {
                expected_root: Some(base_fixture.tarball.asset_root),
                computed_root: corrupted_root,
                required_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        (
            "dead_marked_root",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides {
                    initial_dead_roots: Some(BTreeSet::from([base_fixture.tarball.asset_root])),
                    ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
                },
            ),
            build_tarball_call(
                IngestStagePlanParamsOverrides::default(),
                TarballFetchRequestViewOverrides::default(),
                IdempotencyScopeKind::StageExecution,
            ),
            RecoverableIngestRefusalDetail::TarballCommitmentMismatch {
                expected_root: None,
                computed_root: base_fixture.tarball.asset_root,
                required_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        (
            "serve_immutable_over_ceiling",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides {
                    hosted_tarballs: Some(vec![build_ingest_substitute_tarball_fixture(
                        IngestSubstituteTarballFixtureOverrides {
                            tarball: Some(build_verified_upstream_tarball_view(
                                VerifiedUpstreamTarballViewOverrides {
                                    tarball_bytes: Some(vec![0xAB_u8; 2_048]),
                                    ..VerifiedUpstreamTarballViewOverrides::default()
                                },
                            )),
                            ..IngestSubstituteTarballFixtureOverrides::default()
                        },
                    )]),
                    ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
                },
            ),
            build_tarball_call(
                IngestStagePlanParamsOverrides {
                    tarball_ceiling: Some(small_ceiling),
                    ..IngestStagePlanParamsOverrides::default()
                },
                TarballFetchRequestViewOverrides::default(),
                IdempotencyScopeKind::StageExecution,
            ),
            RecoverableIngestRefusalDetail::TarballByteBoundViolation {
                actual_bytes: 2_048,
                declared_content_length: Some(2_048),
                ceiling: small_ceiling,
            },
        ),
        (
            "mismatched_lockfile_integrity",
            build_in_memory_ingest_port_substitute(
                InMemoryIngestPortSubstituteConstructorParamsOverrides::default(),
            ),
            build_tarball_call(
                IngestStagePlanParamsOverrides::default(),
                TarballFetchRequestViewOverrides {
                    expected_lockfile_integrity: Some(Some(bad_digest)),
                    ..TarballFetchRequestViewOverrides::default()
                },
                IdempotencyScopeKind::StageExecution,
            ),
            RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
                error: IngestDeclarationError::TarballIntegrityMismatch,
            },
        ),
    ];

    // Act
    let mut outcomes = Vec::with_capacity(cases.len());
    for (name, sub, (p, pay), expected_detail) in cases {
        let actual = poll_send_future(sub.invoke(p, pay))?.unwrap_err();
        let expected = IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
            source_id: IngestIdentifier::Npm,
            operation_kind: IngestOperationKind::FetchUpstreamTarball,
            stage_idempotency_key: Some(key),
            detail: expected_detail,
            unconsumed_single_use_inputs: BTreeMap::new(),
        });
        outcomes.push((name, actual, expected));
    }

    // Assert
    for (name, actual, expected) in outcomes {
        assert_eq!(actual, expected, "tarball refusal case '{name}'");
    }
    Ok(())
} // invoke_refuses_tarball_not_found_faults_dead_root_ceiling_and_integrity_mismatch

/// Covers: FF-01, BRANCH-INVOKE-TARBALL-FETCH-IMMUTABLE-SUCCESS
/// Contract: `invoke` drains fewer than `max_attempts` transient failures and serves the hosted `ServeImmutable` tarball bytes unmodified under `CtMerkle512_4kV1`.
/// Arrange: an operational substitute with 2 transient failures queued and a fetch request with `max_attempts = 3`.
/// Act: invoke `FetchUpstreamTarball` and decode the emitted `UpstreamTarballProduct`.
/// Assert: succeeds with exact unmodified `tarball_bytes`, `asset_root`, and `integrity`, drains the transient queue, and records `total_upstream_attempts == 3`.
#[test]
fn invoke_serves_immutable_tarball_after_transient_recovery_within_budget() -> Result<(), String> {
    // Arrange
    let expected_fixture =
        build_ingest_substitute_tarball_fixture(IngestSubstituteTarballFixtureOverrides::default());
    let sub = build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            transient_failure_sequence: Some(vec![
                IngestTransientFailureKind::ConnectTimeout,
                IngestTransientFailureKind::UpstreamRateLimited,
            ]),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    );
    let (params, payload) = build_tarball_call(
        IngestStagePlanParamsOverrides {
            call_budget: Some(build_ingest_call_budget(
                IngestCallBudgetConstructorParamsOverrides {
                    max_attempts: Some(3),
                    ..IngestCallBudgetConstructorParamsOverrides::default()
                },
            )),
            ..IngestStagePlanParamsOverrides::default()
        },
        TarballFetchRequestViewOverrides::default(),
        IdempotencyScopeKind::StageExecution,
    );

    // Act
    let output = poll_send_future(sub.invoke(params, payload))?.map_err(|e| e.to_string())?;
    let IngestOutput::VerifiedUpstreamTarball(product) = output else {
        return Err("expected VerifiedUpstreamTarball output".to_owned());
    };
    let decoded = product
        .decode_receipt(DecodeUpstreamTarballParams {
            accepted_form: UpstreamTarballFormDescriptor::VerifiedTarball {
                source_id: params.plan_params.source_id,
                namespace: params.plan_params.namespace,
                tarball_ceiling: params.plan_params.tarball_ceiling,
                mutability_posture: params.plan_params.mutability_posture,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        })
        .map_err(|e| e.to_string())?;
    let UpstreamTarballView::VerifiedTarball(verified) = decoded else {
        return Err("expected VerifiedTarball view".to_owned());
    };
    let snap = sub.snapshot();

    // Assert
    assert_eq!(verified, expected_fixture.tarball);
    assert!(snap.remaining_transient_failures.is_empty());
    assert_eq!(snap.total_upstream_attempts, 3);
    assert_eq!(snap.total_invocations, 1);
    Ok(())
} // invoke_serves_immutable_tarball_after_transient_recovery_within_budget

/// Covers: FF-01, BRANCH-INVOKE-TRANSIENT-QUEUE-EXHAUSTS-CALL-BUDGET
/// Contract: when queued transient failures meet or exceed `call_budget.max_attempts`, `invoke` drains `max_attempts` items in FIFO order, adds `max_attempts` to `total_upstream_attempts`, and returns `PreEffectFailure` `TransientUpstreamExhausted`.
/// Arrange: an operational substitute with 3 queued transient failures and a call budget with `max_attempts = 2`.
/// Act: invoke a tarball fetch call.
/// Assert: returns the exact whole `IngestError` (`TransientUpstreamExhausted`, `last_failure == UpstreamRateLimited`, `attempts_made == 2`), `total_upstream_attempts == 2`, and 1 remaining queued failure (`UpstreamGatewayUnavailable`).
#[test]
fn invoke_exhausts_call_budget_when_transient_queue_reaches_max_attempts() -> Result<(), String> {
    // Arrange
    let budget = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
        max_attempts: Some(2),
        ..IngestCallBudgetConstructorParamsOverrides::default()
    });
    let sub = build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            transient_failure_sequence: Some(vec![
                IngestTransientFailureKind::ConnectTimeout,
                IngestTransientFailureKind::UpstreamRateLimited,
                IngestTransientFailureKind::UpstreamGatewayUnavailable,
            ]),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    );
    let (params, payload) = build_tarball_call(
        IngestStagePlanParamsOverrides {
            call_budget: Some(budget),
            ..IngestStagePlanParamsOverrides::default()
        },
        TarballFetchRequestViewOverrides::default(),
        IdempotencyScopeKind::StageExecution,
    );
    let expected = expected_recoverable_error(
        IngestOperationKind::FetchUpstreamTarball,
        payload.stage_idempotency_key,
        RecoverableIngestRefusalDetail::TransientUpstreamExhausted {
            last_failure: IngestTransientFailureKind::UpstreamRateLimited,
            attempts_made: 2,
            budget,
        },
    );

    // Act
    let err = poll_send_future(sub.invoke(params, payload))?.unwrap_err();
    let snap = sub.snapshot();

    // Assert
    assert_eq!(err, expected);
    assert_eq!(snap.total_upstream_attempts, 2);
    assert_eq!(
        snap.remaining_transient_failures,
        vec![IngestTransientFailureKind::UpstreamGatewayUnavailable]
    );
    Ok(())
} // invoke_exhausts_call_budget_when_transient_queue_reaches_max_attempts
