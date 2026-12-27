//! Unit tests covering quota/eviction pressure, `EnforceQuotaEviction`, `InspectCachePolicy`, and tarball ceiling bounds for [`super`].

use std::num::NonZeroU64;

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use cas_port::declaration::{
    CasEvictionFormDescriptor, CasFinalityMode, CasNonZeroQuotaBytesParams, CasOperationKind,
    CasPinFormDescriptor, CasQuotaBytes, CasQuotaFormDescriptor, CasTarballByteLimit,
    CasTarballByteLimitConstructorParams,
};
use cas_port::error::{CasDisposition, CasRefusalDetail};
use cas_port::port::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasEnforceQuotaEvictionInput,
    CasInput, CasInspectCachePolicyInput, CasInvocationEnvelope, CasOperationInput, CasOutput,
    CasPortParams, CasProjectPinSlot, ICasPort,
};
use filesystem_port::port_substitute::FilesystemSubstituteState;
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentId, DeploymentIdConstructorParams,
    DeploymentIdFormDescriptor, DeploymentIdView,
};
use protocol_products::merkle_commitment::MerkleCodecKind;
use storage_port::port_substitute::StorageSubstituteServiceState;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::settings::{
    FilesystemCasCallDeadline, FilesystemCasConcurrencyLimit, FilesystemCasPinCardinalityLimit,
    FilesystemCasRootPath, FilesystemCasRootPathParams, FilesystemCasSettings,
    FilesystemCasSettingsParams, FilesystemCasStagingSubdir,
};

use super::test::{
    make_ct_merkle_hashing_deps, make_public_ticket, make_stage_key, make_wired_deps,
};
use super::test_operations::{build_verified_ct_merkle_fixture, make_test_plan};
use super::{
    FILESYSTEM_CAS_TRACING_TARGET, FilesystemCasAdapterConstructorParamsOverrides,
    build_filesystem_cas_adapter,
};

fn make_dep(fill: u8) -> DeploymentId {
    DeploymentId::try_new(DeploymentIdConstructorParams {
        form_descriptor: DeploymentIdFormDescriptor::CanonicalBytes64,
        view: DeploymentIdView {
            bytes: [fill.max(1); BYTES64_IDENTIFIER_BYTES],
        },
    })
    .expect("valid deployment id")
}

/// Covers: PR-04, XA-04, RO-04, RO-05@v2, BRANCH-INVOKE-COMMIT-ARTIFACT-REFUSE-SYMLINK-STREAM-CEILING-OR-MERKLE-MISMATCH
/// Contract: CommitArtifact refuses tarballs exceeding max_tarball_bytes, emits max_tarball_bytes telemetry, and recovers SingleUseWrapper by move.
/// Arrange: 512-byte verified CT-MERKLE-512-4K-V1 fixture, FilesystemCasAdapter with 256-byte max_tarball_byte_limit, public SingleUseWrapper ticket, and armed telemetry capture.
/// Act: invoke CommitArtifact with the 512-byte tarball.
/// Assert: returns ValueRefusal with TarballByteLengthExceedsLimit, recovers SingleUseWrapper by move, and emits max_tarball_bytes telemetry.
#[test]
fn commit_artifact_refuses_tarball_above_ceiling_and_emits_bound_telemetry() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio current_thread runtime must build");
    let hashing_deps = make_ct_merkle_hashing_deps();
    let fixture = build_verified_ct_merkle_fixture(
        &hashing_deps,
        &[0xAA_u8; 512],
        MerkleCodecKind::FieldFrame,
        512,
    );
    let root_path = FilesystemCasRootPath::try_new(FilesystemCasRootPathParams {
        raw: "/var/lib/chaintorrent/ceiling-cas".to_owned(),
    })
    .expect("valid root");
    let small_limit = CasTarballByteLimit::try_new(CasTarballByteLimitConstructorParams {
        max_tarball_bytes: 256,
    })
    .expect("valid 256B limit");
    let settings = FilesystemCasSettings::try_new(FilesystemCasSettingsParams {
        cas_root_path: root_path,
        staging_subdir: FilesystemCasStagingSubdir::default_staging(),
        quota_form: CasQuotaFormDescriptor::UnboundedRetention,
        eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
        max_tarball_byte_limit: small_limit,
        call_deadline: FilesystemCasCallDeadline::default_deadline(),
        concurrency_limit: FilesystemCasConcurrencyLimit::default_limit(),
        pin_cardinality_limit: FilesystemCasPinCardinalityLimit::default_limit(),
    })
    .expect("valid settings");
    let adapter = build_filesystem_cas_adapter(
        make_wired_deps(
            FilesystemSubstituteState::Healthy,
            StorageSubstituteServiceState::Operational {
                initial_fencing_floor: None,
            },
        ),
        FilesystemCasAdapterConstructorParamsOverrides {
            settings: Some(settings),
            ..FilesystemCasAdapterConstructorParamsOverrides::default()
        },
    );
    let expected_ticket = make_public_ticket(b"ceiling-ticket");
    let guard = arm(ArmCaptureParams {
        targets: vec![FILESYSTEM_CAS_TRACING_TARGET.to_owned()],
        max_records: 64,
    });

    // Act
    let err = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::CommitArtifact,
                    Some(CasFinalityMode::Resumable),
                    CasQuotaFormDescriptor::UnboundedRetention,
                    CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 11),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                        target_root: fixture.target_root,
                        tarball_outboard: fixture.tarball_outboard,
                        tarball_slices: fixture.tarball_slices,
                        commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                        pin_slot: CasProjectPinSlot {
                            pin_form: CasPinFormDescriptor::Unpinned,
                            project_pin_id: None,
                        },
                    }),
                    single_use_ticket: Some(make_public_ticket(b"ceiling-ticket")),
                })),
            },
        ))
        .expect_err("oversized tarball must be refused");
    let captured = guard.finish();

    // Assert
    assert_eq!(err.disposition(), CasDisposition::ValueRefusal);
    assert!(matches!(
        err.refusal_detail(),
        Some(CasRefusalDetail::TarballByteLengthExceedsLimit {
            actual_bytes: 512,
            ..
        })
    ));
    assert_eq!(
        err.into_recovery_split().unconsumed_single_use_ticket,
        Some(expected_ticket)
    );
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("setting") == Some("max_tarball_bytes"))
    );
} // commit_artifact_refuses_tarball_above_ceiling_and_emits_bound_telemetry

/// Covers: PR-05, XA-03@v3, RO-04, RO-05@v2, BRANCH-INVOKE-COMMIT-ARTIFACT-QUOTA-AND-EVICTION-PRESSURE, BRANCH-INVOKE-ENFORCE-QUOTA-EVICTION-AND-INSPECT-POLICY
/// Contract: Bounded plaintext quota evicts unpinned LRU entries, records non-re-authorizable eviction warnings, and reports basis-point hit rate on InspectCachePolicy.
/// Arrange: two 64-byte verified fixtures (first non-re-authorizable) and a FilesystemCasAdapter configured with a 128-byte BoundedBytes quota.
/// Act: commit both fixtures, invoke EnforceQuotaEviction for 32 bytes headroom, and invoke InspectCachePolicy.
/// Assert: first fixture is evicted with one eviction warning record and InspectCachePolicy reports 1 retained artifact with 64 bytes headroom.
#[test]
fn quota_eviction_pressure_and_inspect_cache_policy() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio current_thread runtime must build");
    let hashing_deps = make_ct_merkle_hashing_deps();
    let f_a = build_verified_ct_merkle_fixture(
        &hashing_deps,
        &[0x11_u8; 64],
        MerkleCodecKind::FieldFrame,
        64,
    );
    let f_b = build_verified_ct_merkle_fixture(
        &hashing_deps,
        &[0x22_u8; 64],
        MerkleCodecKind::FieldFrame,
        64,
    );
    let quota_128 = CasQuotaFormDescriptor::BoundedBytes {
        max_retained_bytes: CasQuotaBytes::from_non_zero(CasNonZeroQuotaBytesParams {
            max_retained_bytes: NonZeroU64::new(128).expect("128 non-zero"),
        }),
    };
    let root_path = FilesystemCasRootPath::try_new(FilesystemCasRootPathParams {
        raw: "/var/lib/chaintorrent/quota-cas".to_owned(),
    })
    .expect("valid root");
    let settings = FilesystemCasSettings::try_new(FilesystemCasSettingsParams {
        cas_root_path: root_path,
        staging_subdir: FilesystemCasStagingSubdir::default_staging(),
        quota_form: quota_128,
        eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
        max_tarball_byte_limit: CasTarballByteLimit::try_new(
            CasTarballByteLimitConstructorParams {
                max_tarball_bytes: 128,
            },
        )
        .expect("128B limit valid"),
        call_deadline: FilesystemCasCallDeadline::default_deadline(),
        concurrency_limit: FilesystemCasConcurrencyLimit::default_limit(),
        pin_cardinality_limit: FilesystemCasPinCardinalityLimit::default_limit(),
    })
    .expect("valid settings");
    let adapter = build_filesystem_cas_adapter(
        make_wired_deps(
            FilesystemSubstituteState::Healthy,
            StorageSubstituteServiceState::Operational {
                initial_fencing_floor: None,
            },
        ),
        FilesystemCasAdapterConstructorParamsOverrides {
            settings: Some(settings),
            ..FilesystemCasAdapterConstructorParamsOverrides::default()
        },
    );
    let lru_warn = CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning;

    // Act
    let _ = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::CommitArtifact,
                    Some(CasFinalityMode::Resumable),
                    quota_128,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 31),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                        target_root: f_a.target_root.clone(),
                        tarball_outboard: f_a.tarball_outboard.clone(),
                        tarball_slices: f_a.tarball_slices.clone(),
                        commit_provenance:
                            CasCommitProvenanceInput::AuthorizedCiphertextDecryption {
                                deployment_id: make_dep(0x31),
                                reauthorizable_after_eviction: false,
                            },
                        pin_slot: CasProjectPinSlot {
                            pin_form: CasPinFormDescriptor::Unpinned,
                            project_pin_id: None,
                        },
                    }),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect("commit f_a succeeds");

    let _ = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::CommitArtifact,
                    Some(CasFinalityMode::Resumable),
                    quota_128,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 32),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                        target_root: f_b.target_root.clone(),
                        tarball_outboard: f_b.tarball_outboard.clone(),
                        tarball_slices: f_b.tarball_slices.clone(),
                        commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                        pin_slot: CasProjectPinSlot {
                            pin_form: CasPinFormDescriptor::Unpinned,
                            project_pin_id: None,
                        },
                    }),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect("commit f_b succeeds");

    let evict_out = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::EnforceQuotaEviction,
                    Some(CasFinalityMode::Resumable),
                    quota_128,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 33),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::EnforceQuotaEviction(
                        CasEnforceQuotaEvictionInput {
                            required_headroom_bytes: 32,
                        },
                    ),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect("eviction succeeds");

    let inspect_out = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::InspectCachePolicy,
                    None,
                    quota_128,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 34),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::InspectCachePolicy(
                        CasInspectCachePolicyInput {},
                    ),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect("inspect succeeds");

    // Assert
    match evict_out {
        CasOutput::EnforceQuotaEviction(out) => {
            assert_eq!(out.cache_policy_report.evicted_artifact_count, 1);
            assert_eq!(out.cache_policy_report.eviction_warnings.len(), 1);
            assert_eq!(
                out.cache_policy_report.eviction_warnings[0].evicted_root,
                f_a.verified_root
            );
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::ServeHit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::InspectCachePolicy(_) => panic!("expected EnforceQuotaEviction output"),
    }
    match inspect_out {
        CasOutput::InspectCachePolicy(out) => {
            assert!(out.cache_policy_report.validate().is_ok());
            assert_eq!(out.cache_policy_report.retained_artifact_count, 1);
            assert_eq!(out.cache_policy_report.retained_plaintext_bytes, 64);
            assert_eq!(
                out.cache_policy_report.available_quota_headroom_bytes,
                Some(64)
            );
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::ServeHit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::EnforceQuotaEviction(_) => panic!("expected InspectCachePolicy output"),
    }
} // quota_eviction_pressure_and_inspect_cache_policy
