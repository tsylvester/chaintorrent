//! Fixture builder and lifecycle operation tests covering commit, finalize, compensate, serve hit, pin cardinality, and fencing replay for [`super`].

use boundary_wrappers::idempotency_primitives::{FencingToken, IdempotencyScopeKind};
use cas_port::call::CasVerifiedTarballFixture;
use cas_port::declaration::{
    CasCiphertextIsolationForm, CasEvictionFormDescriptor, CasFinalityMode,
    CasHitAccessBoundaryForm, CasOperationKind, CasPinFormDescriptor, CasProjectPinId,
    CasProjectPinIdConstructorParams, CasQuotaFormDescriptor, CasStagePlanParams,
    CasSymlinkPolicyForm,
};
use cas_port::error::CasRefusalDetail;
use cas_port::port::{
    CasCallPayload, CasCommitArtifactInput, CasCommitProvenanceInput, CasCommitVisibility,
    CasCompensateCommitInput, CasCompensationOutcomeKind, CasFinalizeCommitInput, CasInput,
    CasInvocationEnvelope, CasOperationInput, CasOutput, CasPinProjectInput, CasPortParams,
    CasProjectPinSlot, CasServeHitInput, CasUnpinProjectInput, ICasPort,
};
use filesystem_port::port_substitute::FilesystemSubstituteState;
use hashing_port::call::{HashingCallDeps, HashingCallParams, call_hashing};
use hashing_port::declaration::{
    HashingByteInputForm, HashingByteInputProduct, HashingByteInputProductConstructorParams,
    HashingByteInputRole, HashingByteInputView, HashingIdentifier, HashingInput, HashingOutput,
    HashingSliceRangeForm, HashingSliceRangeProduct, HashingSliceRangeProductConstructorParams,
    HashingSliceRangeView, HashingStagePlanParams,
};
use hashing_port::port::{HashingInvocationEnvelope, HashingPortPayload};
use protocol_products::deployment_identity::BYTES64_IDENTIFIER_BYTES;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, DecodeMerkleRootParams, MerkleCodecKind, MerkleRootForm, MerkleRootNarrowing,
    MerkleRootView,
};
use storage_port::port_substitute::StorageSubstituteServiceState;
use telemetry_capture::capture::{ArmCaptureParams, arm};

use crate::settings::{
    FilesystemCasCallDeadline, FilesystemCasConcurrencyLimit, FilesystemCasConcurrencyLimitParams,
    FilesystemCasPinCardinalityLimit, FilesystemCasPinCardinalityLimitParams,
    FilesystemCasRootPath, FilesystemCasRootPathParams, FilesystemCasSettings,
    FilesystemCasSettingsParams, FilesystemCasStagingSubdir,
};

use super::test::{make_ct_merkle_hashing_deps, make_stage_key, make_wired_deps};
use super::{
    FILESYSTEM_CAS_TRACING_TARGET, FilesystemCasAdapterConstructorParamsOverrides,
    build_default_cas_settings, build_filesystem_cas_adapter,
};

pub(super) fn build_verified_ct_merkle_fixture(
    hashing_deps: &HashingCallDeps,
    payload: &[u8],
    codec_kind: MerkleCodecKind,
    slice_chunk_size: usize,
) -> CasVerifiedTarballFixture {
    let key = make_stage_key(IdempotencyScopeKind::StageExecution, 91);
    let max_bytes = u32::try_from(payload.len()).unwrap_or(u32::MAX).max(1);
    let byte_prod = HashingByteInputProduct::try_new(HashingByteInputProductConstructorParams {
        form: HashingByteInputForm {
            input_role: HashingByteInputRole::AsServedPlaintext,
            max_payload_bytes: max_bytes,
        },
        view: HashingByteInputView {
            input_role: HashingByteInputRole::AsServedPlaintext,
            payload_bytes: payload.to_vec(),
        },
    })
    .expect("valid byte input product");

    let commit_out = call_hashing(
        hashing_deps,
        HashingCallParams {
            identifier: HashingIdentifier::CtMerkle,
            plan_params: HashingStagePlanParams::CommitMerkle {
                target_root_form: MerkleRootForm::PlaintextPublic { codec_kind },
                emit_outboard: true,
            },
        },
        HashingPortPayload {
            idempotency_key: key,
            envelope: HashingInvocationEnvelope::Fresh(HashingInput::CommitMerkle {
                payload_bytes: byte_prod.clone(),
                verification_secret: None,
            }),
        },
    )
    .expect("ct-merkle commit must succeed");

    let (target_root, outboard_opt) = match commit_out {
        HashingOutput::CommitMerkle { root, outboard } => (root, outboard),
        HashingOutput::ExtractVerifiedSlice { .. }
        | HashingOutput::VerifySliceProof { .. }
        | HashingOutput::AnswerCustodyChallenge { .. }
        | HashingOutput::AuditCustodyResponse { .. }
        | HashingOutput::DigestBytes64 { .. }
        | HashingOutput::ExpandXof { .. } => panic!("expected CommitMerkle output"),
    };
    let tarball_outboard = outboard_opt.expect("outboard requested");
    let decoded_root = target_root
        .decode_receipt(DecodeMerkleRootParams {
            accepted_form: MerkleRootForm::PlaintextPublic { codec_kind },
        })
        .expect("root decode valid");
    let merkle_root = match decoded_root.view {
        MerkleRootView::PlaintextPublic { root } => root,
        MerkleRootView::PlaintextKeyed { .. }
        | MerkleRootView::PlaintextAbsent
        | MerkleRootView::Ciphertext { .. }
        | MerkleRootView::Sidecar { .. }
        | MerkleRootView::ClaimSet { .. } => panic!("expected PlaintextPublic root"),
    };
    let verified_root: CtMerkle512Root = match merkle_root.into_narrowing() {
        MerkleRootNarrowing::CtMerkle512_4kV1(ct) => ct,
        MerkleRootNarrowing::Blake3Bao1k(_) => panic!("expected CtMerkle512_4kV1"),
    };

    let mut slices = Vec::new();
    let chunk = slice_chunk_size.max(1);
    let mut offset = 0_usize;
    while offset < payload.len() || (payload.is_empty() && slices.is_empty()) {
        let len = payload.len().saturating_sub(offset).min(chunk);
        let len_u32 = u32::try_from(len).expect("len fits u32");
        let max_slice = len_u32.max(1);
        let range = HashingSliceRangeProduct::try_new(HashingSliceRangeProductConstructorParams {
            form: HashingSliceRangeForm {
                max_slice_bytes: max_slice,
            },
            view: HashingSliceRangeView {
                slice_start: u64::try_from(offset).expect("offset fits u64"),
                slice_byte_length: len_u32,
            },
        })
        .expect("valid slice range");
        let slice_out = call_hashing(
            hashing_deps,
            HashingCallParams {
                identifier: HashingIdentifier::CtMerkle,
                plan_params: HashingStagePlanParams::ExtractVerifiedSlice {
                    max_slice_bytes: max_slice,
                },
            },
            HashingPortPayload {
                idempotency_key: key,
                envelope: HashingInvocationEnvelope::Fresh(HashingInput::ExtractVerifiedSlice {
                    object_bytes: byte_prod.clone(),
                    outboard: tarball_outboard.clone(),
                    slice_range: range,
                    verification_secret: None,
                }),
            },
        )
        .expect("slice extraction valid");
        if let HashingOutput::ExtractVerifiedSlice { verified_slice } = slice_out {
            slices.push(verified_slice);
        }
        if payload.is_empty() {
            break;
        }
        offset = offset.saturating_add(len);
    }

    CasVerifiedTarballFixture {
        codec_kind,
        verified_root,
        target_root,
        tarball_outboard,
        tarball_slices: slices,
        tarball_byte_length: u64::try_from(payload.len()).expect("len fits u64"),
    }
}

fn make_pin(fill: u8) -> CasProjectPinId {
    CasProjectPinId::try_new(CasProjectPinIdConstructorParams {
        bytes: [fill.max(1); BYTES64_IDENTIFIER_BYTES],
    })
    .expect("valid pin")
}

pub(super) fn make_test_plan(
    operation: CasOperationKind,
    requested_finality: Option<CasFinalityMode>,
    quota_form: CasQuotaFormDescriptor,
    eviction_form: CasEvictionFormDescriptor,
) -> CasStagePlanParams {
    let comp = requested_finality == Some(CasFinalityMode::Compensable);
    CasStagePlanParams {
        operation,
        requested_finality,
        finalizer_wired: comp,
        compensation_wired: comp,
        admit_crash_repetition: false,
        quota_form,
        eviction_form,
        symlink_policy: CasSymlinkPolicyForm::ZeroSymlinks,
        ciphertext_isolation: CasCiphertextIsolationForm::IndependentFromSeedHostObligations,
        hit_access_boundary: CasHitAccessBoundaryForm::LocalRetainedZeroRemoteZeroAuth,
        declared_tarball_byte_ceiling: None,
    }
}

/// Covers: PR-04, PR-05, PR-06, XA-03@v3, RO-04, RO-05@v2, BRANCH-INVOKE-COMMIT-ARTIFACT-ATOMIC-TEMP-THEN-RENAME-SUCCESS, BRANCH-INVOKE-FINALIZE-AND-COMPENSATE-COMMIT, BRANCH-INVOKE-SERVE-HIT-ZERO-NETWORK-LOCAL-ONLY, BRANCH-INVOKE-PIN-AND-UNPIN-PROJECT, BRANCH-INVOKE-STAGE-KEY-LEASE-FENCING-AND-REPLAY
/// Contract: Adapter commits provisional and finalized tarballs, enforces pin cardinality ceiling with max_pinned_projects_per_root telemetry, serves hits locally, and replays settled keys with monotonic fencing.
/// Arrange: verified CT-MERKLE-512-4K-V1 fixture, FilesystemCasAdapter with max_pinned_projects_per_root == 1, and armed telemetry capture.
/// Act: run provisional commit, compensate, re-commit, finalize, serve hit, pin(1), pin(2 refused), unpin(1), and ResumeByKey replay with a superseding FencingToken.
/// Assert: provisional visibility, compensation, finalization, local hit, LiveProjectPinConflict with max_pinned_projects_per_root telemetry, and advanced fencing replay all conform.
#[test]
fn lifecycle_commit_finalize_compensate_serve_pin_limit_and_fencing_replay() {
    // Arrange
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("tokio current_thread runtime must build");
    let hashing_deps = make_ct_merkle_hashing_deps();
    let fixture = build_verified_ct_merkle_fixture(
        &hashing_deps,
        b"chaintorrent-tarball-payload-bytes-v1",
        MerkleCodecKind::FieldFrame,
        16,
    );
    let root_path = FilesystemCasRootPath::try_new(FilesystemCasRootPathParams {
        raw: "/var/lib/chaintorrent/lifecycle-cas".to_owned(),
    })
    .expect("valid root");
    let settings = FilesystemCasSettings::try_new(FilesystemCasSettingsParams {
        cas_root_path: root_path,
        staging_subdir: FilesystemCasStagingSubdir::default_staging(),
        quota_form: CasQuotaFormDescriptor::UnboundedRetention,
        eviction_form: CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
        max_tarball_byte_limit: build_default_cas_settings().max_tarball_byte_limit(),
        call_deadline: FilesystemCasCallDeadline::default_deadline(),
        concurrency_limit: FilesystemCasConcurrencyLimit::try_new(
            FilesystemCasConcurrencyLimitParams {
                max_concurrent_commits: 1,
            },
        )
        .expect("1 permit valid"),
        pin_cardinality_limit: FilesystemCasPinCardinalityLimit::try_new(
            FilesystemCasPinCardinalityLimitParams {
                max_pinned_projects_per_root: 1,
            },
        )
        .expect("1 pin limit valid"),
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
    let unbounded = CasQuotaFormDescriptor::UnboundedRetention;
    let lru_warn = CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning;
    let guard = arm(ArmCaptureParams {
        targets: vec![FILESYSTEM_CAS_TRACING_TARGET.to_owned()],
        max_records: 128,
    });

    // Act
    let prov = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::CommitArtifact,
                    Some(CasFinalityMode::Compensable),
                    unbounded,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 20),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                        target_root: fixture.target_root.clone(),
                        tarball_outboard: fixture.tarball_outboard.clone(),
                        tarball_slices: fixture.tarball_slices.clone(),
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
        .expect("provisional commit succeeds");

    let comp_out = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::CompensateCommit,
                    Some(CasFinalityMode::Resumable),
                    unbounded,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::SagaCompensation, 21),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::CompensateCommit(
                        CasCompensateCommitInput {
                            target_root: fixture.target_root.clone(),
                        },
                    ),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect("compensation succeeds");

    let commit_key = make_stage_key(IdempotencyScopeKind::StageExecution, 22);
    let _ = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::CommitArtifact,
                    Some(CasFinalityMode::Compensable),
                    unbounded,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: commit_key,
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                        target_root: fixture.target_root.clone(),
                        tarball_outboard: fixture.tarball_outboard.clone(),
                        tarball_slices: fixture.tarball_slices.clone(),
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
        .expect("second provisional commit succeeds");

    let fin_out = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::FinalizeCommit,
                    Some(CasFinalityMode::Resumable),
                    unbounded,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::SagaFinalizer, 23),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::FinalizeCommit(CasFinalizeCommitInput {
                        target_root: fixture.target_root.clone(),
                    }),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect("finalize succeeds");

    let serve_out = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(CasOperationKind::ServeHit, None, unbounded, lru_warn),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 24),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::ServeHit(CasServeHitInput {
                        target_root: fixture.target_root.clone(),
                    }),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect("serve hit succeeds");

    let pin_a = make_pin(0x11);
    let pin_b = make_pin(0x22);
    let _ = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::PinProject,
                    Some(CasFinalityMode::Resumable),
                    unbounded,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 25),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::PinProject(CasPinProjectInput {
                        target_root: fixture.target_root.clone(),
                        pin_slot: CasProjectPinSlot {
                            pin_form: CasPinFormDescriptor::LiveProjectPinned,
                            project_pin_id: Some(pin_a),
                        },
                    }),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect("first pin succeeds");

    let pin_limit_err = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::PinProject,
                    Some(CasFinalityMode::Resumable),
                    unbounded,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 26),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::PinProject(CasPinProjectInput {
                        target_root: fixture.target_root.clone(),
                        pin_slot: CasProjectPinSlot {
                            pin_form: CasPinFormDescriptor::LiveProjectPinned,
                            project_pin_id: Some(pin_b),
                        },
                    }),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect_err("second pin must exceed max_pinned_projects_per_root == 1");

    let _ = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::UnpinProject,
                    Some(CasFinalityMode::Resumable),
                    unbounded,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: make_stage_key(IdempotencyScopeKind::StageExecution, 27),
                recovery_fencing_token: None,
                envelope: CasInvocationEnvelope::Fresh(Box::new(CasInput {
                    operation_input: CasOperationInput::UnpinProject(CasUnpinProjectInput {
                        target_root: fixture.target_root.clone(),
                        pin_slot: CasProjectPinSlot {
                            pin_form: CasPinFormDescriptor::LiveProjectUnpin,
                            project_pin_id: Some(pin_a),
                        },
                    }),
                    single_use_ticket: None,
                })),
            },
        ))
        .expect("unpin succeeds");

    let advanced_tok = FencingToken::initial().advance().expect("advance valid");
    let replayed = rt
        .block_on(adapter.invoke(
            CasPortParams {
                plan_params: make_test_plan(
                    CasOperationKind::CommitArtifact,
                    Some(CasFinalityMode::Compensable),
                    unbounded,
                    lru_warn,
                ),
            },
            CasCallPayload {
                idempotency_key: commit_key,
                recovery_fencing_token: Some(advanced_tok),
                envelope: CasInvocationEnvelope::ResumeByKey,
            },
        ))
        .expect("settled replay with superseding token succeeds");
    let captured = guard.finish();

    // Assert
    assert!(matches!(
        prov,
        CasOutput::CommitArtifact(ref o)
            if o.committed_artifact.commit_visibility
                == CasCommitVisibility::ProvisionalAwaitingFinalizer
    ));
    assert!(matches!(
        comp_out,
        CasOutput::CompensateCommit(ref o)
            if o.disposition == CasCompensationOutcomeKind::ProvisionalRemoved
    ));
    assert!(matches!(
        fin_out,
        CasOutput::FinalizeCommit(ref o)
            if o.committed_artifact.commit_visibility
                == CasCommitVisibility::ServeableFinalized
    ));
    assert!(matches!(serve_out, CasOutput::ServeHit(_)));
    assert!(matches!(
        pin_limit_err.refusal_detail(),
        Some(CasRefusalDetail::LiveProjectPinConflict { .. })
    ));
    assert_eq!(replayed.settled_fencing_token(), Some(advanced_tok));
    assert!(
        captured
            .events
            .iter()
            .any(|e| e.field("setting") == Some("max_pinned_projects_per_root"))
    );
} // lifecycle_commit_finalize_compensate_serve_pin_limit_and_fencing_replay
