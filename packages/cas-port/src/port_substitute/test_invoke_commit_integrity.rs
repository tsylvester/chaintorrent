//! Unit tests for `CommitArtifact` ceiling, symlink, root-mismatch, and incomplete-stream fail-closed refusals in [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::merkle_commitment::{
    CtMerkle512Root, CtMerkle512RootConstructorParams, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleOutboardForm, MerkleOutboardProductConstructorParamsOverrides,
    MerkleOutboardViewOverrides, MerkleVerifiedSliceForm,
    MerkleVerifiedSliceProductConstructorParamsOverrides, MerkleVerifiedSliceViewOverrides,
    build_merkle_outboard_product, build_merkle_outboard_view, build_merkle_verified_slice_product,
    build_merkle_verified_slice_view,
};

use crate::declaration::{
    CasEvictionFormDescriptor, CasFinalityMode, CasOperationKind, CasPinFormDescriptor,
    CasQuotaFormDescriptor,
};
use crate::error::CasRefusalDetail;
use crate::port::{
    CasCommitArtifactInput, CasCommitProvenanceInput, CasOperationInput, CasPortParams,
    CasProjectPinSlot, ICasPort,
};

use super::interface::{
    CasSubstituteState, InspectCasSubstituteSnapshotParams, InspectCasSubstituteSnapshotPayload,
    TransitionCasSubstituteStateParams, TransitionCasSubstituteStatePayload,
};
use super::mock::build_cas_port_substitute;
use super::test::{
    corpus_fixtures, invoke_with_telemetry, make_commit_input, make_fresh_payload, make_plan,
    make_public_ticket, poll_ready,
};

/// Covers: PR-04, BRANCH-INVOKE-COMMIT-ARTIFACT-INTEGRITY-CEILING-OR-SYMLINK-REFUSAL
/// Contract: CommitArtifact refuses oversized tarballs, SymlinkEntryDetected, root mismatches (mismatched outboard or CorruptStagedTarballRoot), and truncated/gapped streams fail-closed with zero staged entries and intact ticket recovery.
/// Arrange: Healthy substitute with 4_096-byte and 4_097-byte fixtures.
/// Act: invoke ceiling overflow (ceiling 1_024), SymlinkEntryDetected, CorruptStagedTarballRoot, mismatched outboard root, and truncated/gapped streams.
/// Assert: each returns the exact CasRefusalDetail, emits ceiling telemetry on overflow, recovers tickets intact, and leaves zero artifacts staged.
#[test]
fn invoke_commit_refuses_ceiling_symlink_root_mismatch_and_incomplete_stream_fail_closed() {
    // Arrange
    let fixtures = corpus_fixtures();
    let f4k = fixtures
        .iter()
        .find(|f| f.codec_kind == MerkleCodecKind::FieldFrame && f.tarball_byte_length == 4_096)
        .expect("4096-byte fixture");
    let f4k1 = fixtures
        .iter()
        .find(|f| f.codec_kind == MerkleCodecKind::FieldFrame && f.tarball_byte_length == 4_097)
        .expect("4097-byte two-slice fixture");
    let sub = build_cas_port_substitute(Default::default());
    let base_plan = make_plan(
        CasOperationKind::CommitArtifact,
        Some(CasFinalityMode::Resumable),
        CasQuotaFormDescriptor::UnboundedRetention,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
    );
    let mut ceiling_plan = base_plan;
    ceiling_plan.declared_tarball_byte_ceiling = Some(1_024);
    let wrong_root = CtMerkle512Root::try_new(CtMerkle512RootConstructorParams {
        bytes: [0xEE; MERKLE_ROOT_BYTE_LENGTH],
    })
    .expect("valid root");
    let mismatched_outboard =
        build_merkle_outboard_product(MerkleOutboardProductConstructorParamsOverrides {
            form: Some(MerkleOutboardForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: Some(build_merkle_outboard_view(MerkleOutboardViewOverrides {
                root: Some(wrong_root.into_merkle_root()),
                total_byte_length: Some(4_096),
                ..Default::default()
            })),
        });
    let gapped_slice =
        build_merkle_verified_slice_product(MerkleVerifiedSliceProductConstructorParamsOverrides {
            form: Some(MerkleVerifiedSliceForm::PlaintextPublic {
                codec_kind: MerkleCodecKind::FieldFrame,
            }),
            view: Some(build_merkle_verified_slice_view(
                MerkleVerifiedSliceViewOverrides {
                    root: Some(f4k.verified_root.into_merkle_root()),
                    total_byte_length: Some(4_096),
                    slice_start: Some(512),
                    slice_bytes: Some(vec![0x11; 3_584]),
                    ..Default::default()
                },
            )),
        });

    // Act
    let ceiling_cap = invoke_with_telemetry(
        &sub,
        CasPortParams {
            plan_params: ceiling_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x41,
            make_commit_input(
                f4k,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            Some(make_public_ticket(b"ceiling-ticket")),
        ),
    );
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::SymlinkEntryDetected,
        },
        TransitionCasSubstituteStatePayload,
    );
    let sym_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: base_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x42,
            make_commit_input(
                f4k,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            Some(make_public_ticket(b"symlink-ticket")),
        ),
    ))
    .expect_err("symlink refused");
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::CorruptStagedTarballRoot,
        },
        TransitionCasSubstituteStatePayload,
    );
    let corrupt_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: base_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x43,
            make_commit_input(
                f4k,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            Some(make_public_ticket(b"corrupt-staged-ticket")),
        ),
    ))
    .expect_err("corrupt staged root refused");
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::Healthy,
        },
        TransitionCasSubstituteStatePayload,
    );
    let mismatch_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: base_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x44,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: f4k.target_root.clone(),
                tarball_outboard: mismatched_outboard,
                tarball_slices: f4k.tarball_slices.clone(),
                commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            }),
            None,
        ),
    ))
    .expect_err("mismatched outboard root refused");
    let truncated_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: base_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x45,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: f4k1.target_root.clone(),
                tarball_outboard: f4k1.tarball_outboard.clone(),
                tarball_slices: vec![f4k1.tarball_slices[0].clone()],
                commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            }),
            None,
        ),
    ))
    .expect_err("truncated stream refused");
    let gap_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: base_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x46,
            CasOperationInput::CommitArtifact(CasCommitArtifactInput {
                target_root: f4k.target_root.clone(),
                tarball_outboard: f4k.tarball_outboard.clone(),
                tarball_slices: vec![gapped_slice],
                commit_provenance: CasCommitProvenanceInput::PublicUpstreamIngest,
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            }),
            None,
        ),
    ))
    .expect_err("gapped stream refused");
    let snap = sub.inspect_snapshot(
        InspectCasSubstituteSnapshotParams {
            target_root_filter: None,
        },
        InspectCasSubstituteSnapshotPayload,
    );

    // Assert
    let ceiling_err = ceiling_cap.value.expect_err("exceeding ceiling refused");
    assert!(matches!(
        ceiling_err.refusal_detail(),
        Some(CasRefusalDetail::TarballByteLengthExceedsLimit {
            actual_bytes: 4_096,
            ..
        })
    ));
    assert_eq!(
        ceiling_err
            .into_recovery_split()
            .unconsumed_single_use_ticket,
        Some(make_public_ticket(b"ceiling-ticket"))
    );
    assert!(ceiling_cap.telemetry.events.iter().any(|ev| {
        ev.fields.get("setting").map(String::as_str)
            == Some("plan_params.declared_tarball_byte_ceiling")
    }));
    assert_eq!(
        sym_err.refusal_detail(),
        Some(&CasRefusalDetail::SymlinkEntryRejected)
    );
    assert_eq!(
        sym_err.into_recovery_split().unconsumed_single_use_ticket,
        Some(make_public_ticket(b"symlink-ticket"))
    );
    assert!(matches!(
        corrupt_err.refusal_detail(),
        Some(CasRefusalDetail::MerkleRootMismatch {
            expected_root,
            computed_root,
        }) if *expected_root == f4k.verified_root && computed_root != expected_root
    ));
    assert_eq!(
        corrupt_err
            .into_recovery_split()
            .unconsumed_single_use_ticket,
        Some(make_public_ticket(b"corrupt-staged-ticket"))
    );
    assert_eq!(
        mismatch_err.refusal_detail(),
        Some(&CasRefusalDetail::MerkleRootMismatch {
            expected_root: f4k.verified_root,
            computed_root: wrong_root,
        })
    );
    assert_eq!(
        truncated_err.refusal_detail(),
        Some(&CasRefusalDetail::IncompleteArtifactStream {
            declared_total_bytes: 4_097,
            received_bytes: 4_096,
        })
    );
    assert!(matches!(
        gap_err.refusal_detail(),
        Some(CasRefusalDetail::IncompleteArtifactStream {
            declared_total_bytes: 4_096,
            ..
        })
    ));
    assert_eq!(snap.finalized_artifact_count, 0);
    assert_eq!(snap.provisional_artifact_count, 0);
} // invoke_commit_refuses_ceiling_symlink_root_mismatch_and_incomplete_stream_fail_closed
