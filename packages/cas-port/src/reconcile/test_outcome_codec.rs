//! Unit tests for `CasOutcomeSlotFrame` encoding, receipt validation, and six-operation mutating round-trip in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, OutputSlotCustodyMode, build_fencing_token,
};
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, MerkleCodecKind,
    MerkleRootForm, MerkleRootProductConstructorParamsOverrides, MerkleRootView,
    build_ct_merkle_512_root, build_merkle_root_product,
};

use crate::declaration::{
    CasEvictionFormDescriptor, CasProjectPinIdConstructorParamsOverrides,
    CasQuotaBytesConstructorParamsOverrides, CasQuotaFormDescriptor, CasReadOnlyOperationKind,
    CasRootFormDescriptor, build_cas_project_pin_id, build_cas_quota_bytes,
};
use crate::port::{
    CasCachePolicyReportOverrides, CasCommitArtifactOutputOverrides, CasCommitVisibility,
    CasCommittedArtifactOverrides, CasCompensateCommitOutputOverrides, CasCompensationOutcomeKind,
    CasEnforceQuotaEvictionOutputOverrides, CasEvictionWarningRecordOverrides,
    CasFinalizeCommitOutputOverrides, CasOutput, CasPinProjectOutputOverrides,
    CasPortValidationError, CasUnpinProjectOutputOverrides, build_cas_cache_policy_report,
    build_cas_commit_artifact_output, build_cas_committed_artifact,
    build_cas_compensate_commit_output, build_cas_enforce_quota_eviction_output,
    build_cas_eviction_warning_record, build_cas_finalize_commit_output,
    build_cas_inspect_cache_policy_output, build_cas_pin_project_output,
    build_cas_serve_hit_output, build_cas_unpin_project_output,
};

use super::interface::{
    CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1, CAS_RECONCILE_OUTCOME_SLOT_INDEX,
    CasOutcomeSlotFrame, CasOutcomeSlotSource, CasReconcileOutcomeCodecError,
    MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES, MAX_CAS_RECONCILE_PINNED_PROJECTS,
};
use super::mock::build_cas_outcome_slot_frame_constructor_params;

/// Covers: XA-03@v3, PR-05@v3, BRANCH-OUTCOME-ENCODE-REFUSE-READ-ONLY
/// Contract: CasOutcomeSlotFrame::try_new refuses persisting read-only ServeHit and InspectCachePolicy CasOutput arms.
/// Arrange: valid ServeHit and InspectCachePolicy CasOutput instances.
/// Act: invoke CasOutcomeSlotFrame::try_new with MutatingOutput on both read-only outputs.
/// Assert: each returns Err(ReadOnlyOperationNotPersistable { operation }) matching the read-only operation kind.
#[test]
fn outcome_frame_encode_refuses_read_only_outputs() {
    // Arrange
    let serve_hit = CasOutput::ServeHit(build_cas_serve_hit_output(Default::default()));
    let inspect =
        CasOutput::InspectCachePolicy(build_cas_inspect_cache_policy_output(Default::default()));

    // Act
    let serve_err = CasOutcomeSlotFrame::try_new(build_cas_outcome_slot_frame_constructor_params(
        CasOutcomeSlotSource::MutatingOutput(&serve_hit),
        Default::default(),
    ));
    let inspect_err =
        CasOutcomeSlotFrame::try_new(build_cas_outcome_slot_frame_constructor_params(
            CasOutcomeSlotSource::MutatingOutput(&inspect),
            Default::default(),
        ));

    // Assert
    assert_eq!(
        serve_err,
        Err(
            CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                operation: CasReadOnlyOperationKind::ServeHit,
            }
        )
    );
    assert_eq!(
        inspect_err,
        Err(
            CasReconcileOutcomeCodecError::ReadOnlyOperationNotPersistable {
                operation: CasReadOnlyOperationKind::InspectCachePolicy,
            }
        )
    );
} // outcome_frame_encode_refuses_read_only_outputs

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-OUTCOME-ENCODE-REJECT-INVALID-RECEIPT
/// Contract: CasOutcomeSlotFrame::try_new refuses receipt-invalid mutating outputs and pin sets exceeding MAX_CAS_RECONCILE_PINNED_PROJECTS.
/// Arrange: one FinalizeCommit output still marked ProvisionalAwaitingFinalizer and one PinProject output carrying 4_097 distinct CasProjectPinId entries.
/// Act: invoke CasOutcomeSlotFrame::try_new(MutatingOutput) on both outputs.
/// Assert: provisional FinalizeCommit fails with PortValidation(FinalizedCommitRemainsProvisional) and oversized PinProject fails with PinnedProjectCountExceedsMaximum.
#[test]
fn outcome_frame_encode_rejects_invalid_receipt_and_excessive_pins() {
    // Arrange
    let provisional_finalize = CasOutput::FinalizeCommit(build_cas_finalize_commit_output(
        CasFinalizeCommitOutputOverrides {
            committed_artifact: Some(build_cas_committed_artifact(
                CasCommittedArtifactOverrides {
                    commit_visibility: Some(CasCommitVisibility::ProvisionalAwaitingFinalizer),
                    ..Default::default()
                },
            )),
            ..Default::default()
        },
    ));
    let mut first_pin_bytes = [0_u8; 64];
    first_pin_bytes[60..64].copy_from_slice(&1_u32.to_be_bytes());
    let first_pin = build_cas_project_pin_id(CasProjectPinIdConstructorParamsOverrides {
        bytes: Some(first_pin_bytes),
    });
    let mut too_many_pins = BTreeSet::new();
    for idx in 0_u32..=u32::try_from(MAX_CAS_RECONCILE_PINNED_PROJECTS).expect("fits u32") {
        let mut pin_bytes = [0_u8; 64];
        pin_bytes[60..64].copy_from_slice(&idx.saturating_add(1).to_be_bytes());
        too_many_pins.insert(build_cas_project_pin_id(
            CasProjectPinIdConstructorParamsOverrides {
                bytes: Some(pin_bytes),
            },
        ));
    }
    let oversized_pin =
        CasOutput::PinProject(build_cas_pin_project_output(CasPinProjectOutputOverrides {
            project_pin_id: Some(first_pin),
            resolving_projects: Some(too_many_pins),
            ..Default::default()
        }));

    // Act
    let finalize_res =
        CasOutcomeSlotFrame::try_new(build_cas_outcome_slot_frame_constructor_params(
            CasOutcomeSlotSource::MutatingOutput(&provisional_finalize),
            Default::default(),
        ));
    let pin_res = CasOutcomeSlotFrame::try_new(build_cas_outcome_slot_frame_constructor_params(
        CasOutcomeSlotSource::MutatingOutput(&oversized_pin),
        Default::default(),
    ));

    // Assert
    assert_eq!(
        finalize_res,
        Err(CasReconcileOutcomeCodecError::PortValidation(Box::new(
            CasPortValidationError::FinalizedCommitRemainsProvisional,
        )))
    );
    assert_eq!(
        pin_res,
        Err(
            CasReconcileOutcomeCodecError::PinnedProjectCountExceedsMaximum {
                actual_count: MAX_CAS_RECONCILE_PINNED_PROJECTS.saturating_add(1),
                max_count: MAX_CAS_RECONCILE_PINNED_PROJECTS,
            }
        )
    );
} // outcome_frame_encode_rejects_invalid_receipt_and_excessive_pins

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-OUTCOME-ENCODE-VALID, BRANCH-OUTCOME-DECODE-VALID
/// Contract: CasOutcomeSlotFrame round-trips all six mutating CasOutput arms (including bounded quota + eviction warnings, EvmAbi codec, provisional/finalized commits, and multi-project pin/unpin sets) and converts to slot-0 PublicMultiUse SettledOutputSlot.
/// Arrange: six valid mutating CasOutput fixtures covering CommitArtifact, FinalizeCommit, CompensateCommit, PinProject, UnpinProject, and EnforceQuotaEviction.
/// Act: encode each via MutatingOutput, decode back via EncodedSlot, and convert to SettledOutputSlot.
/// Assert: every frame starts with V1, stays within MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES, decodes to an equal CasOutput, and emits slot-0 PublicMultiUse SettledOutputSlot.
#[test]
fn outcome_frame_round_trips_all_six_mutating_cas_outputs() {
    // Arrange
    let root_evm = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x7A_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let root_product_evm = build_merkle_root_product(MerkleRootProductConstructorParamsOverrides {
        form: Some(MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        }),
        view: Some(MerkleRootView::PlaintextPublic {
            root: root_evm.into_merkle_root(),
        }),
    });
    let token = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(9) });
    let bounded_ceiling = build_cas_quota_bytes(CasQuotaBytesConstructorParamsOverrides {
        max_retained_bytes: Some(1_000_000),
    });
    let warning = build_cas_eviction_warning_record(CasEvictionWarningRecordOverrides {
        evicted_root: Some(build_ct_merkle_512_root(
            CtMerkle512RootConstructorParamsOverrides {
                bytes: Some([0x8B_u8; MERKLE_ROOT_BYTE_LENGTH]),
            },
        )),
        evicted_bytes: Some(4_096),
        ..Default::default()
    });
    let bounded_report = build_cas_cache_policy_report(CasCachePolicyReportOverrides {
        quota_form: Some(CasQuotaFormDescriptor::BoundedBytes {
            max_retained_bytes: bounded_ceiling,
        }),
        eviction_form: Some(CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning),
        exposes_eviction_warnings: Some(true),
        retained_artifact_count: Some(2),
        retained_plaintext_bytes: Some(12_288),
        available_quota_headroom_bytes: Some(Some(987_712)),
        pinned_artifact_count: Some(1),
        pinned_plaintext_bytes: Some(4_096),
        unpinned_evictable_bytes: Some(8_192),
        active_project_pin_count: Some(2),
        evicted_artifact_count: Some(1),
        evicted_plaintext_bytes: Some(4_096),
        hit_count: Some(5),
        miss_count: Some(2),
        cross_project_shared_artifact_count: Some(1),
        cross_project_reuse_count: Some(3),
        eviction_warnings: Some(vec![warning]),
        ..Default::default()
    });
    let pin_a = build_cas_project_pin_id(CasProjectPinIdConstructorParamsOverrides {
        bytes: Some([0x11_u8; 64]),
    });
    let pin_b = build_cas_project_pin_id(CasProjectPinIdConstructorParamsOverrides {
        bytes: Some([0x22_u8; 64]),
    });
    let cases = vec![
        CasOutput::CommitArtifact(build_cas_commit_artifact_output(
            CasCommitArtifactOutputOverrides {
                committed_artifact: Some(build_cas_committed_artifact(
                    CasCommittedArtifactOverrides {
                        committed_root: Some(root_product_evm.clone()),
                        verified_root: Some(root_evm),
                        root_form: Some(CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                            codec_kind: MerkleCodecKind::EvmAbi,
                        }),
                        commit_visibility: Some(CasCommitVisibility::ProvisionalAwaitingFinalizer),
                        deduplicated_existing: Some(true),
                        active_pin_count: Some(2),
                        ..Default::default()
                    },
                )),
                cache_policy_report: Some(bounded_report.clone()),
                settled_fencing_token: Some(token),
            },
        )),
        CasOutput::FinalizeCommit(build_cas_finalize_commit_output(
            CasFinalizeCommitOutputOverrides {
                settled_fencing_token: Some(token),
                ..Default::default()
            },
        )),
        CasOutput::CompensateCommit(build_cas_compensate_commit_output(
            CasCompensateCommitOutputOverrides {
                compensated_root: Some(root_evm),
                disposition: Some(CasCompensationOutcomeKind::AlreadyAbsentOrCompensated),
                settled_fencing_token: Some(token),
            },
        )),
        CasOutput::PinProject(build_cas_pin_project_output(CasPinProjectOutputOverrides {
            project_pin_id: Some(pin_a),
            resolving_projects: Some(BTreeSet::from([pin_a, pin_b])),
            settled_fencing_token: Some(token),
            ..Default::default()
        })),
        CasOutput::UnpinProject(build_cas_unpin_project_output(
            CasUnpinProjectOutputOverrides {
                project_pin_id: Some(pin_a),
                resolving_projects: Some(BTreeSet::from([pin_b])),
                settled_fencing_token: Some(token),
                ..Default::default()
            },
        )),
        CasOutput::EnforceQuotaEviction(build_cas_enforce_quota_eviction_output(
            CasEnforceQuotaEvictionOutputOverrides {
                cache_policy_report: Some(bounded_report),
                settled_fencing_token: Some(token),
            },
        )),
    ];

    // Act
    let mut encoded_frames = Vec::with_capacity(cases.len());
    let mut decoded_frames = Vec::with_capacity(cases.len());
    let mut settled_slots = Vec::with_capacity(cases.len());
    for output in &cases {
        let expected_op = output.operation_kind();
        let encoded =
            CasOutcomeSlotFrame::try_new(build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::MutatingOutput(output),
                Default::default(),
            ))
            .expect("mutating CasOutput encodes");
        let decoded =
            CasOutcomeSlotFrame::try_new(build_cas_outcome_slot_frame_constructor_params(
                CasOutcomeSlotSource::EncodedSlot {
                    expected_operation: expected_op,
                    encoded_bytes: encoded.as_encoded_bytes(),
                },
                Default::default(),
            ))
            .expect("canonical bytes decode back");
        let settled_slot = decoded
            .clone()
            .into_settled_output_slot()
            .expect("valid frame converts to SettledOutputSlot");
        encoded_frames.push(encoded);
        decoded_frames.push(decoded);
        settled_slots.push(settled_slot);
    }

    // Assert
    for ((output, encoded), (decoded, settled_slot)) in cases
        .into_iter()
        .zip(encoded_frames)
        .zip(decoded_frames.into_iter().zip(settled_slots))
    {
        let expected_op = output.operation_kind();
        let bytes = encoded.as_encoded_bytes();
        assert!(!bytes.is_empty());
        assert!(bytes.len() <= MAX_CAS_RECONCILE_OUTCOME_SLOT_BYTES);
        assert_eq!(bytes[0], CAS_RECONCILE_OUTCOME_ENCODING_VERSION_V1);
        assert_eq!(bytes[1], expected_op.wire_code());
        assert_eq!(encoded.cas_output(), &output);
        assert_eq!(decoded.cas_output(), &output);
        assert_eq!(decoded.into_cas_output(), output);
        assert_eq!(settled_slot.slot_index(), CAS_RECONCILE_OUTCOME_SLOT_INDEX);
        assert_eq!(
            settled_slot.custody_mode(),
            OutputSlotCustodyMode::PublicMultiUse
        );
        assert_eq!(settled_slot.encoded_bytes(), bytes);
    }
} // outcome_frame_round_trips_all_six_mutating_cas_outputs
