//! Unit tests for `ICasPort::invoke` commit/finalize/compensate lifecycles and cross-codec `ServeHit` & `InspectCachePolicy` in [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::merkle_commitment::{
    MerkleCodecKind, MerkleRootForm, MerkleRootProduct, MerkleRootProductConstructorParams,
    MerkleRootView,
};

use crate::declaration::{
    CasEvictionFormDescriptor, CasFinalityMode, CasOperationKind, CasPinFormDescriptor,
    CasQuotaFormDescriptor, CasRootFormDescriptor,
};
use crate::error::CasRefusalDetail;
use crate::port::{
    CasCommitVisibility, CasCompensateCommitInput, CasCompensationOutcomeKind,
    CasFinalizeCommitInput, CasInspectCachePolicyInput, CasOperationInput, CasOutput,
    CasPinProjectInput, CasPortParams, CasProjectPinSlot, CasServeHitInput, ICasPort,
};

use super::mock::build_cas_port_substitute;
use super::test::{
    corpus_fixtures, make_commit_input, make_fresh_payload, make_pin_id, make_plan, poll_ready,
};

/// Covers: PR-04@v3, PR-05@v3, PR-06@v3, XA-03@v3, BRANCH-INVOKE-COMMIT-FINALIZE-AND-COMPENSATE-SETTLEMENT@v3, BRANCH-INVOKE-SERVE-HIT-AND-INSPECT-CACHE-POLICY@v3
/// Contract: Compensable commits remain provisional until FinalizeCommit or roll back via CompensateCommit; finalized entries serve across FieldFrame and EvmAbi codecs with valid receipts and exact hit/miss accounting; FinalizeCommit on absent root refuses ArtifactNotFound.
/// Arrange: Healthy substitute with two FieldFrame fixtures (4_096 bytes and 4_097 bytes).
/// Act: commit provisional -> verify ServeHit miss & PinProject conflict -> CompensateCommit (removed then idempotent replay) -> commit provisional again -> FinalizeCommit -> ServeHit in EvmAbi -> InspectCachePolicy -> FinalizeCommit absent root.
/// Assert: provisional isolation holds, CompensateCommit distinguishes ProvisionalRemoved vs AlreadyAbsentOrCompensated, cross-codec ServeHit passes validate_receipt() with EvmAbi root_form, and InspectCachePolicy reports exact counts.
#[test]
fn commit_finalize_compensate_serve_hit_cross_codec_and_policy_report_work_end_to_end() {
    // Arrange
    let fixtures = corpus_fixtures();
    let f4k = fixtures
        .iter()
        .find(|f| f.codec_kind == MerkleCodecKind::FieldFrame && f.tarball_byte_length == 4_096)
        .expect("4096-byte FieldFrame fixture");
    let f4k1 = fixtures
        .iter()
        .find(|f| f.codec_kind == MerkleCodecKind::FieldFrame && f.tarball_byte_length == 4_097)
        .expect("4097-byte FieldFrame fixture");
    let sub = build_cas_port_substitute(Default::default());
    let unbounded = CasQuotaFormDescriptor::UnboundedRetention;
    let lru_warn = CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning;
    let comp_commit_plan = make_plan(
        CasOperationKind::CommitArtifact,
        Some(CasFinalityMode::Compensable),
        unbounded,
        lru_warn,
    );
    let serve_plan = make_plan(CasOperationKind::ServeHit, None, unbounded, lru_warn);
    let pin_plan = make_plan(
        CasOperationKind::PinProject,
        Some(CasFinalityMode::Resumable),
        unbounded,
        lru_warn,
    );
    let compensate_plan = make_plan(
        CasOperationKind::CompensateCommit,
        Some(CasFinalityMode::Resumable),
        unbounded,
        lru_warn,
    );
    let finalize_plan = make_plan(
        CasOperationKind::FinalizeCommit,
        Some(CasFinalityMode::Resumable),
        unbounded,
        lru_warn,
    );
    let inspect_plan = make_plan(
        CasOperationKind::InspectCachePolicy,
        None,
        unbounded,
        lru_warn,
    );
    let evm_root = MerkleRootProduct::try_new(MerkleRootProductConstructorParams {
        form: MerkleRootForm::PlaintextPublic {
            codec_kind: MerkleCodecKind::EvmAbi,
        },
        view: MerkleRootView::PlaintextPublic {
            root: f4k.verified_root.into_merkle_root(),
        },
    })
    .expect("valid EvmAbi root");

    // Act
    let comp_out = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: comp_commit_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x11,
            make_commit_input(
                f4k,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            None,
        ),
    ))
    .expect("provisional commit succeeds");
    let prov_miss = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: serve_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x12,
            CasOperationInput::ServeHit(CasServeHitInput {
                target_root: f4k.target_root.clone(),
            }),
            None,
        ),
    ))
    .expect_err("provisional root must not serve hits");
    let prov_pin = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: pin_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x13,
            CasOperationInput::PinProject(CasPinProjectInput {
                target_root: f4k.target_root.clone(),
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::LiveProjectPinned,
                    project_pin_id: Some(make_pin_id(1)),
                },
            }),
            None,
        ),
    ))
    .expect_err("provisional root refuses pin");
    let comp_removed = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: compensate_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::SagaCompensation,
            0x14,
            CasOperationInput::CompensateCommit(CasCompensateCommitInput {
                target_root: f4k.target_root.clone(),
            }),
            None,
        ),
    ))
    .expect("compensate removes provisional");
    let comp_absent = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: compensate_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::SagaCompensation,
            0x15,
            CasOperationInput::CompensateCommit(CasCompensateCommitInput {
                target_root: f4k.target_root.clone(),
            }),
            None,
        ),
    ))
    .expect("second compensate is AlreadyAbsentOrCompensated");
    let absent_finalize = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: finalize_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::SagaFinalizer,
            0x16,
            CasOperationInput::FinalizeCommit(CasFinalizeCommitInput {
                target_root: f4k1.target_root.clone(),
            }),
            None,
        ),
    ))
    .expect_err("finalize on absent root refuses ArtifactNotFound");
    let _ = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: comp_commit_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x17,
            make_commit_input(
                f4k,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            None,
        ),
    ))
    .expect("provisional commit before finalize");
    let fin_out = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: finalize_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::SagaFinalizer,
            0x18,
            CasOperationInput::FinalizeCommit(CasFinalizeCommitInput {
                target_root: f4k.target_root.clone(),
            }),
            None,
        ),
    ))
    .expect("finalize succeeds");
    let served_evm = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: serve_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x19,
            CasOperationInput::ServeHit(CasServeHitInput {
                target_root: evm_root,
            }),
            None,
        ),
    ))
    .expect("cross-codec EvmAbi hit succeeds");
    let inspect_out = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: inspect_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x1A,
            CasOperationInput::InspectCachePolicy(CasInspectCachePolicyInput {}),
            None,
        ),
    ))
    .expect("inspect succeeds");

    // Assert
    match &comp_out {
        CasOutput::CommitArtifact(out) => {
            assert_eq!(
                out.committed_artifact.commit_visibility,
                CasCommitVisibility::ProvisionalAwaitingFinalizer
            );
            assert!(!out.committed_artifact.deduplicated_existing);
        }
        CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::ServeHit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::EnforceQuotaEviction(_)
        | CasOutput::InspectCachePolicy(_) => {
            panic!("expected CommitArtifact output, got {comp_out:?}")
        }
    }
    assert_eq!(
        prov_miss.refusal_detail(),
        Some(&CasRefusalDetail::ArtifactNotFound {
            target_root: f4k.verified_root,
        })
    );
    assert!(matches!(
        prov_pin.refusal_detail(),
        Some(CasRefusalDetail::LiveProjectPinConflict { .. })
    ));
    match comp_removed {
        CasOutput::CompensateCommit(out) => {
            assert_eq!(
                out.disposition,
                CasCompensationOutcomeKind::ProvisionalRemoved
            );
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::ServeHit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::EnforceQuotaEviction(_)
        | CasOutput::InspectCachePolicy(_) => panic!("expected CompensateCommit"),
    }
    match comp_absent {
        CasOutput::CompensateCommit(out) => {
            assert_eq!(
                out.disposition,
                CasCompensationOutcomeKind::AlreadyAbsentOrCompensated
            );
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::ServeHit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::EnforceQuotaEviction(_)
        | CasOutput::InspectCachePolicy(_) => panic!("expected CompensateCommit"),
    }
    assert_eq!(
        absent_finalize.refusal_detail(),
        Some(&CasRefusalDetail::ArtifactNotFound {
            target_root: f4k1.verified_root,
        })
    );
    fin_out.validate_receipt().expect("valid finalize receipt");
    served_evm
        .validate_receipt()
        .expect("cross-codec served receipt valid");
    match &served_evm {
        CasOutput::ServeHit(out) => {
            assert_eq!(
                out.served_tarball.root_form,
                CasRootFormDescriptor::CtMerkle512PlaintextPublic {
                    codec_kind: MerkleCodecKind::EvmAbi,
                }
            );
            assert_eq!(out.served_tarball.tarball_byte_length, 4_096);
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::EnforceQuotaEviction(_)
        | CasOutput::InspectCachePolicy(_) => panic!("expected ServeHit, got {served_evm:?}"),
    }
    match inspect_out {
        CasOutput::InspectCachePolicy(out) => {
            assert_eq!(out.cache_policy_report.retained_artifact_count, 1);
            assert_eq!(out.cache_policy_report.hit_count, 1);
            assert_eq!(out.cache_policy_report.miss_count, 1);
            assert_eq!(out.cache_policy_report.hit_rate_basis_points(), Some(5_000));
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::ServeHit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::EnforceQuotaEviction(_) => panic!("expected InspectCachePolicy"),
    }
} // commit_finalize_compensate_serve_hit_cross_codec_and_policy_report_work_end_to_end
