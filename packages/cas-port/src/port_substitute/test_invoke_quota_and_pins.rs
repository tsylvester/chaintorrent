//! Unit tests for bounded quota pressure, live-project pin protection, LRU eviction order, and non-re-authorizable eviction warnings in [`super`].

use boundary_wrappers::idempotency_primitives::IdempotencyScopeKind;
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::declaration::{
    CasEvictionFormDescriptor, CasEvictionWarningKind, CasFinalityMode, CasOperationKind,
    CasPinFormDescriptor, CasQuotaBytes, CasQuotaBytesConstructorParams, CasQuotaFormDescriptor,
};
use crate::error::CasRefusalDetail;
use crate::port::{
    CasCommitVisibility, CasEnforceQuotaEvictionInput, CasInspectCachePolicyInput,
    CasOperationInput, CasOutput, CasPinProjectInput, CasPortParams, CasProjectPinSlot,
    CasUnpinProjectInput, ICasPort,
};

use super::interface::{
    CasSubstituteState, InspectCasSubstituteSnapshotParams, InspectCasSubstituteSnapshotPayload,
    TransitionCasSubstituteStateParams, TransitionCasSubstituteStatePayload,
};
use super::mock::build_cas_port_substitute;
use super::test::{
    corpus_fixtures, invoke_with_telemetry, make_commit_input, make_fresh_payload, make_pin_id,
    make_plan, make_public_ticket, poll_ready,
};

/// Covers: PR-05, BRANCH-INVOKE-QUOTA-PRESSURE-REFUSAL-OR-NON-REAUTHORIZABLE-GUARD, BRANCH-INVOKE-PIN-UNPIN-AND-QUOTA-EVICTION-SETTLEMENT
/// Contract: Bounded-byte quota refuses RefuseOnQuotaExceeded and EvictReauthorizableUnpinnedOnly blockers with zero partial evictions, protects live-project pinned entries, tracks cross-project reuse, and evicts unpinned entries in LRU order emitting NonReauthorizablePlaintextEvicted warnings.
/// Arrange: Healthy substitute with two 4_096-byte and one 4_097-byte fixtures under an 8_192-byte bounded quota.
/// Act: commit fixture A (non-re-authorizable, unpinned) and fixture B (pinned by project 1 then shared by project 2), refuse fixture C under RefuseOnQuotaExceeded and EvictReauthorizableUnpinnedOnly, refuse InspectCachePolicy under tighter quota, test LiveProjectPinLocked, then evict fixture A via EvictUnpinnedLeastRecentlyUsedWithWarning and unpin fixture B.
/// Assert: zero partial eviction on refusals, NonReauthorizableEvictionRefused names fixture A, LRU eviction evicts fixture A with warning while retaining pinned fixture B, and cross-project reuse accounting matches.
#[test]
fn quota_pressure_pin_protection_lru_eviction_and_non_reauthorizable_warnings_hold() {
    // Arrange
    let fixtures = corpus_fixtures();
    let f_a = fixtures
        .iter()
        .find(|f| f.codec_kind == MerkleCodecKind::FieldFrame && f.tarball_byte_length == 4_096)
        .expect("FieldFrame 4096 fixture");
    let f_b = fixtures
        .iter()
        .find(|f| f.codec_kind == MerkleCodecKind::EvmAbi && f.tarball_byte_length == 4_096)
        .expect("EvmAbi 4096 fixture");
    let f_c = fixtures
        .iter()
        .find(|f| f.codec_kind == MerkleCodecKind::FieldFrame && f.tarball_byte_length == 4_097)
        .expect("FieldFrame 4097 fixture");
    let sub = build_cas_port_substitute(Default::default());
    let quota_8k = CasQuotaFormDescriptor::BoundedBytes {
        max_retained_bytes: CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
            max_retained_bytes: 8_192,
        })
        .expect("valid quota"),
    };
    let quota_4k = CasQuotaFormDescriptor::BoundedBytes {
        max_retained_bytes: CasQuotaBytes::try_new(CasQuotaBytesConstructorParams {
            max_retained_bytes: 4_096,
        })
        .expect("valid quota"),
    };
    let pin_1 = make_pin_id(1);
    let pin_2 = make_pin_id(2);
    let commit_lru = make_plan(
        CasOperationKind::CommitArtifact,
        Some(CasFinalityMode::Resumable),
        quota_8k,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
    );
    let pin_plan = make_plan(
        CasOperationKind::PinProject,
        Some(CasFinalityMode::Resumable),
        quota_8k,
        CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
    );

    // Act
    let _ = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_lru,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x21,
            make_commit_input(
                f_a,
                Some(false),
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            None,
        ),
    ))
    .expect("commit A succeeds");
    let _ = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: commit_lru,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x22,
            make_commit_input(
                f_b,
                Some(true),
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::LiveProjectPinned,
                    project_pin_id: Some(pin_1),
                },
            ),
            None,
        ),
    ))
    .expect("commit B pinned succeeds");
    let pin2_out = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: pin_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x23,
            CasOperationInput::PinProject(CasPinProjectInput {
                target_root: f_b.target_root.clone(),
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::LiveProjectPinned,
                    project_pin_id: Some(pin_2),
                },
            }),
            None,
        ),
    ))
    .expect("second project pin succeeds");
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::LiveProjectPinLocked,
        },
        TransitionCasSubstituteStatePayload,
    );
    let locked_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: pin_plan,
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x24,
            CasOperationInput::PinProject(CasPinProjectInput {
                target_root: f_b.target_root.clone(),
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::LiveProjectPinned,
                    project_pin_id: Some(make_pin_id(3)),
                },
            }),
            Some(make_public_ticket(b"pin-locked-ticket")),
        ),
    ))
    .expect_err("locked pin state refuses");
    let _ = sub.transition_service_state(
        TransitionCasSubstituteStateParams {
            target_state: CasSubstituteState::Healthy,
        },
        TransitionCasSubstituteStatePayload,
    );
    let inspect_over = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: make_plan(
                CasOperationKind::InspectCachePolicy,
                None,
                quota_4k,
                CasEvictionFormDescriptor::RefuseOnQuotaExceeded,
            ),
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x25,
            CasOperationInput::InspectCachePolicy(CasInspectCachePolicyInput {}),
            None,
        ),
    ))
    .expect_err("InspectCachePolicy refuses when retained exceeds bounded quota");
    let refuse_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: make_plan(
                CasOperationKind::CommitArtifact,
                Some(CasFinalityMode::Resumable),
                quota_8k,
                CasEvictionFormDescriptor::RefuseOnQuotaExceeded,
            ),
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x26,
            make_commit_input(
                f_c,
                None,
                CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::Unpinned,
                    project_pin_id: None,
                },
            ),
            None,
        ),
    ))
    .expect_err("RefuseOnQuotaExceeded must fail");
    let non_reauth_err = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: make_plan(
                CasOperationKind::EnforceQuotaEviction,
                Some(CasFinalityMode::Resumable),
                quota_8k,
                CasEvictionFormDescriptor::EvictReauthorizableUnpinnedOnly,
            ),
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x27,
            CasOperationInput::EnforceQuotaEviction(CasEnforceQuotaEvictionInput {
                required_headroom_bytes: 1_024,
            }),
            None,
        ),
    ))
    .expect_err("non-reauthorizable blocker refused");
    let evict_cap = invoke_with_telemetry(
        &sub,
        CasPortParams {
            plan_params: make_plan(
                CasOperationKind::EnforceQuotaEviction,
                Some(CasFinalityMode::Resumable),
                quota_8k,
                CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
            ),
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x28,
            CasOperationInput::EnforceQuotaEviction(CasEnforceQuotaEvictionInput {
                required_headroom_bytes: 2_048,
            }),
            None,
        ),
    );
    let unpin_out = poll_ready(sub.invoke(
        CasPortParams {
            plan_params: make_plan(
                CasOperationKind::UnpinProject,
                Some(CasFinalityMode::Resumable),
                quota_8k,
                CasEvictionFormDescriptor::EvictUnpinnedLeastRecentlyUsedWithWarning,
            ),
        },
        make_fresh_payload(
            IdempotencyScopeKind::StageExecution,
            0x29,
            CasOperationInput::UnpinProject(CasUnpinProjectInput {
                target_root: f_b.target_root.clone(),
                pin_slot: CasProjectPinSlot {
                    pin_form: CasPinFormDescriptor::LiveProjectUnpin,
                    project_pin_id: Some(pin_1),
                },
            }),
            None,
        ),
    ))
    .expect("unpin succeeds");
    let snap = sub.inspect_snapshot(
        InspectCasSubstituteSnapshotParams {
            target_root_filter: Some(f_b.verified_root),
        },
        InspectCasSubstituteSnapshotPayload,
    );

    // Assert
    pin2_out.validate_receipt().expect("valid pin receipt");
    assert!(matches!(
        locked_err.refusal_detail(),
        Some(CasRefusalDetail::LiveProjectPinConflict { .. })
    ));
    assert_eq!(
        locked_err
            .into_recovery_split()
            .unconsumed_single_use_ticket,
        Some(make_public_ticket(b"pin-locked-ticket"))
    );
    assert!(matches!(
        inspect_over.refusal_detail(),
        Some(CasRefusalDetail::QuotaExceeded { .. })
    ));
    assert!(matches!(
        refuse_err.refusal_detail(),
        Some(CasRefusalDetail::QuotaExceeded { .. })
    ));
    assert_eq!(
        non_reauth_err.refusal_detail(),
        Some(&CasRefusalDetail::NonReauthorizableEvictionRefused {
            candidate_root: f_a.verified_root,
            warning_kind: CasEvictionWarningKind::NonReauthorizablePlaintextEvicted,
        })
    );
    let evict_out = evict_cap.value.expect("LRU eviction with warning succeeds");
    evict_out
        .validate_receipt()
        .expect("valid eviction receipt");
    match evict_out {
        CasOutput::EnforceQuotaEviction(out) => {
            assert_eq!(out.cache_policy_report.evicted_artifact_count, 1);
            assert_eq!(out.cache_policy_report.evicted_plaintext_bytes, 4_096);
            assert_eq!(out.cache_policy_report.retained_artifact_count, 1);
            assert_eq!(out.cache_policy_report.eviction_warnings.len(), 1);
            assert_eq!(
                out.cache_policy_report.eviction_warnings[0].evicted_root,
                f_a.verified_root
            );
            assert_eq!(
                out.cache_policy_report.cross_project_shared_artifact_count,
                1
            );
            assert_eq!(out.cache_policy_report.cross_project_reuse_count, 1);
        }
        CasOutput::CommitArtifact(_)
        | CasOutput::FinalizeCommit(_)
        | CasOutput::CompensateCommit(_)
        | CasOutput::ServeHit(_)
        | CasOutput::PinProject(_)
        | CasOutput::UnpinProject(_)
        | CasOutput::InspectCachePolicy(_) => panic!("expected EnforceQuotaEviction"),
    }
    assert!(evict_cap.telemetry.events.iter().any(|ev| {
        ev.fields.get("setting").map(String::as_str) == Some("MAX_CAS_EVICTION_WARNING_RECORDS")
    }));
    unpin_out.validate_receipt().expect("valid unpin receipt");
    assert_eq!(
        snap.filtered_root_visibility,
        Some(CasCommitVisibility::ServeableFinalized)
    );
    assert!(!snap.filtered_root_resolving_projects.contains(&pin_1));
    assert!(snap.filtered_root_resolving_projects.contains(&pin_2));
} // quota_pressure_pin_protection_lru_eviction_and_non_reauthorizable_warnings_hold
