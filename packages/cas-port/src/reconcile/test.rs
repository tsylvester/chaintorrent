//! Unit tests for closed-set ordering, canonical spellings, wire codes, boundary admissions, registered-member Debug, retry-mode and success-return projections, type size bounds, and `mock_reconcile_cas` in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;
use std::mem::size_of;

use boundary_wrappers::idempotency_primitives::FencingToken;
use idempotency_store_port::declaration::IdempotencyStoreIdentifier;
use protocol_products::merkle_commitment::{
    CtMerkle512RootConstructorParamsOverrides, MERKLE_ROOT_BYTE_LENGTH, build_ct_merkle_512_root,
};

use crate::declaration::{CasIdentifier, CasOperationKind, CasPrimaryIrreversibleOperationKind};
use crate::error::CasIrreversibleOperationTarget;
use crate::port::{
    CasEnforceQuotaEvictionInputOverrides, CasOperationInput,
    build_cas_enforce_quota_eviction_input,
};

use super::interface::{
    CasObservedFactFrame, CasReconcileAdmissionError, CasReconcileDomain, CasReconcileError,
    CasReconcileExecutionPath, CasReconcileFailureKind, CasReconcileFn,
    CasReconcileOutcomeCodecError, CasReconcileOutcomeEncodingVersion, CasReconcileRecordViolation,
    CasReconcileRetryInputRefusal, CasReconcileRetryMode, CasReconcileRetryModeKind,
    CasReconcileSuccessKind, CasReconcileSuccessReturn, CasReconcileUnresolvedCause,
    CasRootTargetedOperationKind, CasValidObservedFactParams,
};
use super::mock::{
    CasReconcileCommittedReportOverrides, CasReconcileParamsOverrides,
    CasReconcileReplayReportOverrides, build_cas_observed_fact_frame,
    build_cas_reconcile_committed_report, build_cas_reconcile_deps, build_cas_reconcile_params,
    build_cas_reconcile_payload, build_cas_reconcile_registered_member,
    build_cas_reconcile_replay_report, mock_reconcile_cas,
};
use super::test_harness::{ScriptedCasPort, poll_ready};

fn assert_strictly_ascending_slice<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    let mut set = BTreeSet::new();
    for item in all.iter().rev() {
        assert!(set.insert(*item));
    }
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);
    for pair in all.windows(2) {
        if let [prev, next] = pair {
            assert!(prev < next);
        }
    }
}

fn assert_strictly_ascending_wire_codes<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    code_fn: fn(T) -> u8,
) {
    assert_strictly_ascending_slice(all);
    for (idx, &item) in all.iter().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).expect("small index fits u8");
        assert_eq!(code_fn(item), expected_code);
    }
}

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed set's ALL slice is strictly ascending under Ord and wire_code, and parameterized/struct ordered types compare deterministically in BTreeSet.
/// Arrange: ALL slices of all seven closed-set enums plus single-field and cross-variant CasValidObservedFactParams, CasObservedFactFrame, and CasReconcileParams pairs.
/// Act: insert reversed sequences into BTreeSet and compare adjacent elements, wire codes, and single-field variations.
/// Assert: BTreeSet order matches ALL identically, wire codes match 1_u8..=N_u8, and ordered pairs sort deterministically by discriminant then declared field.
#[test]
fn closed_sets_and_ordered_records_preserve_strict_total_order() {
    // Arrange
    let root_a = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x11_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let root_b = build_ct_merkle_512_root(CtMerkle512RootConstructorParamsOverrides {
        bytes: Some([0x22_u8; MERKLE_ROOT_BYTE_LENGTH]),
    });
    let fact_params_a1 = CasValidObservedFactParams::RootTargeted {
        operation: CasRootTargetedOperationKind::CommitArtifact,
        target_root: Some(root_a),
    };
    let fact_params_a2 = CasValidObservedFactParams::RootTargeted {
        operation: CasRootTargetedOperationKind::CommitArtifact,
        target_root: Some(root_b),
    };
    let fact_params_b = CasValidObservedFactParams::RootTargeted {
        operation: CasRootTargetedOperationKind::UnpinProject,
        target_root: Some(root_a),
    };
    let fact_params_c = CasValidObservedFactParams::EnforceQuotaEviction;
    let frame_a1 = build_cas_observed_fact_frame(super::mock::CasObservedFactFrameOverrides {
        params: Some(fact_params_a1),
    });
    let frame_a2 = build_cas_observed_fact_frame(super::mock::CasObservedFactFrameOverrides {
        params: Some(fact_params_a2),
    });
    let frame_c = build_cas_observed_fact_frame(super::mock::CasObservedFactFrameOverrides {
        params: Some(fact_params_c),
    });
    let params_a = build_cas_reconcile_params(CasReconcileParamsOverrides {
        cas_plan_params: Some(crate::declaration::build_cas_stage_plan_params(
            crate::declaration::CasStagePlanParamsOverrides {
                operation: Some(CasOperationKind::CommitArtifact),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let params_b = build_cas_reconcile_params(CasReconcileParamsOverrides {
        cas_plan_params: Some(crate::declaration::build_cas_stage_plan_params(
            crate::declaration::CasStagePlanParamsOverrides {
                operation: Some(CasOperationKind::FinalizeCommit),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let ordered_fact_params: Vec<_> =
        BTreeSet::from([fact_params_c, fact_params_b, fact_params_a2, fact_params_a1])
            .into_iter()
            .collect();
    let ordered_frames: Vec<CasObservedFactFrame> = BTreeSet::from([frame_c, frame_a2, frame_a1])
        .into_iter()
        .collect();
    let ordered_params: Vec<_> = BTreeSet::from([params_b.clone(), params_a.clone()])
        .into_iter()
        .collect();

    // Assert
    assert_strictly_ascending_wire_codes(&CasReconcileDomain::ALL, CasReconcileDomain::wire_code);
    assert_strictly_ascending_wire_codes(
        &CasReconcileOutcomeEncodingVersion::ALL,
        CasReconcileOutcomeEncodingVersion::wire_code,
    );
    assert_strictly_ascending_wire_codes(
        &CasReconcileRetryModeKind::ALL,
        CasReconcileRetryModeKind::wire_code,
    );
    assert_strictly_ascending_wire_codes(
        &CasReconcileExecutionPath::ALL,
        CasReconcileExecutionPath::wire_code,
    );
    assert_strictly_ascending_wire_codes(
        &CasReconcileSuccessKind::ALL,
        CasReconcileSuccessKind::wire_code,
    );
    assert_strictly_ascending_wire_codes(
        &CasReconcileFailureKind::ALL,
        CasReconcileFailureKind::wire_code,
    );
    assert_strictly_ascending_slice(&CasRootTargetedOperationKind::ALL);
    assert_eq!(
        ordered_fact_params,
        vec![fact_params_a1, fact_params_a2, fact_params_b, fact_params_c]
    );
    assert_eq!(ordered_frames, vec![frame_a1, frame_a2, frame_c]);
    assert_eq!(ordered_params, vec![params_a, params_b]);
} // closed_sets_and_ordered_records_preserve_strict_total_order

/// Covers: XA-03@v3, PR-04@v3, PR-05@v3, BRANCH-CLOSED-IDENTIFIER-SPELLING, BRANCH-CLOSED-IDENTIFIER-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-CLOSED-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-CLOSED-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every closed-set identifier maps to distinct lowercase snake-case spellings and 1..=N wire codes, round-trips try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and refuses unknown spellings and 0/out-of-range wire codes with typed CasReconcileAdmissionError.
/// Arrange: all six boundary-admitted closed sets plus CasRootTargetedOperationKind and invalid text/wire inputs.
/// Act: evaluate name, wire_code, TryFrom<&str>, TryFrom<u8>, and widening methods across all valid and invalid inputs.
/// Assert: all valid members round-trip with distinct spellings and sequential nonzero codes; unknown names yield BoundarySpelling { domain } and 0/overflow codes yield WireCode { domain, wire_code }; CasRootTargetedOperationKind widens accurately; CasReconcileAdmissionError formats domain names with None Error::source.
#[test]
fn closed_identifiers_round_trip_and_refuse_unknown_boundaries() {
    // Arrange
    let mut domain_names = BTreeSet::new();
    let mut retry_names = BTreeSet::new();
    let mut path_names = BTreeSet::new();
    let mut success_names = BTreeSet::new();
    let mut failure_names = BTreeSet::new();
    let expected_widening = [
        (
            CasRootTargetedOperationKind::CommitArtifact,
            "commit_artifact",
            CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::CommitArtifact,
            ),
            CasOperationKind::CommitArtifact,
        ),
        (
            CasRootTargetedOperationKind::FinalizeCommit,
            "finalize_commit",
            CasIrreversibleOperationTarget::FinalizeCommit,
            CasOperationKind::FinalizeCommit,
        ),
        (
            CasRootTargetedOperationKind::CompensateCommit,
            "compensate_commit",
            CasIrreversibleOperationTarget::CompensateCommit,
            CasOperationKind::CompensateCommit,
        ),
        (
            CasRootTargetedOperationKind::PinProject,
            "pin_project",
            CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::PinProject,
            ),
            CasOperationKind::PinProject,
        ),
        (
            CasRootTargetedOperationKind::UnpinProject,
            "unpin_project",
            CasIrreversibleOperationTarget::Primary(
                CasPrimaryIrreversibleOperationKind::UnpinProject,
            ),
            CasOperationKind::UnpinProject,
        ),
    ];
    let spelling_err = CasReconcileAdmissionError::BoundarySpelling {
        domain: CasReconcileDomain::FailureKind,
    };
    let wire_err = CasReconcileAdmissionError::WireCode {
        domain: CasReconcileDomain::SuccessKind,
        wire_code: 0,
    };

    // Act
    let domain_unknown_name = CasReconcileDomain::try_from_name("unknown_domain");
    let domain_zero_wire = CasReconcileDomain::try_from_wire_code(0);
    let domain_high_wire = CasReconcileDomain::try_from_wire_code(99);
    let ver_unknown_name = CasReconcileOutcomeEncodingVersion::try_from_name("v2");
    let ver_zero_wire = CasReconcileOutcomeEncodingVersion::try_from_wire_code(0);
    let ver_high_wire = CasReconcileOutcomeEncodingVersion::try_from_wire_code(2);
    let retry_unknown_name = CasReconcileRetryModeKind::try_from_name("bogus");
    let retry_zero_wire = CasReconcileRetryModeKind::try_from_wire_code(0);
    let retry_high_wire = CasReconcileRetryModeKind::try_from_wire_code(3);
    let path_unknown_name = CasReconcileExecutionPath::try_from_name("bogus");
    let path_zero_wire = CasReconcileExecutionPath::try_from_wire_code(0);
    let path_high_wire = CasReconcileExecutionPath::try_from_wire_code(3);
    let success_unknown_name = CasReconcileSuccessKind::try_from_name("bogus");
    let success_zero_wire = CasReconcileSuccessKind::try_from_wire_code(0);
    let success_high_wire = CasReconcileSuccessKind::try_from_wire_code(3);
    let failure_unknown_name = CasReconcileFailureKind::try_from_name("bogus");
    let failure_zero_wire = CasReconcileFailureKind::try_from_wire_code(0);
    let failure_high_wire = CasReconcileFailureKind::try_from_wire_code(15);

    // Assert
    for (idx, &item) in CasReconcileDomain::ALL.iter().enumerate() {
        let expected_code = u8::try_from(idx.saturating_add(1)).expect("small index fits u8");
        assert_eq!(item.wire_code(), expected_code);
        assert!(domain_names.insert(item.name()));
        assert_eq!(CasReconcileDomain::try_from(item.name()), Ok(item));
        assert_eq!(CasReconcileDomain::try_from(expected_code), Ok(item));
    }
    assert_eq!(CasReconcileDomain::Domain.name(), "domain");
    assert_eq!(
        domain_unknown_name,
        Err(CasReconcileAdmissionError::BoundarySpelling {
            domain: CasReconcileDomain::Domain,
        })
    );
    assert_eq!(
        domain_zero_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::Domain,
            wire_code: 0,
        })
    );
    assert_eq!(
        domain_high_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::Domain,
            wire_code: 99,
        })
    );

    assert_eq!(CasReconcileOutcomeEncodingVersion::V1.name(), "v1");
    assert_eq!(CasReconcileOutcomeEncodingVersion::V1.wire_code(), 1);
    assert_eq!(
        CasReconcileOutcomeEncodingVersion::try_from("v1"),
        Ok(CasReconcileOutcomeEncodingVersion::V1)
    );
    assert_eq!(
        CasReconcileOutcomeEncodingVersion::try_from(1_u8),
        Ok(CasReconcileOutcomeEncodingVersion::V1)
    );
    assert_eq!(
        ver_unknown_name,
        Err(CasReconcileAdmissionError::BoundarySpelling {
            domain: CasReconcileDomain::OutcomeEncodingVersion,
        })
    );
    assert_eq!(
        ver_zero_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::OutcomeEncodingVersion,
            wire_code: 0,
        })
    );
    assert_eq!(
        ver_high_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::OutcomeEncodingVersion,
            wire_code: 2,
        })
    );

    for (idx, &item) in CasReconcileRetryModeKind::ALL.iter().enumerate() {
        let code = u8::try_from(idx.saturating_add(1)).expect("small index");
        assert_eq!(item.wire_code(), code);
        assert!(retry_names.insert(item.name()));
        assert_eq!(CasReconcileRetryModeKind::try_from(item.name()), Ok(item));
        assert_eq!(CasReconcileRetryModeKind::try_from(code), Ok(item));
    }
    assert_eq!(
        retry_unknown_name,
        Err(CasReconcileAdmissionError::BoundarySpelling {
            domain: CasReconcileDomain::RetryModeKind,
        })
    );
    assert_eq!(
        retry_zero_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::RetryModeKind,
            wire_code: 0,
        })
    );
    assert_eq!(
        retry_high_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::RetryModeKind,
            wire_code: 3,
        })
    );

    for (idx, &item) in CasReconcileExecutionPath::ALL.iter().enumerate() {
        let code = u8::try_from(idx.saturating_add(1)).expect("small index");
        assert_eq!(item.wire_code(), code);
        assert!(path_names.insert(item.name()));
        assert_eq!(CasReconcileExecutionPath::try_from(item.name()), Ok(item));
        assert_eq!(CasReconcileExecutionPath::try_from(code), Ok(item));
    }
    assert_eq!(
        path_unknown_name,
        Err(CasReconcileAdmissionError::BoundarySpelling {
            domain: CasReconcileDomain::ExecutionPath,
        })
    );
    assert_eq!(
        path_zero_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::ExecutionPath,
            wire_code: 0,
        })
    );
    assert_eq!(
        path_high_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::ExecutionPath,
            wire_code: 3,
        })
    );

    for (idx, &item) in CasReconcileSuccessKind::ALL.iter().enumerate() {
        let code = u8::try_from(idx.saturating_add(1)).expect("small index");
        assert_eq!(item.wire_code(), code);
        assert!(success_names.insert(item.name()));
        assert_eq!(CasReconcileSuccessKind::try_from(item.name()), Ok(item));
        assert_eq!(CasReconcileSuccessKind::try_from(code), Ok(item));
    }
    assert_eq!(
        success_unknown_name,
        Err(CasReconcileAdmissionError::BoundarySpelling {
            domain: CasReconcileDomain::SuccessKind,
        })
    );
    assert_eq!(
        success_zero_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::SuccessKind,
            wire_code: 0,
        })
    );
    assert_eq!(
        success_high_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::SuccessKind,
            wire_code: 3,
        })
    );

    for (idx, &item) in CasReconcileFailureKind::ALL.iter().enumerate() {
        let code = u8::try_from(idx.saturating_add(1)).expect("small index");
        assert_eq!(item.wire_code(), code);
        assert!(failure_names.insert(item.name()));
        assert_eq!(CasReconcileFailureKind::try_from(item.name()), Ok(item));
        assert_eq!(CasReconcileFailureKind::try_from(code), Ok(item));
    }
    assert_eq!(
        failure_unknown_name,
        Err(CasReconcileAdmissionError::BoundarySpelling {
            domain: CasReconcileDomain::FailureKind,
        })
    );
    assert_eq!(
        failure_zero_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::FailureKind,
            wire_code: 0,
        })
    );
    assert_eq!(
        failure_high_wire,
        Err(CasReconcileAdmissionError::WireCode {
            domain: CasReconcileDomain::FailureKind,
            wire_code: 15,
        })
    );

    let mut root_op_names = BTreeSet::new();
    for (op, name, target, kind) in expected_widening {
        assert_eq!(op.name(), name);
        assert!(root_op_names.insert(op.name()));
        assert_eq!(op.into_irreversible_target(), target);
        assert_eq!(op.into_operation_kind(), kind);
    }

    assert!(spelling_err.to_string().contains("failure_kind"));
    assert!(wire_err.to_string().contains("success_kind"));
    assert!(spelling_err.source().is_none());
    assert!(wire_err.source().is_none());
} // closed_identifiers_round_trip_and_refuse_unknown_boundaries

/// Covers: XA-03@v3, PR-04@v3, BRANCH-REGISTERED-MEMBER-DEBUG-METADATA-ONLY
/// Contract: CasReconcileRegisteredMember formats declaration metadata alone via Debug without exposing private adapter state.
/// Arrange: ScriptedCasPort holding a private sentinel wrapped in CasReconcileRegisteredMember.
/// Act: format the registered member with std::fmt::Debug.
/// Assert: output contains "CasReconcileRegisteredMember" and "Filesystem" while omitting the private adapter sentinel.
#[test]
fn registered_member_debug_formats_declaration_metadata_only() {
    // Arrange
    let port = ScriptedCasPort::new(Vec::new());
    let member = build_cas_reconcile_registered_member(port, Default::default());

    // Act
    let debug_text = format!("{member:?}");

    // Assert
    assert!(debug_text.contains("CasReconcileRegisteredMember"));
    assert!(debug_text.contains("Filesystem"));
    assert!(!debug_text.contains("CAS_ADAPTER_PRIVATE_SENTINEL_9D2A"));
} // registered_member_debug_formats_declaration_metadata_only

/// Covers: XA-03@v3, BRANCH-RETRY-MODE-PROJECTIONS, BRANCH-SUCCESS-RETURN-PROJECTIONS
/// Contract: CasReconcileRetryMode and CasReconcileSuccessReturn project every arm accurately and obey boxed size bounds.
/// Arrange: KeyOnly and RerunOnUnknownKey retry modes, plus ReconciledCommitted and SettledOutputReplay success returns.
/// Act: call kind/as_rerun_input on retry modes, all projection methods and into_cas_output on success returns, and invoke mock_reconcile_cas via CasReconcileFn.
/// Assert: every projection matches the underlying fields, error and success enum sizes meet < 128 and == 16 bounds, and mock_reconcile_cas resolves to ReconciledCommitted.
#[test]
fn retry_mode_success_projections_size_bounds_and_function_mock_hold() {
    // Arrange
    let key_only = CasReconcileRetryMode::KeyOnly;
    let op_input = CasOperationInput::EnforceQuotaEviction(build_cas_enforce_quota_eviction_input(
        CasEnforceQuotaEvictionInputOverrides {
            required_headroom_bytes: Some(1_024),
        },
    ));
    let rerun = CasReconcileRetryMode::RerunOnUnknownKey(Box::new(op_input.clone()));
    let committed_report =
        build_cas_reconcile_committed_report(CasReconcileCommittedReportOverrides {
            settled_at_unix_millis: Some(1_700_000_011_000),
            retention_expires_at_unix_millis: Some(1_700_000_071_000),
            ..Default::default()
        });
    let replay_report = build_cas_reconcile_replay_report(CasReconcileReplayReportOverrides {
        settled_fencing_token: Some(FencingToken::initial()),
        settled_at_unix_millis: Some(1_700_000_012_000),
        retention_expires_at_unix_millis: Some(1_700_000_072_000),
        ..Default::default()
    });
    let committed =
        CasReconcileSuccessReturn::ReconciledCommitted(Box::new(committed_report.clone()));
    let replay = CasReconcileSuccessReturn::SettledOutputReplay(Box::new(replay_report.clone()));
    let mock_fn: CasReconcileFn = mock_reconcile_cas;
    let deps = build_cas_reconcile_deps(Default::default());
    let params = build_cas_reconcile_params(Default::default());
    let payload = build_cas_reconcile_payload(Default::default());

    // Act
    let key_only_pair = (key_only.kind(), key_only.as_rerun_input());
    let rerun_pair = (rerun.kind(), rerun.as_rerun_input());
    let committed_kind = committed.kind();
    let committed_stage = committed.stage_key();
    let committed_cas = committed.cas_identifier();
    let committed_store = committed.store_identifier();
    let committed_token = committed.settled_fencing_token();
    let committed_at = committed.settled_at_unix_millis();
    let committed_ret = committed.retention_expires_at_unix_millis();
    let committed_ref = committed.cas_output().clone();
    let committed_owned = committed.into_cas_output();
    let replay_kind = replay.kind();
    let replay_stage = replay.stage_key();
    let replay_cas = replay.cas_identifier();
    let replay_store = replay.store_identifier();
    let replay_token = replay.settled_fencing_token();
    let replay_at = replay.settled_at_unix_millis();
    let replay_ret = replay.retention_expires_at_unix_millis();
    let replay_ref = replay.cas_output().clone();
    let replay_owned = replay.into_cas_output();
    let mock_result = poll_ready(mock_fn(&deps, params, payload))
        .expect("mock_reconcile_cas returns Ok(ReconciledCommitted)");

    // Assert
    assert_eq!(key_only_pair, (CasReconcileRetryModeKind::KeyOnly, None));
    assert_eq!(
        rerun_pair,
        (
            CasReconcileRetryModeKind::RerunOnUnknownKey,
            Some(&op_input)
        )
    );
    assert_eq!(committed_kind, CasReconcileSuccessKind::ReconciledCommitted);
    assert_eq!(committed_stage, committed_report.stage_key);
    assert_eq!(committed_cas, CasIdentifier::Filesystem);
    assert_eq!(committed_store, IdempotencyStoreIdentifier::Redb);
    assert_eq!(committed_token, committed_report.settled_fencing_token);
    assert_eq!(committed_at, 1_700_000_011_000);
    assert_eq!(committed_ret, 1_700_000_071_000);
    assert_eq!(committed_ref, committed_report.cas_output);
    assert_eq!(committed_owned, committed_report.cas_output);
    assert_eq!(replay_kind, CasReconcileSuccessKind::SettledOutputReplay);
    assert_eq!(replay_stage, replay_report.stage_key);
    assert_eq!(replay_cas, CasIdentifier::Filesystem);
    assert_eq!(replay_store, IdempotencyStoreIdentifier::Redb);
    assert_eq!(replay_token, FencingToken::initial());
    assert_eq!(replay_at, 1_700_000_012_000);
    assert_eq!(replay_ret, 1_700_000_072_000);
    assert_eq!(replay_ref, replay_report.cas_output);
    assert_eq!(replay_owned, replay_report.cas_output);
    assert_eq!(
        mock_result.kind(),
        CasReconcileSuccessKind::ReconciledCommitted
    );
    assert_eq!(size_of::<CasReconcileSuccessReturn>(), 16);
    assert_eq!(size_of::<CasReconcileError>(), 16);
    assert!(size_of::<CasReconcileAdmissionError>() < 128);
    assert!(size_of::<CasReconcileOutcomeCodecError>() < 128);
    assert!(size_of::<CasReconcileRetryInputRefusal>() < 128);
    assert!(size_of::<CasReconcileRecordViolation>() < 128);
    assert!(size_of::<CasReconcileUnresolvedCause>() < 128);
} // retry_mode_success_projections_size_bounds_and_function_mock_hold
