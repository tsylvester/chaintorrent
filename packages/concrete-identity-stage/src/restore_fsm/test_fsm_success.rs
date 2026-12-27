//! End-to-end `S8`–`S9` `CD-04` lazy fallback, `LC-13` signer-audit failure, and `S0`–`S9` complete-success unit tests for `execute_root_restore_fsm` in [`super`].

use std::collections::BTreeMap;

use boundary_wrappers::single_use_wrapper::SingleUseCommitMode;
use custody_port::declaration::CustodyRecoveryMode;
use custody_port::port_substitute::CustodySubstituteState;
use submission_port::call::SubmissionCallDeps;

use crate::backup_policy::BackupStatus;
use crate::error::{IdentityLifecycleError, RestoreFsmRefusal, RestoreFsmState};
use crate::recovery_bundle::RecoveryBundleProvenanceStatus;
use crate::settings::IdentityStageSettings;

use super::test_fsm::block_on_ready;
use super::test_fsm_stages::{build_e2e_restore_fixture, make_overflow_envelopes};
use super::{
    RestoreFsmParamsOverrides, RestoreFsmPayloadOverrides, RestoreOverflowBackfillStatus,
    RestoreQuorumBindingOutcome, RestoreRotationSubmissionOutcome, RestoreSignerAuditDisposition,
    execute_root_restore_fsm,
};

/// Covers: `CD-04`, `LC-13`, `XA-02`, `BRANCH-FSM-CD04-FALLBACK-OR-SIGNER-AUDIT-FAILED`
/// Contract: `execute_root_restore_fsm` refuses self-lockout signer revocation (`LastControlBranchProtected`) during `S9` after custody recovery succeeds, without emitting a false-success `RestoreFsmOutput`.
/// Arrange: an E2E 3-endpoint fixture whose `requested_revocation_commitments` targets the account's sole active `ControlBranch` signer.
/// Act: invoke `execute_root_restore_fsm`.
/// Assert: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LastControlBranchProtected))`.
#[test]
fn execute_fsm_refuses_last_control_branch_revocation_at_s9_audit() {
    // Arrange
    let fix = build_e2e_restore_fixture(false, CustodySubstituteState::Healthy, false, false);
    let sub_deps = SubmissionCallDeps {
        members: BTreeMap::new(),
    };
    let settings = IdentityStageSettings::defaults();
    let params = fix.build_params(
        &settings,
        RestoreFsmParamsOverrides {
            requested_revocation_commitments: Some(vec![fix.expected_handshake_commitment.clone()]),
            ..RestoreFsmParamsOverrides::default()
        },
    );
    let payload = fix.build_payload(RestoreFsmPayloadOverrides::default());

    // Act
    let result = block_on_ready(execute_root_restore_fsm(
        fix.env.as_deps(&sub_deps),
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        result,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::LastControlBranchProtected
        ))
    );
} // execute_fsm_refuses_last_control_branch_revocation_at_s9_audit

/// Covers: `IW-05`, `CR-07`, `LC-01`, `LC-13`, `CD-04`, `SI-14`, `SI-15`, `SI-20`, `XA-02`, `XA-03`, `XA-06`, `E-UX-05`, `X33`, `BRANCH-FSM-COMPLETE-SUCCESS`
/// Contract: `execute_root_restore_fsm` completes `S0`–`S9` end-to-end across both `E-UX-05` `> 256` checkpointed `PersistEntitlementEnvelope` overflow backfill and `CD-04` lazy archive fallback, committing `XA-02` presence once and emitting secret-free `RestoreFsmOutput`.
/// Arrange: two E2E 3-endpoint fixtures: one with `257` envelopes (`256` inline + `1` overflow chunk) for `E-UX-05` backfill, and one with `defer_overflow_to_cd04_lazy_fallback = true` and one seeded `CD-04` archive lookup key.
/// Act: invoke `execute_root_restore_fsm` on both fixtures.
/// Assert: both resolve to `Ok(RestoreFsmOutput)` at `RestoreFsmState::ActiveSignerAudit` with `BoundAccount`, `BackupStatus::Verified`, `CleanActiveControl` audit, `OutputEmission` presence commit receipt, and exact overflow/CD-04 counts (`persisted_overflow_envelope_count == 1` vs `cd04_recovered_envelope_count == 1`).
#[test]
fn execute_fsm_completes_s0_to_s9_with_overflow_backfill_and_cd04_fallback() {
    // Arrange
    let fix_overflow =
        build_e2e_restore_fixture(false, CustodySubstituteState::Healthy, false, false);
    let fix_cd04 = build_e2e_restore_fixture(false, CustodySubstituteState::Healthy, false, false);
    let sub_deps = SubmissionCallDeps {
        members: BTreeMap::new(),
    };
    let settings = IdentityStageSettings::defaults();

    let p_overflow = fix_overflow.build_params(&settings, RestoreFsmParamsOverrides::default());
    let pl_overflow = fix_overflow.build_payload(RestoreFsmPayloadOverrides {
        chain_recovered_envelopes: Some(make_overflow_envelopes(257_usize)),
        ..RestoreFsmPayloadOverrides::default()
    });

    let p_cd04 = fix_cd04.build_params(
        &settings,
        RestoreFsmParamsOverrides {
            defer_overflow_to_cd04_lazy_fallback: Some(true),
            ..RestoreFsmParamsOverrides::default()
        },
    );
    let pl_cd04 = fix_cd04.build_payload(RestoreFsmPayloadOverrides {
        cd04_lazy_fallback_lookup_keys: Some(vec![fix_cd04.archive_lookup_key.clone()]),
        ..RestoreFsmPayloadOverrides::default()
    });

    // Act
    let r_overflow = block_on_ready(execute_root_restore_fsm(
        fix_overflow.env.as_deps(&sub_deps),
        p_overflow,
        pl_overflow,
    ));
    let r_cd04 = block_on_ready(execute_root_restore_fsm(
        fix_cd04.env.as_deps(&sub_deps),
        p_cd04,
        pl_cd04,
    ));

    // Assert
    let out_overflow = match r_overflow {
        Ok(out) => out,
        Err(err) => panic!("expected Ok overflow backfill restore, got {err}"),
    };
    let out_cd04 = match r_cd04 {
        Ok(out) => out,
        Err(err) => panic!("expected Ok CD-04 lazy fallback restore, got {err}"),
    };

    assert_eq!(out_overflow.final_state, RestoreFsmState::ActiveSignerAudit);
    assert_eq!(
        out_overflow.provenance_status,
        RecoveryBundleProvenanceStatus::Absent
    );
    assert_eq!(
        out_overflow.quorum_outcome,
        RestoreQuorumBindingOutcome::BoundAccount
    );
    assert_eq!(
        out_overflow.rotation_outcome,
        RestoreRotationSubmissionOutcome::NotApplicablePreserveBindings
    );
    assert_eq!(
        out_overflow.overflow_backfill_status,
        RestoreOverflowBackfillStatus::OverflowChunksPersisted
    );
    assert_eq!(out_overflow.persisted_overflow_envelope_count, 1_usize);
    assert_eq!(out_overflow.cd04_recovered_envelope_count, 0_usize);
    assert_eq!(out_overflow.resulting_backup_status, BackupStatus::Verified);
    assert_eq!(
        out_overflow.presence_commit_receipt.commit_mode,
        SingleUseCommitMode::OutputEmission
    );
    let audit_overflow = match out_overflow.active_signer_audit {
        Some(a) => a,
        None => panic!("expected active_signer_audit on bound account"),
    };
    assert_eq!(
        audit_overflow.disposition,
        RestoreSignerAuditDisposition::CleanActiveControl
    );
    assert!(audit_overflow.compromise_disclosure_required);

    assert_eq!(out_cd04.final_state, RestoreFsmState::ActiveSignerAudit);
    assert_eq!(
        out_cd04.overflow_backfill_status,
        RestoreOverflowBackfillStatus::DeferredToCd04LazyFallback
    );
    assert_eq!(out_cd04.persisted_overflow_envelope_count, 0_usize);
    assert_eq!(out_cd04.cd04_recovered_envelope_count, 1_usize);
    assert_eq!(out_cd04.resulting_backup_status, BackupStatus::Verified);
} // execute_fsm_completes_s0_to_s9_with_overflow_backfill_and_cd04_fallback

/// Covers: `IW-05`, `LC-01`, `XA-06`, `BRANCH-FSM-PRE-BINDING-OR-ONCHAIN-BINDING-MISMATCH`
/// Contract: `execute_root_restore_fsm` refuses on-chain `pq_key_commitment` disagreement against the verified local bundle commitments ahead of rotation or custody writes.
/// Arrange: an E2E 3-endpoint quorum fixture whose on-chain `ChainAccountStateView` carries a different `pq_key_commitment` than the sealed bundle.
/// Act: invoke `execute_root_restore_fsm`.
/// Assert: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::LocalContinuityFailed))`.
#[test]
fn execute_fsm_refuses_onchain_pq_commitment_mismatch() {
    // Arrange
    let fix = build_e2e_restore_fixture(true, CustodySubstituteState::Healthy, false, false);
    let sub_deps = SubmissionCallDeps {
        members: BTreeMap::new(),
    };
    let settings = IdentityStageSettings::defaults();
    let params = fix.build_params(&settings, RestoreFsmParamsOverrides::default());
    let payload = fix.build_payload(RestoreFsmPayloadOverrides::default());

    // Act
    let result = block_on_ready(execute_root_restore_fsm(
        fix.env.as_deps(&sub_deps),
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        result,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::LocalContinuityFailed
        ))
    );
} // execute_fsm_refuses_onchain_pq_commitment_mismatch

/// Covers: `LC-01`, `IW-05`, `X33`, `BRANCH-FSM-EXPLICIT-ROTATION-GUARD-OR-SUBMISSION-FAILED`
/// Contract: `execute_root_restore_fsm` refuses `CustodyRecoveryMode::ExplicitRotation` ahead of local custody writes when `expected_pq_anchor_commitment` is not `RotationGuardedMlDsa87`.
/// Arrange: an E2E 3-endpoint fixture with `recovery_mode = ExplicitRotation` and an `InitialMlDsa87Anchor` commitment.
/// Act: invoke `execute_root_restore_fsm`.
/// Assert: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst))`.
#[test]
fn execute_fsm_refuses_explicit_rotation_without_rotation_guarded_anchor() {
    // Arrange
    let fix = build_e2e_restore_fixture(false, CustodySubstituteState::Healthy, false, false);
    let sub_deps = SubmissionCallDeps {
        members: BTreeMap::new(),
    };
    let settings = IdentityStageSettings::defaults();
    let params = fix.build_params(
        &settings,
        RestoreFsmParamsOverrides {
            recovery_mode: Some(CustodyRecoveryMode::ExplicitRotation),
            ..RestoreFsmParamsOverrides::default()
        },
    );
    let payload = fix.build_payload(RestoreFsmPayloadOverrides::default());

    // Act
    let result = block_on_ready(execute_root_restore_fsm(
        fix.env.as_deps(&sub_deps),
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        result,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::ExplicitRotationRequiresOnChainFirst
        ))
    );
} // execute_fsm_refuses_explicit_rotation_without_rotation_guarded_anchor

/// Covers: `IW-05`, `CR-07`, `BRANCH-FSM-OVERFLOW-PLAN-OR-CUSTODY-RECOVERY-FAILED`
/// Contract: `execute_root_restore_fsm` refuses overflow counts exceeding configured capacity and scrubs unconsumed `holder_seed` inputs from `CustodyError` when `RecoverRootFromHolderSeed` fails on a locked keyring.
/// Arrange: one E2E fixture with `2_000` envelopes exceeding default overflow capacity (`256 + 16 * 64 = 1_280`), and a second fixture with `CustodySubstituteState::LockedKeyring`.
/// Act: invoke `execute_root_restore_fsm` on both fixtures.
/// Assert: the overflow-capacity run returns `OverflowBackfillInterrupted { chunk_index: 0, total_chunks: 0 }`, and the locked-keyring run returns `IdentityLifecycleError::Custody(err)` with empty unconsumed inputs.
#[test]
fn execute_fsm_refuses_overflow_capacity_and_scrubs_custody_error_inputs() {
    // Arrange
    let fix_cap = build_e2e_restore_fixture(false, CustodySubstituteState::Healthy, false, false);
    let fix_lock =
        build_e2e_restore_fixture(false, CustodySubstituteState::LockedKeyring, false, false);
    let sub_deps = SubmissionCallDeps {
        members: BTreeMap::new(),
    };
    let settings = IdentityStageSettings::defaults();
    let p_cap = fix_cap.build_params(&settings, RestoreFsmParamsOverrides::default());
    let pl_cap = fix_cap.build_payload(RestoreFsmPayloadOverrides {
        chain_recovered_envelopes: Some(make_overflow_envelopes(2_000_usize)),
        ..RestoreFsmPayloadOverrides::default()
    });
    let p_lock = fix_lock.build_params(&settings, RestoreFsmParamsOverrides::default());
    let pl_lock = fix_lock.build_payload(RestoreFsmPayloadOverrides::default());

    // Act
    let r_cap = block_on_ready(execute_root_restore_fsm(
        fix_cap.env.as_deps(&sub_deps),
        p_cap,
        pl_cap,
    ));
    let r_lock = block_on_ready(execute_root_restore_fsm(
        fix_lock.env.as_deps(&sub_deps),
        p_lock,
        pl_lock,
    ));

    // Assert
    assert_eq!(
        r_cap,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::OverflowBackfillInterrupted {
                chunk_index: 0_u16,
                total_chunks: 0_u16,
            }
        ))
    );
    match r_lock {
        Err(IdentityLifecycleError::Custody(custody_err)) => {
            assert!(custody_err.into_unconsumed_inputs().is_empty());
        }
        other => panic!("expected scrubbed CustodyError, got {other:?}"),
    }
} // execute_fsm_refuses_overflow_capacity_and_scrubs_custody_error_inputs

/// Covers: `IW-05`, `SI-15`, `XA-03`, `E-UX-05`, `BRANCH-FSM-OVERFLOW-BACKFILL-INTERRUPTED`
/// Contract: when `N > 256` overflow backfill (`E-UX-05`) fails during chunk checkpoint persistence after `RecoverRootFromHolderSeed` succeeds, `execute_root_restore_fsm` reports `OverflowBackfillInterrupted { chunk_index: 0, total_chunks: 1 }`.
/// Arrange: an E2E fixture with `257` envelopes (`256` inline + `1` overflow chunk) and an empty `IdempotencyStoreCallDeps` so chunk `0` lease acquisition fails.
/// Act: invoke `execute_root_restore_fsm`.
/// Assert: returns `Err(IdentityLifecycleError::RestoreFsm(RestoreFsmRefusal::OverflowBackfillInterrupted { chunk_index: 0, total_chunks: 1 }))`.
#[test]
fn execute_fsm_reports_overflow_backfill_interrupted_on_chunk_checkpoint_failure() {
    // Arrange
    let fix = build_e2e_restore_fixture(false, CustodySubstituteState::Healthy, true, false);
    let sub_deps = SubmissionCallDeps {
        members: BTreeMap::new(),
    };
    let settings = IdentityStageSettings::defaults();
    let params = fix.build_params(&settings, RestoreFsmParamsOverrides::default());
    let payload = fix.build_payload(RestoreFsmPayloadOverrides {
        chain_recovered_envelopes: Some(make_overflow_envelopes(257_usize)),
        ..RestoreFsmPayloadOverrides::default()
    });

    // Act
    let result = block_on_ready(execute_root_restore_fsm(
        fix.env.as_deps(&sub_deps),
        params,
        payload,
    ));

    // Assert
    assert_eq!(
        result,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::OverflowBackfillInterrupted {
                chunk_index: 0_u16,
                total_chunks: 1_u16,
            }
        ))
    );
} // execute_fsm_reports_overflow_backfill_interrupted_on_chunk_checkpoint_failure

/// Covers: `XA-06`, `IW-05`, `BRANCH-FSM-QUORUM-PREFLIGHT-HALTED`
/// Contract: `execute_root_restore_fsm` halts ahead of custody writes when `quorum_params.tau_soft_seconds` exceeds `settings.tau_soft_freshness_seconds()` or when `< 3` quorum endpoints are configured (`QuorumViewError`).
/// Arrange: an E2E fixture with a valid sealed bundle; one run sets `tau_soft_seconds = 301` (`> 300`), and a second fixture wires only `1` chain endpoint (`< MIN_QUORUM_ENDPOINT_COUNT`).
/// Act: invoke `execute_root_restore_fsm` on both cases.
/// Assert: the `τ_soft` policy violation returns `Err(RestoreFsm(QuorumPreflightHalted))` and the under-quorum call preserves `Err(QuorumView(_))`.
#[test]
fn execute_fsm_halts_on_tau_soft_violation_and_under_quorum_preflight() {
    // Arrange
    let fix_tau = build_e2e_restore_fixture(false, CustodySubstituteState::Healthy, false, false);
    let fix_ep = build_e2e_restore_fixture(false, CustodySubstituteState::Healthy, false, true);
    let sub_deps = SubmissionCallDeps {
        members: BTreeMap::new(),
    };
    let settings = IdentityStageSettings::defaults();
    let mut p_tau = fix_tau.build_params(&settings, RestoreFsmParamsOverrides::default());
    p_tau.quorum_params.tau_soft_seconds = 301_u32;
    let p_ep = fix_ep.build_params(&settings, RestoreFsmParamsOverrides::default());

    // Act
    let r_tau = block_on_ready(execute_root_restore_fsm(
        fix_tau.env.as_deps(&sub_deps),
        p_tau,
        fix_tau.build_payload(RestoreFsmPayloadOverrides::default()),
    ));
    let r_ep = block_on_ready(execute_root_restore_fsm(
        fix_ep.env.as_deps(&sub_deps),
        p_ep,
        fix_ep.build_payload(RestoreFsmPayloadOverrides::default()),
    ));

    // Assert
    assert_eq!(
        r_tau,
        Err(IdentityLifecycleError::RestoreFsm(
            RestoreFsmRefusal::QuorumPreflightHalted
        ))
    );
    assert!(matches!(r_ep, Err(IdentityLifecycleError::QuorumView(_))));
} // execute_fsm_halts_on_tau_soft_violation_and_under_quorum_preflight
