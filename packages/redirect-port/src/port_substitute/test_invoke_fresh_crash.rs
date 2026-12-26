//! Unit tests for `IRedirectPort::invoke` `Fresh` post-custody crash, mid-flight drift, and post-settlement notification-lost states.

use boundary_wrappers::idempotency_primitives::ExecutionIdempotencyScopeKind;

use crate::declaration::{
    RedirectBackupPolicy, RedirectConsentInput, RedirectOperationKind, RedirectScope,
};
use crate::error::{
    RedirectError, RedirectPostCustodyDisposition, RedirectPostCustodyMemberErrorParams,
};
use crate::port::{IRedirectPort, RedirectPortParams};

use super::test::{
    make_execution_key, make_presence_nonce, make_user_fresh_payload, make_user_plan, poll_ready,
};
use super::*;

/// Covers: SI-07@v3, IC-06@v3, XA-03@v3, BRANCH-INVOKE-FRESH-POST-CUSTODY-CRASH-OR-NOTIFICATION-LOST@v3
/// Contract: CrashBeforeHostMutation, CrashAfterHostMutation, ExternalDriftDuringInFlight, and PostSettlementNotificationLost return AmbiguousInFlightFailure / SettledPostEffectFailure with None single-use and leave exact host and store states for reconciliation or ResumeByKey recovery.
/// Arrange: four isolated RedirectPortSubstitutes configured in each post-custody fault state.
/// Act: invoke Fresh BackupAndApply in each state and inspect disposition, opaque member source, single-use absence, and substitute snapshot.
/// Assert: CrashBeforeHostMutation leaves host untouched, CrashAfterHostMutation and PostSettlementNotificationLost mutate host, ExternalDriftDuringInFlight leaves host untouched with recorded execution, and none return a SingleUseWrapper.
#[test]
fn invoke_fresh_post_custody_crash_and_notification_lost_leave_exact_recovery_state() {
    // Arrange
    let plan = make_user_plan(
        RedirectOperationKind::BackupAndApply,
        RedirectBackupPolicy::FailClosedOnConfigDrift,
    );
    let cases = [
        (
            RedirectSubstituteState::CrashBeforeHostMutation,
            RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            RedirectSubstituteMemberError::MutationInterruptedBeforeWrite {
                operation: RedirectOperationKind::BackupAndApply,
                scope: RedirectScope::User,
            },
            false,
            0x51_u8,
        ),
        (
            RedirectSubstituteState::CrashAfterHostMutation,
            RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            RedirectSubstituteMemberError::MutationSettledBeforeStoreCommit {
                operation: RedirectOperationKind::BackupAndApply,
                scope: RedirectScope::User,
            },
            true,
            0x52_u8,
        ),
        (
            RedirectSubstituteState::ExternalDriftDuringInFlight,
            RedirectPostCustodyDisposition::AmbiguousInFlightFailure,
            RedirectSubstituteMemberError::ExternalDriftDuringInFlightWrite {
                operation: RedirectOperationKind::BackupAndApply,
                scope: RedirectScope::User,
            },
            false,
            0x53_u8,
        ),
        (
            RedirectSubstituteState::PostSettlementNotificationLost,
            RedirectPostCustodyDisposition::SettledPostEffectFailure,
            RedirectSubstituteMemberError::PostSettlementResponseDropped {
                operation: RedirectOperationKind::BackupAndApply,
                scope: RedirectScope::User,
            },
            true,
            0x54_u8,
        ),
    ];

    // Act
    let mut outcomes = Vec::new();
    for (state, expected_disp, expected_member, expect_host_present, seed) in cases {
        let sub =
            build_redirect_port_substitute(RedirectPortSubstituteConstructorParamsOverrides {
                initial_state: Some(state),
                ..Default::default()
            });
        let err = poll_ready(sub.invoke(
            RedirectPortParams {
                plan_params: plan,
                reclaimed_lease_token: None,
            },
            make_user_fresh_payload(
                make_execution_key(ExecutionIdempotencyScopeKind::StageExecution, seed),
                RedirectBackupPolicy::FailClosedOnConfigDrift,
                RedirectConsentInput::PresenceConfirmed {
                    presence_nonce: make_presence_nonce(seed, 32),
                },
                None,
            ),
        ))
        .expect_err("post-custody fault state must return Err");
        let snap = sub.inspect_snapshot(
            build_inspect_redirect_substitute_snapshot_params(Default::default()),
            build_inspect_redirect_substitute_snapshot_payload(Default::default()),
        );
        outcomes.push((
            err,
            snap,
            expected_disp,
            expected_member,
            expect_host_present,
        ));
    }

    // Assert
    for (err, snap, expected_disp, expected_member, expect_host_present) in outcomes {
        assert_eq!(
            err,
            RedirectError::from_post_custody_member(RedirectPostCustodyMemberErrorParams {
                disposition: expected_disp,
                member_source: Box::new(
                    RedirectSubstituteMemberError::MutationInterruptedBeforeWrite {
                        operation: RedirectOperationKind::BackupAndApply,
                        scope: RedirectScope::User,
                    },
                ),
            })
        );
        assert_eq!(
            err.downcast_member_source::<RedirectSubstituteMemberError>(),
            Some(&expected_member)
        );
        assert!(!err.has_unconsumed_single_use());
        assert_eq!(snap.recorded_execution_count, 1);
        let host_present = snap.host_configs.first().is_some_and(|c| c.present);
        assert_eq!(host_present, expect_host_present);
    }
} // invoke_fresh_post_custody_crash_and_notification_lost_leave_exact_recovery_state
