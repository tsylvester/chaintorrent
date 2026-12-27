//! Store replay, key-payload mismatch, and reclaimed-lease fencing unit tests for [`super`].

use boundary_wrappers::idempotency_primitives::FencingToken;
use firewall_port::declaration::{
    FirewallFinalityMode, FirewallOperationKind, FirewallStageEffectMode,
};
use firewall_port::error::FirewallRefusalKind;
use firewall_port::port::{
    FirewallInput, FirewallInputParts, FirewallInvocationEnvelope, FirewallPortLeaseContext,
    FirewallPortParams, FirewallPortParamsConstructorParams, FirewallPortPayload,
    FirewallStandardPortParams, IFirewallPort,
};
use firewall_port::port_substitute::FirewallSubstituteState;
use idempotency_store_port::error::IdempotencyStoreRefusalKind;
use idempotency_store_port::port_substitute::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    IIdempotencyStorePortContractClock,
};

use crate::error::LinuxFirewallError;

use super::backend_in_memory::InMemoryDriverMode;
use super::interface::lock_adapter_state;
use super::test_helpers::{
    TEST_INITIAL_TS, make_adapter_with_mode, make_nonce, make_plan_and_spec, make_stage_key,
    run_async,
};

/// Covers: XA-03@v2, XA-04@v2, RO-04, RO-05@v2, BRANCH-ADAPTER-INVOKE-STANDARD-STORE-REPLAY-OR-PRE-EFFECT-ERROR, BRANCH-ADAPTER-INVOKE-RECLAIMED-LEASE-FENCE-OR-MISSING-STAGED-SPEC
/// Contract: StandardExecution replays settled outcomes and surfaces KeyPayloadMismatch preserving nonces, while ReclaimedLease enforces fencing tokens and LeaseLapsed without host mutation.
/// Arrange: A healthy LinuxFirewallAdapter, a CrashAfterLeaseBeforeHostMutation adapter with virtual store clock, matching and mismatched ApplyRule specs, and ReclaimedLease params.
/// Act: Apply and replay a rule, submit a mismatched payload under the same key, attempt ReclaimedLease on an unknown key, and lapse a crashed lease before attempting ReclaimedLease renewal.
/// Assert: Duplicate fresh call replays identically, mismatch returns KeyPayloadMismatch recovering its nonce, unknown key returns RecordNotFound, and lapsed lease returns LeaseLapsed.
#[test]
fn invoke_handles_store_replay_mismatch_and_reclaimed_lease_fencing() {
    run_async(false, async {
        // Arrange
        let (adapter, _store_sub, _driver) = make_adapter_with_mode(
            InMemoryDriverMode::Substitute(FirewallSubstituteState::Healthy),
            1_000,
        );
        let (apply_plan, apply_spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            50_200,
            "linux.test.replay",
        );
        let (_, mismatch_spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            50_200,
            "linux.test.mismatch_label",
        );
        let key = make_stage_key(0x31, TEST_INITIAL_TS);
        let std_params = FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
            plan_params: apply_plan,
        });
        let reclaimed_params = FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
            plan_params: apply_plan,
            lease_context: FirewallPortLeaseContext::ReclaimedLease {
                fencing_token: FencingToken::initial(),
            },
        })
        .ok()
        .unwrap_or_else(|| unreachable!("valid reclaimed params"));

        // Act
        let first = adapter
            .invoke(
                std_params,
                FirewallPortPayload {
                    idempotency_key: key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec.clone(),
                            presence_authorization: Some(make_nonce(0x41)),
                        },
                    )),
                },
            )
            .await
            .ok()
            .unwrap_or_else(|| unreachable!("first apply should succeed"));
        let replayed = adapter
            .invoke(
                std_params,
                FirewallPortPayload {
                    idempotency_key: key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: apply_spec,
                            presence_authorization: Some(make_nonce(0x41)),
                        },
                    )),
                },
            )
            .await
            .ok()
            .unwrap_or_else(|| unreachable!("duplicate fresh should replay settled outcome"));
        let mismatch_err = adapter
            .invoke(
                std_params,
                FirewallPortPayload {
                    idempotency_key: key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: mismatch_spec,
                            presence_authorization: Some(make_nonce(0x42)),
                        },
                    )),
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("mismatched payload should fail"));
        let fence_err = adapter
            .invoke(
                reclaimed_params,
                FirewallPortPayload {
                    idempotency_key: make_stage_key(0x39, TEST_INITIAL_TS),
                    envelope: FirewallInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("unknown key must fail RenewStageLease"));

        let (crash_adapter, crash_store, _crash_driver) = make_adapter_with_mode(
            InMemoryDriverMode::Substitute(
                FirewallSubstituteState::CrashAfterLeaseBeforeHostMutation,
            ),
            1_000,
        );
        let (crash_plan, crash_spec) = make_plan_and_spec(
            FirewallOperationKind::ApplyRule,
            FirewallStageEffectMode::IrreversibleMutation {
                finality_mode: FirewallFinalityMode::Compensable,
            },
            50_201,
            "linux.test.lapsed",
        );
        let crash_key = make_stage_key(0x3A, TEST_INITIAL_TS);
        let _ = crash_adapter
            .invoke(
                FirewallPortParams::from_standard_execution(FirewallStandardPortParams {
                    plan_params: crash_plan,
                }),
                FirewallPortPayload {
                    idempotency_key: crash_key,
                    envelope: FirewallInvocationEnvelope::Fresh(FirewallInput::from_parts(
                        FirewallInputParts {
                            rule_spec: crash_spec,
                            presence_authorization: Some(make_nonce(0x43)),
                        },
                    )),
                },
            )
            .await;
        let updated_ts = crash_store
            .advance_subject_clock(
                AdvancePortContractClockParams {
                    delta_millis: 6_000,
                },
                AdvancePortContractClockPayload,
            )
            .ok()
            .unwrap_or_else(|| unreachable!("clock advance"));
        {
            let mut guard = lock_adapter_state(&crash_adapter.shared_state);
            guard.current_unix_millis = updated_ts;
        }
        let reclaimed_crash_params =
            FirewallPortParams::try_new(FirewallPortParamsConstructorParams {
                plan_params: crash_plan,
                lease_context: FirewallPortLeaseContext::ReclaimedLease {
                    fencing_token: FencingToken::initial(),
                },
            })
            .ok()
            .unwrap_or_else(|| unreachable!("valid reclaimed crash params"));
        let lapsed_err = crash_adapter
            .invoke(
                reclaimed_crash_params,
                FirewallPortPayload {
                    idempotency_key: crash_key,
                    envelope: FirewallInvocationEnvelope::ResumeByKey,
                },
            )
            .await
            .err()
            .unwrap_or_else(|| unreachable!("lapsed lease must fail RenewStageLease"));

        // Assert
        assert_eq!(replayed, first);
        assert_eq!(
            mismatch_err.refusal_kind(),
            Some(FirewallRefusalKind::KeyPayloadMismatch)
        );
        assert!(mismatch_err.into_unconsumed_presence_nonce().is_some());
        assert_eq!(
            fence_err
                .downcast_member_source::<LinuxFirewallError>()
                .and_then(LinuxFirewallError::idempotency_store_refusal_kind),
            Some(IdempotencyStoreRefusalKind::RecordNotFound)
        );
        assert_eq!(
            lapsed_err
                .downcast_member_source::<LinuxFirewallError>()
                .and_then(LinuxFirewallError::idempotency_store_refusal_kind),
            Some(IdempotencyStoreRefusalKind::LeaseLapsed)
        );
    });
} // invoke_handles_store_replay_mismatch_and_reclaimed_lease_fencing
