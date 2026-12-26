//! Unit tests proving `clock_port` errors, backward clock regression, `τ_soft` staleness (including sub-second ceiling rounding and stricter view clamping), and `BS36` `P15`-clamped license expiry for [`super::read_quorum_view`].

use clock_port::declaration::ClockOperationKind;
use clock_port::error::{
    ClockDisposition, ClockError, ClockErrorCause, ClockErrorConstructorParams,
};
use clock_port::port_substitute::{
    ClockSubstituteError, ClockSubstituteFault, ClockSubstituteServiceState,
};
use protocol_products::deployment_identity::{
    DeploymentIdConstructorParamsOverrides, SettlementTierIdentifier, build_deployment_id,
};

use crate::declaration::ChainOperation;
use crate::error::{
    ChainError, ChainPreEffectDisposition, ChainQuorumRefusal, ChainSafeRecoveryAction,
    ChainValidErrorParams, ChainValidFailureEnvelope, ValidChainQuorumRefusal,
    ValidChainQuorumRefusalParams, VerifiedStaleQuorumReference,
    VerifiedStaleQuorumReferenceConstructorParams,
};
use crate::ledger_views::ChainIdentifier;

use super::interface::{
    BackwardClockRegressionDetail, BuiltClockTestDeps, BuiltQuorumCallPair, BuiltQuorumTestDeps,
    LicenseWindowClampedExpiredDetail, QuorumReadQuery, QuorumReferenceSelection, QuorumViewError,
    QuorumViewValidationError,
};
use super::mock::{ReadQuorumViewDepsOverrides, build_read_quorum_view_deps};
use super::read_quorum_view;
use super::test_fixture::{QuorumPortBehavior, QuorumTestChainPort, poll_to_ready};
use super::test_fixture_helpers::{
    QuorumTestCallParams, build_chain_deps_for, build_clock_deps_at, build_ct_attempt_context,
    build_full_declaration, build_params_and_payload, build_quorum_deps_with_clock, build_ref_at,
};

/// Covers: XA-06@v3, BRANCH-QUORUM-CLOCK-PORT-ERROR-OR-RECEIPT-DECODE-FAILURE@v2
/// Contract: read_quorum_view refuses overflowing reference timestamp scaling with TimestampConversionOverflow and surfaces clock_port operational errors intact with opaque ClockSubstituteError downcast fidelity.
/// Arrange: 3-endpoint Base pool with (a) ClockSubstituteFault::SourceUnavailable queued on the clock substitute and (b) block_timestamp_unix_seconds = u64::MAX overflowing checked_mul(1_000).
/// Act: invoke read_quorum_view across both cases.
/// Assert: faulted clock yields ClockError(PreEffectFailure) downcasting to ClockSubstituteError::InjectedFaultTriggered, and overflowing timestamp yields Validation(TimestampConversionOverflow).
#[test]
fn clock_port_fault_and_timestamp_scaling_overflow_fail_closed_intact() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let chain_deps = build_chain_deps_for(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        ],
    );
    let BuiltClockTestDeps {
        clock_deps: fault_clock_deps,
        substitute: _sub,
        clock_plan_params: clock_plan,
    } = build_clock_deps_at(
        1_700_000_005_000,
        30_000,
        ClockSubstituteServiceState::FaultLatch(ClockSubstituteFault::SourceUnavailable),
        Vec::new(),
    );
    let fault_deps = build_read_quorum_view_deps(
        chain_deps,
        fault_clock_deps,
        ReadQuorumViewDepsOverrides::default(),
    );
    let BuiltQuorumCallPair { params, payload } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(base_ref),
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });

    let overflow_ref = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        u64::MAX,
        0x11,
    );
    let BuiltQuorumTestDeps {
        deps: overflow_deps,
        substitute: _sub2,
        clock_plan_params: _,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, overflow_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, overflow_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, overflow_ref),
        ],
        1_700_000_005_000,
        30_000,
    );
    let BuiltQuorumCallPair {
        params: p_ov,
        payload: pl_ov,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::DiscoverCommonHead {
            target_tier: SettlementTierIdentifier::Soft,
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });
    let expected_clock_member_err = ClockSubstituteError::InjectedFaultTriggered {
        fault: ClockSubstituteFault::SourceUnavailable,
        operation: ClockOperationKind::FreshnessWindowCheck,
    };
    let expected_outer_clock_err =
        QuorumViewError::Clock(Box::new(ClockError::new(ClockErrorConstructorParams {
            disposition: ClockDisposition::PreEffectFailure,
            cause: ClockErrorCause::from_member_error(expected_clock_member_err),
        })));

    // Act
    let clock_fault_res = poll_to_ready(read_quorum_view(&fault_deps, params, payload));
    let overflow_res = poll_to_ready(read_quorum_view(&overflow_deps, p_ov, pl_ov));

    // Assert
    assert_eq!(clock_fault_res, Err(expected_outer_clock_err));
    match &clock_fault_res {
        Err(QuorumViewError::Clock(clock_err)) => {
            assert_eq!(
                clock_err.downcast_member_source::<ClockSubstituteError>(),
                Some(&expected_clock_member_err)
            );
        }
        Ok(_)
        | Err(
            QuorumViewError::Validation(_)
            | QuorumViewError::Chain(_)
            | QuorumViewError::LedgerViews(_)
            | QuorumViewError::ChainInvariant(_)
            | QuorumViewError::ClockDeclaration(_)
            | QuorumViewError::IdempotencyPrimitives(_)
            | QuorumViewError::BackwardClockRegression(_)
            | QuorumViewError::LicenseWindowClampedExpired(_),
        ) => unreachable!("clock_fault_res already asserted equal to Err(QuorumViewError::Clock)"),
    }
    assert_eq!(
        overflow_res,
        Err(QuorumViewError::Validation(Box::new(
            QuorumViewValidationError::TimestampConversionOverflow
        )))
    );
} // clock_port_fault_and_timestamp_scaling_overflow_fail_closed_intact

/// Covers: XA-06@v3, BRANCH-QUORUM-BACKWARD-CLOCK-REGRESSION-REFUSAL@v2
/// Contract: read_quorum_view fails closed with BackwardClockRegression when clock_port reports wall-clock time strictly behind agreed_reference.block_timestamp_unix_seconds().
/// Arrange: 3-endpoint Base pool at timestamp 1_700_000_000 s paired with ClockPortSubstitute at wall-clock 1_699_999_998_000 ms (2_000 ms regression).
/// Act: invoke read_quorum_view.
/// Assert: returns Err(QuorumViewError::BackwardClockRegression) with exact reference_unix_millis, evaluated_unix_millis, and backward_skew_millis = 2_000.
#[test]
fn backward_wall_clock_regression_fails_closed_with_exact_skew() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let BuiltQuorumTestDeps {
        deps,
        substitute: _sub,
        clock_plan_params: clock_plan,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        ],
        1_699_999_998_000,
        30_000,
    );
    let BuiltQuorumCallPair { params, payload } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(base_ref),
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });

    // Act
    let res = poll_to_ready(read_quorum_view(&deps, params, payload));

    // Assert
    assert_eq!(
        res,
        Err(QuorumViewError::BackwardClockRegression(Box::new(
            BackwardClockRegressionDetail {
                chain: ChainIdentifier::Base,
                operation: ChainOperation::CurrentSettlementReference,
                reference: base_ref,
                reference_unix_millis: 1_700_000_000_000,
                evaluated_unix_millis: 1_699_999_998_000,
                backward_skew_millis: 2_000,
            }
        )))
    );
} // backward_wall_clock_regression_fails_closed_with_exact_skew

/// Covers: XA-06@v3, BS36, BRANCH-QUORUM-STALE-BEYOND-TAU-SOFT-REFUSAL
/// Contract: read_quorum_view fails closed with StaleBeyondTauSoft on sub-second millisecond overrun past tau_soft (rounding observed_age_seconds upward) and when view-declared tau_soft_seconds clamps effective tau_soft strictly lower than params.tau_soft_seconds.
/// Arrange: (a) 3-endpoint Base pool at 1_700_000_000 s evaluated at 1_700_000_030_001 ms against 30s tau_soft (+1 ms overrun -> 31s ceiling), and (b) 3-endpoint Base pool whose DeploymentLedgerRecordView declares tau_soft_seconds = 10s evaluated at +12_500 ms against 30s params.
/// Act: invoke read_quorum_view across both cases.
/// Assert: both return ChainError(StaleBeyondTauSoft) with (observed_age_seconds=31, tau_soft_seconds=30) and (observed_age_seconds=13, tau_soft_seconds=10) respectively.
#[test]
fn stale_beyond_tau_soft_rounds_subsecond_overrun_upward_and_clamps_view_tau_soft() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let BuiltQuorumTestDeps {
        deps: subsec_deps,
        substitute: _sub1,
        clock_plan_params: clock_plan,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
            QuorumTestChainPort::healthy(ChainIdentifier::Base, base_ref),
        ],
        1_700_000_030_001,
        30_000,
    );
    let BuiltQuorumCallPair {
        params: p_subsec,
        payload: pl_subsec,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::CurrentSettlementReference,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(base_ref),
        },
        query: QuorumReadQuery::SettlementHead,
        companion: None,
    });
    let subsec_obs = pl_subsec.observation_context;

    let tight_port = || {
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::Healthy {
                head: base_ref,
                view_tau_soft_seconds: Some(10),
                valid_until_unix_seconds: None,
                divergence_tag: 0,
                pending_polls: 0,
            },
        )
    };
    let BuiltQuorumTestDeps {
        deps: clamped_deps,
        substitute: _sub2,
        clock_plan_params: _,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![tight_port(), tight_port(), tight_port()],
        1_700_000_012_500,
        30_000,
    );
    let BuiltQuorumCallPair {
        params: p_clamped,
        payload: pl_clamped,
    } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::ReadDeploymentAndLocators,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(base_ref),
        },
        query: QuorumReadQuery::DeploymentAndLocators {
            deployment_id: build_deployment_id(DeploymentIdConstructorParamsOverrides::default()),
        },
        companion: None,
    });
    let clamped_obs = pl_clamped.observation_context;
    let subsec_staleness =
        match VerifiedStaleQuorumReference::try_new(VerifiedStaleQuorumReferenceConstructorParams {
            reference: base_ref,
            observed_age_seconds: 31,
            tau_soft_seconds: 30,
        }) {
            Ok(s) => s,
            Err(err) => unreachable!("31 > 30 builds valid staleness: {err}"),
        };
    let expected_subsec_err = ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::QuorumRefusal {
            disposition: ChainPreEffectDisposition::ValueRefusal,
            quorum: ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
                refusal: ValidChainQuorumRefusal::StaleReference {
                    operation: ChainOperation::CurrentSettlementReference,
                    staleness: subsec_staleness,
                },
            }),
            recovered_input: None,
        },
        observation_context: Some(subsec_obs),
    });
    let clamped_staleness =
        match VerifiedStaleQuorumReference::try_new(VerifiedStaleQuorumReferenceConstructorParams {
            reference: base_ref,
            observed_age_seconds: 13,
            tau_soft_seconds: 10,
        }) {
            Ok(s) => s,
            Err(err) => unreachable!("13 > 10 builds valid staleness: {err}"),
        };
    let expected_clamped_err = ChainError::from_valid(ChainValidErrorParams {
        envelope: ChainValidFailureEnvelope::QuorumRefusal {
            disposition: ChainPreEffectDisposition::ValueRefusal,
            quorum: ChainQuorumRefusal::from_valid(ValidChainQuorumRefusalParams {
                refusal: ValidChainQuorumRefusal::StaleReference {
                    operation: ChainOperation::ReadDeploymentAndLocators,
                    staleness: clamped_staleness,
                },
            }),
            recovered_input: None,
        },
        observation_context: Some(clamped_obs),
    });

    // Act
    let subsec_res = poll_to_ready(read_quorum_view(&subsec_deps, p_subsec, pl_subsec));
    let clamped_res = poll_to_ready(read_quorum_view(&clamped_deps, p_clamped, pl_clamped));

    // Assert
    assert_eq!(
        expected_subsec_err.recovery_action(),
        ChainSafeRecoveryAction::RefreshHealthyQuorumEndpoints
    );
    assert_eq!(
        subsec_res,
        Err(QuorumViewError::Chain(Box::new(expected_subsec_err)))
    );
    assert_eq!(
        clamped_res,
        Err(QuorumViewError::Chain(Box::new(expected_clamped_err)))
    );
} // stale_beyond_tau_soft_rounds_subsecond_overrun_upward_and_clamps_view_tau_soft

/// Covers: XA-06@v3, BS36, BRANCH-QUORUM-BS36-P15-LICENSE-WINDOW-EXPIRED-REFUSAL
/// Contract: read_quorum_view refuses an Authorized BS36 evaluation with LicenseWindowClampedExpired when evaluated_unix_millis exceeds P15-clamped valid_until_unix_seconds * 1_000 even while the settlement reference remains fresh within tau_soft.
/// Arrange: 3-endpoint Base pool at timestamp 1_700_000_000 s returning an Authorized SingleAuthorization with valid_until_unix_seconds = Some(1_700_000_005), evaluated at wall-clock 1_700_000_006_000 ms within 30s tau_soft.
/// Act: invoke read_quorum_view for SingleAuthorization.
/// Assert: returns Err(QuorumViewError::LicenseWindowClampedExpired) with exact entitlement_id, valid_until_unix_seconds = 1_700_000_005, and evaluated_unix_millis = 1_700_000_006_000.
#[test]
fn bs36_p15_clamped_license_window_expiry_refuses_authorized_view_within_tau_soft() {
    // Arrange
    let base_ref = build_ref_at(
        ChainIdentifier::Base,
        200,
        SettlementTierIdentifier::Soft,
        1_700_000_000,
        0x11,
    );
    let base_decl = build_full_declaration(ChainIdentifier::Base);
    let registry_contract = base_decl.service_capabilities().registry_contract().clone();
    let attempt = build_ct_attempt_context(base_ref, registry_contract);
    let expected_entitlement_id = attempt.entitlement_id().clone();
    let expiring_port = || {
        QuorumTestChainPort::with_behavior(
            ChainIdentifier::Base,
            QuorumPortBehavior::Healthy {
                head: base_ref,
                view_tau_soft_seconds: Some(30),
                valid_until_unix_seconds: Some(1_700_000_005),
                divergence_tag: 0,
                pending_polls: 0,
            },
        )
    };
    let BuiltQuorumTestDeps {
        deps,
        substitute: _sub,
        clock_plan_params: clock_plan,
    } = build_quorum_deps_with_clock(
        ChainIdentifier::Base,
        vec![expiring_port(), expiring_port(), expiring_port()],
        1_700_000_006_000,
        30_000,
    );
    let BuiltQuorumCallPair { params, payload } = build_params_and_payload(QuorumTestCallParams {
        chain: ChainIdentifier::Base,
        op: ChainOperation::EvaluateAuthorization,
        clock_plan_params: clock_plan,
        tau_soft_seconds: 30,
        reference: base_ref,
        selection: QuorumReferenceSelection::PinnedCheckpoint {
            reference: Box::new(base_ref),
        },
        query: QuorumReadQuery::SingleAuthorization {
            attempt_context: attempt,
        },
        companion: None,
    });

    // Act
    let res = poll_to_ready(read_quorum_view(&deps, params, payload));

    // Assert
    assert_eq!(
        res,
        Err(QuorumViewError::LicenseWindowClampedExpired(Box::new(
            LicenseWindowClampedExpiredDetail {
                chain: ChainIdentifier::Base,
                operation: ChainOperation::EvaluateAuthorization,
                reference: base_ref,
                entitlement_id: expected_entitlement_id,
                valid_until_unix_seconds: 1_700_000_005,
                evaluated_unix_millis: 1_700_000_006_000,
            }
        )))
    );
} // bs36_p15_clamped_license_window_expiry_refuses_authorized_view_within_tau_soft
