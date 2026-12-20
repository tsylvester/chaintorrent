//! Unit tests covering closed-set ordering, identifier spellings and wire codes, boundary admissions, and disposition/refusal-detail narrowing in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    ObservedServiceSettlementConstructorParamsOverrides, ObservedSettlementFactKind,
    ObservedSettlementOutcomeConstructorParamsOverrides, build_execution_stage_idempotency_key,
    build_observed_service_settlement, build_observed_settlement_outcome,
};
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;

use crate::declaration::{
    PlatformPathsIdentifier, PlatformPathsInputSlot, PlatformPathsSlot, StoreRootKind,
};

use super::{
    NonRecoveryPlatformPathsDisposition, NonReplayPlatformPathsRefusalDetail,
    PlatformPathsDisposition, PlatformPathsDispositionNarrowing, PlatformPathsErrorDomain,
    PlatformPathsErrorInvalidRecoveryReason, PlatformPathsFailedCapability,
    PlatformPathsFailureContext, PlatformPathsFailureContextOverrides, PlatformPathsRecoveryAction,
    PlatformPathsRefusalDetail, PlatformPathsRefusalDetailNarrowing,
    PreEffectPlatformPathsDisposition, build_platform_paths_failure_context,
};

fn assert_wire_coded_identifier_order<T>(
    label: &str,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
) where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    assert_eq!(wire_fn(all[0]), 1_u8, "{label}: wire codes start at 1_u8");
    let mut seen_names = BTreeSet::new();
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: ALL must ascend strictly under Ord"
        );
        assert!(
            wire_fn(pair[0]) < wire_fn(pair[1]),
            "{label}: wire_code must ascend strictly over ALL"
        );
    }
    for &member in all {
        assert!(
            seen_names.insert(name_fn(member)),
            "{label}: duplicate canonical spelling {}",
            name_fn(member)
        );
    }
    let collected: BTreeSet<T> = all.iter().copied().rev().collect();
    let ordered: Vec<T> = collected.into_iter().collect();
    assert_eq!(ordered, all, "{label}: BTreeSet order must equal ALL");
}

fn assert_subset_identifier_order<T>(
    label: &str,
    all: &[T],
    widen_fn: fn(T) -> PlatformPathsDisposition,
) where
    T: Copy + Ord + std::fmt::Debug,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    for pair in all.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: ALL must ascend strictly under Ord"
        );
        assert!(
            widen_fn(pair[0]) < widen_fn(pair[1]),
            "{label}: widened PlatformPathsDisposition order must ascend strictly"
        );
    }
    let collected: BTreeSet<T> = all.iter().copied().rev().collect();
    let ordered: Vec<T> = collected.into_iter().collect();
    assert_eq!(ordered, all, "{label}: BTreeSet order must equal ALL");
}

fn assert_strictly_ascending_via_btreeset<T>(label: &str, expected: &[T])
where
    T: Copy + Ord + std::fmt::Debug,
{
    for pair in expected.windows(2) {
        assert!(
            pair[0] < pair[1],
            "{label}: adjacent entries must ascend strictly under Ord"
        );
    }
    let collected: BTreeSet<T> = expected.iter().copied().rev().collect();
    let ordered: Vec<T> = collected.into_iter().collect();
    assert_eq!(ordered, expected, "{label}: BTreeSet order must match");
}

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: every unit closed-set identifier's ALL slice ascends strictly in derived Ord and wire_code (or widened disposition order) matching BTreeSet iteration, and parameterized closed-set types order by variant then field order.
/// Arrange: ALL slices for all six unit closed-set enums plus distinct variants and single-field variations for PlatformPathsDispositionNarrowing, NonReplayPlatformPathsRefusalDetail, PlatformPathsErrorInvalidRecoveryReason, and PlatformPathsFailureContext.
/// Act: compare adjacent pairs and round-trip reversed inputs through BTreeSet across unit and parameterized closed-set types.
/// Assert: all unit ALL slices and parameterized sequences ascend strictly under Ord and match BTreeSet iteration identically.
#[test]
fn closed_set_identifiers_and_parameterized_types_follow_canonical_ord_and_all_order() {
    // Arrange
    let narrowings = [
        PlatformPathsDispositionNarrowing::PreEffect(
            PreEffectPlatformPathsDisposition::ValueRefusal,
        ),
        PlatformPathsDispositionNarrowing::PreEffect(
            PreEffectPlatformPathsDisposition::PreEffectFailure,
        ),
        PlatformPathsDispositionNarrowing::NonRecovery(
            NonRecoveryPlatformPathsDisposition::SettledPostEffect,
        ),
        PlatformPathsDispositionNarrowing::NonRecovery(
            NonRecoveryPlatformPathsDisposition::AmbiguousInFlight,
        ),
    ];
    let non_replay_details = [
        NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal {
            expected_slot: PlatformPathsSlot::Input(PlatformPathsInputSlot::HolderPrincipal),
        },
        NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal {
            expected_slot: PlatformPathsSlot::Output(StoreRootKind::Temporary),
        },
        NonReplayPlatformPathsRefusalDetail::UnselectedIdentifier {
            identifier: PlatformPathsIdentifier::Linux,
        },
        NonReplayPlatformPathsRefusalDetail::UnselectedIdentifier {
            identifier: PlatformPathsIdentifier::Windows,
        },
        NonReplayPlatformPathsRefusalDetail::LiveLeaseConflict,
        NonReplayPlatformPathsRefusalDetail::KeyPayloadMismatch,
        NonReplayPlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput,
    ];
    let invalid_reasons = [
        PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition {
            disposition: NonRecoveryPlatformPathsDisposition::SettledPostEffect,
        },
        PlatformPathsErrorInvalidRecoveryReason::DisallowedDisposition {
            disposition: NonRecoveryPlatformPathsDisposition::AmbiguousInFlight,
        },
        PlatformPathsErrorInvalidRecoveryReason::ReplayedFailureCarry,
    ];
    let key_a = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            issued_at_unix_millis: Some(1_000),
            ..Default::default()
        },
    );
    let ctx_base = build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
        execution_key: Some(None),
        member: Some(None),
        principal_form: Some(None),
        store_root: Some(None),
        failed_capability: Some(PlatformPathsFailedCapability::AdapterSelectionAndHostDetection),
        recovery_action: Some(PlatformPathsRecoveryAction::SelectSupportedPlatformMember),
    });
    let ctx_recovery_higher =
        build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
            execution_key: Some(None),
            member: Some(None),
            principal_form: Some(None),
            store_root: Some(None),
            failed_capability: Some(
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            ),
            recovery_action: Some(PlatformPathsRecoveryAction::VerifyHolderPrincipalPermissions),
        });
    let ctx_root_some =
        build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
            execution_key: Some(None),
            member: Some(None),
            principal_form: Some(None),
            store_root: Some(Some(StoreRootKind::Config)),
            failed_capability: Some(
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            ),
            recovery_action: Some(PlatformPathsRecoveryAction::SelectSupportedPlatformMember),
        });
    let ctx_principal_some =
        build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
            execution_key: Some(None),
            member: Some(None),
            principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
            store_root: Some(None),
            failed_capability: Some(
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            ),
            recovery_action: Some(PlatformPathsRecoveryAction::SelectSupportedPlatformMember),
        });
    let ctx_member_some =
        build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
            execution_key: Some(None),
            member: Some(Some(PlatformPathsIdentifier::Linux)),
            principal_form: Some(None),
            store_root: Some(None),
            failed_capability: Some(
                PlatformPathsFailedCapability::AdapterSelectionAndHostDetection,
            ),
            recovery_action: Some(PlatformPathsRecoveryAction::SelectSupportedPlatformMember),
        });
    let ctx_key_some = build_platform_paths_failure_context(PlatformPathsFailureContextOverrides {
        execution_key: Some(Some(key_a)),
        member: Some(None),
        principal_form: Some(None),
        store_root: Some(None),
        failed_capability: Some(PlatformPathsFailedCapability::AdapterSelectionAndHostDetection),
        recovery_action: Some(PlatformPathsRecoveryAction::SelectSupportedPlatformMember),
    });
    let contexts: [PlatformPathsFailureContext; 6] = [
        ctx_base,
        ctx_recovery_higher,
        ctx_root_some,
        ctx_principal_some,
        ctx_member_some,
        ctx_key_some,
    ];

    // Act
    let narrowings_set: Vec<PlatformPathsDispositionNarrowing> = narrowings
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let non_replay_set: Vec<NonReplayPlatformPathsRefusalDetail> = non_replay_details
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let reasons_set: Vec<PlatformPathsErrorInvalidRecoveryReason> = invalid_reasons
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let contexts_set: Vec<PlatformPathsFailureContext> = contexts
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_wire_coded_identifier_order(
        "PlatformPathsErrorDomain",
        &PlatformPathsErrorDomain::ALL,
        PlatformPathsErrorDomain::name,
        PlatformPathsErrorDomain::wire_code,
    );
    assert_wire_coded_identifier_order(
        "PlatformPathsDisposition",
        &PlatformPathsDisposition::ALL,
        PlatformPathsDisposition::name,
        PlatformPathsDisposition::wire_code,
    );
    assert_wire_coded_identifier_order(
        "PlatformPathsFailedCapability",
        &PlatformPathsFailedCapability::ALL,
        PlatformPathsFailedCapability::name,
        PlatformPathsFailedCapability::wire_code,
    );
    assert_wire_coded_identifier_order(
        "PlatformPathsRecoveryAction",
        &PlatformPathsRecoveryAction::ALL,
        PlatformPathsRecoveryAction::name,
        PlatformPathsRecoveryAction::wire_code,
    );
    assert_subset_identifier_order(
        "PreEffectPlatformPathsDisposition",
        &PreEffectPlatformPathsDisposition::ALL,
        PreEffectPlatformPathsDisposition::into_disposition,
    );
    assert_subset_identifier_order(
        "NonRecoveryPlatformPathsDisposition",
        &NonRecoveryPlatformPathsDisposition::ALL,
        NonRecoveryPlatformPathsDisposition::into_disposition,
    );
    assert_strictly_ascending_via_btreeset("PlatformPathsDispositionNarrowing", &narrowings);
    assert_eq!(narrowings_set, narrowings);
    assert_strictly_ascending_via_btreeset(
        "NonReplayPlatformPathsRefusalDetail",
        &non_replay_details,
    );
    assert_eq!(non_replay_set, non_replay_details);
    assert_strictly_ascending_via_btreeset(
        "PlatformPathsErrorInvalidRecoveryReason",
        &invalid_reasons,
    );
    assert_eq!(reasons_set, invalid_reasons);
    assert_strictly_ascending_via_btreeset("PlatformPathsFailureContext", &contexts);
    assert_eq!(contexts_set, contexts);
} // closed_set_identifiers_and_parameterized_types_follow_canonical_ord_and_all_order

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-WIRE-CODE
/// Contract: every unit error identifier maps each variant to its canonical lowercase snake-case spelling and distinct nonzero 1..=N wire code, and narrowed disposition subsets delegate name() through into_disposition().
/// Arrange: ALL arrays for all six unit closed-set enums.
/// Act: map name() over all six enums and wire_code() over the four wire-coded enums.
/// Assert: every canonical spelling and wire code matches the specification table exactly.
#[test]
fn identifier_spellings_and_wire_codes_match_canonical_tables() {
    // Arrange
    let domains = PlatformPathsErrorDomain::ALL;
    let dispositions = PlatformPathsDisposition::ALL;
    let capabilities = PlatformPathsFailedCapability::ALL;
    let actions = PlatformPathsRecoveryAction::ALL;
    let pre_effect = PreEffectPlatformPathsDisposition::ALL;
    let non_recovery = NonRecoveryPlatformPathsDisposition::ALL;

    // Act
    let domain_names = domains.map(PlatformPathsErrorDomain::name);
    let disposition_names = dispositions.map(PlatformPathsDisposition::name);
    let capability_names = capabilities.map(PlatformPathsFailedCapability::name);
    let action_names = actions.map(PlatformPathsRecoveryAction::name);
    let pre_effect_names = pre_effect.map(PreEffectPlatformPathsDisposition::name);
    let non_recovery_names = non_recovery.map(NonRecoveryPlatformPathsDisposition::name);
    let domain_codes = domains.map(PlatformPathsErrorDomain::wire_code);
    let disposition_codes = dispositions.map(PlatformPathsDisposition::wire_code);
    let capability_codes = capabilities.map(PlatformPathsFailedCapability::wire_code);
    let action_codes = actions.map(PlatformPathsRecoveryAction::wire_code);

    // Assert
    assert_eq!(
        domain_names,
        [
            "error_domain",
            "disposition",
            "failed_capability",
            "recovery_action",
        ]
    );
    assert_eq!(
        disposition_names,
        [
            "value_refusal",
            "pre_effect_failure",
            "settled_post_effect_failure",
            "ambiguous_in_flight_failure",
        ]
    );
    assert_eq!(
        capability_names,
        [
            "adapter_selection_and_host_detection",
            "holder_principal_scope",
            "store_root_directory_layout",
            "os_directory_discovery_boundary",
            "execution_idempotency_guard",
        ]
    );
    assert_eq!(
        action_names,
        [
            "select_supported_platform_member",
            "verify_holder_principal_permissions",
            "configure_distinct_bounded_store_roots",
            "retry_discovery_or_run_repair",
            "inspect_execution_state_with_fresh_key",
        ]
    );
    assert_eq!(pre_effect_names, ["value_refusal", "pre_effect_failure"]);
    assert_eq!(
        non_recovery_names,
        ["settled_post_effect_failure", "ambiguous_in_flight_failure"]
    );
    assert_eq!(domain_codes, [1_u8, 2_u8, 3_u8, 4_u8]);
    assert_eq!(disposition_codes, [1_u8, 2_u8, 3_u8, 4_u8]);
    assert_eq!(capability_codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]);
    assert_eq!(action_codes, [1_u8, 2_u8, 3_u8, 4_u8, 5_u8]);
} // identifier_spellings_and_wire_codes_match_canonical_tables

/// Covers: SI-03, SI-05, ST-02, XA-04, BRANCH-DISPOSITION-PRE-EFFECT-NARROWING, BRANCH-DISPOSITION-NON-RECOVERY-NARROWING
/// Contract: ValueRefusal and PreEffectFailure admit single-use recovery and narrow to PreEffect; SettledPostEffectFailure and AmbiguousInFlightFailure refuse single-use recovery and narrow to NonRecovery; both subsets widen back identically.
/// Arrange: all four PlatformPathsDisposition variants split into pre-effect and non-recovery pairs.
/// Act: call admits_single_use_recovery() and into_narrowing() on every variant, then widen each narrowed subset via into_disposition().
/// Assert: admits_single_use_recovery() matches subset membership and every narrowed variant widens back to the exact original PlatformPathsDisposition.
#[test]
fn disposition_narrowing_partitions_pre_effect_and_non_recovery_subsets_losslessly() {
    // Arrange
    let pre_effect_cases = [
        (
            PlatformPathsDisposition::ValueRefusal,
            PreEffectPlatformPathsDisposition::ValueRefusal,
        ),
        (
            PlatformPathsDisposition::PreEffectFailure,
            PreEffectPlatformPathsDisposition::PreEffectFailure,
        ),
    ];
    let non_recovery_cases = [
        (
            PlatformPathsDisposition::SettledPostEffectFailure,
            NonRecoveryPlatformPathsDisposition::SettledPostEffect,
        ),
        (
            PlatformPathsDisposition::AmbiguousInFlightFailure,
            NonRecoveryPlatformPathsDisposition::AmbiguousInFlight,
        ),
    ];

    // Act
    let pre_results = pre_effect_cases.map(|(disposition, expected_pre)| {
        (
            disposition,
            expected_pre,
            disposition.admits_single_use_recovery(),
            disposition.into_narrowing(),
            expected_pre.into_disposition(),
        )
    });
    let non_recovery_results = non_recovery_cases.map(|(disposition, expected_non_recovery)| {
        (
            disposition,
            expected_non_recovery,
            disposition.admits_single_use_recovery(),
            disposition.into_narrowing(),
            expected_non_recovery.into_disposition(),
        )
    });

    // Assert
    for (disposition, expected_pre, admits, narrowed, widened) in pre_results {
        assert!(admits);
        assert_eq!(
            narrowed,
            PlatformPathsDispositionNarrowing::PreEffect(expected_pre)
        );
        assert_eq!(widened, disposition);
    }
    for (disposition, expected_non_recovery, admits, narrowed, widened) in non_recovery_results {
        assert!(!admits);
        assert_eq!(
            narrowed,
            PlatformPathsDispositionNarrowing::NonRecovery(expected_non_recovery)
        );
        assert_eq!(widened, disposition);
    }
} // disposition_narrowing_partitions_pre_effect_and_non_recovery_subsets_losslessly

/// Covers: SI-03, ST-02, XA-04, BRANCH-REFUSAL-DETAIL-NARROW-NON-REPLAY, BRANCH-REFUSAL-DETAIL-NARROW-REPLAYED-FAILURE
/// Contract: the five non-replay PlatformPathsRefusalDetail variants narrow to NonReplay and widen back identically, while ReplayedFailure isolates its ObservedSettlementOutcome unchanged.
/// Arrange: all five non-replay refusal detail variants plus a ReplayedFailure holding a built ObservedSettlementOutcome.
/// Act: invoke into_narrowing() on every variant and into_refusal_detail() on each NonReplay value.
/// Assert: all five non-replay details round-trip identically and ReplayedFailure yields PlatformPathsRefusalDetailNarrowing::ReplayedFailure preserving outcome unchanged.
#[test]
fn refusal_detail_narrowing_separates_non_replay_details_from_replayed_failure() {
    // Arrange
    let slot = PlatformPathsSlot::Output(StoreRootKind::JobStore);
    let non_replay_cases = [
        (
            PlatformPathsRefusalDetail::ReceiptFormRefusal {
                expected_slot: slot,
            },
            NonReplayPlatformPathsRefusalDetail::ReceiptFormRefusal {
                expected_slot: slot,
            },
        ),
        (
            PlatformPathsRefusalDetail::UnselectedIdentifier {
                identifier: PlatformPathsIdentifier::Macos,
            },
            NonReplayPlatformPathsRefusalDetail::UnselectedIdentifier {
                identifier: PlatformPathsIdentifier::Macos,
            },
        ),
        (
            PlatformPathsRefusalDetail::LiveLeaseConflict,
            NonReplayPlatformPathsRefusalDetail::LiveLeaseConflict,
        ),
        (
            PlatformPathsRefusalDetail::KeyPayloadMismatch,
            NonReplayPlatformPathsRefusalDetail::KeyPayloadMismatch,
        ),
        (
            PlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput,
            NonReplayPlatformPathsRefusalDetail::AlreadyClaimedSingleUseOutput,
        ),
    ];
    let observation =
        build_observed_service_settlement(ObservedServiceSettlementConstructorParamsOverrides {
            fact_kind: Some(ObservedSettlementFactKind::RevertedOnServiceState),
            ..Default::default()
        });
    let outcome =
        build_observed_settlement_outcome(ObservedSettlementOutcomeConstructorParamsOverrides {
            observation: Some(observation),
            ..Default::default()
        });
    let replayed = PlatformPathsRefusalDetail::ReplayedFailure {
        outcome: outcome.clone(),
    };

    // Act
    let replayed_narrowed = replayed.into_narrowing();

    // Assert
    for (detail, expected_non_replay) in non_replay_cases {
        let narrowed = detail.clone().into_narrowing();
        assert_eq!(
            narrowed,
            PlatformPathsRefusalDetailNarrowing::NonReplay(expected_non_replay)
        );
        assert_eq!(expected_non_replay.into_refusal_detail(), detail);
    }
    assert_eq!(
        replayed_narrowed,
        PlatformPathsRefusalDetailNarrowing::ReplayedFailure(outcome)
    );
} // refusal_detail_narrowing_separates_non_replay_details_from_replayed_failure
