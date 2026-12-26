//! Unit tests covering closed-set `Ord`/`BTreeSet` ordering and canonical identifier admission for [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionStageIdempotencyKeyConstructorParamsOverrides, build_execution_stage_idempotency_key,
};

use crate::declaration::{FirewallRuleAppliedStatus, build_firewall_rule_label};

use super::super::{
    AdvanceFirewallSubstituteClockParamsOverrides, AdvanceFirewallSubstituteClockPayloadOverrides,
    FirewallPortContractCheck, FirewallPortContractParamsOverrides,
    FirewallPortContractSuccessReturnOverrides, FirewallSubstituteClockAdvancedOverrides,
    FirewallSubstituteDomain, FirewallSubstituteIdentifierError,
    FirewallSubstituteRuleSnapshotOverrides, FirewallSubstituteState,
    FirewallSubstituteStateTransitionedOverrides, InspectFirewallSubstituteSnapshotParamsOverrides,
    InspectFirewallSubstituteSnapshotPayloadOverrides,
    OverrideSubstituteHandleStateParamsOverrides, OverrideSubstituteHandleStatePayloadOverrides,
    PrepareFirewallContractSubjectParamsOverrides, PrepareFirewallContractSubjectPayloadOverrides,
    SeedFirewallHostRuleParamsOverrides, StageFirewallInFlightSpecParamsOverrides,
    TransitionFirewallSubstituteStateParamsOverrides,
    TransitionFirewallSubstituteStatePayloadOverrides,
    build_advance_firewall_substitute_clock_params,
    build_advance_firewall_substitute_clock_payload, build_firewall_port_contract_params,
    build_firewall_port_contract_success_return, build_firewall_substitute_clock_advanced,
    build_firewall_substitute_rule_snapshot, build_firewall_substitute_state_transitioned,
    build_inspect_firewall_substitute_snapshot_params,
    build_inspect_firewall_substitute_snapshot_payload,
    build_override_substitute_handle_state_params, build_override_substitute_handle_state_payload,
    build_prepare_firewall_contract_subject_params,
    build_prepare_firewall_contract_subject_payload, build_seed_firewall_host_rule_params,
    build_stage_firewall_in_flight_spec_params, build_transition_firewall_substitute_state_params,
    build_transition_firewall_substitute_state_payload,
};

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL arrays on FirewallSubstituteDomain, FirewallSubstituteState, and FirewallPortContractCheck plus all 17 ordered structs sort deterministically in strictly ascending Ord/BTreeSet order.
/// Arrange: reversed slices of all three unit closed sets and distinct pairs of every ordered parameter, payload, transition, snapshot, and report struct.
/// Act: collect each closed set into a BTreeSet and compare ordered struct pairs via Ord and BTreeSet.
/// Assert: BTreeSet iteration matches ALL verbatim for all three unit closed sets and every ordered struct pair maintains strict ascending order.
#[test]
fn closed_sets_and_ordered_structs_maintain_strict_ascending_ord() {
    // Arrange
    let mut domains_rev = FirewallSubstituteDomain::ALL;
    domains_rev.reverse();
    let mut states_rev = FirewallSubstituteState::ALL;
    states_rev.reverse();
    let mut checks_rev = FirewallPortContractCheck::ALL;
    checks_rev.reverse();

    let o_low = build_override_substitute_handle_state_params(
        OverrideSubstituteHandleStateParamsOverrides {
            state_override: Some(None),
        },
    );
    let o_high = build_override_substitute_handle_state_params(
        OverrideSubstituteHandleStateParamsOverrides {
            state_override: Some(Some(FirewallSubstituteState::PostEffectRollbackFailed)),
        },
    );
    let o_payload = build_override_substitute_handle_state_payload(
        OverrideSubstituteHandleStatePayloadOverrides,
    );
    let t_low = build_transition_firewall_substitute_state_params(
        TransitionFirewallSubstituteStateParamsOverrides {
            target_state: Some(FirewallSubstituteState::Healthy),
        },
    );
    let t_high = build_transition_firewall_substitute_state_params(
        TransitionFirewallSubstituteStateParamsOverrides {
            target_state: Some(FirewallSubstituteState::PrivilegeRefused),
        },
    );
    let t_payload = build_transition_firewall_substitute_state_payload(
        TransitionFirewallSubstituteStatePayloadOverrides,
    );
    let tr_low = build_firewall_substitute_state_transitioned(
        FirewallSubstituteStateTransitionedOverrides {
            previous_state: Some(FirewallSubstituteState::Healthy),
            active_state: Some(FirewallSubstituteState::Healthy),
        },
    );
    let tr_high = build_firewall_substitute_state_transitioned(
        FirewallSubstituteStateTransitionedOverrides {
            previous_state: Some(FirewallSubstituteState::Healthy),
            active_state: Some(FirewallSubstituteState::FirewallDaemonUnavailable),
        },
    );
    let clk_low = build_advance_firewall_substitute_clock_params(
        AdvanceFirewallSubstituteClockParamsOverrides {
            delta_millis: Some(10),
        },
    );
    let clk_high = build_advance_firewall_substitute_clock_params(
        AdvanceFirewallSubstituteClockParamsOverrides {
            delta_millis: Some(20),
        },
    );
    let clk_payload = build_advance_firewall_substitute_clock_payload(
        AdvanceFirewallSubstituteClockPayloadOverrides,
    );
    let adv_low =
        build_firewall_substitute_clock_advanced(FirewallSubstituteClockAdvancedOverrides {
            previous_unix_millis: Some(100),
            current_unix_millis: Some(110),
        });
    let adv_high =
        build_firewall_substitute_clock_advanced(FirewallSubstituteClockAdvancedOverrides {
            previous_unix_millis: Some(100),
            current_unix_millis: Some(120),
        });
    let seed_low = build_seed_firewall_host_rule_params(SeedFirewallHostRuleParamsOverrides {
        applied_status: Some(FirewallRuleAppliedStatus::Absent),
        ..Default::default()
    });
    let seed_high = build_seed_firewall_host_rule_params(SeedFirewallHostRuleParamsOverrides {
        applied_status: Some(FirewallRuleAppliedStatus::CommittedActive),
        ..Default::default()
    });
    let stage_low =
        build_stage_firewall_in_flight_spec_params(StageFirewallInFlightSpecParamsOverrides {
            execution_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    issued_at_unix_millis: Some(1_700_000_000_001),
                    ..Default::default()
                },
            )),
        });
    let stage_high =
        build_stage_firewall_in_flight_spec_params(StageFirewallInFlightSpecParamsOverrides {
            execution_key: Some(build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    issued_at_unix_millis: Some(1_700_000_000_002),
                    ..Default::default()
                },
            )),
        });
    let snap_p_low = build_inspect_firewall_substitute_snapshot_params(
        InspectFirewallSubstituteSnapshotParamsOverrides {
            rule_label_filter: Some(None),
        },
    );
    let snap_p_high = build_inspect_firewall_substitute_snapshot_params(
        InspectFirewallSubstituteSnapshotParamsOverrides {
            rule_label_filter: Some(Some(build_firewall_rule_label(Default::default()))),
        },
    );
    let snap_payload = build_inspect_firewall_substitute_snapshot_payload(
        InspectFirewallSubstituteSnapshotPayloadOverrides,
    );
    let rule_snap_low =
        build_firewall_substitute_rule_snapshot(FirewallSubstituteRuleSnapshotOverrides {
            applied_status: Some(FirewallRuleAppliedStatus::Provisional),
            ..Default::default()
        });
    let rule_snap_high =
        build_firewall_substitute_rule_snapshot(FirewallSubstituteRuleSnapshotOverrides {
            applied_status: Some(FirewallRuleAppliedStatus::CommittedActive),
            ..Default::default()
        });
    let prep_low = build_prepare_firewall_contract_subject_params(
        PrepareFirewallContractSubjectParamsOverrides {
            initial_state: Some(FirewallSubstituteState::Healthy),
            ..Default::default()
        },
    );
    let prep_high = build_prepare_firewall_contract_subject_params(
        PrepareFirewallContractSubjectParamsOverrides {
            initial_state: Some(FirewallSubstituteState::PrivilegeRefused),
            ..Default::default()
        },
    );
    let prep_payload = build_prepare_firewall_contract_subject_payload(
        PrepareFirewallContractSubjectPayloadOverrides,
    );
    let run_low = build_firewall_port_contract_params(FirewallPortContractParamsOverrides {
        samples_per_form: Some(1),
        ..Default::default()
    });
    let run_high = build_firewall_port_contract_params(FirewallPortContractParamsOverrides {
        samples_per_form: Some(2),
        ..Default::default()
    });
    let rep_low =
        build_firewall_port_contract_success_return(FirewallPortContractSuccessReturnOverrides {
            verified_stateful_transitions: Some(1),
            ..Default::default()
        });
    let rep_high =
        build_firewall_port_contract_success_return(FirewallPortContractSuccessReturnOverrides {
            verified_stateful_transitions: Some(2),
            ..Default::default()
        });

    // Act
    let domain_set: Vec<_> = domains_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let state_set: Vec<_> = states_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let check_set: Vec<_> = checks_rev
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert_eq!(
        domain_set.as_slice(),
        FirewallSubstituteDomain::ALL.as_slice()
    );
    assert_eq!(
        state_set.as_slice(),
        FirewallSubstituteState::ALL.as_slice()
    );
    assert_eq!(
        check_set.as_slice(),
        FirewallPortContractCheck::ALL.as_slice()
    );
    assert!(o_low < o_high);
    assert_eq!(BTreeSet::from([o_payload]).len(), 1);
    assert!(t_low < t_high);
    assert_eq!(BTreeSet::from([t_payload]).len(), 1);
    assert!(tr_low < tr_high);
    assert!(clk_low < clk_high);
    assert_eq!(BTreeSet::from([clk_payload]).len(), 1);
    assert!(adv_low < adv_high);
    assert!(seed_low < seed_high);
    assert!(stage_low < stage_high);
    assert!(snap_p_low < snap_p_high);
    assert_eq!(BTreeSet::from([snap_payload]).len(), 1);
    assert!(rule_snap_low < rule_snap_high);
    assert!(prep_low < prep_high);
    assert_eq!(BTreeSet::from([prep_payload]).len(), 1);
    assert!(run_low < run_high);
    assert!(rep_low < rep_high);
} // closed_sets_and_ordered_structs_maintain_strict_ascending_ord

/// Covers: SI-19@v2, ST-06@v2, XA-03@v2, BRANCH-SUBSTITUTE-IDENTIFIER-SPELLING, BRANCH-SUBSTITUTE-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-SUBSTITUTE-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: name(), try_from_name(), and TryFrom<&str> round-trip every distinct canonical spelling across FirewallSubstituteDomain, FirewallSubstituteState, and FirewallPortContractCheck and refuse unknown names with typed domains.
/// Arrange: ALL variants of all three unit closed sets plus unrecognized names for each domain.
/// Act: collect spellings, admit every known spelling via try_from_name and TryFrom<&str>, and attempt admission of unknown names.
/// Assert: all spellings are distinct non-empty lowercase snake-case, known names round-trip identically, and unknown names return exact UnknownIdentifierName errors.
#[test]
fn substitute_identifiers_round_trip_spellings_and_refuse_unknown_names() {
    // Arrange
    let mut seen_domains = BTreeSet::new();
    let mut seen_states = BTreeSet::new();
    let mut seen_checks = BTreeSet::new();

    // Act
    let domain_results: Vec<_> = FirewallSubstituteDomain::ALL
        .into_iter()
        .map(|variant| {
            let spelling = variant.name();
            (
                variant,
                spelling,
                FirewallSubstituteDomain::try_from_name(spelling),
                FirewallSubstituteDomain::try_from(spelling),
            )
        })
        .collect();
    let state_results: Vec<_> = FirewallSubstituteState::ALL
        .into_iter()
        .map(|variant| {
            let spelling = variant.name();
            (
                variant,
                spelling,
                FirewallSubstituteState::try_from_name(spelling),
                FirewallSubstituteState::try_from(spelling),
            )
        })
        .collect();
    let check_results: Vec<_> = FirewallPortContractCheck::ALL
        .into_iter()
        .map(|variant| {
            let spelling = variant.name();
            (
                variant,
                spelling,
                FirewallPortContractCheck::try_from_name(spelling),
                FirewallPortContractCheck::try_from(spelling),
            )
        })
        .collect();
    let unknown_domain = FirewallSubstituteDomain::try_from_name("unknown_domain");
    let unknown_state = FirewallSubstituteState::try_from("unknown_state");
    let unknown_check = FirewallPortContractCheck::try_from_name("unknown_check");

    // Assert
    for (variant, spelling, by_name, by_try_from) in domain_results {
        assert!(!spelling.is_empty());
        assert!(
            spelling
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_')
        );
        assert!(seen_domains.insert(spelling));
        assert_eq!(by_name, Ok(variant));
        assert_eq!(by_try_from, Ok(variant));
    }
    for (variant, spelling, by_name, by_try_from) in state_results {
        assert!(!spelling.is_empty());
        assert!(
            spelling
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_')
        );
        assert!(seen_states.insert(spelling));
        assert_eq!(by_name, Ok(variant));
        assert_eq!(by_try_from, Ok(variant));
    }
    for (variant, spelling, by_name, by_try_from) in check_results {
        assert!(!spelling.is_empty());
        assert!(
            spelling
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_')
        );
        assert!(seen_checks.insert(spelling));
        assert_eq!(by_name, Ok(variant));
        assert_eq!(by_try_from, Ok(variant));
    }
    assert_eq!(
        unknown_domain,
        Err(FirewallSubstituteIdentifierError::UnknownIdentifierName {
            domain: FirewallSubstituteDomain::Domain,
            unrecognized_name: "unknown_domain".to_owned(),
        })
    );
    assert_eq!(
        unknown_state,
        Err(FirewallSubstituteIdentifierError::UnknownIdentifierName {
            domain: FirewallSubstituteDomain::ServiceState,
            unrecognized_name: "unknown_state".to_owned(),
        })
    );
    assert_eq!(
        unknown_check,
        Err(FirewallSubstituteIdentifierError::UnknownIdentifierName {
            domain: FirewallSubstituteDomain::ContractCheck,
            unrecognized_name: "unknown_check".to_owned(),
        })
    );
} // substitute_identifiers_round_trip_spellings_and_refuse_unknown_names
