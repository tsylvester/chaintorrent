//! Unit tests for closed-set identifiers and deterministic `Ord` ordering across [`super`].

use std::collections::BTreeSet;

use protocol_products::merkle_commitment::{
    MerkleRootConstructorParamsOverrides, build_merkle_root,
};

use crate::declaration::{SeedHostIdentifier, SeedHostObjectRole, SeedHostOperationKind};

use super::interface::{
    ChallengeSimulationTarget, SeedHostChallengeSimulationMode, SeedHostPortContractCheck,
    SeedHostPortContractProfile, SeedHostSubstituteDomain, SeedHostSubstituteSetupError,
    SeedHostSubstituteState,
};
use super::mock::{
    AdvanceSeedHostClockParamsOverrides, AdvanceSeedHostContractClockParamsOverrides,
    BuildSubstituteReconcileParamsOverrides, ChallengeFaultStagedOverrides,
    ChallengeSimulationConfiguredOverrides, ConfigureChallengeSimulationParamsOverrides,
    ConfigureChallengeSimulationPayloadOverrides, InFlightInterruptionStagedOverrides,
    InspectSeedHostSnapshotParamsOverrides, InterruptInFlightStageParamsOverrides,
    PrepareSeedHostContractSubjectParamsOverrides, SeedHostPortContractReportOverrides,
    SeedHostPortContractRunnerParamsOverrides, SeedHostStateTransitionedOverrides,
    StageContractChallengeFaultParamsOverrides, StageContractChallengeFaultPayloadOverrides,
    TransitionSeedHostStateParamsOverrides, build_advance_seed_host_clock_params,
    build_advance_seed_host_contract_clock_params, build_challenge_fault_staged,
    build_challenge_simulation_configured, build_configure_challenge_simulation_params,
    build_configure_challenge_simulation_payload, build_in_flight_interruption_staged,
    build_inspect_seed_host_snapshot_params, build_interrupt_in_flight_stage_params,
    build_prepare_seed_host_contract_subject_params, build_scope_substitute_authority_params,
    build_seed_host_port_contract_report, build_seed_host_port_contract_runner_params,
    build_seed_host_state_transitioned, build_stage_contract_challenge_fault_params,
    build_stage_contract_challenge_fault_payload, build_substitute_reconcile_deps_params,
    build_substitute_reconcile_deps_payload, build_substitute_reconcile_params,
    build_transition_seed_host_state_params,
};

fn assert_identifier_contract<T>(
    all: &[T],
    domain: SeedHostSubstituteDomain,
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    from_name: fn(&str) -> Result<T, SeedHostSubstituteSetupError>,
    from_wire: fn(u8) -> Result<T, SeedHostSubstituteSetupError>,
) where
    T: Copy
        + Ord
        + std::fmt::Display
        + std::fmt::Debug
        + TryFrom<&'static str, Error = SeedHostSubstituteSetupError>
        + TryFrom<u8, Error = SeedHostSubstituteSetupError>,
{
    let mut reversed = all.to_vec();
    reversed.reverse();
    let ordered: Vec<T> = reversed
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);

    let mut seen_names = BTreeSet::new();
    let mut prev_wire = 0_u8;
    for &variant in all {
        let name = name_fn(variant);
        let wire = wire_fn(variant);
        assert!(seen_names.insert(name));
        assert!(wire > prev_wire);
        prev_wire = wire;
        assert_eq!(variant.to_string(), name);
        assert_eq!(from_name(name), Ok(variant));
        assert_eq!(T::try_from(name), Ok(variant));
        assert_eq!(from_wire(wire), Ok(variant));
        assert_eq!(T::try_from(wire), Ok(variant));
    }
    assert_eq!(
        from_name("unrecognized_variant"),
        Err(SeedHostSubstituteSetupError::UnknownIdentifierName {
            domain,
            unrecognized_name: String::from("unrecognized_variant"),
        })
    );
    assert_eq!(
        from_wire(0_u8),
        Err(SeedHostSubstituteSetupError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        })
    );
    assert_eq!(
        from_wire(255_u8),
        Err(SeedHostSubstituteSetupError::UnknownWireCode {
            domain,
            wire_code: 255_u8,
        })
    );
}

/// Covers: SW-04@v3, SW-05@v3, BRANCH-IDENTIFIER-CANONICAL-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE, BRANCH-CLOSED-SET-AND-PARAM-ORDER
/// Contract: all five closed identifier enums expose canonical snake-case names, strictly ascending nonzero wire codes, fail-closed boundary admission, and deterministic Ord matching ALL.
/// Arrange: ALL slices and domain tags for SeedHostSubstituteDomain, SeedHostSubstituteState, SeedHostChallengeSimulationMode, SeedHostPortContractProfile, and SeedHostPortContractCheck.
/// Act: sort reversed ALL slices through BTreeSet, format Display/name/wire_code, round-trip try_from_name/TryFrom<&str> and try_from_wire_code/TryFrom<u8>, and probe unknown names plus 0_u8 and 255_u8 wire codes.
/// Assert: BTreeSet reproduces each ALL slice with strictly ascending wire codes, known names and codes round-trip, and unknown names and wire codes return exact UnknownIdentifierName and UnknownWireCode errors.
#[test]
fn closed_identifiers_round_trip_names_wire_codes_and_ordering() {
    // Arrange
    let domains = (
        &SeedHostSubstituteDomain::ALL,
        &SeedHostSubstituteState::ALL,
        &SeedHostChallengeSimulationMode::ALL,
        &SeedHostPortContractProfile::ALL,
        &SeedHostPortContractCheck::ALL,
    );

    // Act
    let domain_count =
        domains.0.len() + domains.1.len() + domains.2.len() + domains.3.len() + domains.4.len();

    // Assert
    assert_eq!(domain_count, 25);
    assert_identifier_contract(
        domains.0,
        SeedHostSubstituteDomain::Domain,
        SeedHostSubstituteDomain::name,
        SeedHostSubstituteDomain::wire_code,
        SeedHostSubstituteDomain::try_from_name,
        SeedHostSubstituteDomain::try_from_wire_code,
    );
    assert_identifier_contract(
        domains.1,
        SeedHostSubstituteDomain::ServiceState,
        SeedHostSubstituteState::name,
        SeedHostSubstituteState::wire_code,
        SeedHostSubstituteState::try_from_name,
        SeedHostSubstituteState::try_from_wire_code,
    );
    assert_identifier_contract(
        domains.2,
        SeedHostSubstituteDomain::ChallengeMode,
        SeedHostChallengeSimulationMode::name,
        SeedHostChallengeSimulationMode::wire_code,
        SeedHostChallengeSimulationMode::try_from_name,
        SeedHostChallengeSimulationMode::try_from_wire_code,
    );
    assert_identifier_contract(
        domains.3,
        SeedHostSubstituteDomain::ExecutionProfile,
        SeedHostPortContractProfile::name,
        SeedHostPortContractProfile::wire_code,
        SeedHostPortContractProfile::try_from_name,
        SeedHostPortContractProfile::try_from_wire_code,
    );
    assert_identifier_contract(
        domains.4,
        SeedHostSubstituteDomain::ContractCheck,
        SeedHostPortContractCheck::name,
        SeedHostPortContractCheck::wire_code,
        SeedHostPortContractCheck::try_from_name,
        SeedHostPortContractCheck::try_from_wire_code,
    );
} // closed_identifiers_round_trip_names_wire_codes_and_ordering

/// Covers: SW-04@v3, BRANCH-CLOSED-SET-AND-PARAM-ORDER
/// Contract: ChallengeSimulationTarget orders SubstituteDefault before Holding and every ordered control, harness, and runner parameter/payload/report struct orders deterministically by declared fields via derived Ord.
/// Arrange: distinct low/high built instances for each parameterized ordered struct and built instances for each fieldless ordered struct.
/// Act: collect reversed ChallengeSimulationTarget variants into a BTreeSet and evaluate Ord comparisons across every ordered substitute, harness, and runner struct.
/// Assert: SubstituteDefault precedes Holding in BTreeSet order, every parameterized low/high pair satisfies low < high, and every fieldless unit struct compares Equal under Ord::cmp.
#[test]
fn challenge_target_and_ordered_param_structs_sort_deterministically() {
    // Arrange
    let low_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x11_u8; 64]),
        ..Default::default()
    });
    let high_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        bytes: Some([0x99_u8; 64]),
        ..Default::default()
    });
    let holding_target = ChallengeSimulationTarget::Holding {
        object_role: SeedHostObjectRole::Ciphertext,
        target_root: low_root,
    };
    let scope_low = build_scope_substitute_authority_params(
        super::mock::ScopeSubstituteAuthorityParamsOverrides {
            scoped_declaration: Some(crate::declaration::build_seed_host_declaration(
                crate::declaration::SeedHostDeclarationOverrides {
                    member_id: Some(SeedHostIdentifier::Owned),
                    ..Default::default()
                },
            )),
        },
    );
    let scope_high = build_scope_substitute_authority_params(
        super::mock::ScopeSubstituteAuthorityParamsOverrides {
            scoped_declaration: Some(crate::declaration::build_seed_host_declaration(
                crate::declaration::SeedHostDeclarationOverrides {
                    member_id: Some(SeedHostIdentifier::Rqbit),
                    requires_delegated_custody_challenge: Some(true),
                    ..Default::default()
                },
            )),
        },
    );
    let state_low =
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::Healthy),
        });
    let state_high =
        build_transition_seed_host_state_params(TransitionSeedHostStateParamsOverrides {
            target_state: Some(SeedHostSubstituteState::PreEffectUnavailable),
        });
    let tr_low = build_seed_host_state_transitioned(SeedHostStateTransitionedOverrides {
        previous_state: Some(SeedHostSubstituteState::Healthy),
        active_state: Some(SeedHostSubstituteState::Healthy),
    });
    let tr_high = build_seed_host_state_transitioned(SeedHostStateTransitionedOverrides {
        previous_state: Some(SeedHostSubstituteState::Healthy),
        active_state: Some(SeedHostSubstituteState::PreEffectValueRejected),
    });
    let cfg_param_low =
        build_configure_challenge_simulation_params(ConfigureChallengeSimulationParamsOverrides {
            mode: Some(SeedHostChallengeSimulationMode::AuthenticCustody),
        });
    let cfg_param_high =
        build_configure_challenge_simulation_params(ConfigureChallengeSimulationParamsOverrides {
            mode: Some(SeedHostChallengeSimulationMode::CorruptedMerklePathOrLeaf),
        });
    let cfg_a = build_configure_challenge_simulation_payload(
        ConfigureChallengeSimulationPayloadOverrides {
            target: Some(ChallengeSimulationTarget::SubstituteDefault),
        },
    );
    let cfg_b = build_configure_challenge_simulation_payload(
        ConfigureChallengeSimulationPayloadOverrides {
            target: Some(holding_target),
        },
    );
    let cfg_done_low =
        build_challenge_simulation_configured(ChallengeSimulationConfiguredOverrides {
            active_mode: Some(SeedHostChallengeSimulationMode::AuthenticCustody),
            ..Default::default()
        });
    let cfg_done_high =
        build_challenge_simulation_configured(ChallengeSimulationConfiguredOverrides {
            active_mode: Some(SeedHostChallengeSimulationMode::FalsePossessionMissingBytes),
            ..Default::default()
        });
    let clock_a = build_advance_seed_host_clock_params(AdvanceSeedHostClockParamsOverrides {
        delta_millis: Some(10),
    });
    let clock_b = build_advance_seed_host_clock_params(AdvanceSeedHostClockParamsOverrides {
        delta_millis: Some(20),
    });
    let rec_low = build_substitute_reconcile_params(BuildSubstituteReconcileParamsOverrides {
        seed_host_plan_params: Some(crate::declaration::build_seed_host_plan_params(
            crate::declaration::SeedHostPlanParamsOverrides {
                operation: Some(SeedHostOperationKind::PinCustody),
                ..Default::default()
            },
        )),
    });
    let rec_high = build_substitute_reconcile_params(BuildSubstituteReconcileParamsOverrides {
        seed_host_plan_params: Some(crate::declaration::build_seed_host_plan_params(
            crate::declaration::SeedHostPlanParamsOverrides {
                operation: Some(SeedHostOperationKind::UpdateHoldingPolicy),
                ..Default::default()
            },
        )),
    });
    let snap_low =
        build_inspect_seed_host_snapshot_params(InspectSeedHostSnapshotParamsOverrides {
            role_filter: Some(None),
        });
    let snap_high =
        build_inspect_seed_host_snapshot_params(InspectSeedHostSnapshotParamsOverrides {
            role_filter: Some(Some(SeedHostObjectRole::Ciphertext)),
        });
    let c_clock_a = build_advance_seed_host_contract_clock_params(
        AdvanceSeedHostContractClockParamsOverrides {
            delta_millis: Some(5),
        },
    );
    let c_clock_b = build_advance_seed_host_contract_clock_params(
        AdvanceSeedHostContractClockParamsOverrides {
            delta_millis: Some(15),
        },
    );
    let fault_p_low =
        build_stage_contract_challenge_fault_params(StageContractChallengeFaultParamsOverrides {
            mode: Some(SeedHostChallengeSimulationMode::AuthenticCustody),
            ..Default::default()
        });
    let fault_p_high =
        build_stage_contract_challenge_fault_params(StageContractChallengeFaultParamsOverrides {
            mode: Some(SeedHostChallengeSimulationMode::UnmappedExternalLocator),
            ..Default::default()
        });
    let fault_pl_low =
        build_stage_contract_challenge_fault_payload(StageContractChallengeFaultPayloadOverrides {
            target_root: Some(low_root),
        });
    let fault_pl_high =
        build_stage_contract_challenge_fault_payload(StageContractChallengeFaultPayloadOverrides {
            target_root: Some(high_root),
        });
    let staged_low = build_challenge_fault_staged(ChallengeFaultStagedOverrides {
        object_role: Some(SeedHostObjectRole::Ciphertext),
        ..Default::default()
    });
    let staged_high = build_challenge_fault_staged(ChallengeFaultStagedOverrides {
        object_role: Some(SeedHostObjectRole::Sidecar),
        ..Default::default()
    });
    let int_p_low = build_interrupt_in_flight_stage_params(InterruptInFlightStageParamsOverrides {
        enabled: Some(false),
    });
    let int_p_high =
        build_interrupt_in_flight_stage_params(InterruptInFlightStageParamsOverrides {
            enabled: Some(true),
        });
    let int_done_low = build_in_flight_interruption_staged(InFlightInterruptionStagedOverrides {
        enabled: Some(false),
    });
    let int_done_high = build_in_flight_interruption_staged(InFlightInterruptionStagedOverrides {
        enabled: Some(true),
    });
    let prep_low = build_prepare_seed_host_contract_subject_params(
        PrepareSeedHostContractSubjectParamsOverrides {
            initial_unix_millis: Some(100),
            ..Default::default()
        },
    );
    let prep_high = build_prepare_seed_host_contract_subject_params(
        PrepareSeedHostContractSubjectParamsOverrides {
            initial_unix_millis: Some(200),
            ..Default::default()
        },
    );
    let runner_low =
        build_seed_host_port_contract_runner_params(SeedHostPortContractRunnerParamsOverrides {
            proptest_cases: Some(1),
            ..Default::default()
        });
    let runner_high =
        build_seed_host_port_contract_runner_params(SeedHostPortContractRunnerParamsOverrides {
            proptest_cases: Some(2),
            ..Default::default()
        });
    let rep_a = build_seed_host_port_contract_report(SeedHostPortContractReportOverrides {
        member_id: Some(SeedHostIdentifier::Owned),
        ..Default::default()
    });
    let rep_b = build_seed_host_port_contract_report(SeedHostPortContractReportOverrides {
        member_id: Some(SeedHostIdentifier::Rqbit),
        ..Default::default()
    });

    // Act
    let targets: Vec<ChallengeSimulationTarget> =
        BTreeSet::from([holding_target, ChallengeSimulationTarget::SubstituteDefault])
            .into_iter()
            .collect();
    let unit_orderings = [
        Ord::cmp(
            &super::mock::build_read_substitute_declaration_params(Default::default()),
            &super::mock::build_read_substitute_declaration_params(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_read_substitute_declaration_payload(Default::default()),
            &super::mock::build_read_substitute_declaration_payload(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_scope_substitute_authority_payload(Default::default()),
            &super::mock::build_scope_substitute_authority_payload(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_transition_seed_host_state_payload(Default::default()),
            &super::mock::build_transition_seed_host_state_payload(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_advance_seed_host_clock_payload(Default::default()),
            &super::mock::build_advance_seed_host_clock_payload(Default::default()),
        ),
        Ord::cmp(
            &build_substitute_reconcile_deps_params(Default::default()),
            &build_substitute_reconcile_deps_params(Default::default()),
        ),
        Ord::cmp(
            &build_substitute_reconcile_deps_payload(Default::default()),
            &build_substitute_reconcile_deps_payload(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_substitute_reconcile_payload(Default::default()),
            &super::mock::build_substitute_reconcile_payload(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_inspect_seed_host_snapshot_payload(Default::default()),
            &super::mock::build_inspect_seed_host_snapshot_payload(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_advance_seed_host_contract_clock_payload(Default::default()),
            &super::mock::build_advance_seed_host_contract_clock_payload(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_interrupt_in_flight_stage_payload(Default::default()),
            &super::mock::build_interrupt_in_flight_stage_payload(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_read_port_subject_declaration_params(Default::default()),
            &super::mock::build_read_port_subject_declaration_params(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_read_port_subject_declaration_payload(Default::default()),
            &super::mock::build_read_port_subject_declaration_payload(Default::default()),
        ),
        Ord::cmp(
            &super::mock::build_prepare_seed_host_contract_subject_payload(Default::default()),
            &super::mock::build_prepare_seed_host_contract_subject_payload(Default::default()),
        ),
    ];

    // Assert
    assert_eq!(
        targets,
        vec![ChallengeSimulationTarget::SubstituteDefault, holding_target]
    );
    assert!(scope_low < scope_high);
    assert!(state_low < state_high);
    assert!(tr_low < tr_high);
    assert!(cfg_param_low < cfg_param_high);
    assert!(cfg_a < cfg_b);
    assert!(cfg_done_low < cfg_done_high);
    assert!(clock_a < clock_b);
    assert!(rec_low < rec_high);
    assert!(snap_low < snap_high);
    assert!(c_clock_a < c_clock_b);
    assert!(fault_p_low < fault_p_high);
    assert!(fault_pl_low < fault_pl_high);
    assert!(staged_low < staged_high);
    assert!(int_p_low < int_p_high);
    assert!(int_done_low < int_done_high);
    assert!(prep_low < prep_high);
    assert!(runner_low < runner_high);
    assert!(rep_a < rep_b);
    assert!(
        unit_orderings
            .iter()
            .all(|o| *o == std::cmp::Ordering::Equal)
    );
} // challenge_target_and_ordered_param_structs_sort_deterministically
