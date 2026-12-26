//! Unit tests for closed-set ordering, identifier name/wire-code admission, durable phase projections, and [`FirstFinderDurablePhaseAction`] validation in [`super`].

use std::collections::BTreeSet;

use crate::declaration::{
    FirstFinderBootstrapPhase, FirstFinderCheckpointKind, FirstFinderStageFinalityMode,
};
use crate::port::{
    FirstFinderCompensableBootstrapPhase, FirstFinderStageLifecycleAction,
    FirstFinderValidatedPhaseAction,
};

use super::interface::{
    FirstFinderDurableBootstrapPhase, FirstFinderDurableCompensablePhase,
    FirstFinderDurablePhaseAction, FirstFinderDurablePhaseActionConstructorParams,
    FirstFinderReconcileEscalationReason, FirstFinderReconcileOutcomeKind,
    FirstFinderReconcileTargetKind, FirstFinderStageReconcileDomain,
    FirstFinderStageReconcileValidationError,
};
use super::mock::{
    FirstFinderUnresolvableSummaryOverrides, build_first_finder_unresolvable_summary,
};

/// Covers: XA-03@v3, FF-03, FF-04, FF-05, FF-06, FF-07, BRANCH-CLOSED-SET-ORDER
/// Contract: Every closed reconciliation identifier ALL slice is strictly ascending in Ord and wire_code order matching BTreeSet iteration, and FirstFinderDurablePhaseAction and FirstFinderUnresolvableSummary order deterministically.
/// Arrange: ALL slices for all six closed enums plus reversed FirstFinderDurablePhaseAction and FirstFinderUnresolvableSummary pairs.
/// Act: check adjacent pairs and round-trip each set through BTreeSet.
/// Assert: BTreeSet iteration matches ALL identically with wire codes 1..=N and composite values sort deterministically.
#[test]
fn closed_set_identifiers_and_value_objects_maintain_strict_canonical_order() {
    // Arrange
    let domains = FirstFinderStageReconcileDomain::ALL;
    let phases = FirstFinderDurableBootstrapPhase::ALL;
    let compensable = FirstFinderDurableCompensablePhase::ALL;
    let targets = FirstFinderReconcileTargetKind::ALL;
    let outcomes = FirstFinderReconcileOutcomeKind::ALL;
    let reasons = FirstFinderReconcileEscalationReason::ALL;

    let action_late = FirstFinderDurablePhaseAction::CompensateProvisional {
        target_phase: FirstFinderDurableCompensablePhase::KemSetupAndEncryption,
    };
    let action_early = FirstFinderDurablePhaseAction::Execute {
        target_phase: FirstFinderDurableBootstrapPhase::RegistryDeploymentAllocation,
    };
    let summary_early =
        build_first_finder_unresolvable_summary(FirstFinderUnresolvableSummaryOverrides {
            escalation_reason: Some(FirstFinderReconcileEscalationReason::StagePortFailure),
            ..Default::default()
        });
    let summary_late =
        build_first_finder_unresolvable_summary(FirstFinderUnresolvableSummaryOverrides {
            escalation_reason: Some(
                FirstFinderReconcileEscalationReason::PostInvokeOutputConformance,
            ),
            ..Default::default()
        });

    // Act
    let ordered_domains: Vec<_> = domains
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_phases: Vec<_> = phases
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_compensable: Vec<_> = compensable
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_targets: Vec<_> = targets
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_outcomes: Vec<_> = outcomes
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_reasons: Vec<_> = reasons
        .into_iter()
        .rev()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let ordered_actions: Vec<_> = BTreeSet::from([action_late, action_early])
        .into_iter()
        .collect();
    let ordered_summaries: Vec<_> = BTreeSet::from([summary_late, summary_early])
        .into_iter()
        .collect();

    // Assert
    assert_eq!(ordered_domains.as_slice(), domains.as_slice());
    assert_eq!(ordered_phases.as_slice(), phases.as_slice());
    assert_eq!(ordered_compensable.as_slice(), compensable.as_slice());
    assert_eq!(ordered_targets.as_slice(), targets.as_slice());
    assert_eq!(ordered_outcomes.as_slice(), outcomes.as_slice());
    assert_eq!(ordered_reasons.as_slice(), reasons.as_slice());
    assert_eq!(
        domains.map(FirstFinderStageReconcileDomain::wire_code),
        [1, 2, 3, 4, 5, 6]
    );
    assert_eq!(
        phases.map(FirstFinderDurableBootstrapPhase::wire_code),
        [1, 2, 3, 4, 5]
    );
    assert_eq!(
        compensable.map(FirstFinderDurableCompensablePhase::wire_code),
        [1, 2]
    );
    assert_eq!(
        targets.map(FirstFinderReconcileTargetKind::wire_code),
        [1, 2]
    );
    assert_eq!(
        outcomes.map(FirstFinderReconcileOutcomeKind::wire_code),
        [1, 2, 3, 4, 5, 6, 7]
    );
    assert_eq!(
        reasons.map(FirstFinderReconcileEscalationReason::wire_code),
        [1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(ordered_actions, vec![action_early, action_late]);
    assert_eq!(ordered_summaries, vec![summary_early, summary_late]);
} // closed_set_identifiers_and_value_objects_maintain_strict_canonical_order

/// Covers: XA-03@v3, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: Every closed reconciliation identifier maps to distinct snake-case spellings and nonzero wire codes, round-trips TryFrom<&str> and TryFrom<u8>, and fails closed on unknown names and 0/out-of-range wire codes.
/// Arrange: all variants across all six closed identifier enums plus unknown spelling "invalid_token" and wire codes 0_u8 and 250_u8.
/// Act: invoke name(), try_from_name(), TryFrom<&str>, wire_code(), try_from_wire_code(), and TryFrom<u8> across valid and invalid inputs.
/// Assert: all valid variants round-trip identically with distinct spellings and wire codes, while invalid names and 0_u8/250_u8 return exact typed UnknownIdentifierName and UnknownWireCode errors.
#[test]
fn closed_identifiers_round_trip_names_and_wire_codes_and_refuse_unknowns() {
    // Arrange
    let bad_name = "invalid_token";

    // Act & Assert
    for v in FirstFinderStageReconcileDomain::ALL {
        assert_eq!(
            FirstFinderStageReconcileDomain::try_from_name(v.name()),
            Ok(v)
        );
        assert_eq!(FirstFinderStageReconcileDomain::try_from(v.name()), Ok(v));
        assert_eq!(
            FirstFinderStageReconcileDomain::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(
            FirstFinderStageReconcileDomain::try_from(v.wire_code()),
            Ok(v)
        );
    }
    assert_eq!(
        FirstFinderStageReconcileDomain::try_from_name(bad_name),
        Err(
            FirstFinderStageReconcileValidationError::UnknownIdentifierName {
                domain: FirstFinderStageReconcileDomain::Domain,
                unrecognized_name: bad_name.to_owned(),
            }
        )
    );
    assert_eq!(
        FirstFinderStageReconcileDomain::try_from_wire_code(0_u8),
        Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
            domain: FirstFinderStageReconcileDomain::Domain,
            wire_code: 0_u8,
        })
    );

    for v in FirstFinderDurableBootstrapPhase::ALL {
        assert_eq!(
            FirstFinderDurableBootstrapPhase::try_from_name(v.name()),
            Ok(v)
        );
        assert_eq!(FirstFinderDurableBootstrapPhase::try_from(v.name()), Ok(v));
        assert_eq!(
            FirstFinderDurableBootstrapPhase::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(
            FirstFinderDurableBootstrapPhase::try_from(v.wire_code()),
            Ok(v)
        );
    }
    assert_eq!(
        FirstFinderDurableBootstrapPhase::try_from_name(bad_name),
        Err(
            FirstFinderStageReconcileValidationError::UnknownIdentifierName {
                domain: FirstFinderStageReconcileDomain::DurablePhase,
                unrecognized_name: bad_name.to_owned(),
            }
        )
    );
    assert_eq!(
        FirstFinderDurableBootstrapPhase::try_from_wire_code(250_u8),
        Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
            domain: FirstFinderStageReconcileDomain::DurablePhase,
            wire_code: 250_u8,
        })
    );

    for v in FirstFinderDurableCompensablePhase::ALL {
        assert_eq!(
            FirstFinderDurableCompensablePhase::try_from_name(v.name()),
            Ok(v)
        );
        assert_eq!(
            FirstFinderDurableCompensablePhase::try_from(v.name()),
            Ok(v)
        );
        assert_eq!(
            FirstFinderDurableCompensablePhase::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(
            FirstFinderDurableCompensablePhase::try_from(v.wire_code()),
            Ok(v)
        );
    }
    assert_eq!(
        FirstFinderDurableCompensablePhase::try_from_name(bad_name),
        Err(
            FirstFinderStageReconcileValidationError::UnknownIdentifierName {
                domain: FirstFinderStageReconcileDomain::CompensablePhase,
                unrecognized_name: bad_name.to_owned(),
            }
        )
    );
    assert_eq!(
        FirstFinderDurableCompensablePhase::try_from_wire_code(0_u8),
        Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
            domain: FirstFinderStageReconcileDomain::CompensablePhase,
            wire_code: 0_u8,
        })
    );

    for v in FirstFinderReconcileTargetKind::ALL {
        assert_eq!(
            FirstFinderReconcileTargetKind::try_from_name(v.name()),
            Ok(v)
        );
        assert_eq!(FirstFinderReconcileTargetKind::try_from(v.name()), Ok(v));
        assert_eq!(
            FirstFinderReconcileTargetKind::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(
            FirstFinderReconcileTargetKind::try_from(v.wire_code()),
            Ok(v)
        );
    }
    assert_eq!(
        FirstFinderReconcileTargetKind::try_from_name(bad_name),
        Err(
            FirstFinderStageReconcileValidationError::UnknownIdentifierName {
                domain: FirstFinderStageReconcileDomain::TargetKind,
                unrecognized_name: bad_name.to_owned(),
            }
        )
    );
    assert_eq!(
        FirstFinderReconcileTargetKind::try_from_wire_code(9_u8),
        Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
            domain: FirstFinderStageReconcileDomain::TargetKind,
            wire_code: 9_u8,
        })
    );

    for v in FirstFinderReconcileOutcomeKind::ALL {
        assert_eq!(
            FirstFinderReconcileOutcomeKind::try_from_name(v.name()),
            Ok(v)
        );
        assert_eq!(FirstFinderReconcileOutcomeKind::try_from(v.name()), Ok(v));
        assert_eq!(
            FirstFinderReconcileOutcomeKind::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(
            FirstFinderReconcileOutcomeKind::try_from(v.wire_code()),
            Ok(v)
        );
    }
    assert_eq!(
        FirstFinderReconcileOutcomeKind::try_from_name(bad_name),
        Err(
            FirstFinderStageReconcileValidationError::UnknownIdentifierName {
                domain: FirstFinderStageReconcileDomain::OutcomeKind,
                unrecognized_name: bad_name.to_owned(),
            }
        )
    );
    assert_eq!(
        FirstFinderReconcileOutcomeKind::try_from_wire_code(0_u8),
        Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
            domain: FirstFinderStageReconcileDomain::OutcomeKind,
            wire_code: 0_u8,
        })
    );

    for v in FirstFinderReconcileEscalationReason::ALL {
        assert_eq!(
            FirstFinderReconcileEscalationReason::try_from_name(v.name()),
            Ok(v)
        );
        assert_eq!(
            FirstFinderReconcileEscalationReason::try_from(v.name()),
            Ok(v)
        );
        assert_eq!(
            FirstFinderReconcileEscalationReason::try_from_wire_code(v.wire_code()),
            Ok(v)
        );
        assert_eq!(
            FirstFinderReconcileEscalationReason::try_from(v.wire_code()),
            Ok(v)
        );
    }
    assert_eq!(
        FirstFinderReconcileEscalationReason::try_from_name(bad_name),
        Err(
            FirstFinderStageReconcileValidationError::UnknownIdentifierName {
                domain: FirstFinderStageReconcileDomain::EscalationReason,
                unrecognized_name: bad_name.to_owned(),
            }
        )
    );
    assert_eq!(
        FirstFinderReconcileEscalationReason::try_from_wire_code(99_u8),
        Err(FirstFinderStageReconcileValidationError::UnknownWireCode {
            domain: FirstFinderStageReconcileDomain::EscalationReason,
            wire_code: 99_u8,
        })
    );
} // closed_identifiers_round_trip_names_and_wire_codes_and_refuse_unknowns

/// Covers: FF-03, FF-04, FF-05, FF-06, FF-07, BRANCH-DURABLE-PHASE-COMPENSABLE-PROJECTION, BRANCH-DURABLE-PHASE-TERMINAL-PROJECTION, BRANCH-DURABLE-PHASE-RESUMABLE-PROJECTION, BRANCH-DURABLE-PHASE-REFUSE-FOREGROUND
/// Contract: FirstFinderDurableBootstrapPhase projects exact finality mode, default checkpoint kind, and compensable narrowing across all five durable phases, widens back to FirstFinderBootstrapPhase, and refuses ForegroundCasServe.
/// Arrange: all six FirstFinderBootstrapPhase variants and both FirstFinderDurableCompensablePhase variants.
/// Act: narrow each bootstrap phase via try_from_bootstrap_phase and inspect into_phase, finality_mode, default_checkpoint_kind, into_compensable_phase, and compensable widening methods.
/// Assert: ForegroundCasServe returns ForegroundPhaseNotDurable while each durable phase returns its exact finality, checkpoint, and compensable mapping.
#[test]
fn durable_phase_projections_cover_compensable_terminal_resumable_and_refuse_foreground() {
    // Arrange
    let fg = FirstFinderBootstrapPhase::ForegroundCasServe;
    let durable_pairs = [
        (
            FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
            FirstFinderDurableBootstrapPhase::RegistryDeploymentAllocation,
            FirstFinderStageFinalityMode::Compensable,
            FirstFinderCheckpointKind::DeploymentIdAllocated,
            Some(FirstFinderDurableCompensablePhase::RegistryDeploymentAllocation),
        ),
        (
            FirstFinderBootstrapPhase::KemSetupAndEncryption,
            FirstFinderDurableBootstrapPhase::KemSetupAndEncryption,
            FirstFinderStageFinalityMode::Compensable,
            FirstFinderCheckpointKind::ArtifactsEncryptedAndWrapped,
            Some(FirstFinderDurableCompensablePhase::KemSetupAndEncryption),
        ),
        (
            FirstFinderBootstrapPhase::EscrowRaceRegistration,
            FirstFinderDurableBootstrapPhase::EscrowRaceRegistration,
            FirstFinderStageFinalityMode::Terminal,
            FirstFinderCheckpointKind::CanonicalDeploymentRegistered,
            None,
        ),
        (
            FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant,
            FirstFinderDurableBootstrapPhase::PersistentSeedAndSelfGrant,
            FirstFinderStageFinalityMode::Resumable,
            FirstFinderCheckpointKind::SeedAndSelfGrantSettled,
            None,
        ),
        (
            FirstFinderBootstrapPhase::EscrowCustodyHandover,
            FirstFinderDurableBootstrapPhase::EscrowCustodyHandover,
            FirstFinderStageFinalityMode::Resumable,
            FirstFinderCheckpointKind::EscrowHandoverErased,
            None,
        ),
    ];

    // Act
    let fg_result = FirstFinderDurableBootstrapPhase::try_from_bootstrap_phase(fg);

    // Assert
    assert_eq!(
        fg_result,
        Err(FirstFinderStageReconcileValidationError::ForegroundPhaseNotDurable)
    );
    for (raw_phase, expected_durable, expected_finality, expected_checkpoint, expected_comp) in
        durable_pairs
    {
        let narrowed = FirstFinderDurableBootstrapPhase::try_from_bootstrap_phase(raw_phase);
        assert_eq!(narrowed, Ok(expected_durable));
        assert_eq!(expected_durable.into_phase(), raw_phase);
        assert_eq!(expected_durable.finality_mode(), expected_finality);
        assert_eq!(
            expected_durable.default_checkpoint_kind(),
            expected_checkpoint
        );
        assert_eq!(expected_durable.into_compensable_phase(), expected_comp);
    }
    assert_eq!(
        FirstFinderDurableCompensablePhase::RegistryDeploymentAllocation.into_durable_phase(),
        FirstFinderDurableBootstrapPhase::RegistryDeploymentAllocation
    );
    assert_eq!(
        FirstFinderDurableCompensablePhase::RegistryDeploymentAllocation
            .into_port_compensable_phase(),
        FirstFinderCompensableBootstrapPhase::RegistryDeploymentAllocation
    );
    assert_eq!(
        FirstFinderDurableCompensablePhase::RegistryDeploymentAllocation.into_phase(),
        FirstFinderBootstrapPhase::RegistryDeploymentAllocation
    );
    assert_eq!(
        FirstFinderDurableCompensablePhase::KemSetupAndEncryption.into_durable_phase(),
        FirstFinderDurableBootstrapPhase::KemSetupAndEncryption
    );
    assert_eq!(
        FirstFinderDurableCompensablePhase::KemSetupAndEncryption.into_port_compensable_phase(),
        FirstFinderCompensableBootstrapPhase::KemSetupAndEncryption
    );
    assert_eq!(
        FirstFinderDurableCompensablePhase::KemSetupAndEncryption.into_phase(),
        FirstFinderBootstrapPhase::KemSetupAndEncryption
    );
} // durable_phase_projections_cover_compensable_terminal_resumable_and_refuse_foreground

/// Covers: FF-03, FF-05, FF-06, FF-07, BRANCH-PHASE-ACTION-REFUSE-FOREGROUND, BRANCH-PHASE-ACTION-REFUSE-DISALLOWED-LIFECYCLE, BRANCH-PHASE-ACTION-ADMITTED
/// Contract: FirstFinderDurablePhaseAction::try_new refuses ForegroundCasServe and provisional actions on Terminal/Resumable phases, and admits valid durable pairings with consistent accessors and into_port_phase_action.
/// Arrange: ForegroundCasServe, Terminal/Resumable provisional pairings, and valid Execute/FinalizeProvisional/CompensateProvisional pairings.
/// Act: call FirstFinderDurablePhaseAction::try_new across all test pairs and project target_phase, finality_mode, lifecycle_action, and into_port_phase_action.
/// Assert: invalid pairs return ForegroundPhaseNotDurable or LifecycleActionDisallowedForPhase while valid pairs map to matching FirstFinderValidatedPhaseAction values.
#[test]
fn durable_phase_action_validates_phase_finality_and_projects_port_phase_action() {
    // Arrange & Act
    let fg_refused =
        FirstFinderDurablePhaseAction::try_new(FirstFinderDurablePhaseActionConstructorParams {
            target_phase: FirstFinderBootstrapPhase::ForegroundCasServe,
            lifecycle_action: FirstFinderStageLifecycleAction::Execute,
        });
    let terminal_comp =
        FirstFinderDurablePhaseAction::try_new(FirstFinderDurablePhaseActionConstructorParams {
            target_phase: FirstFinderBootstrapPhase::EscrowRaceRegistration,
            lifecycle_action: FirstFinderStageLifecycleAction::CompensateProvisional,
        });
    let resumable_fin =
        FirstFinderDurablePhaseAction::try_new(FirstFinderDurablePhaseActionConstructorParams {
            target_phase: FirstFinderBootstrapPhase::PersistentSeedAndSelfGrant,
            lifecycle_action: FirstFinderStageLifecycleAction::FinalizeProvisional,
        });
    let valid_exec =
        FirstFinderDurablePhaseAction::try_new(FirstFinderDurablePhaseActionConstructorParams {
            target_phase: FirstFinderBootstrapPhase::EscrowCustodyHandover,
            lifecycle_action: FirstFinderStageLifecycleAction::Execute,
        });
    let valid_fin =
        FirstFinderDurablePhaseAction::try_new(FirstFinderDurablePhaseActionConstructorParams {
            target_phase: FirstFinderBootstrapPhase::RegistryDeploymentAllocation,
            lifecycle_action: FirstFinderStageLifecycleAction::FinalizeProvisional,
        });
    let valid_comp =
        FirstFinderDurablePhaseAction::try_new(FirstFinderDurablePhaseActionConstructorParams {
            target_phase: FirstFinderBootstrapPhase::KemSetupAndEncryption,
            lifecycle_action: FirstFinderStageLifecycleAction::CompensateProvisional,
        });

    // Assert
    assert_eq!(
        fg_refused,
        Err(FirstFinderStageReconcileValidationError::ForegroundPhaseNotDurable)
    );
    assert_eq!(
        terminal_comp,
        Err(
            FirstFinderStageReconcileValidationError::LifecycleActionDisallowedForPhase {
                phase: FirstFinderDurableBootstrapPhase::EscrowRaceRegistration,
                finality_mode: FirstFinderStageFinalityMode::Terminal,
                lifecycle_action: FirstFinderStageLifecycleAction::CompensateProvisional,
            }
        )
    );
    assert_eq!(
        resumable_fin,
        Err(
            FirstFinderStageReconcileValidationError::LifecycleActionDisallowedForPhase {
                phase: FirstFinderDurableBootstrapPhase::PersistentSeedAndSelfGrant,
                finality_mode: FirstFinderStageFinalityMode::Resumable,
                lifecycle_action: FirstFinderStageLifecycleAction::FinalizeProvisional,
            }
        )
    );
    assert_eq!(
        valid_exec.map(FirstFinderDurablePhaseAction::into_port_phase_action),
        Ok(FirstFinderValidatedPhaseAction::Execute {
            target_phase: FirstFinderBootstrapPhase::EscrowCustodyHandover,
        })
    );
    assert_eq!(
        valid_fin.map(|a| (
            a.target_phase(),
            a.finality_mode(),
            a.lifecycle_action(),
            a.into_port_phase_action()
        )),
        Ok((
            FirstFinderDurableBootstrapPhase::RegistryDeploymentAllocation,
            FirstFinderStageFinalityMode::Compensable,
            FirstFinderStageLifecycleAction::FinalizeProvisional,
            FirstFinderValidatedPhaseAction::FinalizeProvisional {
                target_phase: FirstFinderCompensableBootstrapPhase::RegistryDeploymentAllocation,
            },
        ))
    );
    assert_eq!(
        valid_comp.map(|a| (
            a.target_phase(),
            a.finality_mode(),
            a.lifecycle_action(),
            a.into_port_phase_action()
        )),
        Ok((
            FirstFinderDurableBootstrapPhase::KemSetupAndEncryption,
            FirstFinderStageFinalityMode::Compensable,
            FirstFinderStageLifecycleAction::CompensateProvisional,
            FirstFinderValidatedPhaseAction::CompensateProvisional {
                target_phase: FirstFinderCompensableBootstrapPhase::KemSetupAndEncryption,
            },
        ))
    );
} // durable_phase_action_validates_phase_finality_and_projects_port_phase_action
