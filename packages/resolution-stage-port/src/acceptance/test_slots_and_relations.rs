//! Unit tests proving required inner-family slot and cross-slot relation completeness and deterministic ascending-order refusals for [`super`].

use std::collections::BTreeSet;

use crate::declaration::{
    ResolutionCrossSlotRelation, ResolutionInnerFamilySlot, ResolutionOperatingMode,
    ResolutionStageIdentifier, ResolutionStageMemberDeclarationConstructorParamsOverrides,
    ResolutionStageOperationKind, ResolutionStagePlanParametersConstructorParamsOverrides,
    build_resolution_stage_member_declaration, build_resolution_stage_plan_parameters,
};

use super::admit_resolution_stage_composition;
use super::interface::ResolutionStageCompositionRefusal;
use super::mock::{
    ResolutionStageAcceptanceParamsOverrides, build_resolution_stage_acceptance_params,
};

/// Covers: IC-05, PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-ACCEPT-MISSING-REQUIRED-INNER-FAMILY-SLOT, BRANCH-ACCEPT-ADMITTED-OUTPUT-FORM
/// Contract: admit_resolution_stage_composition requires the exact mode-and-operation inner family slot set, scans missing slots in ascending Ord order, and admits both minimal CacheOnly slots and the dual-mode superset in CacheOnly.
/// Arrange: minimal required inner-slot declarations for every (mode, operation) combination, single-slot omissions, and a dual-omission SynthesizeOutagePackument declaration missing both Chain and ConsumptionStage.
/// Act: invoke admit_resolution_stage_composition for minimal sets, missing-slot declarations, and CacheOnly superset declarations.
/// Assert: minimal sets and CacheOnly superset return Ok; every omission returns Err(MissingRequiredInnerFamilySlot); dual omission reports ConsumptionStage before Chain in ascending Ord order.
#[test]
fn required_inner_family_slots_enforced_per_mode_and_operation_in_ascending_order() {
    // Arrange
    let cases: &[(
        ResolutionOperatingMode,
        ResolutionStageOperationKind,
        &[ResolutionInnerFamilySlot],
    )] = &[
        (
            ResolutionOperatingMode::CacheOnly,
            ResolutionStageOperationKind::ResolvePackage,
            &[
                ResolutionInnerFamilySlot::Cas,
                ResolutionInnerFamilySlot::Ingest,
                ResolutionInnerFamilySlot::Storage,
                ResolutionInnerFamilySlot::Clock,
            ],
        ),
        (
            ResolutionOperatingMode::CacheOnly,
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
            &[
                ResolutionInnerFamilySlot::Cas,
                ResolutionInnerFamilySlot::Ingest,
                ResolutionInnerFamilySlot::Storage,
                ResolutionInnerFamilySlot::Clock,
            ],
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::ResolvePackage,
            &ResolutionInnerFamilySlot::ALL,
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::SynthesizeOutagePackument,
            &[
                ResolutionInnerFamilySlot::ConsumptionStage,
                ResolutionInnerFamilySlot::Chain,
                ResolutionInnerFamilySlot::Transport,
                ResolutionInnerFamilySlot::Discovery,
                ResolutionInnerFamilySlot::Storage,
                ResolutionInnerFamilySlot::Clock,
            ],
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            &[
                ResolutionInnerFamilySlot::Chain,
                ResolutionInnerFamilySlot::Submission,
                ResolutionInnerFamilySlot::Custody,
                ResolutionInnerFamilySlot::Storage,
                ResolutionInnerFamilySlot::Clock,
                ResolutionInnerFamilySlot::IdempotencyStore,
            ],
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::PrefetchSetMatch,
            &[
                ResolutionInnerFamilySlot::Chain,
                ResolutionInnerFamilySlot::Transport,
                ResolutionInnerFamilySlot::Discovery,
                ResolutionInnerFamilySlot::SeedHost,
                ResolutionInnerFamilySlot::Storage,
                ResolutionInnerFamilySlot::Clock,
                ResolutionInnerFamilySlot::IdempotencyStore,
            ],
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
            &[
                ResolutionInnerFamilySlot::Cas,
                ResolutionInnerFamilySlot::Ingest,
                ResolutionInnerFamilySlot::Chain,
                ResolutionInnerFamilySlot::Transport,
                ResolutionInnerFamilySlot::SeedHost,
                ResolutionInnerFamilySlot::Custody,
                ResolutionInnerFamilySlot::Storage,
                ResolutionInnerFamilySlot::Clock,
                ResolutionInnerFamilySlot::IdempotencyStore,
            ],
        ),
    ];

    // Act
    for &(operating_mode, operation_kind, required_slots) in cases {
        let minimal_set: BTreeSet<ResolutionInnerFamilySlot> =
            required_slots.iter().copied().collect();
        let minimal_decl = build_resolution_stage_member_declaration(
            ResolutionStageMemberDeclarationConstructorParamsOverrides {
                inner_family_slots: Some(minimal_set.clone()),
                ..Default::default()
            },
        );
        let plan = build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(operating_mode),
                operation_kind: Some(operation_kind),
                ..Default::default()
            },
        );
        let minimal_outcome =
            admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
                &minimal_decl,
                &plan,
                ResolutionStageAcceptanceParamsOverrides::default(),
            ));

        // Assert
        assert!(
            minimal_outcome.is_ok(),
            "minimal required slots must be admitted for ({operating_mode:?}, {operation_kind:?})"
        );
        for &omitted in required_slots {
            let mut reduced = minimal_set.clone();
            reduced.remove(&omitted);
            let missing_decl = build_resolution_stage_member_declaration(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_slots: Some(reduced),
                    ..Default::default()
                },
            );
            assert_eq!(
                admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
                    &missing_decl,
                    &plan,
                    ResolutionStageAcceptanceParamsOverrides::default(),
                )),
                Err(
                    ResolutionStageCompositionRefusal::MissingRequiredInnerFamilySlot {
                        member_id: ResolutionStageIdentifier::HedgedResolution,
                        operating_mode,
                        operation_kind,
                        missing_slot: omitted,
                    }
                )
            );
        }
    }

    // Arrange deterministic ascending-order check (ConsumptionStage < Chain)
    let dual_missing_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            inner_family_slots: Some(BTreeSet::from([
                ResolutionInnerFamilySlot::Transport,
                ResolutionInnerFamilySlot::Discovery,
                ResolutionInnerFamilySlot::Storage,
                ResolutionInnerFamilySlot::Clock,
            ])),
            ..Default::default()
        },
    );
    let outage_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::SynthesizeOutagePackument),
            ..Default::default()
        },
    );
    let dual_superset_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let cache_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            operation_kind: Some(ResolutionStageOperationKind::ResolvePackage),
            ..Default::default()
        },
    );

    // Act
    let deterministic =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &dual_missing_decl,
            &outage_plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));
    let cache_superset =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &dual_superset_decl,
            &cache_plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        deterministic,
        Err(
            ResolutionStageCompositionRefusal::MissingRequiredInnerFamilySlot {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                operation_kind: ResolutionStageOperationKind::SynthesizeOutagePackument,
                missing_slot: ResolutionInnerFamilySlot::ConsumptionStage,
            }
        )
    );
    assert!(cache_superset.is_ok());
} // required_inner_family_slots_enforced_per_mode_and_operation_in_ascending_order

/// Covers: IC-05, PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-ACCEPT-MISSING-REQUIRED-CROSS-SLOT-RELATION
/// Contract: admit_resolution_stage_composition requires the exact mode-and-operation cross-slot relation set and scans missing relations in ascending Ord order.
/// Arrange: minimal required cross-slot relation sets for every (mode, operation) combination, single-relation omissions, and a dual-omission DefaultHedged ResolvePackage declaration.
/// Act: invoke admit_resolution_stage_composition on minimal sets, single omissions, and dual omission.
/// Assert: minimal sets return Ok; each omission returns Err(MissingRequiredCrossSlotRelation); dual omission reports StrictFiveStageSourceOrder before UniversalCtMerkle512AssetRoot.
#[test]
fn required_cross_slot_relations_enforced_per_mode_and_operation_in_ascending_order() {
    // Arrange
    let cases: &[(
        ResolutionOperatingMode,
        ResolutionStageOperationKind,
        &[ResolutionCrossSlotRelation],
    )] = &[
        (
            ResolutionOperatingMode::CacheOnly,
            ResolutionStageOperationKind::ResolvePackage,
            &[
                ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
                ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot,
                ResolutionCrossSlotRelation::CompensableFinalityWhenRefusalFollowsEffect,
            ],
        ),
        (
            ResolutionOperatingMode::CacheOnly,
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
            &[
                ResolutionCrossSlotRelation::CacheOnlyZeroRemoteTraffic,
                ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot,
                ResolutionCrossSlotRelation::ActiveEndToEndHealthProbeRequired,
            ],
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::ResolvePackage,
            &[
                ResolutionCrossSlotRelation::StrictFiveStageSourceOrder,
                ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot,
                ResolutionCrossSlotRelation::CiphertextRequiresAuthenticatedDecryption,
                ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment,
                ResolutionCrossSlotRelation::CompensableFinalityWhenRefusalFollowsEffect,
            ],
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::SynthesizeOutagePackument,
            &[
                ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot,
                ResolutionCrossSlotRelation::CiphertextRequiresAuthenticatedDecryption,
                ResolutionCrossSlotRelation::CompatibilityStatementSuiteAlignment,
            ],
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            &[
                ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot,
                ResolutionCrossSlotRelation::OpenGrantRequestConfersZeroAuthorization,
                ResolutionCrossSlotRelation::PrincipalAndSignedIntentFormMatch,
                ResolutionCrossSlotRelation::CompensableFinalityWhenRefusalFollowsEffect,
            ],
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::PrefetchSetMatch,
            &[
                ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot,
                ResolutionCrossSlotRelation::SetMatchGrantedParameterSetAlignment,
                ResolutionCrossSlotRelation::CompensableFinalityWhenRefusalFollowsEffect,
            ],
        ),
        (
            ResolutionOperatingMode::DefaultHedged,
            ResolutionStageOperationKind::EvaluateIndependenceHealth,
            &[
                ResolutionCrossSlotRelation::UniversalCtMerkle512AssetRoot,
                ResolutionCrossSlotRelation::ActiveEndToEndHealthProbeRequired,
            ],
        ),
    ];

    // Act
    for &(operating_mode, operation_kind, required_relations) in cases {
        let minimal_set: BTreeSet<ResolutionCrossSlotRelation> =
            required_relations.iter().copied().collect();
        let minimal_decl = build_resolution_stage_member_declaration(
            ResolutionStageMemberDeclarationConstructorParamsOverrides {
                required_cross_slot_relations: Some(minimal_set.clone()),
                ..Default::default()
            },
        );
        let plan = build_resolution_stage_plan_parameters(
            ResolutionStagePlanParametersConstructorParamsOverrides {
                operating_mode: Some(operating_mode),
                operation_kind: Some(operation_kind),
                ..Default::default()
            },
        );
        let minimal_outcome =
            admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
                &minimal_decl,
                &plan,
                ResolutionStageAcceptanceParamsOverrides::default(),
            ));

        // Assert
        assert!(
            minimal_outcome.is_ok(),
            "minimal required relations must be admitted for ({operating_mode:?}, {operation_kind:?})"
        );
        for &omitted in required_relations {
            let mut reduced = minimal_set.clone();
            reduced.remove(&omitted);
            let missing_decl = build_resolution_stage_member_declaration(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(reduced),
                    ..Default::default()
                },
            );
            assert_eq!(
                admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
                    &missing_decl,
                    &plan,
                    ResolutionStageAcceptanceParamsOverrides::default(),
                )),
                Err(
                    ResolutionStageCompositionRefusal::MissingRequiredCrossSlotRelation {
                        member_id: ResolutionStageIdentifier::HedgedResolution,
                        operating_mode,
                        operation_kind,
                        missing_relation: omitted,
                    }
                )
            );
        }
    }

    // Arrange ascending-order deterministic refusal check
    let multi_missing_decl = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            required_cross_slot_relations: Some(BTreeSet::from([
                ResolutionCrossSlotRelation::CompensableFinalityWhenRefusalFollowsEffect,
            ])),
            ..Default::default()
        },
    );
    let hedged_plan = build_resolution_stage_plan_parameters(
        ResolutionStagePlanParametersConstructorParamsOverrides::default(),
    );

    // Act
    let deterministic =
        admit_resolution_stage_composition(build_resolution_stage_acceptance_params(
            &multi_missing_decl,
            &hedged_plan,
            ResolutionStageAcceptanceParamsOverrides::default(),
        ));

    // Assert
    assert_eq!(
        deterministic,
        Err(
            ResolutionStageCompositionRefusal::MissingRequiredCrossSlotRelation {
                member_id: ResolutionStageIdentifier::HedgedResolution,
                operating_mode: ResolutionOperatingMode::DefaultHedged,
                operation_kind: ResolutionStageOperationKind::ResolvePackage,
                missing_relation: ResolutionCrossSlotRelation::StrictFiveStageSourceOrder,
            }
        )
    );
} // required_cross_slot_relations_enforced_per_mode_and_operation_in_ascending_order
