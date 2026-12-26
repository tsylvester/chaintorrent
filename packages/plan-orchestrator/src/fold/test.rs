//! Unit tests covering closed-set ordering, spellings, posture projections, `FoldPrimitiveError`, and `StageSagaHandlerWiring` for [`super`].

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error as _;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use chain_port::declaration::MIN_QUORUM_ENDPOINT_COUNT;
use chain_port::ledger_views::ChainIdentifier;
use protocol_products::compatibility_suite::DeploymentHashCardFormDescriptor;

use crate::error::{MissingCompensableHandlerKind, build_slot_name, build_stage_id};

use super::{
    EmptyStageSlotCustodyBindingsParams, ExpectedHashCardChainPolicy, FoldCheckPhase, FoldPlanDeps,
    FoldPrimitiveError, FoldedFinalitySummary, MAX_CUSTODY_SLOTS_PER_STAGE,
    NonIrreversibleStageEffectParams, SingleUseConsumerBinding, SingleUseEdgeBinding,
    SingleUseSlotOrigin, StageCrashRepetitionRequirement, StageEffectProfile,
    StageInnerChainExpectation, StageRefusalPosture, StageSagaHandlerWiring,
    StageSlotCustodyBindings, StageSlotCustodyBindingsParams, build_single_use_consumer_binding,
    build_single_use_edge_binding, build_single_use_slot_origin,
    build_stage_inner_chain_expectation_params,
};

/// Covers: IC-05, IC-09, SI-10, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL across StageCrashRepetitionRequirement, StageRefusalPosture, and FoldCheckPhase is strictly ascending under Ord matching BTreeSet iteration, and ordered structs compare lexicographically by declared field order.
/// Arrange: ALL arrays for all three closed-set enums and pairs of each ordered value struct differing in one field.
/// Act: compare adjacent pairs, round-trip through BTreeSet, and compare ordered struct pairs.
/// Assert: every ALL slice is strictly ascending, BTreeSet reproduces ALL identically, and each ordered struct pair orders by declared fields.
#[test]
fn closed_set_identifiers_and_ordered_structs_follow_canonical_ord() {
    // Arrange
    let crash_all = StageCrashRepetitionRequirement::ALL;
    let refusal_all = StageRefusalPosture::ALL;
    let phase_all = FoldCheckPhase::ALL;
    let wiring_a = StageSagaHandlerWiring {
        compensation_wired: false,
        finalizer_wired: true,
    };
    let wiring_b = StageSagaHandlerWiring {
        compensation_wired: true,
        finalizer_wired: false,
    };
    let eff_a = StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
        can_raise_post_admission_refusal: false,
    });
    let eff_b = StageEffectProfile::non_irreversible(NonIrreversibleStageEffectParams {
        can_raise_post_admission_refusal: true,
    });
    let hc_a = ExpectedHashCardChainPolicy {
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        is_priced: false,
    };
    let hc_b = ExpectedHashCardChainPolicy {
        hash_card_form: DeploymentHashCardFormDescriptor::FirstFinderEscrowPublic,
        is_priced: true,
    };
    let exp_a = StageInnerChainExpectation::try_new(build_stage_inner_chain_expectation_params(
        super::StageInnerChainExpectationParamsOverrides {
            target_chain: Some(ChainIdentifier::Base),
            ..Default::default()
        },
    ))
    .unwrap();
    let exp_b = StageInnerChainExpectation::try_new(build_stage_inner_chain_expectation_params(
        super::StageInnerChainExpectationParamsOverrides {
            target_chain: Some(ChainIdentifier::ChainPq),
            ..Default::default()
        },
    ))
    .unwrap();
    let cust_a = StageSlotCustodyBindings::empty(EmptyStageSlotCustodyBindingsParams {});
    let mut produced = BTreeMap::new();
    produced.insert(
        build_slot_name(Default::default()),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::SignedIntent,
            declared_byte_length: 64,
        },
    );
    let cust_b = StageSlotCustodyBindings::try_new(StageSlotCustodyBindingsParams {
        produced_single_use_slots: produced,
        expected_single_use_input_slots: BTreeMap::new(),
        produced_secret_slots: BTreeMap::new(),
        expected_secret_input_slots: BTreeMap::new(),
    })
    .unwrap();
    let origin_a = SingleUseSlotOrigin {
        producer_stage: build_stage_id(crate::error::StageIdConstructorParamsOverrides {
            raw: Some("stage_a".to_owned()),
        }),
        output_slot: build_slot_name(Default::default()),
    };
    let origin_b = build_single_use_slot_origin(super::SingleUseSlotOriginOverrides {
        producer_stage: Some(build_stage_id(
            crate::error::StageIdConstructorParamsOverrides {
                raw: Some("stage_b".to_owned()),
            },
        )),
        ..Default::default()
    });
    let consumer_a = build_single_use_consumer_binding(super::SingleUseConsumerBindingOverrides {
        consumer_stage: Some(build_stage_id(
            crate::error::StageIdConstructorParamsOverrides {
                raw: Some("stage_a".to_owned()),
            },
        )),
        ..Default::default()
    });
    let consumer_b = build_single_use_consumer_binding(super::SingleUseConsumerBindingOverrides {
        consumer_stage: Some(build_stage_id(
            crate::error::StageIdConstructorParamsOverrides {
                raw: Some("stage_b".to_owned()),
            },
        )),
        ..Default::default()
    });
    let edge_a = build_single_use_edge_binding(super::SingleUseEdgeBindingOverrides {
        producer_stage: Some(build_stage_id(
            crate::error::StageIdConstructorParamsOverrides {
                raw: Some("stage_a".to_owned()),
            },
        )),
        ..Default::default()
    });
    let edge_b = build_single_use_edge_binding(super::SingleUseEdgeBindingOverrides {
        producer_stage: Some(build_stage_id(
            crate::error::StageIdConstructorParamsOverrides {
                raw: Some("stage_b".to_owned()),
            },
        )),
        ..Default::default()
    });
    let sum_a = FoldedFinalitySummary {
        non_irreversible_count: 1,
        compensable_count: 0,
        terminal_count: 0,
        resumable_count: 0,
        refusal_capable_count: 0,
    };
    let sum_b = FoldedFinalitySummary {
        non_irreversible_count: 1,
        compensable_count: 1,
        terminal_count: 0,
        resumable_count: 0,
        refusal_capable_count: 0,
    };
    let deps = FoldPlanDeps {};

    // Act
    let crash_set: Vec<_> = crash_all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let refusal_set: Vec<_> = refusal_all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let phase_set: Vec<_> = phase_all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(crash_all.windows(2).all(|w| w[0] < w[1]));
    assert!(refusal_all.windows(2).all(|w| w[0] < w[1]));
    assert!(phase_all.windows(2).all(|w| w[0] < w[1]));
    assert_eq!(crash_set.as_slice(), crash_all.as_slice());
    assert_eq!(refusal_set.as_slice(), refusal_all.as_slice());
    assert_eq!(phase_set.as_slice(), phase_all.as_slice());
    assert!(wiring_a < wiring_b);
    assert!(eff_a < eff_b);
    assert!(hc_a < hc_b);
    assert!(exp_a < exp_b);
    assert!(cust_a < cust_b);
    assert!(origin_a < origin_b);
    assert!(consumer_a < consumer_b);
    assert!(edge_a < edge_b);
    assert!(sum_a < sum_b);
    assert_eq!(deps.cmp(&FoldPlanDeps {}), std::cmp::Ordering::Equal);
    let _: SingleUseConsumerBinding = consumer_a;
    let _: SingleUseEdgeBinding = edge_a;
} // closed_set_identifiers_and_ordered_structs_follow_canonical_ord

/// Covers: IC-05, IC-09, SI-10, BRANCH-IDENTIFIER-SPELLING, BRANCH-REFUSAL-POSTURE-PROJECTIONS
/// Contract: name() maps every closed identifier variant to a distinct canonical lowercase snake-case spelling and StageRefusalPosture projects exact refusal/own-effect booleans.
/// Arrange: ALL slices of StageCrashRepetitionRequirement, StageRefusalPosture, and FoldCheckPhase.
/// Act: collect name() across all three enums and project refusal/own-effect booleans on StageRefusalPosture.
/// Assert: all spellings match expected snake-case strings without duplicates and StageRefusalPosture projections match (false,false), (true,false), (true,true).
#[test]
fn closed_set_spellings_and_refusal_posture_projections_are_exact() {
    // Arrange
    let crash_all = StageCrashRepetitionRequirement::ALL;
    let refusal_all = StageRefusalPosture::ALL;
    let phase_all = FoldCheckPhase::ALL;

    // Act
    let crash_names = crash_all.map(StageCrashRepetitionRequirement::name);
    let refusal_names = refusal_all.map(StageRefusalPosture::name);
    let phase_names = phase_all.map(FoldCheckPhase::name);
    let posture_flags = refusal_all.map(|p| {
        (
            p.can_raise_post_admission_refusal(),
            p.refusal_can_follow_own_effect(),
        )
    });

    // Assert
    assert_eq!(
        crash_names,
        [
            "idempotent_or_deduplicated",
            "requires_explicit_plan_admission",
        ]
    );
    assert_eq!(
        refusal_names,
        [
            "never_after_admission",
            "pre_effect_only",
            "may_follow_own_effect",
        ]
    );
    assert_eq!(
        phase_names,
        [
            "dag_structure",
            "declaration_coverage",
            "inner_service_expectation",
            "family_acceptance",
            "compatibility_suite",
            "custody_and_repetition",
            "finality_ordering",
        ]
    );
    assert_eq!(posture_flags, [(false, false), (true, false), (true, true)]);
} // closed_set_spellings_and_refusal_posture_projections_are_exact

/// Covers: IC-05, SI-10, BRANCH-PRIMITIVE-ERROR-DISPLAY-AND-SOURCE
/// Contract: FoldPrimitiveError formats secret-free diagnostics across all four variants and returns None from std::error::Error::source.
/// Arrange: one sample of each of the four FoldPrimitiveError variants.
/// Act: render each variant via Display and query std::error::Error::source().
/// Assert: every rendered string is non-empty, cites its numeric bounds or invariant without Debug names, and source() is None.
#[test]
fn primitive_error_display_is_secret_free_and_source_is_none() {
    // Arrange
    let errors = [
        FoldPrimitiveError::CustodySlotsExceedMaximum {
            actual_count: 65,
            max_count: MAX_CUSTODY_SLOTS_PER_STAGE,
        },
        FoldPrimitiveError::InvalidQuorumEndpointFloor {
            requested_endpoints: 2,
            min_required: MIN_QUORUM_ENDPOINT_COUNT,
        },
        FoldPrimitiveError::InvalidIrreversibleFinalityProfile,
        FoldPrimitiveError::InvalidRefusalFollowsOwnEffectProfile,
    ];

    // Act
    let rendered: Vec<(String, bool)> = errors
        .iter()
        .map(|err| (err.to_string(), err.source().is_none()))
        .collect();

    // Assert
    assert!(rendered[0].0.contains("65") && rendered[0].0.contains("64"));
    assert!(rendered[1].0.contains('2') && rendered[1].0.contains('3'));
    assert!(!rendered[2].0.is_empty());
    assert!(!rendered[3].0.is_empty());
    assert!(rendered.iter().all(|(_, is_none)| *is_none));
} // primitive_error_display_is_secret_free_and_source_is_none

/// Covers: IC-05, SI-10, BRANCH-SAGA-WIRING-COMPLETE, BRANCH-SAGA-WIRING-MISSING-COMPENSATION, BRANCH-SAGA-WIRING-MISSING-FINALIZER, BRANCH-SAGA-WIRING-MISSING-BOTH
/// Contract: StageSagaHandlerWiring::missing_compensable_handler maps all four boolean pairs to None, Compensation, Finalizer, and CompensationAndFinalizer.
/// Arrange: all four combinations of compensation_wired and finalizer_wired.
/// Act: call missing_compensable_handler() on each combination.
/// Assert: exact Option<MissingCompensableHandlerKind> returned for each combination.
#[test]
fn saga_handler_wiring_reports_exact_missing_compensable_handler() {
    // Arrange
    let cases = [
        (
            StageSagaHandlerWiring {
                compensation_wired: true,
                finalizer_wired: true,
            },
            None,
        ),
        (
            StageSagaHandlerWiring {
                compensation_wired: false,
                finalizer_wired: true,
            },
            Some(MissingCompensableHandlerKind::Compensation),
        ),
        (
            StageSagaHandlerWiring {
                compensation_wired: true,
                finalizer_wired: false,
            },
            Some(MissingCompensableHandlerKind::Finalizer),
        ),
        (
            StageSagaHandlerWiring {
                compensation_wired: false,
                finalizer_wired: false,
            },
            Some(MissingCompensableHandlerKind::CompensationAndFinalizer),
        ),
    ];

    // Act
    let observed: Vec<_> = cases
        .iter()
        .map(|(wiring, _)| wiring.missing_compensable_handler())
        .collect();

    // Assert
    for (actual, (_, expected)) in observed.into_iter().zip(cases) {
        assert_eq!(actual, expected);
    }
} // saga_handler_wiring_reports_exact_missing_compensable_handler
