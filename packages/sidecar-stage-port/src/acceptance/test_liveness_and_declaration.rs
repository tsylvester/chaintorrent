//! Unit tests for declaration/slot-form refusals and parameter-set liveness roster, bounds, state, coverage, and target refusals.

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::capsule_and_key_forms::SidecarWrapSuiteIdentifier;
use protocol_products::compatibility_suite::MAX_HASH_CARD_LIVE_PARAMETER_SETS;
use protocol_products::credential_forms::{AlgebraicCapabilityChoice, CredentialForm};
use protocol_products::merkle_commitment::{CommitmentSchemeId, PlaintextRootDisclosureMode};

use crate::declaration::{
    SidecarInputSlot, SidecarStageDeclarationError, SidecarStageInputForm,
    SidecarStageMemberDeclarationOverrides, SidecarStageOperationKind, SidecarStagePlanParams,
    SidecarWrapInputFormOverrides, SidecarWrapPlanParamsOverrides,
    build_sidecar_stage_member_declaration, build_sidecar_unwrap_input_form,
    build_sidecar_wrap_input_form, build_sidecar_wrap_plan_params,
};
use crate::derivation_context::{DerivationContextForm, DerivationRole};

use super::{
    SidecarAssetParameterSetSlotOverrides, SidecarParameterSetLifecycleState,
    SidecarParameterSetLivenessPolicy, SidecarStageAcceptanceDeps,
    SidecarStageAcceptanceParamsOverrides, SidecarStageAcceptancePayloadOverrides,
    SidecarStageCompositionRefusal, accept_sidecar_stage_forms,
    build_sidecar_asset_parameter_set_slot, build_sidecar_stage_acceptance_params,
    build_sidecar_stage_acceptance_payload,
};

/// Covers: IC-05, CR-06, BRANCH-DECLARATION-OR-SLOT-FORM-REFUSAL
/// Contract: accept_sidecar_stage_forms surfaces SidecarStageDeclarationError intact on operation-kind mismatch, Option H1 refusal, Option C1 commitment refusal, and cross-slot disagreement.
/// Arrange: mismatched operation kind, disallowed Option H1 (C12MpCat5Asset, Blake3KeyedClassical), disallowed Option C1 (C12MpCat5Asset, Blake3Bao1k), and mismatched wrap context slot.
/// Act: invoke accept_sidecar_stage_forms on each malformed plan/input combination.
/// Assert: each returns the exact SidecarStageCompositionRefusal::Declaration variant and preserves Error::source downcasting to SidecarStageDeclarationError.
#[test]
fn declaration_and_slot_form_refusals_surface_declaration_error_intact() {
    // Arrange
    let deps = SidecarStageAcceptanceDeps;
    let decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides::default());
    let op_mismatch_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides::default());
    let op_mismatch_payload = build_sidecar_stage_acceptance_payload(
        &decl,
        SidecarStageAcceptancePayloadOverrides {
            input_form: Some(SidecarStageInputForm::UnwrapPieceGroupKey(
                build_sidecar_unwrap_input_form(Default::default()),
            )),
        },
    );
    let h1_params = build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
        stage_plan_params: Some(SidecarStagePlanParams::WrapPieceGroupKey(
            build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
                credential_form: Some(CredentialForm::C12MpCat5Asset),
                wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let c1_params = build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
        stage_plan_params: Some(SidecarStagePlanParams::WrapPieceGroupKey(
            build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
                credential_form: Some(CredentialForm::C12MpCat5Asset),
                deployment_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                ..Default::default()
            }),
        )),
        ..Default::default()
    });
    let default_payload = build_sidecar_stage_acceptance_payload(
        &decl,
        SidecarStageAcceptancePayloadOverrides::default(),
    );
    let mismatched_wrap_ctx = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture:
            protocol_products::compatibility_suite::DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::C12MpCat3Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Kmac256OptionH1,
        counter_layout: protocol_products::piece_geometry::CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let mismatched_slot_payload = build_sidecar_stage_acceptance_payload(
        &decl,
        SidecarStageAcceptancePayloadOverrides {
            input_form: Some(SidecarStageInputForm::WrapPieceGroupKey(
                build_sidecar_wrap_input_form(SidecarWrapInputFormOverrides {
                    wrap_context_form: Some(mismatched_wrap_ctx),
                    ..Default::default()
                }),
            )),
        },
    );
    let default_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides::default());

    // Act
    let op_err = accept_sidecar_stage_forms(&deps, op_mismatch_params, op_mismatch_payload)
        .expect_err("operation mismatch must be refused");
    let h1_err = accept_sidecar_stage_forms(&deps, h1_params, default_payload)
        .expect_err("Option H1 violation must be refused");
    let c1_err = accept_sidecar_stage_forms(&deps, c1_params, default_payload)
        .expect_err("Option C1 Blake3Bao1k on lattice must be refused");
    let slot_err = accept_sidecar_stage_forms(&deps, default_params, mismatched_slot_payload)
        .expect_err("cross-slot wrap_context mismatch must be refused");

    // Assert
    let expected_op = SidecarStageDeclarationError::OperationKindMismatch {
        expected_operation: SidecarStageOperationKind::WrapPieceGroupKey,
        actual_operation: SidecarStageOperationKind::UnwrapPieceGroupKey,
    };
    let expected_h1 = SidecarStageDeclarationError::DisallowedOptionH1WrapSuite {
        credential_form: CredentialForm::C12MpCat5Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
    };
    let expected_c1 = SidecarStageDeclarationError::DisallowedCommitmentSchemeForCapability {
        scheme_id: CommitmentSchemeId::Blake3Bao1k,
        capability_choice: AlgebraicCapabilityChoice::ModuleLweCat5,
    };
    let expected_slot = SidecarStageDeclarationError::InputSlotDescriptorDisagreement {
        left_slot: SidecarInputSlot::WrapContext,
        right_slot: SidecarInputSlot::PlanParameters,
    };
    assert_eq!(
        op_err,
        SidecarStageCompositionRefusal::Declaration(expected_op.clone())
    );
    assert_eq!(
        op_err
            .source()
            .and_then(|err| err.downcast_ref::<SidecarStageDeclarationError>()),
        Some(&expected_op)
    );
    assert_eq!(
        h1_err,
        SidecarStageCompositionRefusal::Declaration(expected_h1.clone())
    );
    assert_eq!(
        h1_err
            .source()
            .and_then(|err| err.downcast_ref::<SidecarStageDeclarationError>()),
        Some(&expected_h1)
    );
    assert_eq!(
        c1_err,
        SidecarStageCompositionRefusal::Declaration(expected_c1.clone())
    );
    assert_eq!(
        c1_err
            .source()
            .and_then(|err| err.downcast_ref::<SidecarStageDeclarationError>()),
        Some(&expected_c1)
    );
    assert_eq!(
        slot_err,
        SidecarStageCompositionRefusal::Declaration(expected_slot.clone())
    );
    assert_eq!(
        slot_err
            .source()
            .and_then(|err| err.downcast_ref::<SidecarStageDeclarationError>()),
        Some(&expected_slot)
    );
} // declaration_and_slot_form_refusals_surface_declaration_error_intact

/// Covers: IC-05, CR-06, BRANCH-LIVENESS-ROSTER-BOUNDS-OR-STATE-REFUSAL
/// Contract: AssetRosterCoverage refuses empty or >32 rosters, out-of-range ordinals, duplicate ordinals, Unregistered slots, Retired slots retaining live entitlements, disallowed Option H1 live slots, live lattice slots paired with Blake3Bao1k, and zero-live rosters.
/// Arrange: eleven AssetRosterCoverage policy fixtures isolating each roster bound and lifecycle invariant failure.
/// Act: invoke accept_sidecar_stage_forms on each fixture.
/// Assert: each fixture returns its exact expected SidecarStageCompositionRefusal variant.
#[test]
fn liveness_roster_bounds_and_state_invariants_fail_closed() {
    // Arrange
    let deps = SidecarStageAcceptanceDeps;
    let decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides::default());
    let payload = build_sidecar_stage_acceptance_payload(
        &decl,
        SidecarStageAcceptancePayloadOverrides::default(),
    );
    let live_slot_0 = build_sidecar_asset_parameter_set_slot(Default::default());

    let mut oversized_sets = BTreeSet::new();
    for ord in 0_u8..=32_u8 {
        oversized_sets.insert(build_sidecar_asset_parameter_set_slot(
            SidecarAssetParameterSetSlotOverrides {
                slot_ordinal: Some(ord),
                ..Default::default()
            },
        ));
    }

    let dup_a = build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
        slot_ordinal: Some(0),
        credential_form: Some(CredentialForm::C12MpCat5Asset),
        ..Default::default()
    });
    let dup_b = build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
        slot_ordinal: Some(0),
        credential_form: Some(CredentialForm::C12MpCat3Asset),
        ..Default::default()
    });

    let cases = [
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::new(),
                covered_live_set_ordinals: BTreeSet::new(),
                target_slot_ordinal: 0,
            },
            SidecarStageCompositionRefusal::ParameterSetRosterCountOutOfBounds {
                actual_sets: 0,
                max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: oversized_sets,
                covered_live_set_ordinals: BTreeSet::from([0]),
                target_slot_ordinal: 0,
            },
            SidecarStageCompositionRefusal::ParameterSetRosterCountOutOfBounds {
                actual_sets: 33,
                max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([build_sidecar_asset_parameter_set_slot(
                    SidecarAssetParameterSetSlotOverrides {
                        slot_ordinal: Some(32),
                        ..Default::default()
                    },
                )]),
                covered_live_set_ordinals: BTreeSet::from([0]),
                target_slot_ordinal: 0,
            },
            SidecarStageCompositionRefusal::ParameterSetSlotOrdinalOutOfRange {
                slot_ordinal: 32,
                max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([live_slot_0]),
                covered_live_set_ordinals: BTreeSet::from([0, 32]),
                target_slot_ordinal: 0,
            },
            SidecarStageCompositionRefusal::ParameterSetSlotOrdinalOutOfRange {
                slot_ordinal: 32,
                max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([live_slot_0]),
                covered_live_set_ordinals: BTreeSet::from([0]),
                target_slot_ordinal: 32,
            },
            SidecarStageCompositionRefusal::ParameterSetSlotOrdinalOutOfRange {
                slot_ordinal: 32,
                max_sets: MAX_HASH_CARD_LIVE_PARAMETER_SETS,
            },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([dup_a, dup_b]),
                covered_live_set_ordinals: BTreeSet::from([0]),
                target_slot_ordinal: 0,
            },
            SidecarStageCompositionRefusal::DuplicateParameterSetSlotOrdinal { slot_ordinal: 0 },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([build_sidecar_asset_parameter_set_slot(
                    SidecarAssetParameterSetSlotOverrides {
                        slot_ordinal: Some(3),
                        lifecycle_state: Some(SidecarParameterSetLifecycleState::Unregistered),
                        ..Default::default()
                    },
                )]),
                covered_live_set_ordinals: BTreeSet::from([3]),
                target_slot_ordinal: 3,
            },
            SidecarStageCompositionRefusal::UnregisteredParameterSetInRoster { slot_ordinal: 3 },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([
                    live_slot_0,
                    build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
                        slot_ordinal: Some(4),
                        lifecycle_state: Some(
                            SidecarParameterSetLifecycleState::RetiredZeroLiveEntitlements,
                        ),
                        has_live_entitlements: Some(true),
                        ..Default::default()
                    }),
                ]),
                covered_live_set_ordinals: BTreeSet::from([0]),
                target_slot_ordinal: 0,
            },
            SidecarStageCompositionRefusal::RetiredParameterSetRetainsLiveEntitlements {
                slot_ordinal: 4,
            },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([build_sidecar_asset_parameter_set_slot(
                    SidecarAssetParameterSetSlotOverrides {
                        slot_ordinal: Some(5),
                        credential_form: Some(CredentialForm::C12MpCat5Asset),
                        wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                        lifecycle_state: Some(SidecarParameterSetLifecycleState::Live),
                        ..Default::default()
                    },
                )]),
                covered_live_set_ordinals: BTreeSet::from([5]),
                target_slot_ordinal: 5,
            },
            SidecarStageCompositionRefusal::DisallowedLiveSlotOptionH1Suite {
                slot_ordinal: 5,
                credential_form: CredentialForm::C12MpCat5Asset,
                wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
            },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([build_sidecar_asset_parameter_set_slot(
                    SidecarAssetParameterSetSlotOverrides {
                        slot_ordinal: Some(0),
                        lifecycle_state: Some(
                            SidecarParameterSetLifecycleState::RetiredZeroLiveEntitlements,
                        ),
                        has_live_entitlements: Some(false),
                        ..Default::default()
                    },
                )]),
                covered_live_set_ordinals: BTreeSet::new(),
                target_slot_ordinal: 0,
            },
            SidecarStageCompositionRefusal::ZeroLiveParameterSetsInRoster,
        ),
    ];

    let classical_ctx = DerivationContextForm::ParameterSetGroup {
        role: DerivationRole::SidecarKeyWrap,
        authority_posture:
            protocol_products::compatibility_suite::DeploymentAuthorityPosture::FirstFinderEscrow,
        credential_form: CredentialForm::BonehBoyenBls12_381Asset,
        wrap_suite: SidecarWrapSuiteIdentifier::Blake3KeyedClassical,
        counter_layout: protocol_products::piece_geometry::CounterLayout::SixtyFourIvSixtyFour,
        deployment_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
        plaintext_disclosure_mode: PlaintextRootDisclosureMode::Public,
    };
    let classical_slot =
        build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
            slot_ordinal: Some(0),
            credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
            lifecycle_state: Some(SidecarParameterSetLifecycleState::Live),
            has_live_entitlements: Some(true),
        });
    let lattice_slot =
        build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
            slot_ordinal: Some(1),
            credential_form: Some(CredentialForm::C12MpCat5Asset),
            wrap_suite: Some(SidecarWrapSuiteIdentifier::Kmac256OptionH1),
            lifecycle_state: Some(SidecarParameterSetLifecycleState::Live),
            has_live_entitlements: Some(true),
        });
    let incompatible_commitment_params =
        build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
            stage_plan_params: Some(SidecarStagePlanParams::WrapPieceGroupKey(
                build_sidecar_wrap_plan_params(SidecarWrapPlanParamsOverrides {
                    credential_form: Some(CredentialForm::BonehBoyenBls12_381Asset),
                    wrap_suite: Some(SidecarWrapSuiteIdentifier::Blake3KeyedClassical),
                    deployment_commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                    ..Default::default()
                }),
            )),
            liveness_policy: Some(SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([classical_slot, lattice_slot]),
                covered_live_set_ordinals: BTreeSet::from([0, 1]),
                target_slot_ordinal: 0,
            }),
            ..Default::default()
        });
    let classical_payload = build_sidecar_stage_acceptance_payload(
        &decl,
        SidecarStageAcceptancePayloadOverrides {
            input_form: Some(SidecarStageInputForm::WrapPieceGroupKey(
                build_sidecar_wrap_input_form(SidecarWrapInputFormOverrides {
                    wrap_context_form: Some(classical_ctx),
                    ..Default::default()
                }),
            )),
        },
    );

    // Act
    let case_results: Vec<_> = cases
        .into_iter()
        .map(|(policy, expected)| {
            let params =
                build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
                    liveness_policy: Some(policy),
                    ..Default::default()
                });
            (accept_sidecar_stage_forms(&deps, params, payload), expected)
        })
        .collect();
    let incompatible_commitment_result =
        accept_sidecar_stage_forms(&deps, incompatible_commitment_params, classical_payload);

    // Assert
    for (actual, expected) in case_results {
        assert_eq!(actual, Err(expected));
    }
    assert_eq!(
        incompatible_commitment_result,
        Err(
            SidecarStageCompositionRefusal::LiveSlotIncompatibleWithDeploymentCommitment {
                slot_ordinal: 1,
                credential_form: CredentialForm::C12MpCat5Asset,
                deployment_commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            }
        )
    );
} // liveness_roster_bounds_and_state_invariants_fail_closed

/// Covers: IC-05, CR-06, BRANCH-LIVENESS-COVERAGE-OR-TARGET-REFUSAL
/// Contract: AssetRosterCoverage refuses uncovered live parameter sets, extra/retired covered ordinals, and target ordinals that are retired, unknown, or mismatch planned (credential_form, wrap_suite).
/// Arrange: four AssetRosterCoverage fixtures missing a live ordinal, covering a retired ordinal, targeting a retired ordinal, and targeting a live ordinal with a different CredentialForm.
/// Act: invoke accept_sidecar_stage_forms on each fixture.
/// Assert: each returns its exact MissingLiveParameterSetSidecarCoverage, NonLiveOrUnknownCoveredParameterSetSlot, or TargetParameterSetNotLiveOrMismatched refusal.
#[test]
fn liveness_coverage_and_target_mismatches_fail_closed() {
    // Arrange
    let deps = SidecarStageAcceptanceDeps;
    let decl =
        build_sidecar_stage_member_declaration(SidecarStageMemberDeclarationOverrides::default());
    let payload = build_sidecar_stage_acceptance_payload(
        &decl,
        SidecarStageAcceptancePayloadOverrides::default(),
    );
    let live_0 = build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
        slot_ordinal: Some(0),
        credential_form: Some(CredentialForm::C12MpCat5Asset),
        ..Default::default()
    });
    let live_1_cat3 =
        build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
            slot_ordinal: Some(1),
            credential_form: Some(CredentialForm::C12MpCat3Asset),
            ..Default::default()
        });
    let retired_2 = build_sidecar_asset_parameter_set_slot(SidecarAssetParameterSetSlotOverrides {
        slot_ordinal: Some(2),
        lifecycle_state: Some(SidecarParameterSetLifecycleState::RetiredZeroLiveEntitlements),
        has_live_entitlements: Some(false),
        ..Default::default()
    });
    let cases = [
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([live_0, live_1_cat3]),
                covered_live_set_ordinals: BTreeSet::from([0]),
                target_slot_ordinal: 0,
            },
            SidecarStageCompositionRefusal::MissingLiveParameterSetSidecarCoverage {
                uncovered_live_slot_ordinal: 1,
            },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([live_0, retired_2]),
                covered_live_set_ordinals: BTreeSet::from([0, 2]),
                target_slot_ordinal: 0,
            },
            SidecarStageCompositionRefusal::NonLiveOrUnknownCoveredParameterSetSlot {
                slot_ordinal: 2,
            },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([live_0, retired_2]),
                covered_live_set_ordinals: BTreeSet::from([0]),
                target_slot_ordinal: 2,
            },
            SidecarStageCompositionRefusal::TargetParameterSetNotLiveOrMismatched {
                target_slot_ordinal: 2,
            },
        ),
        (
            SidecarParameterSetLivenessPolicy::AssetRosterCoverage {
                registered_sets: BTreeSet::from([live_0, live_1_cat3]),
                covered_live_set_ordinals: BTreeSet::from([0, 1]),
                target_slot_ordinal: 1,
            },
            SidecarStageCompositionRefusal::TargetParameterSetNotLiveOrMismatched {
                target_slot_ordinal: 1,
            },
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(policy, expected)| {
            let params =
                build_sidecar_stage_acceptance_params(SidecarStageAcceptanceParamsOverrides {
                    liveness_policy: Some(policy),
                    ..Default::default()
                });
            (accept_sidecar_stage_forms(&deps, params, payload), expected)
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Err(expected));
    }
} // liveness_coverage_and_target_mismatches_fail_closed
