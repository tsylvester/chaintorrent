//! Unit tests for [`InstallStagePlanParams`] and [`InstallStageMemberDeclaration`] validation in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::interface::{
    IdentityOnboardingMode, InstallCheckpointKind, InstallOperatingMode, InstallOperationKind,
    InstallStageDeclarationEncodingVersion, InstallStageDeclarationError, InstallStageFinalityMode,
    InstallStageIdentifier, InstallStageInnerFamilyKind, InstallStageInputSlot,
    InstallStageMemberDeclaration, InstallStageOutputInheritance, InstallStageOutputSlot,
    InstallStagePlanParams, MAX_ACTIVE_PROBE_TIMEOUT_MILLIS, MAX_CHECKPOINT_LEASE_TTL_MILLIS,
    MIN_ACTIVE_PROBE_TIMEOUT_MILLIS, MIN_CHECKPOINT_LEASE_TTL_MILLIS,
};
use super::mock::{
    InstallStageMemberDeclarationConstructorParamsOverrides,
    InstallStagePlanParamsConstructorParamsOverrides,
    build_install_stage_member_declaration_constructor_params,
    build_install_stage_plan_params_constructor_params,
};

/// Covers: SI-01, SI-02, SI-08, SI-09, SI-11, SI-13, SI-15, SI-19, SI-20, IC-01, IC-07, BRANCH-PLAN-PARAMS-MODE-IDENTITY-MISMATCH, BRANCH-PLAN-PARAMS-FINALITY-MISMATCH, BRANCH-PLAN-PARAMS-BOUNDS-VIOLATION, BRANCH-PLAN-PARAMS-VALID
/// Contract: InstallStagePlanParams::try_new enforces CacheOnly/identity parity, operation compensable finality, and probe-timeout and checkpoint-lease bounds.
/// Arrange: valid FullNetworked and CacheOnly Repair params plus five invalid variants covering both mode/identity mismatches, finality mismatch, probe timeout out of bounds, and lease TTL out of bounds.
/// Act: invoke InstallStagePlanParams::try_new across all seven parameter sets.
/// Assert: both valid parameter sets return Ok with exact accessors and each invalid set returns its exact expected InstallStageDeclarationError variant.
#[test]
fn plan_params_enforces_mode_identity_finality_and_duration_bounds() {
    // Arrange
    let valid_full = build_install_stage_plan_params_constructor_params(Default::default());
    let valid_cache_repair = build_install_stage_plan_params_constructor_params(
        InstallStagePlanParamsConstructorParamsOverrides {
            operation: Some(InstallOperationKind::Repair),
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            active_probe_timeout_millis: Some(MIN_ACTIVE_PROBE_TIMEOUT_MILLIS),
            checkpoint_lease_ttl_millis: Some(MAX_CHECKPOINT_LEASE_TTL_MILLIS),
            ..Default::default()
        },
    );
    let cache_with_identity = build_install_stage_plan_params_constructor_params(
        InstallStagePlanParamsConstructorParamsOverrides {
            operating_mode: Some(InstallOperatingMode::CacheOnly),
            identity_onboarding: Some(IdentityOnboardingMode::ImportExistingIdentity),
            ..Default::default()
        },
    );
    let full_without_identity = build_install_stage_plan_params_constructor_params(
        InstallStagePlanParamsConstructorParamsOverrides {
            operating_mode: Some(InstallOperatingMode::FullNetworked),
            identity_onboarding: Some(IdentityOnboardingMode::DisabledCacheOnly),
            ..Default::default()
        },
    );
    let bad_finality = build_install_stage_plan_params_constructor_params(
        InstallStagePlanParamsConstructorParamsOverrides {
            operation: Some(InstallOperationKind::SignedAtomicUpdate),
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            ..Default::default()
        },
    );
    let bad_probe_millis = MAX_ACTIVE_PROBE_TIMEOUT_MILLIS
        .checked_add(1)
        .expect("probe ceiling + 1 fits in u64");
    let bad_lease_millis = MIN_CHECKPOINT_LEASE_TTL_MILLIS
        .checked_sub(1)
        .expect("lease floor - 1 fits in u64");
    let bad_probe = build_install_stage_plan_params_constructor_params(
        InstallStagePlanParamsConstructorParamsOverrides {
            active_probe_timeout_millis: Some(bad_probe_millis),
            ..Default::default()
        },
    );
    let bad_lease = build_install_stage_plan_params_constructor_params(
        InstallStagePlanParamsConstructorParamsOverrides {
            checkpoint_lease_ttl_millis: Some(bad_lease_millis),
            ..Default::default()
        },
    );

    // Act
    let full_ok = InstallStagePlanParams::try_new(valid_full);
    let cache_ok = InstallStagePlanParams::try_new(valid_cache_repair);
    let err_cache_id = InstallStagePlanParams::try_new(cache_with_identity);
    let err_full_id = InstallStagePlanParams::try_new(full_without_identity);
    let err_finality = InstallStagePlanParams::try_new(bad_finality);
    let err_probe = InstallStagePlanParams::try_new(bad_probe);
    let err_lease = InstallStagePlanParams::try_new(bad_lease);

    // Assert
    let full_plan = full_ok.expect("valid FullNetworked plan params must succeed");
    assert_eq!(full_plan.operation(), InstallOperationKind::CleanInstall);
    assert_eq!(
        full_plan.finality_mode(),
        InstallStageFinalityMode::Compensable
    );
    let cache_plan = cache_ok.expect("valid CacheOnly Resumable repair params must succeed");
    assert_eq!(cache_plan.operating_mode(), InstallOperatingMode::CacheOnly);
    assert_eq!(
        cache_plan.active_probe_timeout_millis(),
        MIN_ACTIVE_PROBE_TIMEOUT_MILLIS
    );
    assert_eq!(
        cache_plan.checkpoint_lease_ttl_millis(),
        MAX_CHECKPOINT_LEASE_TTL_MILLIS
    );
    assert_eq!(
        err_cache_id,
        Err(
            InstallStageDeclarationError::CacheOnlyForbidsIdentityOnboarding {
                identity_onboarding: IdentityOnboardingMode::ImportExistingIdentity,
            }
        )
    );
    assert_eq!(
        err_full_id,
        Err(InstallStageDeclarationError::FullNetworkedRequiresIdentityOnboarding)
    );
    assert_eq!(
        err_finality,
        Err(
            InstallStageDeclarationError::OperationRequiresCompensableFinality {
                operation: InstallOperationKind::SignedAtomicUpdate,
                finality_mode: InstallStageFinalityMode::Resumable,
            }
        )
    );
    assert_eq!(
        err_probe,
        Err(
            InstallStageDeclarationError::ActiveProbeTimeoutOutOfBounds {
                actual_millis: bad_probe_millis,
                min_millis: MIN_ACTIVE_PROBE_TIMEOUT_MILLIS,
                max_millis: MAX_ACTIVE_PROBE_TIMEOUT_MILLIS,
            }
        )
    );
    assert_eq!(
        err_lease,
        Err(
            InstallStageDeclarationError::CheckpointLeaseTtlOutOfBounds {
                actual_millis: bad_lease_millis,
                min_millis: MIN_CHECKPOINT_LEASE_TTL_MILLIS,
                max_millis: MAX_CHECKPOINT_LEASE_TTL_MILLIS,
            }
        )
    );
} // plan_params_enforces_mode_identity_finality_and_duration_bounds

/// Covers: SI-08, SI-15, IC-01, IC-07, BRANCH-DECLARATION-NON-IRREVERSIBLE, BRANCH-DECLARATION-POST-EFFECT-REFUSAL-FINALITY, BRANCH-DECLARATION-COMPENSABLE-MISSING-HANDLERS
/// Contract: InstallStageMemberDeclaration::try_new refuses non-irreversible declarations, post-effect refusal without refusal capability or under Resumable finality, and Compensable declarations missing compensation or finalizer.
/// Arrange: valid declaration params mutated independently across all four irreversibility/finality/refusal refusal paths.
/// Act: invoke InstallStageMemberDeclaration::try_new on each mutated parameter set.
/// Assert: each call returns its exact expected InstallStageDeclarationError variant.
#[test]
fn member_declaration_enforces_irreversibility_refusal_and_compensable_handlers() {
    // Arrange
    let non_irreversible = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            performs_irreversible_effect: Some(false),
            ..Default::default()
        },
    );
    let post_effect_no_refusal = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            can_refuse_after_admission: Some(false),
            refusal_can_follow_own_effect: Some(true),
            ..Default::default()
        },
    );
    let post_effect_resumable = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            refusal_can_follow_own_effect: Some(true),
            ..Default::default()
        },
    );
    let compensable_missing_finalizer = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            declares_idempotent_finalizer: Some(false),
            ..Default::default()
        },
    );

    // Act
    let err_irrev = InstallStageMemberDeclaration::try_new(non_irreversible);
    let err_no_cap = InstallStageMemberDeclaration::try_new(post_effect_no_refusal);
    let err_resumable = InstallStageMemberDeclaration::try_new(post_effect_resumable);
    let err_handlers = InstallStageMemberDeclaration::try_new(compensable_missing_finalizer);

    // Assert
    assert_eq!(
        err_irrev,
        Err(InstallStageDeclarationError::NonIrreversibleStageDeclarationRefused)
    );
    assert_eq!(
        err_no_cap,
        Err(InstallStageDeclarationError::PostEffectRefusalWithoutRefusalCapability)
    );
    assert_eq!(
        err_resumable,
        Err(
            InstallStageDeclarationError::PostEffectRefusalRequiresCompensableDeclaration {
                finality_mode: InstallStageFinalityMode::Resumable,
            }
        )
    );
    assert_eq!(
        err_handlers,
        Err(
            InstallStageDeclarationError::CompensableMissingCompensationOrFinalizer {
                declares_compensation: true,
                declares_finalizer: false,
            }
        )
    );
} // member_declaration_enforces_irreversibility_refusal_and_compensable_handlers

/// Covers: SI-08, SI-11, SI-15, SI-17, SI-18, IC-04, IC-07, BRANCH-DECLARATION-EMPTY-COLLECTION, BRANCH-DECLARATION-OPERATION-FINALITY-MISMATCH, BRANCH-DECLARATION-MISSING-CUSTODY-INNER-FAMILY, BRANCH-DECLARATION-UNDECLARED-INHERITANCE, BRANCH-DECLARATION-VALID
/// Contract: InstallStageMemberDeclaration::try_new refuses all six empty collections, operation-finality mismatch under Resumable, missing IdempotencyStore or AtRestCipher custody families, and undeclared output inheritance slots, and admits valid Compensable and Resumable declarations.
/// Arrange: valid Compensable params, valid Resumable Repair-only params (without OnboardingSecret), plus ten mutated invalid parameter sets covering every remaining declaration branch.
/// Act: invoke InstallStageMemberDeclaration::try_new on every parameter set.
/// Assert: both valid declarations succeed with exact accessors and all ten invalid parameter sets return their exact expected InstallStageDeclarationError variants.
#[test]
fn member_declaration_enforces_collections_operations_custody_and_inheritance() {
    // Arrange
    let valid_compensable =
        build_install_stage_member_declaration_constructor_params(Default::default());

    let mut resumable_inputs = BTreeSet::new();
    resumable_inputs.insert(InstallStageInputSlot::RepairRequest);
    let mut resumable_outputs = BTreeSet::new();
    resumable_outputs.insert(InstallStageOutputSlot::HealthReport);
    let mut resumable_ops = BTreeSet::new();
    resumable_ops.insert(InstallOperationKind::Repair);
    let mut resumable_families = BTreeSet::new();
    resumable_families.insert(InstallStageInnerFamilyKind::IdempotencyStore);
    let valid_resumable = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_slots: Some(resumable_inputs),
            emitted_output_slots: Some(resumable_outputs),
            output_inheritance: Some(BTreeSet::new()),
            inner_families: Some(resumable_families),
            admitted_operations: Some(resumable_ops),
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            declares_idempotent_compensation: Some(false),
            declares_idempotent_finalizer: Some(false),
            refusal_can_follow_own_effect: Some(false),
            ..Default::default()
        },
    );

    let empty_inputs = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_slots: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_outputs = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            emitted_output_slots: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_families = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            inner_families: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_relations = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            cross_slot_relations: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_ops = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            admitted_operations: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_checkpoints = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            admitted_checkpoints: Some(BTreeSet::new()),
            ..Default::default()
        },
    );

    let mut bad_resumable_ops = BTreeSet::new();
    bad_resumable_ops.insert(InstallOperationKind::CleanInstall);
    let op_finality_mismatch = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            admitted_operations: Some(bad_resumable_ops),
            finality_mode: Some(InstallStageFinalityMode::Resumable),
            refusal_can_follow_own_effect: Some(false),
            ..Default::default()
        },
    );

    let mut no_idempotency = valid_compensable.inner_families.clone();
    no_idempotency.remove(&InstallStageInnerFamilyKind::IdempotencyStore);
    let missing_idempotency = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            inner_families: Some(no_idempotency),
            ..Default::default()
        },
    );

    let mut no_cipher = valid_compensable.inner_families.clone();
    no_cipher.remove(&InstallStageInnerFamilyKind::AtRestCipher);
    let missing_cipher = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            inner_families: Some(no_cipher),
            ..Default::default()
        },
    );

    let mut reduced_inputs = valid_compensable.accepted_input_slots.clone();
    reduced_inputs.remove(&InstallStageInputSlot::RedirectConfig);
    let mut bad_inheritance = BTreeSet::new();
    bad_inheritance.insert(InstallStageOutputInheritance {
        output_slot: InstallStageOutputSlot::RedirectBackupReceipt,
        inherited_from_input_slot: InstallStageInputSlot::RedirectConfig,
    });
    let undeclared_inheritance = build_install_stage_member_declaration_constructor_params(
        InstallStageMemberDeclarationConstructorParamsOverrides {
            accepted_input_slots: Some(reduced_inputs),
            output_inheritance: Some(bad_inheritance),
            ..Default::default()
        },
    );

    // Act
    let comp_ok = InstallStageMemberDeclaration::try_new(valid_compensable);
    let res_ok = InstallStageMemberDeclaration::try_new(valid_resumable);
    let empty_results = [
        InstallStageMemberDeclaration::try_new(empty_inputs),
        InstallStageMemberDeclaration::try_new(empty_outputs),
        InstallStageMemberDeclaration::try_new(empty_families),
        InstallStageMemberDeclaration::try_new(empty_relations),
        InstallStageMemberDeclaration::try_new(empty_ops),
        InstallStageMemberDeclaration::try_new(empty_checkpoints),
    ];
    let op_err = InstallStageMemberDeclaration::try_new(op_finality_mismatch);
    let idem_err = InstallStageMemberDeclaration::try_new(missing_idempotency);
    let cipher_err = InstallStageMemberDeclaration::try_new(missing_cipher);
    let inherit_err = InstallStageMemberDeclaration::try_new(undeclared_inheritance);

    // Assert
    let decl = comp_ok.expect("valid compensable declaration must succeed");
    assert_eq!(decl.member_id(), InstallStageIdentifier::Coordinator);
    assert_eq!(
        decl.encoding_version(),
        InstallStageDeclarationEncodingVersion::V1
    );
    assert!(decl.performs_irreversible_effect());
    assert!(decl.declares_idempotent_compensation());
    assert!(decl.declares_idempotent_finalizer());
    assert!(decl.can_refuse_after_admission());
    assert!(decl.refusal_can_follow_own_effect());
    assert!(
        decl.admitted_checkpoints()
            .contains(&InstallCheckpointKind::HealthVerified)
    );
    let resumable_decl = res_ok.expect("valid resumable repair declaration must succeed");
    assert_eq!(
        resumable_decl.finality_mode(),
        InstallStageFinalityMode::Resumable
    );
    assert!(!resumable_decl.declares_idempotent_compensation());
    assert!(!resumable_decl.declares_idempotent_finalizer());
    assert!(!resumable_decl.refusal_can_follow_own_effect());

    assert_eq!(
        empty_results,
        [
            Err(InstallStageDeclarationError::EmptyAcceptedInputSlots),
            Err(InstallStageDeclarationError::EmptyEmittedOutputSlots),
            Err(InstallStageDeclarationError::EmptyInnerFamilySet),
            Err(InstallStageDeclarationError::EmptySlotRelationSet),
            Err(InstallStageDeclarationError::EmptyOperationSet),
            Err(InstallStageDeclarationError::EmptyCheckpointSet),
        ]
    );
    assert_eq!(
        op_err,
        Err(
            InstallStageDeclarationError::OperationRequiresCompensableFinality {
                operation: InstallOperationKind::CleanInstall,
                finality_mode: InstallStageFinalityMode::Resumable,
            }
        )
    );
    assert_eq!(
        idem_err,
        Err(InstallStageDeclarationError::MissingRequiredInnerFamily {
            missing_family: InstallStageInnerFamilyKind::IdempotencyStore,
        })
    );
    assert_eq!(
        cipher_err,
        Err(InstallStageDeclarationError::MissingRequiredInnerFamily {
            missing_family: InstallStageInnerFamilyKind::AtRestCipher,
        })
    );
    assert_eq!(
        inherit_err,
        Err(
            InstallStageDeclarationError::UndeclaredOutputInheritanceSlot {
                output_slot: InstallStageOutputSlot::RedirectBackupReceipt,
                input_slot: InstallStageInputSlot::RedirectConfig,
            }
        )
    );
} // member_declaration_enforces_collections_operations_custody_and_inheritance
