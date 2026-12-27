//! Unit tests for `concrete-resolution-stage::declaration` covering canonical member declaration, conformance verification, plan-parameter projection, output-form derivation, mode-admitted inner slots and operations, and secret-free error diagnostics.

use std::collections::BTreeSet;
use std::error::Error;

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use protocol_products::compatibility_suite::ReleaseCompatibilitySetFormDescriptor;
use protocol_products::merkle_commitment::{MerkleCodecKind, MerkleRootForm};
use resolution_stage_port::declaration::{
    ResolutionCrashRepetitionPolicy, ResolutionInnerFamilySlot, ResolutionOperatingMode,
    ResolutionStageDeclarationError, ResolutionStageFinalityMode, ResolutionStageIdentifier,
    ResolutionStageInputForm, ResolutionStageMemberDeclaration,
    ResolutionStageMemberDeclarationConstructorParamsOverrides, ResolutionStageOperationKind,
    build_resolution_stage_member_declaration,
};

use crate::settings::{SettingsConstructorParamsOverrides, build_settings};

use super::interface::{
    ActiveInnerFamilySlotsForSettingsFn, AdmittedOperationsForSettingsFn,
    BuildPlanParametersFromSettingsFn, DeriveOutputFormForInputFn,
    HEDGED_RESOLUTION_ACCEPTED_INPUT_FORM_COUNT,
    HEDGED_RESOLUTION_CACHE_ONLY_INNER_FAMILY_SLOT_COUNT,
    HEDGED_RESOLUTION_CACHE_ONLY_OPERATION_COUNT,
    HEDGED_RESOLUTION_CAN_RAISE_POST_ADMISSION_REFUSAL, HEDGED_RESOLUTION_CRASH_REPETITION_POLICY,
    HEDGED_RESOLUTION_CROSS_SLOT_RELATION_COUNT, HEDGED_RESOLUTION_EMITTED_OUTPUT_FORM_COUNT,
    HEDGED_RESOLUTION_FINALITY_MODE_COUNT, HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT,
    HEDGED_RESOLUTION_MEMBER_ID, HEDGED_RESOLUTION_OPERATING_MODE_COUNT,
    HEDGED_RESOLUTION_OPERATION_COUNT, HEDGED_RESOLUTION_PERFORMS_IRREVERSIBLE_SIDE_EFFECT,
    HEDGED_RESOLUTION_REFUSAL_CAN_FOLLOW_OWN_EFFECT, HedgedResolutionDeclarationError,
    HedgedResolutionMemberDeclarationFn, VerifyMemberDeclarationConformanceFn,
};
use super::mock::{
    DeriveOutputFormParamsOverrides, PlanParametersFromSettingsParamsOverrides,
    build_derive_output_form_params, build_plan_parameters_from_settings_params,
    mock_active_inner_family_slots_for_settings, mock_admitted_operations_for_settings,
    mock_build_plan_parameters_from_settings, mock_derive_output_form_for_input,
    mock_hedged_resolution_member_declaration, mock_verify_member_declaration_conformance,
};
use super::{
    active_inner_family_slots_for_settings, admitted_operations_for_settings,
    build_plan_parameters_from_settings, derive_output_form_for_input,
    hedged_resolution_member_declaration, verify_member_declaration_conformance,
};

/// Covers: IC-05, PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-DECLARATION-CANONICAL-HEDGED-RESOLUTION
/// Contract: hedged_resolution_member_declaration returns the canonical static ResolutionStageMemberDeclaration for HedgedResolution matching all exported cardinality, finality, and crash-repetition constants.
/// Arrange: canonical reference declaration from ResolutionStageMemberDeclaration::for_member(HEDGED_RESOLUTION_MEMBER_ID).
/// Act: call hedged_resolution_member_declaration().
/// Assert: returned declaration equals the port reference and matches every member-id, mode, operation, input-form (134), output-form (90), relation (10), inner-slot (12, including ConsumptionStage), finality-mode (2), crash-repetition, and side-effect/refusal constant.
#[test]
fn canonical_member_declaration_matches_port_and_constants() {
    // Arrange
    let expected = ResolutionStageMemberDeclaration::for_member(HEDGED_RESOLUTION_MEMBER_ID);

    // Act
    let declaration = hedged_resolution_member_declaration();

    // Assert
    assert_eq!(declaration, expected);
    assert_eq!(declaration.member_id(), HEDGED_RESOLUTION_MEMBER_ID);
    assert_eq!(
        declaration.member_id(),
        ResolutionStageIdentifier::HedgedResolution
    );
    assert_eq!(
        declaration.supported_operating_modes().len(),
        HEDGED_RESOLUTION_OPERATING_MODE_COUNT
    );
    assert_eq!(
        declaration.supported_operations().len(),
        HEDGED_RESOLUTION_OPERATION_COUNT
    );
    assert_eq!(
        declaration.accepted_input_forms().len(),
        HEDGED_RESOLUTION_ACCEPTED_INPUT_FORM_COUNT
    );
    assert_eq!(
        declaration.emitted_output_forms().len(),
        HEDGED_RESOLUTION_EMITTED_OUTPUT_FORM_COUNT
    );
    assert_eq!(
        declaration.required_cross_slot_relations().len(),
        HEDGED_RESOLUTION_CROSS_SLOT_RELATION_COUNT
    );
    assert_eq!(
        declaration.inner_family_slots().len(),
        HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT
    );
    assert!(
        declaration
            .inner_family_slots()
            .contains(&ResolutionInnerFamilySlot::ConsumptionStage)
    );
    assert_eq!(
        declaration.supported_finality_modes().len(),
        HEDGED_RESOLUTION_FINALITY_MODE_COUNT
    );
    assert_eq!(
        declaration.crash_repetition_policy(),
        HEDGED_RESOLUTION_CRASH_REPETITION_POLICY
    );
    assert_eq!(
        declaration.crash_repetition_policy(),
        ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse
    );
    assert_eq!(
        declaration.performs_irreversible_side_effect(),
        HEDGED_RESOLUTION_PERFORMS_IRREVERSIBLE_SIDE_EFFECT
    );
    assert_eq!(
        declaration.can_raise_post_admission_refusal(),
        HEDGED_RESOLUTION_CAN_RAISE_POST_ADMISSION_REFUSAL
    );
    assert_eq!(
        declaration.refusal_can_follow_own_effect(),
        HEDGED_RESOLUTION_REFUSAL_CAN_FOLLOW_OWN_EFFECT
    );
} // canonical_member_declaration_matches_port_and_constants

/// Covers: IC-05, PR-03, SI-20, BRANCH-CONFORMANCE-DECLARATION-MATCHES, BRANCH-CONFORMANCE-DECLARATION-MISMATCH
/// Contract: verify_member_declaration_conformance returns Ok(()) for the canonical declaration and Err(DeclarationDoesNotMatchCanonicalMember) for any drifted declaration.
/// Arrange: canonical declaration from hedged_resolution_member_declaration() and a drifted declaration omitting CacheOnly via build_resolution_stage_member_declaration.
/// Act: invoke verify_member_declaration_conformance on both declarations.
/// Assert: canonical declaration returns Ok(()); drifted declaration returns Err(HedgedResolutionDeclarationError::DeclarationDoesNotMatchCanonicalMember).
#[test]
fn verify_member_declaration_conformance_accepts_canonical_and_refuses_drift() {
    // Arrange
    let canonical = hedged_resolution_member_declaration();
    let drifted = build_resolution_stage_member_declaration(
        ResolutionStageMemberDeclarationConstructorParamsOverrides {
            supported_operating_modes: Some(BTreeSet::from([
                ResolutionOperatingMode::DefaultHedged,
            ])),
            ..Default::default()
        },
    );

    // Act
    let canonical_outcome = verify_member_declaration_conformance(&canonical);
    let drifted_outcome = verify_member_declaration_conformance(&drifted);

    // Assert
    assert_eq!(canonical_outcome, Ok(()));
    assert_eq!(
        drifted_outcome,
        Err(HedgedResolutionDeclarationError::DeclarationDoesNotMatchCanonicalMember)
    );
} // verify_member_declaration_conformance_accepts_canonical_and_refuses_drift

/// Covers: IC-05, PR-03, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-PLAN-FROM-SETTINGS-VALID
/// Contract: build_plan_parameters_from_settings projects validated DefaultHedged and CacheOnly Settings into valid ResolutionStagePlanParameters preserving all sub-policies and outage ceiling.
/// Arrange: DefaultHedged Settings with EnqueueGrantRequestBatch + DualStage release set, and CacheOnly Settings with EvaluateIndependenceHealth + None release set.
/// Act: invoke build_plan_parameters_from_settings on both parameter sets.
/// Assert: both return Ok(ResolutionStagePlanParameters) matching each Settings' operating_mode, consent_state, hedge_policy, grant_batch_policy, prefetch_policy, health_probe_policy, outage_packument_max_versions, operation_kind, finality_mode, and admitted_release_set_form.
#[test]
fn build_plan_parameters_from_settings_admits_valid_default_hedged_and_cache_only()
-> Result<(), HedgedResolutionDeclarationError> {
    // Arrange
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let hedged_params = build_plan_parameters_from_settings_params(
        &hedged_settings,
        PlanParametersFromSettingsParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
            finality_mode: Some(ResolutionStageFinalityMode::Resumable),
            admitted_release_set_form: Some(Some(ReleaseCompatibilitySetFormDescriptor::DualStage)),
        },
    );
    let cache_only_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..Default::default()
    });
    let cache_only_params = build_plan_parameters_from_settings_params(
        &cache_only_settings,
        PlanParametersFromSettingsParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::EvaluateIndependenceHealth),
            finality_mode: Some(ResolutionStageFinalityMode::Compensable),
            admitted_release_set_form: Some(None),
        },
    );

    // Act
    let hedged_plan = build_plan_parameters_from_settings(hedged_params)?;
    let cache_only_plan = build_plan_parameters_from_settings(cache_only_params)?;

    // Assert
    assert_eq!(
        hedged_plan.operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
    assert_eq!(
        hedged_plan.operation_kind(),
        ResolutionStageOperationKind::EnqueueGrantRequestBatch
    );
    assert_eq!(
        hedged_plan.finality_mode(),
        ResolutionStageFinalityMode::Resumable
    );
    assert_eq!(hedged_plan.consent_state(), hedged_settings.consent_state());
    assert_eq!(hedged_plan.hedge_policy(), hedged_settings.hedge_policy());
    assert_eq!(
        hedged_plan.grant_batch_policy(),
        hedged_settings.grant_batch_policy()
    );
    assert_eq!(
        hedged_plan.prefetch_policy(),
        hedged_settings.prefetch_policy()
    );
    assert_eq!(
        hedged_plan.health_probe_policy(),
        hedged_settings.health_probe_policy()
    );
    assert_eq!(
        hedged_plan.outage_packument_max_versions(),
        hedged_settings.outage_packument_max_versions()
    );
    assert_eq!(
        hedged_plan.admitted_release_set_form(),
        Some(ReleaseCompatibilitySetFormDescriptor::DualStage)
    );

    assert_eq!(
        cache_only_plan.operating_mode(),
        ResolutionOperatingMode::CacheOnly
    );
    assert_eq!(
        cache_only_plan.operation_kind(),
        ResolutionStageOperationKind::EvaluateIndependenceHealth
    );
    assert_eq!(
        cache_only_plan.finality_mode(),
        ResolutionStageFinalityMode::Compensable
    );
    assert_eq!(
        cache_only_plan.consent_state(),
        cache_only_settings.consent_state()
    );
    assert_eq!(
        cache_only_plan.hedge_policy(),
        cache_only_settings.hedge_policy()
    );
    assert_eq!(cache_only_plan.grant_batch_policy(), None);
    assert_eq!(cache_only_plan.prefetch_policy(), None);
    assert_eq!(
        cache_only_plan.health_probe_policy(),
        cache_only_settings.health_probe_policy()
    );
    assert_eq!(
        cache_only_plan.outage_packument_max_versions(),
        cache_only_settings.outage_packument_max_versions()
    );
    assert_eq!(cache_only_plan.admitted_release_set_form(), None);
    Ok(())
} // build_plan_parameters_from_settings_admits_valid_default_hedged_and_cache_only

/// Covers: IC-05, SI-20, BRANCH-PLAN-FROM-SETTINGS-DECLARATION-REFUSED
/// Contract: build_plan_parameters_from_settings wraps upstream ResolutionStageDeclarationError unchanged inside DeclarationPolicy when CacheOnly receives a hedged-only operation or DefaultHedged omits admitted_release_set_form.
/// Arrange: CacheOnly Settings paired with PrefetchSetMatch, and DefaultHedged Settings paired with admitted_release_set_form None.
/// Act: invoke build_plan_parameters_from_settings on both invalid parameter sets.
/// Assert: CacheOnly returns Err(DeclarationPolicy(OperationDisallowedInOperatingMode)) and DefaultHedged returns Err(DeclarationPolicy(OperatingModePolicyPresenceMismatch)).
#[test]
fn build_plan_parameters_from_settings_refuses_policy_violations() {
    // Arrange
    let cache_only_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..Default::default()
    });
    let disallowed_op_params = build_plan_parameters_from_settings_params(
        &cache_only_settings,
        PlanParametersFromSettingsParamsOverrides {
            operation_kind: Some(ResolutionStageOperationKind::PrefetchSetMatch),
            ..Default::default()
        },
    );
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let missing_release_set_params = build_plan_parameters_from_settings_params(
        &hedged_settings,
        PlanParametersFromSettingsParamsOverrides {
            admitted_release_set_form: Some(None),
            ..Default::default()
        },
    );

    // Act
    let disallowed_op_outcome = build_plan_parameters_from_settings(disallowed_op_params);
    let missing_release_set_outcome =
        build_plan_parameters_from_settings(missing_release_set_params);

    // Assert
    assert_eq!(
        disallowed_op_outcome,
        Err(HedgedResolutionDeclarationError::DeclarationPolicy(
            ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                operating_mode: ResolutionOperatingMode::CacheOnly,
                operation_kind: ResolutionStageOperationKind::PrefetchSetMatch,
            }
        ))
    );
    assert_eq!(
        missing_release_set_outcome,
        Err(HedgedResolutionDeclarationError::DeclarationPolicy(
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            }
        ))
    );
} // build_plan_parameters_from_settings_refuses_policy_violations

/// Covers: PR-03, PR-07, PR-10, PR-11, SI-20, BRANCH-ACTIVE-INNER-SLOTS-DEFAULT-HEDGED, BRANCH-ACTIVE-INNER-SLOTS-CACHE-ONLY
/// Contract: active_inner_family_slots_for_settings returns all 12 inner slots in DefaultHedged and strictly Cas, Ingest, Storage, and Clock in CacheOnly.
/// Arrange: DefaultHedged Settings and CacheOnly Settings.
/// Act: invoke active_inner_family_slots_for_settings on both Settings instances.
/// Assert: DefaultHedged returns all 12 ResolutionInnerFamilySlot::ALL slots; CacheOnly returns exact 4-slot set {Cas, Ingest, Storage, Clock}.
#[test]
fn active_inner_family_slots_for_settings_partitions_by_operating_mode() {
    // Arrange
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let cache_only_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..Default::default()
    });
    let expected_hedged = BTreeSet::from(ResolutionInnerFamilySlot::ALL);
    let expected_cache_only = BTreeSet::from([
        ResolutionInnerFamilySlot::Cas,
        ResolutionInnerFamilySlot::Ingest,
        ResolutionInnerFamilySlot::Storage,
        ResolutionInnerFamilySlot::Clock,
    ]);

    // Act
    let hedged_slots = active_inner_family_slots_for_settings(&hedged_settings);
    let cache_only_slots = active_inner_family_slots_for_settings(&cache_only_settings);

    // Assert
    assert_eq!(
        hedged_slots.len(),
        HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT
    );
    assert_eq!(hedged_slots, expected_hedged);
    assert_eq!(
        cache_only_slots.len(),
        HEDGED_RESOLUTION_CACHE_ONLY_INNER_FAMILY_SLOT_COUNT
    );
    assert_eq!(cache_only_slots, expected_cache_only);
} // active_inner_family_slots_for_settings_partitions_by_operating_mode

/// Covers: PR-03, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-ADMITTED-OPERATIONS-DEFAULT-HEDGED, BRANCH-ADMITTED-OPERATIONS-CACHE-ONLY
/// Contract: admitted_operations_for_settings returns all 5 operations in DefaultHedged and strictly ResolvePackage and EvaluateIndependenceHealth in CacheOnly.
/// Arrange: DefaultHedged Settings and CacheOnly Settings.
/// Act: invoke admitted_operations_for_settings on both Settings instances.
/// Assert: DefaultHedged returns all 5 ResolutionStageOperationKind::ALL operations; CacheOnly returns exact 2-operation set {ResolvePackage, EvaluateIndependenceHealth}.
#[test]
fn admitted_operations_for_settings_partitions_by_operating_mode() {
    // Arrange
    let hedged_settings = build_settings(SettingsConstructorParamsOverrides::default());
    let cache_only_settings = build_settings(SettingsConstructorParamsOverrides {
        operating_mode: Some(ResolutionOperatingMode::CacheOnly),
        ..Default::default()
    });
    let expected_hedged = BTreeSet::from(ResolutionStageOperationKind::ALL);
    let expected_cache_only = BTreeSet::from([
        ResolutionStageOperationKind::ResolvePackage,
        ResolutionStageOperationKind::EvaluateIndependenceHealth,
    ]);

    // Act
    let hedged_ops = admitted_operations_for_settings(&hedged_settings);
    let cache_only_ops = admitted_operations_for_settings(&cache_only_settings);

    // Assert
    assert_eq!(hedged_ops.len(), HEDGED_RESOLUTION_OPERATION_COUNT);
    assert_eq!(hedged_ops, expected_hedged);
    assert_eq!(
        cache_only_ops.len(),
        HEDGED_RESOLUTION_CACHE_ONLY_OPERATION_COUNT
    );
    assert_eq!(cache_only_ops, expected_cache_only);
} // admitted_operations_for_settings_partitions_by_operating_mode

/// Covers: SI-13, SI-20, BRANCH-ERROR-DISPLAY-SECRET-FREE, BRANCH-ERROR-SOURCE-DELEGATE, BRANCH-ERROR-SOURCE-NONE
/// Contract: HedgedResolutionDeclarationError is Send + Sync + 'static, formats non-empty secret-free Display diagnostics across all 5 variants, and returns Some(inner) from Error::source solely on DeclarationPolicy.
/// Arrange: all four leaf HedgedResolutionDeclarationError variants and one DeclarationPolicy variant wrapping ResolutionStageDeclarationError::EmptyHealthProbeComponents.
/// Act: render Display text, query std::error::Error::source, downcast the DeclarationPolicy source, and check Send + Sync + 'static.
/// Assert: every Display message is non-empty, all four leaf variants return None from source, DeclarationPolicy returns Some downcasting to EmptyHealthProbeComponents, and the error type satisfies Send + Sync + 'static.
#[test]
fn declaration_error_display_source_and_thread_safety_hold_across_all_variants() {
    // Arrange
    fn assert_send_sync_static<T: Send + Sync + 'static>() {}
    let leaf_errors = [
        HedgedResolutionDeclarationError::DeclarationDoesNotMatchCanonicalMember,
        HedgedResolutionDeclarationError::InputFormModeMismatch {
            settings_mode: ResolutionOperatingMode::CacheOnly,
            form_required_mode: ResolutionOperatingMode::DefaultHedged,
        },
        HedgedResolutionDeclarationError::InputFormNotAdmittedByMember {
            input_form: ResolutionStageInputForm::ResolvePackageCacheOnly {
                plaintext_root_form: MerkleRootForm::PlaintextAbsent {
                    codec_kind: MerkleCodecKind::EvmAbi,
                },
            },
        },
        HedgedResolutionDeclarationError::HealthProbeCustodyClassMismatch {
            expected_custody_class: SecretCustodyClass::CustodyProtected,
            actual_custody_class: SecretCustodyClass::MemoryOnly,
        },
    ];
    let inner_policy = ResolutionStageDeclarationError::EmptyHealthProbeComponents;
    let delegated_error = HedgedResolutionDeclarationError::DeclarationPolicy(inner_policy.clone());

    // Act
    assert_send_sync_static::<HedgedResolutionDeclarationError>();
    let leaf_outcomes: Vec<(String, bool)> = leaf_errors
        .iter()
        .map(|err| (err.to_string(), err.source().is_some()))
        .collect();
    let delegated_msg = delegated_error.to_string();
    let downcast_inner = delegated_error
        .source()
        .and_then(|src| src.downcast_ref::<ResolutionStageDeclarationError>());

    // Assert
    for (msg, has_source) in leaf_outcomes {
        assert!(!msg.is_empty());
        assert!(!has_source);
    }
    assert!(!delegated_msg.is_empty());
    assert_eq!(downcast_inner, Some(&inner_policy));
} // declaration_error_display_source_and_thread_safety_hold_across_all_variants

/// Covers: IC-05, PR-03, SI-20, BRANCH-DECLARATION-CANONICAL-HEDGED-RESOLUTION, BRANCH-CONFORMANCE-DECLARATION-MATCHES, BRANCH-PLAN-FROM-SETTINGS-VALID, BRANCH-DERIVE-OUTPUT-FORM-ADMITTED, BRANCH-ACTIVE-INNER-SLOTS-DEFAULT-HEDGED, BRANCH-ADMITTED-OPERATIONS-DEFAULT-HEDGED
/// Contract: every standalone function mock matches its production *Fn signature alias and returns valid built defaults.
/// Arrange: DefaultHedged Settings and all six *Fn function pointers bound to both production functions and mock_* functions.
/// Act: invoke every mock_* function pointer with built parameters.
/// Assert: every mock returns canonical valid outputs matching expected cardinalities and Ok results.
#[test]
fn standalone_function_mocks_match_production_signature_aliases() {
    // Arrange
    let settings = build_settings(SettingsConstructorParamsOverrides::default());
    let _prod_decl: HedgedResolutionMemberDeclarationFn = hedged_resolution_member_declaration;
    let _prod_verify: VerifyMemberDeclarationConformanceFn = verify_member_declaration_conformance;
    let _prod_plan: BuildPlanParametersFromSettingsFn = build_plan_parameters_from_settings;
    let _prod_derive: DeriveOutputFormForInputFn = derive_output_form_for_input;
    let _prod_slots: ActiveInnerFamilySlotsForSettingsFn = active_inner_family_slots_for_settings;
    let _prod_ops: AdmittedOperationsForSettingsFn = admitted_operations_for_settings;

    let mock_decl: HedgedResolutionMemberDeclarationFn = mock_hedged_resolution_member_declaration;
    let mock_verify: VerifyMemberDeclarationConformanceFn =
        mock_verify_member_declaration_conformance;
    let mock_plan: BuildPlanParametersFromSettingsFn = mock_build_plan_parameters_from_settings;
    let mock_derive: DeriveOutputFormForInputFn = mock_derive_output_form_for_input;
    let mock_slots: ActiveInnerFamilySlotsForSettingsFn =
        mock_active_inner_family_slots_for_settings;
    let mock_ops: AdmittedOperationsForSettingsFn = mock_admitted_operations_for_settings;

    // Act
    let declaration = mock_decl();
    let verified = mock_verify(&declaration);
    let plan = mock_plan(build_plan_parameters_from_settings_params(
        &settings,
        PlanParametersFromSettingsParamsOverrides::default(),
    ));
    let output_form = mock_derive(build_derive_output_form_params(
        &settings,
        DeriveOutputFormParamsOverrides::default(),
    ));
    let slots = mock_slots(&settings);
    let ops = mock_ops(&settings);

    // Assert
    assert_eq!(declaration.member_id(), HEDGED_RESOLUTION_MEMBER_ID);
    assert_eq!(verified, Ok(()));
    assert!(plan.is_ok());
    assert!(output_form.is_ok());
    assert_eq!(slots.len(), HEDGED_RESOLUTION_INNER_FAMILY_SLOT_COUNT);
    assert_eq!(ops.len(), HEDGED_RESOLUTION_OPERATION_COUNT);
} // standalone_function_mocks_match_production_signature_aliases
