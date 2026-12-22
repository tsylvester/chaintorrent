//! Unit tests proving plan parameters and static member declarations.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::interface::{
    MAX_OUTAGE_PACKUMENT_VERSIONS, ResolutionCrashRepetitionPolicy, ResolutionCrossSlotRelation,
    ResolutionInnerFamilySlot, ResolutionOperatingMode, ResolutionStageDeclarationDomain,
    ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageOperationKind,
};
use super::interface_forms_and_policies::{
    ResolutionStageMemberDeclaration, ResolutionStagePlanParameters,
};
use super::interface_outputs_and_error::ResolutionStageDeclarationError;
use super::mock::{
    ResolutionConsentStateConstructorParamsOverrides,
    ResolutionGrantRequestBatchPolicyConstructorParamsOverrides,
    ResolutionHealthProbePolicyConstructorParamsOverrides,
    ResolutionHedgeDeadlinePolicyConstructorParamsOverrides,
    ResolutionPrefetchPolicyConstructorParamsOverrides,
    ResolutionStageMemberDeclarationConstructorParamsOverrides,
    ResolutionStagePlanParametersConstructorParamsOverrides, build_resolution_consent_state,
    build_resolution_grant_request_batch_policy, build_resolution_health_probe_policy,
    build_resolution_hedge_deadline_policy, build_resolution_prefetch_policy,
    build_resolution_stage_member_declaration_constructor_params,
    build_resolution_stage_plan_parameters_constructor_params,
};

/// Covers: PR-03, PR-09, PR-10, PR-11, SI-13, SI-20, BRANCH-PLAN-PARAMS-OPERATION-DISALLOWED-IN-MODE, BRANCH-PLAN-PARAMS-POLICY-PRESENCE-MISMATCH, BRANCH-PLAN-PARAMS-OUTAGE-LIMIT-OUT-OF-BOUNDS, BRANCH-PLAN-PARAMS-VALID
/// Contract: `ResolutionStagePlanParameters::try_new` enforces operation mode admission, sub-policy mode/presence alignment, and outage version limits.
/// Arrange: table covering disallowed cache-only operation, sub-policy mode/presence mismatches, out-of-bounds outage limits, and valid default/cache-only params.
/// Act: invoke `ResolutionStagePlanParameters::try_new` across all cases.
/// Assert: invalid rows return exact whole `ResolutionStageDeclarationError` variants and valid rows preserve all getters.
#[test]
fn plan_parameters_try_new_enforces_mode_policy_presence_and_outage_bounds() {
    // Arrange
    let over_outage = MAX_OUTAGE_PACKUMENT_VERSIONS
        .checked_add(1_u16)
        .expect("MAX_OUTAGE_PACKUMENT_VERSIONS + 1 fits in u16");
    let error_cases = [
        (
            "BRANCH-PLAN-PARAMS-OPERATION-DISALLOWED-IN-MODE",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                    operation_kind: Some(ResolutionStageOperationKind::EnqueueGrantRequestBatch),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OperationDisallowedInOperatingMode {
                operating_mode: ResolutionOperatingMode::CacheOnly,
                operation_kind: ResolutionStageOperationKind::EnqueueGrantRequestBatch,
            },
        ),
        (
            "BRANCH-PLAN-PARAMS-POLICY-PRESENCE-MISMATCH consent mode mismatch",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                    consent_state: Some(build_resolution_consent_state(
                        ResolutionConsentStateConstructorParamsOverrides {
                            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                            automatic_grant_requests_consented: Some(false),
                            ciphertext_prefetch_consented: Some(false),
                            first_run_doubling_disclosed: Some(false),
                        },
                    )),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        ),
        (
            "BRANCH-PLAN-PARAMS-POLICY-PRESENCE-MISMATCH hedge mode mismatch",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                    hedge_policy: Some(build_resolution_hedge_deadline_policy(
                        ResolutionHedgeDeadlinePolicyConstructorParamsOverrides {
                            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        ),
        (
            "BRANCH-PLAN-PARAMS-POLICY-PRESENCE-MISMATCH health probe mode mismatch",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::DefaultHedged),
                    health_probe_policy: Some(build_resolution_health_probe_policy(
                        ResolutionHealthProbePolicyConstructorParamsOverrides {
                            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                            ..Default::default()
                        },
                    )),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        ),
        (
            "BRANCH-PLAN-PARAMS-POLICY-PRESENCE-MISMATCH cache_only grant policy present",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                    grant_batch_policy: Some(Some(build_resolution_grant_request_batch_policy(
                        ResolutionGrantRequestBatchPolicyConstructorParamsOverrides::default(),
                    ))),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::CacheOnly,
            },
        ),
        (
            "BRANCH-PLAN-PARAMS-POLICY-PRESENCE-MISMATCH cache_only prefetch policy present",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    operating_mode: Some(ResolutionOperatingMode::CacheOnly),
                    prefetch_policy: Some(Some(build_resolution_prefetch_policy(
                        ResolutionPrefetchPolicyConstructorParamsOverrides::default(),
                    ))),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::CacheOnly,
            },
        ),
        (
            "BRANCH-PLAN-PARAMS-POLICY-PRESENCE-MISMATCH default missing grant policy",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    grant_batch_policy: Some(None),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        ),
        (
            "BRANCH-PLAN-PARAMS-POLICY-PRESENCE-MISMATCH default missing prefetch policy",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    prefetch_policy: Some(None),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        ),
        (
            "BRANCH-PLAN-PARAMS-POLICY-PRESENCE-MISMATCH default missing release set form",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    admitted_release_set_form: Some(None),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OperatingModePolicyPresenceMismatch {
                operating_mode: ResolutionOperatingMode::DefaultHedged,
            },
        ),
        (
            "BRANCH-PLAN-PARAMS-OUTAGE-LIMIT-OUT-OF-BOUNDS zero",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    outage_packument_max_versions: Some(0_u16),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OutagePackumentVersionLimitOutOfBounds {
                actual_limit: 0_u16,
                max_limit: MAX_OUTAGE_PACKUMENT_VERSIONS,
            },
        ),
        (
            "BRANCH-PLAN-PARAMS-OUTAGE-LIMIT-OUT-OF-BOUNDS above max",
            build_resolution_stage_plan_parameters_constructor_params(
                ResolutionStagePlanParametersConstructorParamsOverrides {
                    outage_packument_max_versions: Some(over_outage),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::OutagePackumentVersionLimitOutOfBounds {
                actual_limit: over_outage,
                max_limit: MAX_OUTAGE_PACKUMENT_VERSIONS,
            },
        ),
    ];
    let valid_cache = build_resolution_stage_plan_parameters_constructor_params(
        ResolutionStagePlanParametersConstructorParamsOverrides {
            operating_mode: Some(ResolutionOperatingMode::CacheOnly),
            ..Default::default()
        },
    );
    let valid_default =
        build_resolution_stage_plan_parameters_constructor_params(Default::default());

    // Act & Assert
    for (case, params, expected_error) in error_cases {
        assert_eq!(
            ResolutionStagePlanParameters::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }

    let admitted_cache = ResolutionStagePlanParameters::try_new(valid_cache)
        .expect("BRANCH-PLAN-PARAMS-VALID: cache_only");
    assert_eq!(
        admitted_cache.operating_mode(),
        ResolutionOperatingMode::CacheOnly
    );
    assert_eq!(
        admitted_cache.operation_kind(),
        ResolutionStageOperationKind::ResolvePackage
    );
    assert!(admitted_cache.grant_batch_policy().is_none());
    assert!(admitted_cache.prefetch_policy().is_none());
    assert!(admitted_cache.admitted_release_set_form().is_none());

    let admitted_default = ResolutionStagePlanParameters::try_new(valid_default)
        .expect("BRANCH-PLAN-PARAMS-VALID: default_hedged");
    assert_eq!(
        admitted_default.operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
    assert!(admitted_default.grant_batch_policy().is_some());
    assert!(admitted_default.prefetch_policy().is_some());
    assert!(admitted_default.admitted_release_set_form().is_some());
    assert_eq!(
        admitted_default.finality_mode(),
        ResolutionStageFinalityMode::Compensable
    );
    assert_eq!(admitted_default.outage_packument_max_versions(), 64_u16);
    assert_eq!(
        admitted_default.consent_state().operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
    assert_eq!(
        admitted_default.hedge_policy().operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
    assert_eq!(
        admitted_default.health_probe_policy().operating_mode(),
        ResolutionOperatingMode::DefaultHedged
    );
} // plan_parameters_try_new_enforces_mode_policy_presence_and_outage_bounds

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-DECLARATION-EMPTY-SET-REFUSED, BRANCH-DECLARATION-COMPENSABLE-REQUIRED-FOR-POST-EFFECT-REFUSAL, BRANCH-DECLARATION-TRY-NEW-VALID, BRANCH-DECLARATION-FOR-MEMBER
/// Contract: `ResolutionStageMemberDeclaration::for_member` yields the canonical 134-input/90-output static declaration, and `try_new` refuses empty sets or missing `Compensable` finality when post-effect refusal is possible.
/// Arrange: canonical `for_member` declaration plus table of every empty-set case and the missing-compensable finality case.
/// Act: invoke `for_member` and `try_new` across all cases.
/// Assert: `for_member` matches exact cardinalities and sets; `try_new` refuses each invalid row with exact error and admits valid declarations.
#[test]
fn member_declaration_for_member_and_try_new_enforce_static_invariants() {
    // Arrange
    let error_cases = [
        (
            "BRANCH-DECLARATION-EMPTY-SET-REFUSED operating_modes",
            build_resolution_stage_member_declaration_constructor_params(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    supported_operating_modes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::OperatingMode,
            },
        ),
        (
            "BRANCH-DECLARATION-EMPTY-SET-REFUSED operations",
            build_resolution_stage_member_declaration_constructor_params(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    supported_operations: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::Operation,
            },
        ),
        (
            "BRANCH-DECLARATION-EMPTY-SET-REFUSED input_forms",
            build_resolution_stage_member_declaration_constructor_params(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    accepted_input_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::InputForm,
            },
        ),
        (
            "BRANCH-DECLARATION-EMPTY-SET-REFUSED output_forms",
            build_resolution_stage_member_declaration_constructor_params(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    emitted_output_forms: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::OutputForm,
            },
        ),
        (
            "BRANCH-DECLARATION-EMPTY-SET-REFUSED cross_slot_relations",
            build_resolution_stage_member_declaration_constructor_params(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    required_cross_slot_relations: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::CrossSlotRelation,
            },
        ),
        (
            "BRANCH-DECLARATION-EMPTY-SET-REFUSED inner_family_slots",
            build_resolution_stage_member_declaration_constructor_params(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    inner_family_slots: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::InnerFamilySlot,
            },
        ),
        (
            "BRANCH-DECLARATION-EMPTY-SET-REFUSED finality_modes",
            build_resolution_stage_member_declaration_constructor_params(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    supported_finality_modes: Some(BTreeSet::new()),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::EmptyMemberDeclarationSet {
                domain: ResolutionStageDeclarationDomain::FinalityMode,
            },
        ),
        (
            "BRANCH-DECLARATION-COMPENSABLE-REQUIRED-FOR-POST-EFFECT-REFUSAL",
            build_resolution_stage_member_declaration_constructor_params(
                ResolutionStageMemberDeclarationConstructorParamsOverrides {
                    supported_finality_modes: Some(BTreeSet::from([
                        ResolutionStageFinalityMode::Resumable,
                    ])),
                    performs_irreversible_side_effect: Some(true),
                    can_raise_post_admission_refusal: Some(true),
                    refusal_can_follow_own_effect: Some(true),
                    ..Default::default()
                },
            ),
            ResolutionStageDeclarationError::CompensableFinalityRequiredForPostEffectRefusal,
        ),
    ];

    // Act
    let canonical =
        ResolutionStageMemberDeclaration::for_member(ResolutionStageIdentifier::HedgedResolution);
    let roundtrip = ResolutionStageMemberDeclaration::try_new(
        build_resolution_stage_member_declaration_constructor_params(Default::default()),
    )
    .expect("BRANCH-DECLARATION-TRY-NEW-VALID: canonical params");

    // Assert
    assert_eq!(canonical, roundtrip);
    assert_eq!(
        canonical.member_id(),
        ResolutionStageIdentifier::HedgedResolution
    );
    assert_eq!(
        canonical.supported_operating_modes(),
        &BTreeSet::from(ResolutionOperatingMode::ALL)
    );
    assert_eq!(
        canonical.supported_operations(),
        &BTreeSet::from(ResolutionStageOperationKind::ALL)
    );
    assert_eq!(canonical.accepted_input_forms().len(), 134);
    assert_eq!(canonical.emitted_output_forms().len(), 90);
    assert_eq!(
        canonical.required_cross_slot_relations(),
        &BTreeSet::from(ResolutionCrossSlotRelation::ALL)
    );
    assert_eq!(
        canonical.inner_family_slots(),
        &BTreeSet::from(ResolutionInnerFamilySlot::ALL)
    );
    assert_eq!(
        canonical.supported_finality_modes(),
        &BTreeSet::from(ResolutionStageFinalityMode::ALL)
    );
    assert!(canonical.performs_irreversible_side_effect());
    assert_eq!(
        canonical.crash_repetition_policy(),
        ResolutionCrashRepetitionPolicy::LeaseFencedReconcileOnLapse
    );
    assert!(canonical.can_raise_post_admission_refusal());
    assert!(canonical.refusal_can_follow_own_effect());

    for (case, params, expected_error) in error_cases {
        assert_eq!(
            ResolutionStageMemberDeclaration::try_new(params),
            Err(expected_error),
            "{case}"
        );
    }
} // member_declaration_for_member_and_try_new_enforce_static_invariants
