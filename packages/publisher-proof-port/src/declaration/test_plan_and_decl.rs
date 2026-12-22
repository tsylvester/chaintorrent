//! Unit tests for [`PublisherProofPlanParams`] and [`PublisherProofMemberDeclaration`] validation and lookup methods in [`super`].

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::DeploymentAuthorityPosture;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::ClaimProofClassIdentifier;

use super::{
    ALL_EVIDENCE_FORM_DESCRIPTORS, ALL_VERDICT_FORM_DESCRIPTORS, MAX_DECLARED_FORMS_PER_MEMBER,
    MAX_PROOF_VALIDITY_WINDOW_SECONDS, MIN_PROOF_VALIDITY_WINDOW_SECONDS,
    PackageProvenanceAvailability, PublisherProofCrashRepetitionPolicy,
    PublisherProofDeclarationError, PublisherProofFinalityMode, PublisherProofIdentifier,
    PublisherProofMemberDeclaration, PublisherProofMemberDeclarationConstructorParamsOverrides,
    PublisherProofPlanParams, PublisherProofPlanParamsConstructorParamsOverrides,
    PublisherProofPurpose, build_publisher_proof_member_declaration,
    build_publisher_proof_member_declaration_constructor_params, build_publisher_proof_plan_params,
    build_publisher_proof_plan_params_constructor_params,
};

/// Covers: PC-01, PC-02, PC-03, BRANCH-PLAN-PARAMS-POSTURE-MISMATCH
/// Contract: PublisherProofPlanParams::try_new refuses FirstFinderEscrow for ExplicitPublishing and ExplicitPublisher for EscrowClaim with AuthorityPostureMismatch.
/// Arrange: mismatched constructor params for both ExplicitPublishing and EscrowClaim.
/// Act: invoke PublisherProofPlanParams::try_new on both mismatched parameter sets.
/// Assert: both return exact AuthorityPostureMismatch variants naming purpose, expected_posture, and actual_posture.
#[test]
fn plan_params_refuses_authority_posture_mismatch() {
    // Arrange
    let explicit_with_escrow = build_publisher_proof_plan_params_constructor_params(
        PublisherProofPlanParamsConstructorParamsOverrides {
            proof_purpose: Some(PublisherProofPurpose::ExplicitPublishing),
            authority_posture: Some(DeploymentAuthorityPosture::FirstFinderEscrow),
            ..Default::default()
        },
    );
    let escrow_with_explicit = build_publisher_proof_plan_params_constructor_params(
        PublisherProofPlanParamsConstructorParamsOverrides {
            proof_purpose: Some(PublisherProofPurpose::EscrowClaim),
            authority_posture: Some(DeploymentAuthorityPosture::ExplicitPublisher),
            ..Default::default()
        },
    );

    // Act
    let first = PublisherProofPlanParams::try_new(explicit_with_escrow);
    let second = PublisherProofPlanParams::try_new(escrow_with_explicit);

    // Assert
    assert_eq!(
        first,
        Err(PublisherProofDeclarationError::AuthorityPostureMismatch {
            purpose: PublisherProofPurpose::ExplicitPublishing,
            expected_posture: DeploymentAuthorityPosture::ExplicitPublisher,
            actual_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
        })
    );
    assert_eq!(
        second,
        Err(PublisherProofDeclarationError::AuthorityPostureMismatch {
            purpose: PublisherProofPurpose::EscrowClaim,
            expected_posture: DeploymentAuthorityPosture::FirstFinderEscrow,
            actual_posture: DeploymentAuthorityPosture::ExplicitPublisher,
        })
    );
} // plan_params_refuses_authority_posture_mismatch

/// Covers: PC-01, PC-03, BRANCH-PLAN-PARAMS-VALIDITY-WINDOW-OUT-OF-BOUNDS
/// Contract: PublisherProofPlanParams::try_new refuses zero and over-maximum validity windows with ValidityWindowOutOfBounds.
/// Arrange: constructor params with 0 seconds and MAX_PROOF_VALIDITY_WINDOW_SECONDS + 1 seconds.
/// Act: invoke PublisherProofPlanParams::try_new on both out-of-bounds parameter sets.
/// Assert: both return exact ValidityWindowOutOfBounds errors carrying actual, min, and max bounds.
#[test]
fn plan_params_refuses_out_of_bounds_validity_window() {
    // Arrange
    let zero_params = build_publisher_proof_plan_params_constructor_params(
        PublisherProofPlanParamsConstructorParamsOverrides {
            max_proof_validity_window_seconds: Some(0),
            ..Default::default()
        },
    );
    let too_high = MAX_PROOF_VALIDITY_WINDOW_SECONDS + 1;
    let over_params = build_publisher_proof_plan_params_constructor_params(
        PublisherProofPlanParamsConstructorParamsOverrides {
            max_proof_validity_window_seconds: Some(too_high),
            ..Default::default()
        },
    );

    // Act
    let zero_outcome = PublisherProofPlanParams::try_new(zero_params);
    let over_outcome = PublisherProofPlanParams::try_new(over_params);

    // Assert
    assert_eq!(
        zero_outcome,
        Err(PublisherProofDeclarationError::ValidityWindowOutOfBounds {
            actual_seconds: 0,
            min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
            max_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS,
        })
    );
    assert_eq!(
        over_outcome,
        Err(PublisherProofDeclarationError::ValidityWindowOutOfBounds {
            actual_seconds: too_high,
            min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
            max_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS,
        })
    );
} // plan_params_refuses_out_of_bounds_validity_window

/// Covers: PC-01, PC-02, PC-03, BRANCH-PLAN-PARAMS-ADMITTED, BRANCH-PLAN-PARAMS-ADMITS-MEMBER-PASS, BRANCH-PLAN-PARAMS-ADMITS-MEMBER-REFUSED
/// Contract: Valid PublisherProofPlanParams preserves every accessor and admits a member if and only if both minimum proof class and provenance availability rules hold.
/// Arrange: three valid plan configurations covering Provenance Available with low minimum, Provenance Absent with low minimum, and Provenance Absent with Provenance minimum.
/// Act: construct via try_new, inspect all accessors, and evaluate admits_member for Provenance and MaintainerOauth.
/// Assert: accessors match exact inputs, Provenance is admitted in all three plans, and MaintainerOauth is admitted solely when Provenance is Absent and minimum_proof_class is MaintainerOauth.
#[test]
fn plan_params_admits_valid_plans_and_enforces_member_strength_and_availability() {
    // Arrange
    let available_low_min =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            proof_purpose: Some(PublisherProofPurpose::ExplicitPublishing),
            principal_form: Some(PrincipalIdFormDescriptor::EvmBytes20),
            provenance_availability: Some(PackageProvenanceAvailability::Available),
            minimum_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
            max_proof_validity_window_seconds: Some(MIN_PROOF_VALIDITY_WINDOW_SECONDS),
            ..Default::default()
        });
    let absent_low_min =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            proof_purpose: Some(PublisherProofPurpose::EscrowClaim),
            principal_form: Some(PrincipalIdFormDescriptor::ProtocolBytes64),
            provenance_availability: Some(PackageProvenanceAvailability::Absent),
            minimum_proof_class: Some(ClaimProofClassIdentifier::MaintainerOauth),
            max_proof_validity_window_seconds: Some(MAX_PROOF_VALIDITY_WINDOW_SECONDS),
            ..Default::default()
        });
    let absent_high_min =
        build_publisher_proof_plan_params(PublisherProofPlanParamsConstructorParamsOverrides {
            proof_purpose: Some(PublisherProofPurpose::EscrowClaim),
            provenance_availability: Some(PackageProvenanceAvailability::Absent),
            minimum_proof_class: Some(ClaimProofClassIdentifier::Provenance),
            ..Default::default()
        });

    // Act
    let available_prov = available_low_min.admits_member(PublisherProofIdentifier::Provenance);
    let available_oauth =
        available_low_min.admits_member(PublisherProofIdentifier::MaintainerOauth);
    let absent_low_prov = absent_low_min.admits_member(PublisherProofIdentifier::Provenance);
    let absent_low_oauth = absent_low_min.admits_member(PublisherProofIdentifier::MaintainerOauth);
    let absent_high_prov = absent_high_min.admits_member(PublisherProofIdentifier::Provenance);
    let absent_high_oauth =
        absent_high_min.admits_member(PublisherProofIdentifier::MaintainerOauth);

    // Assert
    assert_eq!(
        available_low_min.proof_purpose(),
        PublisherProofPurpose::ExplicitPublishing
    );
    assert_eq!(
        available_low_min.authority_posture(),
        DeploymentAuthorityPosture::ExplicitPublisher
    );
    assert_eq!(
        available_low_min.principal_form(),
        PrincipalIdFormDescriptor::EvmBytes20
    );
    assert_eq!(
        available_low_min.provenance_availability(),
        PackageProvenanceAvailability::Available
    );
    assert_eq!(
        available_low_min.minimum_proof_class(),
        ClaimProofClassIdentifier::MaintainerOauth
    );
    assert_eq!(
        available_low_min.max_proof_validity_window_seconds(),
        MIN_PROOF_VALIDITY_WINDOW_SECONDS
    );
    assert!(available_prov);
    assert!(!available_oauth);
    assert!(absent_low_prov);
    assert!(absent_low_oauth);
    assert!(absent_high_prov);
    assert!(!absent_high_oauth);
} // plan_params_admits_valid_plans_and_enforces_member_strength_and_availability

/// Covers: PC-01, PC-03, BRANCH-MEMBER-DECLARATION-EMPTY-OR-OVERSIZED-FORMS, BRANCH-MEMBER-DECLARATION-FORM-PROOF-CLASS-MISMATCH, BRANCH-MEMBER-DECLARATION-EMITTED-VERDICT-BIJECTION-MISMATCH
/// Contract: PublisherProofMemberDeclaration::try_new refuses empty form sets, cross-proof-class forms, and non-bijective emitted verdict sets.
/// Arrange: member declaration constructor params with empty evidence set, empty verdict set, mismatched evidence/verdict proof classes, and missing paired verdict form.
/// Act: invoke PublisherProofMemberDeclaration::try_new on each invalid configuration.
/// Assert: each invocation returns its exact EmptyDeclaredFormSet, ProofClassMismatch, or EmittedVerdictFormBijectionMismatch error.
#[test]
fn member_declaration_refuses_empty_mismatched_class_and_non_bijective_forms() {
    // Arrange
    let empty_ev = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            accepted_evidence_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let empty_vd = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            emitted_verdict_forms: Some(BTreeSet::new()),
            ..Default::default()
        },
    );
    let wrong_ev_class = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::Provenance),
            accepted_evidence_forms: Some(BTreeSet::from([ALL_EVIDENCE_FORM_DESCRIPTORS[4]])),
            emitted_verdict_forms: Some(BTreeSet::from([ALL_VERDICT_FORM_DESCRIPTORS[0]])),
            ..Default::default()
        },
    );
    let wrong_vd_class = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::Provenance),
            accepted_evidence_forms: Some(BTreeSet::from([ALL_EVIDENCE_FORM_DESCRIPTORS[0]])),
            emitted_verdict_forms: Some(BTreeSet::from([ALL_VERDICT_FORM_DESCRIPTORS[4]])),
            ..Default::default()
        },
    );
    let broken_bijection = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::Provenance),
            accepted_evidence_forms: Some(BTreeSet::from([
                ALL_EVIDENCE_FORM_DESCRIPTORS[0],
                ALL_EVIDENCE_FORM_DESCRIPTORS[1],
            ])),
            emitted_verdict_forms: Some(BTreeSet::from([ALL_VERDICT_FORM_DESCRIPTORS[0]])),
            ..Default::default()
        },
    );

    // Act
    let empty_ev_res = PublisherProofMemberDeclaration::try_new(empty_ev);
    let empty_vd_res = PublisherProofMemberDeclaration::try_new(empty_vd);
    let wrong_ev_res = PublisherProofMemberDeclaration::try_new(wrong_ev_class);
    let wrong_vd_res = PublisherProofMemberDeclaration::try_new(wrong_vd_class);
    let bijection_res = PublisherProofMemberDeclaration::try_new(broken_bijection);

    // Assert
    assert_eq!(
        empty_ev_res,
        Err(PublisherProofDeclarationError::EmptyDeclaredFormSet)
    );
    assert_eq!(
        empty_vd_res,
        Err(PublisherProofDeclarationError::EmptyDeclaredFormSet)
    );
    assert_eq!(
        wrong_ev_res,
        Err(PublisherProofDeclarationError::ProofClassMismatch {
            expected_class: ClaimProofClassIdentifier::Provenance,
            actual_class: ClaimProofClassIdentifier::MaintainerOauth,
        })
    );
    assert_eq!(
        wrong_vd_res,
        Err(PublisherProofDeclarationError::ProofClassMismatch {
            expected_class: ClaimProofClassIdentifier::Provenance,
            actual_class: ClaimProofClassIdentifier::MaintainerOauth,
        })
    );
    assert_eq!(
        bijection_res,
        Err(PublisherProofDeclarationError::EmittedVerdictFormBijectionMismatch)
    );
    assert_eq!(MAX_DECLARED_FORMS_PER_MEMBER, 8);
} // member_declaration_refuses_empty_mismatched_class_and_non_bijective_forms

/// Covers: PC-01, PC-02, PC-03, BRANCH-MEMBER-DECLARATION-EFFECT-OR-INNER-INVARIANT-VIOLATED, BRANCH-MEMBER-DECLARATION-VALIDITY-WINDOW-OUT-OF-BOUNDS
/// Contract: PublisherProofMemberDeclaration::try_new refuses irreversible effects, disabled post-admission refusal, refusal after own effect, fixed inner family selections, and out-of-bounds validity windows.
/// Arrange: six invalid constructor parameter sets toggling each invariant individually.
/// Act: invoke PublisherProofMemberDeclaration::try_new on each configuration.
/// Assert: each returns its exact typed error variant.
#[test]
fn member_declaration_refuses_effect_inner_selection_and_validity_violations() {
    // Arrange
    let irrev = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            performs_irreversible_side_effect: Some(true),
            ..Default::default()
        },
    );
    let no_refusal = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            can_raise_post_admission_refusal: Some(false),
            ..Default::default()
        },
    );
    let after_effect = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            refusal_can_follow_own_effect: Some(true),
            ..Default::default()
        },
    );
    let inner_sel = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            has_inner_family_selections: Some(true),
            ..Default::default()
        },
    );
    let zero_win = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            max_supported_validity_window_seconds: Some(0),
            ..Default::default()
        },
    );
    let over_win = build_publisher_proof_member_declaration_constructor_params(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            max_supported_validity_window_seconds: Some(MAX_PROOF_VALIDITY_WINDOW_SECONDS + 1),
            ..Default::default()
        },
    );

    // Act
    let irrev_res = PublisherProofMemberDeclaration::try_new(irrev);
    let no_refusal_res = PublisherProofMemberDeclaration::try_new(no_refusal);
    let after_effect_res = PublisherProofMemberDeclaration::try_new(after_effect);
    let inner_sel_res = PublisherProofMemberDeclaration::try_new(inner_sel);
    let zero_win_res = PublisherProofMemberDeclaration::try_new(zero_win);
    let over_win_res = PublisherProofMemberDeclaration::try_new(over_win);

    // Assert
    assert_eq!(
        irrev_res,
        Err(PublisherProofDeclarationError::IrreversibleSideEffectForbidden)
    );
    assert_eq!(
        no_refusal_res,
        Err(PublisherProofDeclarationError::PostAdmissionRefusalRequired)
    );
    assert_eq!(
        after_effect_res,
        Err(PublisherProofDeclarationError::RefusalAfterOwnEffectForbidden)
    );
    assert_eq!(
        inner_sel_res,
        Err(PublisherProofDeclarationError::InnerFamilySelectionsForbidden)
    );
    assert_eq!(
        zero_win_res,
        Err(PublisherProofDeclarationError::ValidityWindowOutOfBounds {
            actual_seconds: 0,
            min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
            max_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS,
        })
    );
    assert_eq!(
        over_win_res,
        Err(PublisherProofDeclarationError::ValidityWindowOutOfBounds {
            actual_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS + 1,
            min_seconds: MIN_PROOF_VALIDITY_WINDOW_SECONDS,
            max_seconds: MAX_PROOF_VALIDITY_WINDOW_SECONDS,
        })
    );
} // member_declaration_refuses_effect_inner_selection_and_validity_violations

/// Covers: PC-01, PC-02, PC-03, BRANCH-MEMBER-DECLARATION-ADMITTED, BRANCH-MEMBER-DECLARATION-FORM-LOOKUP
/// Contract: Valid PublisherProofMemberDeclaration preserves every field accessor and performs exact form containment and paired verdict-form lookup.
/// Arrange: valid Provenance and MaintainerOauth member declarations built via test-support builders.
/// Act: inspect all accessors and query accepts_evidence_form, emits_verdict_form, and emitted_verdict_form_for across accepted and unaccepted forms.
/// Assert: every accessor matches exact declared invariants and lookup methods return true/Some solely for declared forms.
#[test]
fn member_declaration_admits_valid_members_and_resolves_form_lookups() {
    // Arrange
    let prov_decl = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::Provenance),
            ..Default::default()
        },
    );
    let oauth_decl = build_publisher_proof_member_declaration(
        PublisherProofMemberDeclarationConstructorParamsOverrides {
            identifier: Some(PublisherProofIdentifier::MaintainerOauth),
            ..Default::default()
        },
    );

    // Act
    let prov_lookup_hit = prov_decl.emitted_verdict_form_for(ALL_EVIDENCE_FORM_DESCRIPTORS[0]);
    let prov_lookup_miss = prov_decl.emitted_verdict_form_for(ALL_EVIDENCE_FORM_DESCRIPTORS[4]);
    let oauth_lookup_hit = oauth_decl.emitted_verdict_form_for(ALL_EVIDENCE_FORM_DESCRIPTORS[7]);

    // Assert
    assert_eq!(prov_decl.identifier(), PublisherProofIdentifier::Provenance);
    assert_eq!(prov_decl.accepted_evidence_forms().len(), 4);
    assert_eq!(prov_decl.emitted_verdict_forms().len(), 4);
    assert_eq!(
        prov_decl.finality_mode(),
        PublisherProofFinalityMode::NonIrreversible
    );
    assert_eq!(
        prov_decl.crash_repetition_policy(),
        PublisherProofCrashRepetitionPolicy::SafeIdempotentRetry
    );
    assert!(!prov_decl.performs_irreversible_side_effect());
    assert!(prov_decl.can_raise_post_admission_refusal());
    assert!(!prov_decl.refusal_can_follow_own_effect());
    assert!(!prov_decl.has_inner_family_selections());
    assert_eq!(prov_decl.max_supported_validity_window_seconds(), 3_600);
    assert!(prov_decl.accepts_evidence_form(ALL_EVIDENCE_FORM_DESCRIPTORS[0]));
    assert!(!prov_decl.accepts_evidence_form(ALL_EVIDENCE_FORM_DESCRIPTORS[4]));
    assert!(prov_decl.emits_verdict_form(ALL_VERDICT_FORM_DESCRIPTORS[0]));
    assert!(!prov_decl.emits_verdict_form(ALL_VERDICT_FORM_DESCRIPTORS[4]));
    assert_eq!(prov_lookup_hit, Some(ALL_VERDICT_FORM_DESCRIPTORS[0]));
    assert_eq!(prov_lookup_miss, None);
    assert_eq!(oauth_lookup_hit, Some(ALL_VERDICT_FORM_DESCRIPTORS[7]));
} // member_declaration_admits_valid_members_and_resolves_form_lookups
