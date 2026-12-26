//! Unit tests for `AdmittedMemberSelection` across all `46` upstream families and `PlanCompatibilityReleaseBinding` projections.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::compatibility_suite::{
    CompatibilityStatementFormDescriptor, ReleaseCompatibilitySetFormDescriptor,
    SuiteHashToScalarIdentifier, SuiteTargetGroupEncodingIdentifier,
};

use crate::error::{
    ConfigurationRefusalDetail, IntakeConfigurationRefusalParamsOverrides,
    OrchestratorFamilyIdentifier, OrchestratorRecoveryAction, StageIdConstructorParamsOverrides,
    build_configuration_refusal, build_stage_id,
};

use super::interface_document::PlanCompatibilityReleaseBinding;
use super::interface_selection::AdmittedMemberSelection;
use super::mock::{
    MemberSpellingAdmissionParamsOverrides, all_46_family_member_selections,
    build_member_spelling_admission_params,
};

/// Covers: IC-05@v2, BRANCH-MEMBER-SELECTION-FAMILY-AND-NAME, BRANCH-MEMBER-SPELLING-ADMITTED
/// Contract: every member across all 46 upstream family ports projects its exact OrchestratorFamilyIdentifier and non-empty canonical member_name(), and round-trips AdmittedMemberSelection::try_from_family_and_name identically.
/// Arrange: all_46_family_member_selections() enumerating every upstream family member variant and a validated StageId.
/// Act: project family() and member_name() and invoke AdmittedMemberSelection::try_from_family_and_name for every single member across all 46 families.
/// Assert: all 46 OrchestratorFamilyIdentifier variants are covered, every member round-trips to the exact same AdmittedMemberSelection, and every member name is unique within its family.
#[test]
fn admitted_member_selection_round_trips_every_member_across_all_46_families() {
    // Arrange
    let stage_id = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_all_46".to_owned()),
    });
    let all_selections = all_46_family_member_selections();
    let mut seen_families = BTreeSet::new();
    let mut seen_pairs = BTreeSet::new();

    // Act
    let outcomes: Vec<_> = all_selections
        .into_iter()
        .map(|selection| {
            let family = selection.family();
            let member_name = selection.member_name();
            let params = build_member_spelling_admission_params(
                member_name,
                MemberSpellingAdmissionParamsOverrides {
                    stage_id: Some(stage_id.clone()),
                    family: Some(family),
                },
            );
            let admitted = AdmittedMemberSelection::try_from_family_and_name(params);
            (selection, family, member_name, admitted)
        })
        .collect();

    // Assert
    for (selection, family, member_name, admitted) in outcomes {
        assert!(!member_name.is_empty());
        assert!(seen_pairs.insert((family, member_name)));
        seen_families.insert(family);
        assert_eq!(admitted, Ok(selection));
    }

    assert_eq!(seen_families.len(), 46);
    assert_eq!(
        seen_families.into_iter().collect::<Vec<_>>(),
        OrchestratorFamilyIdentifier::ALL.to_vec()
    );
} // admitted_member_selection_round_trips_every_member_across_all_46_families

/// Covers: IC-05@v2, BRANCH-MEMBER-SPELLING-UNKNOWN
/// Contract: AdmittedMemberSelection::try_from_family_and_name refuses unknown, empty, uppercase, whitespace-padded, and wrong-family spellings across all 46 families via ConfigurationRefusal::from_intake carrying UnknownMember { stage_id, family, spelling_byte_length } without echoing untrusted text.
/// Arrange: every OrchestratorFamilyIdentifier in OrchestratorFamilyIdentifier::ALL paired with empty, sentinel-unknown, and cross-family member spellings.
/// Act: call AdmittedMemberSelection::try_from_family_and_name on each invalid pair.
/// Assert: every call returns Err(ConfigurationRefusal) with exact UnknownMember detail, FixPlanDocumentAndRetry recovery action, source() == None, and Display omitting the sentinel spelling.
#[test]
fn admitted_member_selection_refuses_unknown_spellings_across_all_46_families() {
    // Arrange
    let stage_id = build_stage_id(StageIdConstructorParamsOverrides {
        raw: Some("stage_unknown_member".to_owned()),
    });
    let sentinel = "unrecognized_secret_member_sentinel_99";

    // Act
    let mut outcomes = Vec::new();
    for family in OrchestratorFamilyIdentifier::ALL {
        let cross_family_spelling = if family == OrchestratorFamilyIdentifier::Chain {
            "os_clock"
        } else {
            "base"
        };
        for bad_spelling in ["", " BASE", sentinel, cross_family_spelling] {
            let params = build_member_spelling_admission_params(
                bad_spelling,
                MemberSpellingAdmissionParamsOverrides {
                    stage_id: Some(stage_id.clone()),
                    family: Some(family),
                },
            );
            let result = AdmittedMemberSelection::try_from_family_and_name(params);
            outcomes.push((family, bad_spelling, result));
        }
    }

    // Assert
    for (family, bad_spelling, result) in outcomes {
        let refusal = result.expect_err("unrecognized member spelling must fail closed");
        assert_eq!(
            refusal,
            build_configuration_refusal(IntakeConfigurationRefusalParamsOverrides {
                detail: Some(ConfigurationRefusalDetail::UnknownMember {
                    stage_id: stage_id.clone(),
                    family,
                    spelling_byte_length: bad_spelling.len(),
                }),
            })
        );
        assert_eq!(
            refusal.recovery_action(),
            OrchestratorRecoveryAction::FixPlanDocumentAndRetry
        );
        assert_eq!(refusal.failed_family(), Some(family));
        assert_eq!(refusal.failed_stage(), Some(&stage_id));
        assert!(refusal.source().is_none());
        assert!(!refusal.to_string().contains(sentinel));
    }
} // admitted_member_selection_refuses_unknown_spellings_across_all_46_families

/// Covers: IC-09@v2, BRANCH-COMPAT-RELEASE-BINDING-PROJECTIONS
/// Contract: every one of the 5 closed PlanCompatibilityReleaseBinding variants projects its exact ReleaseCompatibilitySetFormDescriptor, CompatibilityStatementFormDescriptor, and optional pairing collaborators.
/// Arrange: all 5 closed PlanCompatibilityReleaseBinding variants with distinct pairing collaborators on pairing-backed variants.
/// Act: evaluate release_set_form(), statement_form(), hash_to_scalar(), and target_group_encoding() on every variant.
/// Assert: each projection equals the exact upstream protocol-products descriptor and collaborator, and every release_set_form admits its paired statement_form.
#[test]
fn compatibility_release_binding_projects_all_five_variants_accurately() {
    // Arrange
    let cases = [
        (
            PlanCompatibilityReleaseBinding::DualStagePurePostQuantumLattice,
            ReleaseCompatibilitySetFormDescriptor::DualStage,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            None,
            None,
        ),
        (
            PlanCompatibilityReleaseBinding::DualStageHybridDualCombiner {
                hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
            },
            ReleaseCompatibilitySetFormDescriptor::DualStage,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            Some(SuiteHashToScalarIdentifier::CShake256Wide),
            Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537),
        ),
        (
            PlanCompatibilityReleaseBinding::DualStageClassicalPairingLaunch {
                hash_to_scalar: SuiteHashToScalarIdentifier::Keccak256,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bn254Eip197,
            },
            ReleaseCompatibilitySetFormDescriptor::DualStage,
            CompatibilityStatementFormDescriptor::ClassicalPairingLaunch,
            Some(SuiteHashToScalarIdentifier::Keccak256),
            Some(SuiteTargetGroupEncodingIdentifier::Bn254Eip197),
        ),
        (
            PlanCompatibilityReleaseBinding::PostQuantumOnlyPurePostQuantumLattice,
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            CompatibilityStatementFormDescriptor::PurePostQuantumLattice,
            None,
            None,
        ),
        (
            PlanCompatibilityReleaseBinding::PostQuantumOnlyHybridDualCombiner {
                hash_to_scalar: SuiteHashToScalarIdentifier::CShake256Wide,
                target_group_encoding: SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537,
            },
            ReleaseCompatibilitySetFormDescriptor::PostQuantumOnly,
            CompatibilityStatementFormDescriptor::HybridDualCombiner,
            Some(SuiteHashToScalarIdentifier::CShake256Wide),
            Some(SuiteTargetGroupEncodingIdentifier::Bls12_381CfrgEip2537),
        ),
    ];

    // Act
    let outcomes: Vec<_> = cases
        .into_iter()
        .map(
            |(binding, expected_release, expected_statement, expected_hts, expected_tge)| {
                (
                    binding.release_set_form(),
                    binding.statement_form(),
                    binding.hash_to_scalar(),
                    binding.target_group_encoding(),
                    expected_release,
                    expected_statement,
                    expected_hts,
                    expected_tge,
                )
            },
        )
        .collect();

    // Assert
    for (
        release,
        statement,
        hts,
        tge,
        expected_release,
        expected_statement,
        expected_hts,
        expected_tge,
    ) in outcomes
    {
        assert_eq!(release, expected_release);
        assert_eq!(statement, expected_statement);
        assert!(release.admits_statement_form(statement));
        assert_eq!(hts, expected_hts);
        assert_eq!(tge, expected_tge);
    }
} // compatibility_release_binding_projects_all_five_variants_accurately
