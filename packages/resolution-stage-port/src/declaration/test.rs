//! Unit tests proving closed-set ordering, identifier spellings, wire codes, and boundary admissions.

use std::collections::BTreeSet;
use std::fmt::Debug;

use super::interface::{
    ActiveHealthProbeStatus, AssetIndependenceState, DurableGrantRequestState,
    GrantRequestAssetDisposition, HealthProbeComponent, IndependencePendingReason,
    OutageAliasEvidenceKind, PrefetchDeferralConstraint, ResolutionCrashRepetitionPolicy,
    ResolutionCrossSlotRelation, ResolutionInnerFamilySlot, ResolutionOperatingMode,
    ResolutionPathReason, ResolutionSourceStage, ResolutionStageDeclarationDomain,
    ResolutionStageFinalityMode, ResolutionStageIdentifier, ResolutionStageInputSlot,
    ResolutionStageOperationKind, SetMatchStatus,
};
use super::interface_outputs_and_error::ResolutionStageDeclarationError;

fn assert_closed_identifier_laws<T>(
    label: &str,
    domain: ResolutionStageDeclarationDomain,
    all: &[T],
    name_fn: fn(T) -> &'static str,
    wire_fn: fn(T) -> u8,
    from_name_fn: fn(&str) -> Result<T, ResolutionStageDeclarationError>,
    from_wire_fn: fn(u8) -> Result<T, ResolutionStageDeclarationError>,
) where
    T: Copy
        + Ord
        + Debug
        + TryFrom<&'static str, Error = ResolutionStageDeclarationError>
        + TryFrom<u8, Error = ResolutionStageDeclarationError>,
{
    assert!(!all.is_empty(), "{label}: ALL must be non-empty");
    let mut seen_names = BTreeSet::new();
    let mut seen_wires = BTreeSet::new();
    for (idx, &variant) in all.iter().enumerate() {
        let spelling = name_fn(variant);
        let code = wire_fn(variant);
        assert!(
            !spelling.is_empty(),
            "{label}: spelling must be non-empty for {variant:?}"
        );
        assert!(
            seen_names.insert(spelling),
            "{label}: duplicate spelling {spelling}"
        );
        assert!(code >= 1_u8, "{label}: wire code must reserve 0_u8");
        assert!(
            seen_wires.insert(code),
            "{label}: duplicate wire code {code}"
        );
        assert_eq!(
            from_name_fn(spelling),
            Ok(variant),
            "{label}: try_from_name roundtrip for {spelling}"
        );
        assert_eq!(
            T::try_from(spelling),
            Ok(variant),
            "{label}: TryFrom<&str> roundtrip for {spelling}"
        );
        assert_eq!(
            from_wire_fn(code),
            Ok(variant),
            "{label}: try_from_wire_code roundtrip for {code}"
        );
        assert_eq!(
            T::try_from(code),
            Ok(variant),
            "{label}: TryFrom<u8> roundtrip for {code}"
        );
        if let Some(prev_idx) = idx.checked_sub(1) {
            let prev = all[prev_idx];
            assert!(
                prev < variant,
                "{label}: ALL must be strictly ascending in Ord"
            );
            assert!(
                wire_fn(prev) < code,
                "{label}: ALL must be strictly ascending in wire_code"
            );
        }
    }

    let ordered: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(
        ordered.as_slice(),
        all,
        "{label}: BTreeSet iteration order must equal ALL"
    );

    let bad_name = "not_a_declared_resolution_stage_identifier";
    assert_eq!(
        from_name_fn(bad_name),
        Err(ResolutionStageDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: bad_name.to_owned(),
        }),
        "{label}: unknown name must fail closed with typed domain"
    );
    assert_eq!(
        T::try_from(bad_name),
        Err(ResolutionStageDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: bad_name.to_owned(),
        }),
        "{label}: TryFrom<&str> unknown name must fail closed"
    );
    assert_eq!(
        from_wire_fn(0_u8),
        Err(ResolutionStageDeclarationError::UnknownWireCode {
            domain,
            wire_code: 0_u8,
        }),
        "{label}: wire code 0_u8 must fail closed"
    );
    assert_eq!(
        T::try_from(u8::MAX),
        Err(ResolutionStageDeclarationError::UnknownWireCode {
            domain,
            wire_code: u8::MAX,
        }),
        "{label}: out-of-range wire code must fail closed"
    );
}

/// Covers: PR-03, PR-06, PR-07, PR-08, PR-09, PR-10, PR-11, PR-12, LC-12, SI-13, SI-20, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING-AND-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every owned closed identifier enum orders `ALL` strictly ascending in `Ord` and nonzero `wire_code`, maps every variant to a distinct lowercase spelling, round-trips through `try_from_name`/`TryFrom<&str>` and `try_from_wire_code`/`TryFrom<u8>`, and fails closed on unknown names and wire codes.
/// Arrange: all 20 closed identifier `ALL` slices and their `ResolutionStageDeclarationDomain` tags.
/// Act: invoke `assert_closed_identifier_laws` across all 20 closed identifiers and verify `ResolutionStageIdentifier::HedgedResolution` spelling.
/// Assert: every identifier satisfies ascending `Ord`/`wire_code`/`BTreeSet` order, distinct spellings, roundtrip admissions, and typed unknown-name/unknown-wire-code refusals.
#[test]
fn all_closed_identifiers_obey_ordering_spelling_wire_code_and_boundary_admission_laws() {
    // Arrange
    let hedged_name = ResolutionStageIdentifier::HedgedResolution.name();

    // Act & Assert
    assert_eq!(hedged_name, "hedged_resolution");
    assert_eq!(ResolutionStageIdentifier::ALL.len(), 1);
    assert_closed_identifier_laws(
        "ResolutionStageDeclarationDomain",
        ResolutionStageDeclarationDomain::Domain,
        &ResolutionStageDeclarationDomain::ALL,
        ResolutionStageDeclarationDomain::name,
        ResolutionStageDeclarationDomain::wire_code,
        ResolutionStageDeclarationDomain::try_from_name,
        ResolutionStageDeclarationDomain::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ResolutionStageIdentifier",
        ResolutionStageDeclarationDomain::Member,
        &ResolutionStageIdentifier::ALL,
        ResolutionStageIdentifier::name,
        ResolutionStageIdentifier::wire_code,
        ResolutionStageIdentifier::try_from_name,
        ResolutionStageIdentifier::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ResolutionOperatingMode",
        ResolutionStageDeclarationDomain::OperatingMode,
        &ResolutionOperatingMode::ALL,
        ResolutionOperatingMode::name,
        ResolutionOperatingMode::wire_code,
        ResolutionOperatingMode::try_from_name,
        ResolutionOperatingMode::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ResolutionStageOperationKind",
        ResolutionStageDeclarationDomain::Operation,
        &ResolutionStageOperationKind::ALL,
        ResolutionStageOperationKind::name,
        ResolutionStageOperationKind::wire_code,
        ResolutionStageOperationKind::try_from_name,
        ResolutionStageOperationKind::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ResolutionSourceStage",
        ResolutionStageDeclarationDomain::SourceStage,
        &ResolutionSourceStage::ALL,
        ResolutionSourceStage::name,
        ResolutionSourceStage::wire_code,
        ResolutionSourceStage::try_from_name,
        ResolutionSourceStage::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ResolutionPathReason",
        ResolutionStageDeclarationDomain::PathReason,
        &ResolutionPathReason::ALL,
        ResolutionPathReason::name,
        ResolutionPathReason::wire_code,
        ResolutionPathReason::try_from_name,
        ResolutionPathReason::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ResolutionStageFinalityMode",
        ResolutionStageDeclarationDomain::FinalityMode,
        &ResolutionStageFinalityMode::ALL,
        ResolutionStageFinalityMode::name,
        ResolutionStageFinalityMode::wire_code,
        ResolutionStageFinalityMode::try_from_name,
        ResolutionStageFinalityMode::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ResolutionCrashRepetitionPolicy",
        ResolutionStageDeclarationDomain::CrashRepetition,
        &ResolutionCrashRepetitionPolicy::ALL,
        ResolutionCrashRepetitionPolicy::name,
        ResolutionCrashRepetitionPolicy::wire_code,
        ResolutionCrashRepetitionPolicy::try_from_name,
        ResolutionCrashRepetitionPolicy::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ResolutionInnerFamilySlot",
        ResolutionStageDeclarationDomain::InnerFamilySlot,
        &ResolutionInnerFamilySlot::ALL,
        ResolutionInnerFamilySlot::name,
        ResolutionInnerFamilySlot::wire_code,
        ResolutionInnerFamilySlot::try_from_name,
        ResolutionInnerFamilySlot::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ResolutionCrossSlotRelation",
        ResolutionStageDeclarationDomain::CrossSlotRelation,
        &ResolutionCrossSlotRelation::ALL,
        ResolutionCrossSlotRelation::name,
        ResolutionCrossSlotRelation::wire_code,
        ResolutionCrossSlotRelation::try_from_name,
        ResolutionCrossSlotRelation::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "GrantRequestAssetDisposition",
        ResolutionStageDeclarationDomain::GrantDisposition,
        &GrantRequestAssetDisposition::ALL,
        GrantRequestAssetDisposition::name,
        GrantRequestAssetDisposition::wire_code,
        GrantRequestAssetDisposition::try_from_name,
        GrantRequestAssetDisposition::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "DurableGrantRequestState",
        ResolutionStageDeclarationDomain::GrantRequestState,
        &DurableGrantRequestState::ALL,
        DurableGrantRequestState::name,
        DurableGrantRequestState::wire_code,
        DurableGrantRequestState::try_from_name,
        DurableGrantRequestState::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "PrefetchDeferralConstraint",
        ResolutionStageDeclarationDomain::PrefetchConstraint,
        &PrefetchDeferralConstraint::ALL,
        PrefetchDeferralConstraint::name,
        PrefetchDeferralConstraint::wire_code,
        PrefetchDeferralConstraint::try_from_name,
        PrefetchDeferralConstraint::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "SetMatchStatus",
        ResolutionStageDeclarationDomain::SetMatchStatus,
        &SetMatchStatus::ALL,
        SetMatchStatus::name,
        SetMatchStatus::wire_code,
        SetMatchStatus::try_from_name,
        SetMatchStatus::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "AssetIndependenceState",
        ResolutionStageDeclarationDomain::IndependenceState,
        &AssetIndependenceState::ALL,
        AssetIndependenceState::name,
        AssetIndependenceState::wire_code,
        AssetIndependenceState::try_from_name,
        AssetIndependenceState::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "IndependencePendingReason",
        ResolutionStageDeclarationDomain::PendingReason,
        &IndependencePendingReason::ALL,
        IndependencePendingReason::name,
        IndependencePendingReason::wire_code,
        IndependencePendingReason::try_from_name,
        IndependencePendingReason::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "OutageAliasEvidenceKind",
        ResolutionStageDeclarationDomain::OutageEvidence,
        &OutageAliasEvidenceKind::ALL,
        OutageAliasEvidenceKind::name,
        OutageAliasEvidenceKind::wire_code,
        OutageAliasEvidenceKind::try_from_name,
        OutageAliasEvidenceKind::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "HealthProbeComponent",
        ResolutionStageDeclarationDomain::HealthComponent,
        &HealthProbeComponent::ALL,
        HealthProbeComponent::name,
        HealthProbeComponent::wire_code,
        HealthProbeComponent::try_from_name,
        HealthProbeComponent::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ActiveHealthProbeStatus",
        ResolutionStageDeclarationDomain::ProbeStatus,
        &ActiveHealthProbeStatus::ALL,
        ActiveHealthProbeStatus::name,
        ActiveHealthProbeStatus::wire_code,
        ActiveHealthProbeStatus::try_from_name,
        ActiveHealthProbeStatus::try_from_wire_code,
    );
    assert_closed_identifier_laws(
        "ResolutionStageInputSlot",
        ResolutionStageDeclarationDomain::InputSlot,
        &ResolutionStageInputSlot::ALL,
        ResolutionStageInputSlot::name,
        ResolutionStageInputSlot::wire_code,
        ResolutionStageInputSlot::try_from_name,
        ResolutionStageInputSlot::try_from_wire_code,
    );
} // all_closed_identifiers_obey_ordering_spelling_wire_code_and_boundary_admission_laws
