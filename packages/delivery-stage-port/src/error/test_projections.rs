//! Unit tests for disposition projections, phase narrowing, subset widening, capability inner-role mapping, and refusal-detail kind projection in [`super`].

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::credential_forms::CredentialForm;

use crate::declaration::{
    DeliveryStageIdentifier, DeliveryStageInnerFamilyRole, DeliveryStageInputSlot,
    DeliveryStageOperationKind, DeliveryStageOutputSlot,
};

use super::interface::{
    DeliveryStageCapabilityIdentifier, DeliveryStageDisposition, DeliveryStageDispositionPhase,
    DeliveryStageRefusalDetail, DeliveryStageRefusalKind, PostCustodyDeliveryDisposition,
    PreEffectDeliveryDisposition, ReplayedFailureDisposition,
};

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, CD-08, XA-04, BRANCH-DISPOSITION-PROJECTIONS
/// Contract: DeliveryStageDisposition admits pre-effect single-use recovery solely on ValueRefusal and PreEffectFailure, requires reconciliation solely on AmbiguousInFlightFailure, and reports effect_may_have_occurred solely on SettledPostEffectFailure and AmbiguousInFlightFailure.
/// Arrange: all four variants of DeliveryStageDisposition::ALL.
/// Act: evaluate admits_pre_effect_single_use_recovery, requires_reconciliation, and effect_may_have_occurred on every variant.
/// Assert: each boolean projection matches the exact contract table across all four variants.
#[test]
fn disposition_projections_match_custody_and_reconciliation_rules() {
    // Arrange
    let cases = [
        (DeliveryStageDisposition::ValueRefusal, true, false, false),
        (
            DeliveryStageDisposition::PreEffectFailure,
            true,
            false,
            false,
        ),
        (
            DeliveryStageDisposition::SettledPostEffectFailure,
            false,
            false,
            true,
        ),
        (
            DeliveryStageDisposition::AmbiguousInFlightFailure,
            false,
            true,
            true,
        ),
    ];

    // Act
    let actual: Vec<(DeliveryStageDisposition, bool, bool, bool)> = DeliveryStageDisposition::ALL
        .into_iter()
        .map(|d| {
            (
                d,
                d.admits_pre_effect_single_use_recovery(),
                d.requires_reconciliation(),
                d.effect_may_have_occurred(),
            )
        })
        .collect();

    // Assert
    assert_eq!(actual.as_slice(), &cases);
} // disposition_projections_match_custody_and_reconciliation_rules

/// Covers: CD-01, CD-02, CD-05, CD-06, XA-04, BRANCH-DISPOSITION-PHASE-NARROWING
/// Contract: DeliveryStageDisposition::into_phase partitions ValueRefusal and PreEffectFailure into PreEffect and SettledPostEffectFailure and AmbiguousInFlightFailure into PostCustody losslessly.
/// Arrange: all four variants of DeliveryStageDisposition::ALL.
/// Act: call into_phase on every variant.
/// Assert: each variant maps to its exact DeliveryStageDispositionPhase arm.
#[test]
fn disposition_into_phase_partitions_pre_effect_and_post_custody() {
    // Arrange
    let expected = [
        DeliveryStageDispositionPhase::PreEffect(PreEffectDeliveryDisposition::ValueRefusal),
        DeliveryStageDispositionPhase::PreEffect(PreEffectDeliveryDisposition::PreEffectFailure),
        DeliveryStageDispositionPhase::PostCustody(
            PostCustodyDeliveryDisposition::SettledPostEffect,
        ),
        DeliveryStageDispositionPhase::PostCustody(
            PostCustodyDeliveryDisposition::AmbiguousInFlight,
        ),
    ];

    // Act
    let actual = DeliveryStageDisposition::ALL.map(DeliveryStageDisposition::into_phase);

    // Assert
    assert_eq!(actual, expected);
} // disposition_into_phase_partitions_pre_effect_and_post_custody

/// Covers: CD-01, CD-02, CD-05, CD-06, XA-04, BRANCH-DISPOSITION-SUBSET-WIDENING
/// Contract: PreEffectDeliveryDisposition, PostCustodyDeliveryDisposition, and ReplayedFailureDisposition widen infallibly onto DeliveryStageDisposition and agree identically on name() and wire_code().
/// Arrange: ALL slices of all three narrowed disposition subsets.
/// Act: call into_disposition(), name(), and wire_code() on each subset variant.
/// Assert: widened dispositions match exact targets and each subset's name() and wire_code() equal its widened disposition's.
#[test]
fn narrowed_disposition_subsets_widen_and_preserve_spellings_and_wire_codes() {
    // Arrange
    let pre_expected = [
        DeliveryStageDisposition::ValueRefusal,
        DeliveryStageDisposition::PreEffectFailure,
    ];
    let post_expected = [
        DeliveryStageDisposition::SettledPostEffectFailure,
        DeliveryStageDisposition::AmbiguousInFlightFailure,
    ];
    let replay_expected = [
        DeliveryStageDisposition::ValueRefusal,
        DeliveryStageDisposition::SettledPostEffectFailure,
    ];

    // Act
    let pre_widened =
        PreEffectDeliveryDisposition::ALL.map(PreEffectDeliveryDisposition::into_disposition);
    let post_widened =
        PostCustodyDeliveryDisposition::ALL.map(PostCustodyDeliveryDisposition::into_disposition);
    let replay_widened =
        ReplayedFailureDisposition::ALL.map(ReplayedFailureDisposition::into_disposition);

    // Assert
    assert_eq!(pre_widened, pre_expected);
    for subset in PreEffectDeliveryDisposition::ALL {
        let full = subset.into_disposition();
        assert_eq!(subset.name(), full.name());
        assert_eq!(subset.wire_code(), full.wire_code());
    }
    assert_eq!(post_widened, post_expected);
    for subset in PostCustodyDeliveryDisposition::ALL {
        let full = subset.into_disposition();
        assert_eq!(subset.name(), full.name());
        assert_eq!(subset.wire_code(), full.wire_code());
    }
    assert_eq!(replay_widened, replay_expected);
    for subset in ReplayedFailureDisposition::ALL {
        let full = subset.into_disposition();
        assert_eq!(subset.name(), full.name());
        assert_eq!(subset.wire_code(), full.wire_code());
    }
} // narrowed_disposition_subsets_widen_and_preserve_spellings_and_wire_codes

/// Covers: XA-04, BRANCH-CAPABILITY-INNER-ROLE-MAPPING
/// Contract: DeliveryStageCapabilityIdentifier maps all eight DeliveryStageInnerFamilyRole variants bijectively and returns None from inner_family_role() solely for StageDispatch and ReceiptAcceptance.
/// Arrange: DeliveryStageInnerFamilyRole::ALL and DeliveryStageCapabilityIdentifier::ALL.
/// Act: map every inner role through from_inner_family_role and back via inner_family_role, collect spelling pairs, and query inner_family_role on StageDispatch and ReceiptAcceptance.
/// Assert: each mapped capability spelling matches its inner family role spelling, round-trip across all eight inner roles is exact, and StageDispatch / ReceiptAcceptance yield None.
#[test]
fn capability_identifier_maps_inner_family_roles_bijectively() {
    // Arrange
    let roles = DeliveryStageInnerFamilyRole::ALL;

    // Act
    let mapped: Vec<(
        &'static str,
        &'static str,
        Option<DeliveryStageInnerFamilyRole>,
    )> = roles
        .into_iter()
        .map(|role| {
            let cap = DeliveryStageCapabilityIdentifier::from_inner_family_role(role);
            (cap.name(), role.name(), cap.inner_family_role())
        })
        .collect();
    let dispatch_role = DeliveryStageCapabilityIdentifier::StageDispatch.inner_family_role();
    let acceptance_role = DeliveryStageCapabilityIdentifier::ReceiptAcceptance.inner_family_role();

    // Assert
    let expected: Vec<Option<DeliveryStageInnerFamilyRole>> = roles.into_iter().map(Some).collect();
    let round_tripped: Vec<Option<DeliveryStageInnerFamilyRole>> = mapped
        .iter()
        .map(|&(cap_name, role_name, role_opt)| {
            assert_eq!(cap_name, role_name);
            role_opt
        })
        .collect();
    assert_eq!(round_tripped, expected);
    assert_eq!(dispatch_role, None);
    assert_eq!(acceptance_role, None);
} // capability_identifier_maps_inner_family_roles_bijectively

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, XA-04, BRANCH-REFUSAL-DETAIL-KIND
/// Contract: DeliveryStageRefusalDetail::kind() projects each of the seven closed refusal-detail variants onto its unique DeliveryStageRefusalKind.
/// Arrange: one instance of each of the seven DeliveryStageRefusalDetail variants.
/// Act: invoke kind() on every variant.
/// Assert: the projected kinds match DeliveryStageRefusalKind::ALL in exact order.
#[test]
fn refusal_detail_kind_projects_all_seven_variants_uniquely() {
    // Arrange
    let details = [
        DeliveryStageRefusalDetail::ReceiptFormRefusal {
            operation_kind: DeliveryStageOperationKind::Mint,
            expected_slot: DeliveryStageInputSlot::ParameterSet,
            rejected_form: None,
        },
        DeliveryStageRefusalDetail::HolderAssistedGrantEntitlementScopeRefusal {
            credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
        },
        DeliveryStageRefusalDetail::UnselectedIdentifier {
            identifier: DeliveryStageIdentifier::SettlementDelivery,
        },
        DeliveryStageRefusalDetail::ReplayedFailure {
            outcome: build_observed_settlement_outcome(
                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
            ),
        },
        DeliveryStageRefusalDetail::LiveLeaseConflict,
        DeliveryStageRefusalDetail::KeyPayloadMismatch,
        DeliveryStageRefusalDetail::AlreadyClaimedSingleUseOutput {
            output_slot: DeliveryStageOutputSlot::HandedOverIssuanceSecret,
        },
    ];

    // Act
    let kinds: Vec<DeliveryStageRefusalKind> = details
        .iter()
        .map(DeliveryStageRefusalDetail::kind)
        .collect();

    // Assert
    assert_eq!(kinds.as_slice(), &DeliveryStageRefusalKind::ALL);
} // refusal_detail_kind_projects_all_seven_variants_uniquely
