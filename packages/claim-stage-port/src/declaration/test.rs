//! Unit tests for closed-set canonical ordering, spellings, nonzero wire codes, boundary admission, and operation/finality/input-slot projections in [`super`].

use std::collections::BTreeSet;

use protocol_products::compatibility_suite::MAX_HASH_CARD_LIVE_PARAMETER_SETS;
use protocol_products::intent_and_voucher_forms::IntentActionKind;

use super::interface::{
    ClaimStageCrashRepetitionPolicy, ClaimStageCrossSlotRelation, ClaimStageDeclarationDomain,
    ClaimStageDeclarationError, ClaimStageFinalityMode, ClaimStageIdentifier,
    ClaimStageInheritedProperty, ClaimStageInnerCapability, ClaimStageInputSlot,
    ClaimStageOperation, ClaimStageOutputSlot, FirstFinderDependencyPolicy, IssuanceHandoverPolicy,
    MAX_CLAIM_SET_RECORD_COUNT, MAX_LIVE_PARAMETER_SETS_PER_ASSET,
    MAX_VOUCHER_VALIDITY_WINDOW_SECONDS, MIN_CLAIM_SET_RECORD_COUNT,
    MIN_LIVE_PARAMETER_SETS_AT_CLAIM, MIN_VOUCHER_NONCE_VALUE, MIN_VOUCHER_VALIDITY_WINDOW_SECONDS,
    ParameterSetLifecycleAction, SidecarMutationPolicy, VerifierKeyStatusPolicy,
};

fn assert_closed_set_contract<T>(
    all: &[T],
    expected_names: &[&str],
    domain: ClaimStageDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, ClaimStageDeclarationError>,
    wire_code_fn: fn(T) -> u8,
    try_from_wire_code_fn: fn(u8) -> Result<T, ClaimStageDeclarationError>,
) where
    T: Copy
        + Ord
        + std::fmt::Debug
        + TryFrom<&'static str, Error = ClaimStageDeclarationError>
        + TryFrom<u8, Error = ClaimStageDeclarationError>,
{
    assert_eq!(all.len(), expected_names.len());
    let mut seen_names = BTreeSet::new();
    let mut seen_codes = BTreeSet::new();

    for pair in all.windows(2) {
        assert!(pair[0] < pair[1]);
        assert!(wire_code_fn(pair[0]) < wire_code_fn(pair[1]));
    }

    let ordered: Vec<T> = all
        .iter()
        .rev()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), all);

    for (index, (&variant, &expected_name)) in all.iter().zip(expected_names.iter()).enumerate() {
        let spelling = name_fn(variant);
        let code = wire_code_fn(variant);
        let expected_code = u8::try_from(index.checked_add(1).expect("closed set index fits"))
            .expect("closed set index fits in u8");
        assert_eq!(spelling, expected_name);
        assert!(seen_names.insert(spelling));
        assert!(seen_codes.insert(code));
        assert_eq!(code, expected_code);
        assert_eq!(try_from_name_fn(spelling), Ok(variant));
        assert_eq!(T::try_from(spelling), Ok(variant));
        assert_eq!(try_from_wire_code_fn(code), Ok(variant));
        assert_eq!(T::try_from(code), Ok(variant));
    }

    assert_eq!(
        try_from_name_fn("unknown_claim_stage_spelling"),
        Err(ClaimStageDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unknown_claim_stage_spelling".to_owned(),
        })
    );
    assert_eq!(
        T::try_from("unknown_claim_stage_spelling"),
        Err(ClaimStageDeclarationError::UnknownIdentifierName {
            domain,
            unrecognized_name: "unknown_claim_stage_spelling".to_owned(),
        })
    );
    for invalid_code in [0_u8, u8::MAX] {
        assert_eq!(
            try_from_wire_code_fn(invalid_code),
            Err(ClaimStageDeclarationError::UnknownWireCode {
                domain,
                wire_code: invalid_code,
            })
        );
        assert_eq!(
            T::try_from(invalid_code),
            Err(ClaimStageDeclarationError::UnknownWireCode {
                domain,
                wire_code: invalid_code,
            })
        );
    }
}

/// Covers: PC-03, PC-04, PC-05, PC-06, PC-07, CD-06, LC-09, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-NAME-AND-WIRE-CODE, BRANCH-TRY-FROM-NAME-ADMITTED, BRANCH-TRY-FROM-NAME-UNKNOWN, BRANCH-TRY-FROM-WIRE-CODE-ADMITTED, BRANCH-TRY-FROM-WIRE-CODE-UNKNOWN
/// Contract: all 15 closed-set identifiers expose strictly ascending ALL/BTreeSet/wire_code order, distinct canonical spellings, round-trip TryFrom<&str>/TryFrom<u8>, and fail-closed unknown refusals, while bounds constants match protocol limits.
/// Arrange: ALL slices and declared canonical spelling tables for all 15 closed-set identifiers plus the 7 bounds constants.
/// Act: verify ordering, spellings, 1..=N wire codes, admitted round-trips, and unknown-name/zero/unknown-wire-code refusals across every identifier.
/// Assert: all 15 closed sets pass full contract checks and all 7 policy constants equal their specified protocol values.
#[test]
fn all_fifteen_closed_identifiers_satisfy_ordering_spelling_wire_code_and_admission() {
    // Arrange
    let bounds = (
        MIN_CLAIM_SET_RECORD_COUNT,
        MAX_CLAIM_SET_RECORD_COUNT,
        MIN_LIVE_PARAMETER_SETS_AT_CLAIM,
        MAX_LIVE_PARAMETER_SETS_PER_ASSET,
        MIN_VOUCHER_VALIDITY_WINDOW_SECONDS,
        MAX_VOUCHER_VALIDITY_WINDOW_SECONDS,
        MIN_VOUCHER_NONCE_VALUE,
    );

    // Act
    assert_closed_set_contract(
        &ClaimStageDeclarationDomain::ALL,
        &[
            "declaration_namespace",
            "member",
            "operation",
            "finality",
            "crash_repetition",
            "first_finder_dependency",
            "issuance_handover",
            "verifier_key_status",
            "sidecar_mutation",
            "parameter_set_lifecycle",
            "input_slot",
            "output_slot",
            "cross_slot_relation",
            "inner_capability",
            "inherited_property",
        ],
        ClaimStageDeclarationDomain::DeclarationNamespace,
        ClaimStageDeclarationDomain::name,
        ClaimStageDeclarationDomain::try_from_name,
        ClaimStageDeclarationDomain::wire_code,
        ClaimStageDeclarationDomain::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageIdentifier::ALL,
        &["escrow_claim"],
        ClaimStageDeclarationDomain::Member,
        ClaimStageIdentifier::name,
        ClaimStageIdentifier::try_from_name,
        ClaimStageIdentifier::wire_code,
        ClaimStageIdentifier::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageOperation::ALL,
        &[
            "claim_escrow",
            "add_sidecar",
            "publish_successor",
            "replace_credential",
            "retire_parameter_set",
        ],
        ClaimStageDeclarationDomain::Operation,
        ClaimStageOperation::name,
        ClaimStageOperation::try_from_name,
        ClaimStageOperation::wire_code,
        ClaimStageOperation::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageFinalityMode::ALL,
        &["compensable", "resumable", "terminal"],
        ClaimStageDeclarationDomain::Finality,
        ClaimStageFinalityMode::name,
        ClaimStageFinalityMode::try_from_name,
        ClaimStageFinalityMode::wire_code,
        ClaimStageFinalityMode::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageCrashRepetitionPolicy::ALL,
        &["key_fenced_custody_replay", "idempotent_finalizer_retry"],
        ClaimStageDeclarationDomain::CrashRepetition,
        ClaimStageCrashRepetitionPolicy::name,
        ClaimStageCrashRepetitionPolicy::try_from_name,
        ClaimStageCrashRepetitionPolicy::wire_code,
        ClaimStageCrashRepetitionPolicy::try_from_wire_code,
    );
    assert_closed_set_contract(
        &FirstFinderDependencyPolicy::ALL,
        &["independent"],
        ClaimStageDeclarationDomain::FirstFinderDependency,
        FirstFinderDependencyPolicy::name,
        FirstFinderDependencyPolicy::try_from_name,
        FirstFinderDependencyPolicy::wire_code,
        FirstFinderDependencyPolicy::try_from_wire_code,
    );
    assert_closed_set_contract(
        &IssuanceHandoverPolicy::ALL,
        &["none", "encrypted_with_compatibility_proof"],
        ClaimStageDeclarationDomain::IssuanceHandover,
        IssuanceHandoverPolicy::name,
        IssuanceHandoverPolicy::try_from_name,
        IssuanceHandoverPolicy::wire_code,
        IssuanceHandoverPolicy::try_from_wire_code,
    );
    assert_closed_set_contract(
        &VerifierKeyStatusPolicy::ALL,
        &["active_within_window"],
        ClaimStageDeclarationDomain::VerifierKeyStatus,
        VerifierKeyStatusPolicy::name,
        VerifierKeyStatusPolicy::try_from_name,
        VerifierKeyStatusPolicy::wire_code,
        VerifierKeyStatusPolicy::try_from_wire_code,
    );
    assert_closed_set_contract(
        &SidecarMutationPolicy::ALL,
        &[
            "append_for_newly_live_set",
            "full_live_set_coverage",
            "unchanged",
        ],
        ClaimStageDeclarationDomain::SidecarMutation,
        SidecarMutationPolicy::name,
        SidecarMutationPolicy::try_from_name,
        SidecarMutationPolicy::wire_code,
        SidecarMutationPolicy::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ParameterSetLifecycleAction::ALL,
        &[
            "register_and_mark_live",
            "preserve_live",
            "retire_when_zero_live_entitlements",
        ],
        ClaimStageDeclarationDomain::ParameterSetLifecycle,
        ParameterSetLifecycleAction::name,
        ParameterSetLifecycleAction::try_from_name,
        ParameterSetLifecycleAction::wire_code,
        ParameterSetLifecycleAction::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageInputSlot::ALL,
        &[
            "voucher",
            "intent",
            "claimant_parameter_set",
            "claimant_pq_anchor",
            "verifier_key",
            "escrow_hash_card",
            "handover_secret",
            "handover_proof",
            "sidecar_bundle",
            "successor_deployment",
            "replacement_delivery",
        ],
        ClaimStageDeclarationDomain::InputSlot,
        ClaimStageInputSlot::name,
        ClaimStageInputSlot::try_from_name,
        ClaimStageInputSlot::wire_code,
        ClaimStageInputSlot::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageOutputSlot::ALL,
        &[
            "authority_receipt",
            "handover_acceptance",
            "added_sidecar",
            "successor_hash_card",
            "migrated_credential",
            "retired_parameter_set",
        ],
        ClaimStageDeclarationDomain::OutputSlot,
        ClaimStageOutputSlot::name,
        ClaimStageOutputSlot::try_from_name,
        ClaimStageOutputSlot::wire_code,
        ClaimStageOutputSlot::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageCrossSlotRelation::ALL,
        &[
            "voucher_matches_claimant_parameter_set",
            "voucher_chain_matches_intent",
            "explicit_nonce_anti_replay",
            "verifier_key_active_and_bound",
            "claim_set_root_is_ct_merkle_512",
            "first_finder_independent_execution",
            "handover_paired_with_proof",
            "sidecar_addition_zero_reencryption",
            "successor_covers_all_live_sets",
            "replacement_targets_claimant_set",
            "retirement_requires_zero_entitlements",
        ],
        ClaimStageDeclarationDomain::CrossSlotRelation,
        ClaimStageCrossSlotRelation::name,
        ClaimStageCrossSlotRelation::try_from_name,
        ClaimStageCrossSlotRelation::wire_code,
        ClaimStageCrossSlotRelation::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageInnerCapability::ALL,
        &[
            "chain_ledger",
            "claim_verifier",
            "intent_submission",
            "sidecar_gate",
            "idempotency_store",
            "delivery_prover",
        ],
        ClaimStageDeclarationDomain::InnerCapability,
        ClaimStageInnerCapability::name,
        ClaimStageInnerCapability::try_from_name,
        ClaimStageInnerCapability::wire_code,
        ClaimStageInnerCapability::try_from_wire_code,
    );
    assert_closed_set_contract(
        &ClaimStageInheritedProperty::ALL,
        &[
            "chain_and_principal_form",
            "claimant_parameter_set_digest",
            "plaintext_root_and_geometry",
            "unchanged_ciphertext_root",
            "live_parameter_set_coverage",
            "entitlement_and_post_genesis_interval",
            "escrow_credential_continuity",
        ],
        ClaimStageDeclarationDomain::InheritedProperty,
        ClaimStageInheritedProperty::name,
        ClaimStageInheritedProperty::try_from_name,
        ClaimStageInheritedProperty::wire_code,
        ClaimStageInheritedProperty::try_from_wire_code,
    );

    // Assert
    assert_eq!(
        bounds,
        (1_u32, 1_024_u32, 2_u16, 32_u16, 1_u64, 86_400_u64, 1_u64)
    );
    assert_eq!(
        usize::from(MAX_LIVE_PARAMETER_SETS_PER_ASSET),
        MAX_HASH_CARD_LIVE_PARAMETER_SETS
    );
} // all_fifteen_closed_identifiers_satisfy_ordering_spelling_wire_code_and_admission

/// Covers: PC-03, PC-05, CD-06, LC-09, BRANCH-OPERATION-PROJECTIONS, BRANCH-FINALITY-MODE-PROJECTIONS, BRANCH-INPUT-SLOT-SINGLE-USE, BRANCH-INPUT-SLOT-MULTI-USE
/// Contract: ClaimStageOperation, ClaimStageFinalityMode, and ClaimStageInputSlot project exact primary intent actions, policy flags, finality ordering flags, and single-use vs multi-use slot classifications.
/// Arrange: ALL slices of ClaimStageOperation, ClaimStageFinalityMode, and ClaimStageInputSlot.
/// Act: evaluate every projection method on every closed variant.
/// Assert: projected tables match the exact specification matrix for every operation, finality mode, and input slot.
#[test]
fn operation_finality_and_input_slot_projections_match_specification() {
    // Arrange
    let operations = ClaimStageOperation::ALL;
    let finality_modes = ClaimStageFinalityMode::ALL;
    let input_slots = ClaimStageInputSlot::ALL;

    // Act
    let op_matrix: Vec<(IntentActionKind, bool, bool, bool, bool)> = operations
        .iter()
        .map(|op| {
            (
                op.primary_intent_action(),
                op.requires_claim_voucher(),
                op.requires_all_live_sidecar_coverage(),
                op.preserves_ciphertext_without_reencryption(),
                op.admits_optional_issuance_handover(),
            )
        })
        .collect();
    let finality_matrix: Vec<(bool, bool, bool)> = finality_modes
        .iter()
        .map(|mode| {
            (
                mode.requires_finalizer_and_compensation(),
                mode.permits_post_effect_refusal(),
                mode.requires_strictly_downstream_of_refusal_stages(),
            )
        })
        .collect();
    let single_use_slots: Vec<ClaimStageInputSlot> = input_slots
        .iter()
        .copied()
        .filter(|slot| slot.is_single_use_slot())
        .collect();
    let multi_use_slots: Vec<ClaimStageInputSlot> = input_slots
        .iter()
        .copied()
        .filter(|slot| !slot.is_single_use_slot())
        .collect();

    // Assert
    assert_eq!(
        op_matrix,
        vec![
            (IntentActionKind::ClaimEscrow, true, false, false, true),
            (IntentActionKind::AddSidecar, false, false, true, false),
            (
                IntentActionKind::RegisterDeployment,
                false,
                true,
                false,
                false
            ),
            (IntentActionKind::Replace, false, false, false, false),
            (
                IntentActionKind::RetireParameterSet,
                false,
                false,
                false,
                false
            ),
        ]
    );
    assert_eq!(
        finality_matrix,
        vec![
            (true, true, false),
            (false, false, true),
            (false, false, true),
        ]
    );
    assert_eq!(
        single_use_slots,
        vec![
            ClaimStageInputSlot::Voucher,
            ClaimStageInputSlot::Intent,
            ClaimStageInputSlot::HandoverSecret,
            ClaimStageInputSlot::SuccessorDeployment,
            ClaimStageInputSlot::ReplacementDelivery,
        ]
    );
    assert_eq!(
        multi_use_slots,
        vec![
            ClaimStageInputSlot::ClaimantParameterSet,
            ClaimStageInputSlot::ClaimantPqAnchor,
            ClaimStageInputSlot::VerifierKey,
            ClaimStageInputSlot::EscrowHashCard,
            ClaimStageInputSlot::HandoverProof,
            ClaimStageInputSlot::SidecarBundle,
        ]
    );
} // operation_finality_and_input_slot_projections_match_specification
