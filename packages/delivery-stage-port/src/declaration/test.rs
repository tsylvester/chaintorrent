//! Unit tests for closed-set ordering and identifier boundary name/wire-code admissions in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use super::interface::{
    ArchiveRecoveryChannel, ClaimLineageMode, DeliveryStageCrashRepetitionBehavior,
    DeliveryStageDeclarationDomain, DeliveryStageDeclarationError, DeliveryStageFinalityMode,
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageInnerFamilyRole,
    DeliveryStageInputSlot, DeliveryStageOperationKind, DeliveryStageOutputSlot,
    DeliveryStageRefusalCapability, DeliveryStageSlotRelation,
};
use super::mock::{
    DeliveryStageFinalityDeclarationConstructorParamsOverrides,
    DeliveryStageOutputInheritanceOverrides, MintDeliveryFormConstructorParamsOverrides,
    build_archive_envelope_pickup_form, build_asset_scope_grant_form, build_claim_lineage_form,
    build_delivery_stage_finality_declaration, build_delivery_stage_output_inheritance,
    build_mint_delivery_form, build_resale_transfer_form,
};

struct IdentifierOrderOutcome {
    is_non_empty: bool,
    wire_codes: Vec<u8>,
    expected_codes: Vec<u8>,
    all_pairs_ord_ascending: bool,
    all_pairs_code_ascending: bool,
    btree_matches_all: bool,
}

fn measure_identifier_order<T>(all: &[T], wire_code: fn(T) -> u8) -> IdentifierOrderOutcome
where
    T: Copy + Ord,
{
    let mut set = BTreeSet::new();
    let mut wire_codes = Vec::with_capacity(all.len());
    let mut expected_codes = Vec::with_capacity(all.len());
    let mut all_pairs_ord_ascending = true;
    let mut all_pairs_code_ascending = true;
    for (idx, &variant) in all.iter().enumerate() {
        set.insert(variant);
        wire_codes.push(wire_code(variant));
        let expected_code = idx
            .checked_add(1)
            .and_then(|n| u8::try_from(n).ok())
            .expect("closed identifier count fits in u8");
        expected_codes.push(expected_code);
        if let Some(prev_idx) = idx.checked_sub(1) {
            let prev = all[prev_idx];
            all_pairs_ord_ascending &= prev < variant;
            all_pairs_code_ascending &= wire_code(prev) < wire_code(variant);
        }
    }
    let collected: Vec<T> = set.into_iter().collect();
    IdentifierOrderOutcome {
        is_non_empty: !all.is_empty(),
        wire_codes,
        expected_codes,
        all_pairs_ord_ascending,
        all_pairs_code_ascending,
        btree_matches_all: collected.as_slice() == all,
    }
}

struct IdentifierNameOutcome {
    variant_count: usize,
    expected_names: &'static [&'static str],
    domain: DeliveryStageDeclarationDomain,
    actual_names: Vec<&'static str>,
    from_name_matches: Vec<Result<bool, DeliveryStageDeclarationError>>,
    try_from_matches: Vec<Result<bool, DeliveryStageDeclarationError>>,
    unknown_from_name: Result<String, DeliveryStageDeclarationError>,
    unknown_try_from: Result<String, DeliveryStageDeclarationError>,
}

fn measure_identifier_names<T>(
    all: &[T],
    expected_names: &'static [&'static str],
    domain: DeliveryStageDeclarationDomain,
    name_fn: fn(T) -> &'static str,
    from_name: fn(&str) -> Result<T, DeliveryStageDeclarationError>,
) -> IdentifierNameOutcome
where
    T: Copy + Eq + std::fmt::Debug + TryFrom<&'static str, Error = DeliveryStageDeclarationError>,
{
    let actual_names = all.iter().map(|&variant| name_fn(variant)).collect();
    let from_name_matches = all
        .iter()
        .zip(expected_names.iter())
        .map(|(&variant, &name)| from_name(name).map(|parsed| parsed == variant))
        .collect();
    let try_from_matches = all
        .iter()
        .zip(expected_names.iter())
        .map(|(&variant, &name)| T::try_from(name).map(|parsed| parsed == variant))
        .collect();
    IdentifierNameOutcome {
        variant_count: all.len(),
        expected_names,
        domain,
        actual_names,
        from_name_matches,
        try_from_matches,
        unknown_from_name: from_name("unrecognized_identifier_value").map(|v| format!("{v:?}")),
        unknown_try_from: T::try_from("unrecognized_identifier_value").map(|v| format!("{v:?}")),
    }
}

struct IdentifierWireCodeOutcome {
    domain: DeliveryStageDeclarationDomain,
    codes: Vec<u8>,
    from_code_matches: Vec<Result<bool, DeliveryStageDeclarationError>>,
    try_from_matches: Vec<Result<bool, DeliveryStageDeclarationError>>,
    invalid_codes: [u8; 3],
    invalid_from_code: [Result<String, DeliveryStageDeclarationError>; 3],
    invalid_try_from: [Result<String, DeliveryStageDeclarationError>; 3],
}

fn measure_identifier_wire_codes<T>(
    all: &[T],
    domain: DeliveryStageDeclarationDomain,
    wire_code_fn: fn(T) -> u8,
    from_code: fn(u8) -> Result<T, DeliveryStageDeclarationError>,
) -> IdentifierWireCodeOutcome
where
    T: Copy + Eq + std::fmt::Debug + TryFrom<u8, Error = DeliveryStageDeclarationError>,
{
    let codes: Vec<u8> = all.iter().map(|&variant| wire_code_fn(variant)).collect();
    let from_code_matches = all
        .iter()
        .zip(codes.iter())
        .map(|(&variant, &code)| from_code(code).map(|parsed| parsed == variant))
        .collect();
    let try_from_matches = all
        .iter()
        .zip(codes.iter())
        .map(|(&variant, &code)| T::try_from(code).map(|parsed| parsed == variant))
        .collect();
    let out_of_range = all
        .len()
        .checked_add(1)
        .and_then(|n| u8::try_from(n).ok())
        .expect("closed identifier count + 1 fits in u8");
    let invalid_codes = [0_u8, out_of_range, u8::MAX];
    let invalid_from_code = invalid_codes.map(|code| from_code(code).map(|v| format!("{v:?}")));
    let invalid_try_from = invalid_codes.map(|code| T::try_from(code).map(|v| format!("{v:?}")));
    IdentifierWireCodeOutcome {
        domain,
        codes,
        from_code_matches,
        try_from_matches,
        invalid_codes,
        invalid_from_code,
        invalid_try_from,
    }
}

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, LC-05, LC-11, BRANCH-CLOSED-SET-ORDER
/// Contract: ALL on every parameterless closed identifier is strictly ascending under Ord and wire_code with matching BTreeSet order, and parameterized descriptors order by variant then declared field order.
/// Arrange: all twelve closed identifiers plus DeliveryStageOutputInheritance, DeliveryStageFormDescriptor, and DeliveryStageFinalityDeclaration pairs.
/// Act: check adjacent Ord and wire_code ascent, BTreeSet iteration order, variant order, and single-field ordering.
/// Assert: every identifier's ALL matches BTreeSet iteration and 1..=N wire codes, and parameterized descriptors order strictly by variant then field.
#[test]
fn closed_set_identifiers_and_descriptors_have_canonical_total_order() {
    // Arrange
    let inh_a = build_delivery_stage_output_inheritance(DeliveryStageOutputInheritanceOverrides {
        output_slot: Some(DeliveryStageOutputSlot::DeliveredEnvelope),
        source_input_slot: Some(DeliveryStageInputSlot::ParameterSet),
        relation: Some(DeliveryStageSlotRelation::ParameterSetMatchesHashCardSuite),
    });
    let inh_b = build_delivery_stage_output_inheritance(DeliveryStageOutputInheritanceOverrides {
        output_slot: Some(DeliveryStageOutputSlot::DeliveredEnvelope),
        source_input_slot: Some(DeliveryStageInputSlot::WrapCoins),
        relation: Some(DeliveryStageSlotRelation::WrapCoinsMatchesEnvelopeAndScope),
    });
    let form_variants = [
        DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(Default::default())),
        DeliveryStageFormDescriptor::ResaleTransfer(build_resale_transfer_form(Default::default())),
        DeliveryStageFormDescriptor::AssetScopeGrant(build_asset_scope_grant_form(
            Default::default(),
        )),
        DeliveryStageFormDescriptor::ArchiveEnvelopePickup(build_archive_envelope_pickup_form(
            Default::default(),
        )),
        DeliveryStageFormDescriptor::ClaimLineage(build_claim_lineage_form(Default::default())),
    ];
    let mint_free = build_mint_delivery_form(MintDeliveryFormConstructorParamsOverrides {
        is_priced: Some(false),
        ..Default::default()
    });
    let mint_priced = build_mint_delivery_form(MintDeliveryFormConstructorParamsOverrides {
        is_priced: Some(true),
        ..Default::default()
    });
    let fin_comp = build_delivery_stage_finality_declaration(
        DeliveryStageFinalityDeclarationConstructorParamsOverrides {
            finality_mode: Some(DeliveryStageFinalityMode::Compensable),
            crash_repetition: Some(DeliveryStageCrashRepetitionBehavior::IdempotentUnderStageKey),
            refusal_capability: Some(DeliveryStageRefusalCapability::MayFollowOwnEffect),
            declares_idempotent_finalizer: Some(true),
            declares_idempotent_compensation: Some(true),
            ..Default::default()
        },
    );
    let fin_term = build_delivery_stage_finality_declaration(Default::default());

    // Act
    let order_outcomes = [
        measure_identifier_order(
            &DeliveryStageDeclarationDomain::ALL,
            DeliveryStageDeclarationDomain::wire_code,
        ),
        measure_identifier_order(
            &DeliveryStageIdentifier::ALL,
            DeliveryStageIdentifier::wire_code,
        ),
        measure_identifier_order(
            &DeliveryStageOperationKind::ALL,
            DeliveryStageOperationKind::wire_code,
        ),
        measure_identifier_order(&ClaimLineageMode::ALL, ClaimLineageMode::wire_code),
        measure_identifier_order(
            &ArchiveRecoveryChannel::ALL,
            ArchiveRecoveryChannel::wire_code,
        ),
        measure_identifier_order(
            &DeliveryStageFinalityMode::ALL,
            DeliveryStageFinalityMode::wire_code,
        ),
        measure_identifier_order(
            &DeliveryStageCrashRepetitionBehavior::ALL,
            DeliveryStageCrashRepetitionBehavior::wire_code,
        ),
        measure_identifier_order(
            &DeliveryStageRefusalCapability::ALL,
            DeliveryStageRefusalCapability::wire_code,
        ),
        measure_identifier_order(
            &DeliveryStageInputSlot::ALL,
            DeliveryStageInputSlot::wire_code,
        ),
        measure_identifier_order(
            &DeliveryStageOutputSlot::ALL,
            DeliveryStageOutputSlot::wire_code,
        ),
        measure_identifier_order(
            &DeliveryStageSlotRelation::ALL,
            DeliveryStageSlotRelation::wire_code,
        ),
        measure_identifier_order(
            &DeliveryStageInnerFamilyRole::ALL,
            DeliveryStageInnerFamilyRole::wire_code,
        ),
    ];
    let inh_ordered = inh_a < inh_b;
    let forms_ordered = form_variants.windows(2).all(|pair| pair[0] < pair[1]);
    let mint_ordered = mint_free < mint_priced;
    let fin_ordered = fin_comp < fin_term;

    // Assert
    for outcome in &order_outcomes {
        assert!(outcome.is_non_empty);
        assert_eq!(outcome.wire_codes, outcome.expected_codes);
        assert!(outcome.all_pairs_ord_ascending);
        assert!(outcome.all_pairs_code_ascending);
        assert!(outcome.btree_matches_all);
    }
    assert!(inh_ordered);
    assert!(forms_ordered);
    assert!(mint_ordered);
    assert!(fin_ordered);
} // closed_set_identifiers_and_descriptors_have_canonical_total_order

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, LC-05, LC-11, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: every owned closed identifier maps variants to distinct canonical snake-case spellings, admits each known spelling via try_from_name and TryFrom<&str>, and refuses unknown spellings with UnknownIdentifierName carrying the target domain.
/// Arrange: all twelve closed identifiers with their exact declared canonical spelling tables.
/// Act: inspect name(), admit every known spelling, and refuse an unrecognized spelling on every identifier.
/// Assert: every variant matches its declared spelling, round-trips through try_from_name and TryFrom<&str>, and refuses unknown strings with whole expected UnknownIdentifierName errors.
#[test]
fn closed_identifiers_round_trip_canonical_spellings_and_refuse_unknown_names() {
    // Arrange
    let domain_names: &[&str] = &[
        "domain",
        "member_identifier",
        "operation_kind",
        "claim_lineage_mode",
        "archive_recovery_channel",
        "finality_mode",
        "crash_repetition_behavior",
        "refusal_capability",
        "input_slot",
        "output_slot",
        "slot_relation",
        "inner_family_role",
    ];
    let member_names: &[&str] = &["settlement_delivery"];
    let op_names: &[&str] = &[
        "mint",
        "resale_transfer",
        "asset_scope_grant",
        "archive_envelope_pickup",
        "claim_lineage",
    ];
    let lineage_names: &[&str] = &[
        "sidecar_addition",
        "issuance_secret_handover",
        "voluntary_replacement",
        "parameter_set_retirement",
    ];
    let archive_names: &[&str] = &["base_calldata_logs", "chain_pq_envelope_root"];
    let finality_names: &[&str] = &["compensable", "terminal", "resumable"];
    let crash_names: &[&str] = &[
        "idempotent_under_stage_key",
        "reconcile_lapsed_lease",
        "single_shot_atomic_settlement",
    ];
    let refusal_names: &[&str] = &[
        "never_after_admission",
        "pre_effect_only",
        "may_follow_own_effect",
    ];
    let input_names: &[&str] = &[
        "deployment_hash_card",
        "parameter_set",
        "issuance_secret",
        "holder_credential",
        "reissue_witness",
        "recipient_envelope_key",
        "author_envelope_key",
        "previous_envelope",
        "wrap_coins",
        "delivery_statement",
        "signed_intent",
        "payment_asset",
        "claim_voucher",
        "target_interval",
        "sidecar_merkle_root",
    ];
    let output_names: &[&str] = &[
        "delivered_envelope",
        "delivery_statement",
        "delivery_proof",
        "settled_interval",
        "settled_payment_asset",
        "claim_sidecar_root",
        "handed_over_issuance_secret",
        "retired_parameter_set",
    ];
    let relation_names: &[&str] = &[
        "parameter_set_matches_hash_card_suite",
        "wrap_coins_matches_envelope_and_scope",
        "statement_binds_verifier_and_purpose",
        "chained_envelope_matches_author_key",
        "grant_requires_asset_identity_scope",
        "signed_intent_binds_chain_and_replay_mode",
        "payment_asset_matches_priced_lock",
        "delivery_only_ownership_transition",
        "archive_channel_matches_chain_forms",
        "claim_voucher_matches_claim_lineage_set",
    ];
    let role_names: &[&str] = &[
        "credential_kem",
        "recipient_envelope",
        "delivery_proof",
        "ledger_chain",
        "payment_settlement",
        "intent_submission",
        "envelope_custody",
        "idempotency_custody",
    ];

    // Act
    let outcomes = [
        measure_identifier_names(
            &DeliveryStageDeclarationDomain::ALL,
            domain_names,
            DeliveryStageDeclarationDomain::Domain,
            DeliveryStageDeclarationDomain::name,
            DeliveryStageDeclarationDomain::try_from_name,
        ),
        measure_identifier_names(
            &DeliveryStageIdentifier::ALL,
            member_names,
            DeliveryStageDeclarationDomain::MemberIdentifier,
            DeliveryStageIdentifier::name,
            DeliveryStageIdentifier::try_from_name,
        ),
        measure_identifier_names(
            &DeliveryStageOperationKind::ALL,
            op_names,
            DeliveryStageDeclarationDomain::OperationKind,
            DeliveryStageOperationKind::name,
            DeliveryStageOperationKind::try_from_name,
        ),
        measure_identifier_names(
            &ClaimLineageMode::ALL,
            lineage_names,
            DeliveryStageDeclarationDomain::ClaimLineageMode,
            ClaimLineageMode::name,
            ClaimLineageMode::try_from_name,
        ),
        measure_identifier_names(
            &ArchiveRecoveryChannel::ALL,
            archive_names,
            DeliveryStageDeclarationDomain::ArchiveRecoveryChannel,
            ArchiveRecoveryChannel::name,
            ArchiveRecoveryChannel::try_from_name,
        ),
        measure_identifier_names(
            &DeliveryStageFinalityMode::ALL,
            finality_names,
            DeliveryStageDeclarationDomain::FinalityMode,
            DeliveryStageFinalityMode::name,
            DeliveryStageFinalityMode::try_from_name,
        ),
        measure_identifier_names(
            &DeliveryStageCrashRepetitionBehavior::ALL,
            crash_names,
            DeliveryStageDeclarationDomain::CrashRepetitionBehavior,
            DeliveryStageCrashRepetitionBehavior::name,
            DeliveryStageCrashRepetitionBehavior::try_from_name,
        ),
        measure_identifier_names(
            &DeliveryStageRefusalCapability::ALL,
            refusal_names,
            DeliveryStageDeclarationDomain::RefusalCapability,
            DeliveryStageRefusalCapability::name,
            DeliveryStageRefusalCapability::try_from_name,
        ),
        measure_identifier_names(
            &DeliveryStageInputSlot::ALL,
            input_names,
            DeliveryStageDeclarationDomain::InputSlot,
            DeliveryStageInputSlot::name,
            DeliveryStageInputSlot::try_from_name,
        ),
        measure_identifier_names(
            &DeliveryStageOutputSlot::ALL,
            output_names,
            DeliveryStageDeclarationDomain::OutputSlot,
            DeliveryStageOutputSlot::name,
            DeliveryStageOutputSlot::try_from_name,
        ),
        measure_identifier_names(
            &DeliveryStageSlotRelation::ALL,
            relation_names,
            DeliveryStageDeclarationDomain::SlotRelation,
            DeliveryStageSlotRelation::name,
            DeliveryStageSlotRelation::try_from_name,
        ),
        measure_identifier_names(
            &DeliveryStageInnerFamilyRole::ALL,
            role_names,
            DeliveryStageDeclarationDomain::InnerFamilyRole,
            DeliveryStageInnerFamilyRole::name,
            DeliveryStageInnerFamilyRole::try_from_name,
        ),
    ];

    // Assert
    for outcome in &outcomes {
        assert_eq!(outcome.variant_count, outcome.expected_names.len());
        assert_eq!(outcome.actual_names.as_slice(), outcome.expected_names);
        let mut seen_names = BTreeSet::new();
        for &expected in outcome.expected_names {
            assert!(seen_names.insert(expected));
        }
        let expected_ok = vec![Ok(true); outcome.variant_count];
        assert_eq!(outcome.from_name_matches, expected_ok);
        assert_eq!(outcome.try_from_matches, expected_ok);
        let expected_err = Err(DeliveryStageDeclarationError::UnknownIdentifierName {
            domain: outcome.domain,
            unrecognized_name: String::from("unrecognized_identifier_value"),
        });
        assert_eq!(outcome.unknown_from_name, expected_err);
        assert_eq!(outcome.unknown_try_from, expected_err);
    }
} // closed_identifiers_round_trip_canonical_spellings_and_refuse_unknown_names

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, LC-05, LC-11, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: every owned closed identifier assigns distinct nonzero 1..=N u8 wire codes, admits known codes via try_from_wire_code and TryFrom<u8>, and refuses 0_u8 and out-of-range values with UnknownWireCode.
/// Arrange: all twelve closed identifier ALL slices.
/// Act: round-trip every wire_code and submit 0_u8, N+1, and u8::MAX to try_from_wire_code and TryFrom<u8>.
/// Assert: every declared code returns Ok(variant) and every reserved or out-of-range code returns Err(UnknownWireCode { domain, wire_code }).
#[test]
fn closed_identifiers_round_trip_wire_codes_and_refuse_zero_or_out_of_range() {
    // Arrange
    let domains = DeliveryStageDeclarationDomain::ALL;

    // Act
    let outcomes = [
        measure_identifier_wire_codes(
            &domains,
            DeliveryStageDeclarationDomain::Domain,
            DeliveryStageDeclarationDomain::wire_code,
            DeliveryStageDeclarationDomain::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &DeliveryStageIdentifier::ALL,
            DeliveryStageDeclarationDomain::MemberIdentifier,
            DeliveryStageIdentifier::wire_code,
            DeliveryStageIdentifier::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &DeliveryStageOperationKind::ALL,
            DeliveryStageDeclarationDomain::OperationKind,
            DeliveryStageOperationKind::wire_code,
            DeliveryStageOperationKind::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &ClaimLineageMode::ALL,
            DeliveryStageDeclarationDomain::ClaimLineageMode,
            ClaimLineageMode::wire_code,
            ClaimLineageMode::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &ArchiveRecoveryChannel::ALL,
            DeliveryStageDeclarationDomain::ArchiveRecoveryChannel,
            ArchiveRecoveryChannel::wire_code,
            ArchiveRecoveryChannel::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &DeliveryStageFinalityMode::ALL,
            DeliveryStageDeclarationDomain::FinalityMode,
            DeliveryStageFinalityMode::wire_code,
            DeliveryStageFinalityMode::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &DeliveryStageCrashRepetitionBehavior::ALL,
            DeliveryStageDeclarationDomain::CrashRepetitionBehavior,
            DeliveryStageCrashRepetitionBehavior::wire_code,
            DeliveryStageCrashRepetitionBehavior::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &DeliveryStageRefusalCapability::ALL,
            DeliveryStageDeclarationDomain::RefusalCapability,
            DeliveryStageRefusalCapability::wire_code,
            DeliveryStageRefusalCapability::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &DeliveryStageInputSlot::ALL,
            DeliveryStageDeclarationDomain::InputSlot,
            DeliveryStageInputSlot::wire_code,
            DeliveryStageInputSlot::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &DeliveryStageOutputSlot::ALL,
            DeliveryStageDeclarationDomain::OutputSlot,
            DeliveryStageOutputSlot::wire_code,
            DeliveryStageOutputSlot::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &DeliveryStageSlotRelation::ALL,
            DeliveryStageDeclarationDomain::SlotRelation,
            DeliveryStageSlotRelation::wire_code,
            DeliveryStageSlotRelation::try_from_wire_code,
        ),
        measure_identifier_wire_codes(
            &DeliveryStageInnerFamilyRole::ALL,
            DeliveryStageDeclarationDomain::InnerFamilyRole,
            DeliveryStageInnerFamilyRole::wire_code,
            DeliveryStageInnerFamilyRole::try_from_wire_code,
        ),
    ];

    // Assert
    for outcome in &outcomes {
        assert!(outcome.codes.iter().all(|&code| code >= 1_u8));
        let expected_ok = vec![Ok(true); outcome.codes.len()];
        assert_eq!(outcome.from_code_matches, expected_ok);
        assert_eq!(outcome.try_from_matches, expected_ok);
        let expected_errs = outcome.invalid_codes.map(|wire_code| {
            Err(DeliveryStageDeclarationError::UnknownWireCode {
                domain: outcome.domain,
                wire_code,
            })
        });
        assert_eq!(outcome.invalid_from_code, expected_errs);
        assert_eq!(outcome.invalid_try_from, expected_errs);
    }
} // closed_identifiers_round_trip_wire_codes_and_refuse_zero_or_out_of_range
