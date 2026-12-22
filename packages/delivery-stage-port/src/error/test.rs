//! Unit tests for closed-set ordering, identifier name/wire-code boundary admissions, and [`DeliveryStageErrorIdentifierError`] formatting in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::error::Error;

use protocol_products::credential_forms::{
    CredentialProductFormDescriptor, IssuanceSecretFormDescriptor, ReissueWitnessFormDescriptor,
};
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    ClaimVoucherFormDescriptor, SignedIntentFormDescriptor,
};

use super::interface::{
    DeliveryStageCapabilityIdentifier, DeliveryStageDisposition, DeliveryStageDispositionPhase,
    DeliveryStageErrorDomain, DeliveryStageErrorIdentifierError, DeliveryStageRecoveryAction,
    DeliveryStageRefusalKind, PostCustodyDeliveryDisposition, PreEffectDeliveryDisposition,
    ReplayedFailureDisposition,
};
use super::mock::{
    DeliveryStageRecoveredInputFormsOverrides, build_delivery_stage_recovered_input_forms,
};

fn assert_ascending_unit_closed_set<T: Copy + Ord + std::fmt::Debug>(
    all: &[T],
    wire_code: fn(T) -> u8,
    expected_codes: &[u8],
) {
    let mut set = BTreeSet::new();
    let mut observed_codes = Vec::with_capacity(all.len());
    for (idx, &variant) in all.iter().enumerate() {
        set.insert(variant);
        observed_codes.push(wire_code(variant));
        if let Some(prev_idx) = idx.checked_sub(1) {
            assert!(all[prev_idx] < variant);
            assert!(wire_code(all[prev_idx]) < wire_code(variant));
        }
    }
    let collected: Vec<T> = set.into_iter().collect();
    assert_eq!(observed_codes.as_slice(), expected_codes);
    assert_eq!(collected.as_slice(), all);
}

fn assert_identifier_names<T>(
    all: &[T],
    expected_names: &[&'static str],
    domain: DeliveryStageErrorDomain,
    name_fn: fn(T) -> &'static str,
    from_name: fn(&str) -> Result<T, DeliveryStageErrorIdentifierError>,
) where
    T: Copy
        + Eq
        + std::fmt::Debug
        + TryFrom<&'static str, Error = DeliveryStageErrorIdentifierError>,
{
    let names: Vec<&'static str> = all.iter().map(|&v| name_fn(v)).collect();
    assert_eq!(names.as_slice(), expected_names);
    for (&variant, &expected) in all.iter().zip(expected_names.iter()) {
        assert_eq!(from_name(expected), Ok(variant));
        assert_eq!(T::try_from(expected), Ok(variant));
    }
    let unknown = "not_a_declared_delivery_error_identifier";
    let expected_err = DeliveryStageErrorIdentifierError::UnrecognizedName {
        domain,
        unrecognized_name: unknown.to_owned(),
    };
    assert_eq!(from_name(unknown), Err(expected_err.clone()));
    assert_eq!(T::try_from(unknown), Err(expected_err));
}

fn assert_identifier_wire_codes<T>(
    all: &[T],
    domain: DeliveryStageErrorDomain,
    code_fn: fn(T) -> u8,
    from_code: fn(u8) -> Result<T, DeliveryStageErrorIdentifierError>,
) where
    T: Copy + Eq + std::fmt::Debug + TryFrom<u8, Error = DeliveryStageErrorIdentifierError>,
{
    for (idx, &variant) in all.iter().enumerate() {
        let expected_code = u8::try_from(idx.checked_add(1).expect("index + 1 fits"))
            .expect("variant count fits in u8");
        assert_eq!(code_fn(variant), expected_code);
        assert_eq!(from_code(expected_code), Ok(variant));
        assert_eq!(T::try_from(expected_code), Ok(variant));
    }
    let next_invalid = u8::try_from(all.len().checked_add(1).expect("len + 1 fits"))
        .expect("variant count + 1 fits in u8");
    for invalid in [0_u8, next_invalid, u8::MAX] {
        let expected_err = DeliveryStageErrorIdentifierError::InvalidWireCode {
            domain,
            wire_code: invalid,
        };
        assert_eq!(from_code(invalid), Err(expected_err.clone()));
        assert_eq!(T::try_from(invalid), Err(expected_err));
    }
}

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, XA-04, BRANCH-CLOSED-SET-ORDER
/// Contract: Every owned unit closed set orders identically across ALL, BTreeSet, and ascending wire_code; DeliveryStageDispositionPhase ranks PreEffect before PostCustody; DeliveryStageRecoveredInputForms orders deterministically by fields in declared order.
/// Arrange: ALL slices of all eight unit closed sets, all four DeliveryStageDispositionPhase variants, and DeliveryStageRecoveredInputForms pairs differing by each field in turn.
/// Act: insert into BTreeSet, compare adjacent pairs and wire codes, and compare composite pairs.
/// Assert: every unit closed set matches ascending ALL, BTreeSet, and wire_code order; phase and recovered-input forms order strictly as declared.
#[test]
fn closed_set_identifiers_and_composites_order_canonically() {
    // Arrange
    let phases = [
        DeliveryStageDispositionPhase::PreEffect(PreEffectDeliveryDisposition::ValueRefusal),
        DeliveryStageDispositionPhase::PreEffect(PreEffectDeliveryDisposition::PreEffectFailure),
        DeliveryStageDispositionPhase::PostCustody(
            PostCustodyDeliveryDisposition::SettledPostEffect,
        ),
        DeliveryStageDispositionPhase::PostCustody(
            PostCustodyDeliveryDisposition::AmbiguousInFlight,
        ),
    ];
    let forms_ladder = [
        build_delivery_stage_recovered_input_forms(DeliveryStageRecoveredInputFormsOverrides {
            issuance_secret: Some(None),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        }),
        build_delivery_stage_recovered_input_forms(DeliveryStageRecoveredInputFormsOverrides {
            issuance_secret: Some(None),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(Some(ClaimVoucherFormDescriptor::BaseDualSigned)),
        }),
        build_delivery_stage_recovered_input_forms(DeliveryStageRecoveredInputFormsOverrides {
            issuance_secret: Some(None),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(Some(SignedIntentFormDescriptor::EvmEip712)),
            claim_voucher: Some(None),
        }),
        build_delivery_stage_recovered_input_forms(DeliveryStageRecoveredInputFormsOverrides {
            issuance_secret: Some(None),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(Some(WrapCoinsFormDescriptor::C12MpCat5AssetMlwe)),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        }),
        build_delivery_stage_recovered_input_forms(DeliveryStageRecoveredInputFormsOverrides {
            issuance_secret: Some(None),
            holder_credential: Some(None),
            reissue_witness: Some(Some(ReissueWitnessFormDescriptor::C12MpCat5AssetMint)),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        }),
        build_delivery_stage_recovered_input_forms(DeliveryStageRecoveredInputFormsOverrides {
            issuance_secret: Some(None),
            holder_credential: Some(Some(CredentialProductFormDescriptor::C12MpCat5Asset)),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        }),
        build_delivery_stage_recovered_input_forms(DeliveryStageRecoveredInputFormsOverrides {
            issuance_secret: Some(Some(IssuanceSecretFormDescriptor::C12MpCat5Asset)),
            holder_credential: Some(None),
            reissue_witness: Some(None),
            wrap_coins: Some(None),
            signed_intent: Some(None),
            claim_voucher: Some(None),
        }),
    ];

    // Act
    let phases_ascending = phases.windows(2).all(|pair| pair[0] < pair[1]);
    let forms_ascending = forms_ladder.windows(2).all(|pair| pair[0] < pair[1]);

    // Assert
    assert_ascending_unit_closed_set(
        &DeliveryStageErrorDomain::ALL,
        DeliveryStageErrorDomain::wire_code,
        &[1, 2, 3, 4, 5],
    );
    assert_ascending_unit_closed_set(
        &DeliveryStageDisposition::ALL,
        DeliveryStageDisposition::wire_code,
        &[1, 2, 3, 4],
    );
    assert_ascending_unit_closed_set(
        &PreEffectDeliveryDisposition::ALL,
        PreEffectDeliveryDisposition::wire_code,
        &[1, 2],
    );
    assert_ascending_unit_closed_set(
        &PostCustodyDeliveryDisposition::ALL,
        PostCustodyDeliveryDisposition::wire_code,
        &[3, 4],
    );
    assert_ascending_unit_closed_set(
        &ReplayedFailureDisposition::ALL,
        ReplayedFailureDisposition::wire_code,
        &[1, 3],
    );
    assert_ascending_unit_closed_set(
        &DeliveryStageCapabilityIdentifier::ALL,
        DeliveryStageCapabilityIdentifier::wire_code,
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
    );
    assert_ascending_unit_closed_set(
        &DeliveryStageRecoveryAction::ALL,
        DeliveryStageRecoveryAction::wire_code,
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
    );
    assert_ascending_unit_closed_set(
        &DeliveryStageRefusalKind::ALL,
        DeliveryStageRefusalKind::wire_code,
        &[1, 2, 3, 4, 5, 6, 7],
    );
    assert!(phases_ascending);
    assert!(forms_ascending);
} // closed_set_identifiers_and_composites_order_canonically

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, XA-04, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: Every closed identifier maps each variant to its canonical snake-case spelling, round-trips via try_from_name and TryFrom<&str>, and refuses unknown spellings with DeliveryStageErrorIdentifierError::UnrecognizedName.
/// Arrange: ALL slices and canonical spelling tables for all five full closed identifiers.
/// Act: inspect name(), admit every known name via try_from_name and TryFrom<&str>, and submit an unknown spelling.
/// Assert: all spellings match exactly, known spellings return Ok(variant), and unknown spellings return UnrecognizedName with the exact domain.
#[test]
fn closed_identifiers_spell_admit_and_refuse_names() {
    // Arrange
    let domain_names = [
        "domain",
        "disposition",
        "capability",
        "recovery_action",
        "refusal_kind",
    ];
    let disposition_names = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let capability_names = [
        "stage_dispatch",
        "receipt_acceptance",
        "credential_kem",
        "recipient_envelope",
        "delivery_proof",
        "ledger_chain",
        "payment_settlement",
        "intent_submission",
        "envelope_custody",
        "idempotency_custody",
    ];
    let recovery_names = [
        "align_accepted_form_and_retry",
        "use_issuer_mint_or_asset_scope_suite",
        "select_declared_stage_member",
        "retry_after_lease_expiry_or_reconcile",
        "issue_fresh_idempotency_key",
        "inspect_settled_outcome_without_replay",
        "reconcile_in_flight_lease",
        "verify_recipient_keys_and_statement",
        "recover_envelope_from_chain_archive",
        "verify_claim_voucher_and_lineage_state",
    ];
    let refusal_kind_names = [
        "receipt_form",
        "entitlement_scope_grant",
        "unselected_identifier",
        "replayed_failure",
        "live_lease_conflict",
        "key_payload_mismatch",
        "already_claimed_single_use_output",
    ];

    // Act
    let domain_ok =
        DeliveryStageErrorDomain::try_from_name(DeliveryStageErrorDomain::Domain.name());

    // Assert
    assert_eq!(domain_ok, Ok(DeliveryStageErrorDomain::Domain));
    assert_identifier_names(
        &DeliveryStageErrorDomain::ALL,
        &domain_names,
        DeliveryStageErrorDomain::Domain,
        DeliveryStageErrorDomain::name,
        DeliveryStageErrorDomain::try_from_name,
    );
    assert_identifier_names(
        &DeliveryStageDisposition::ALL,
        &disposition_names,
        DeliveryStageErrorDomain::Disposition,
        DeliveryStageDisposition::name,
        DeliveryStageDisposition::try_from_name,
    );
    assert_identifier_names(
        &DeliveryStageCapabilityIdentifier::ALL,
        &capability_names,
        DeliveryStageErrorDomain::Capability,
        DeliveryStageCapabilityIdentifier::name,
        DeliveryStageCapabilityIdentifier::try_from_name,
    );
    assert_identifier_names(
        &DeliveryStageRecoveryAction::ALL,
        &recovery_names,
        DeliveryStageErrorDomain::RecoveryAction,
        DeliveryStageRecoveryAction::name,
        DeliveryStageRecoveryAction::try_from_name,
    );
    assert_identifier_names(
        &DeliveryStageRefusalKind::ALL,
        &refusal_kind_names,
        DeliveryStageErrorDomain::RefusalKind,
        DeliveryStageRefusalKind::name,
        DeliveryStageRefusalKind::try_from_name,
    );
} // closed_identifiers_spell_admit_and_refuse_names

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, CD-08, XA-04, BRANCH-IDENTIFIER-WIRE-CODE, BRANCH-IDENTIFIER-ADMIT-KNOWN-WIRE-CODE, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-WIRE-CODE
/// Contract: Every closed identifier assigns distinct nonzero 1..=N wire codes, round-trips via try_from_wire_code and TryFrom<u8>, and refuses 0_u8 and out-of-range codes with InvalidWireCode.
/// Arrange: ALL slices for all five full closed identifiers alongside invalid wire codes 0_u8, N+1, and u8::MAX.
/// Act: query wire_code(), admit valid codes, and submit invalid codes.
/// Assert: valid codes map bijectively to 1_u8..=N_u8 and invalid codes return InvalidWireCode with exact domain and wire_code.
#[test]
fn closed_identifiers_assign_admit_and_refuse_wire_codes() {
    // Arrange
    let zero_code = 0_u8;

    // Act
    let zero_refusal = DeliveryStageErrorDomain::try_from_wire_code(zero_code);

    // Assert
    assert_eq!(
        zero_refusal,
        Err(DeliveryStageErrorIdentifierError::InvalidWireCode {
            domain: DeliveryStageErrorDomain::Domain,
            wire_code: 0_u8,
        })
    );
    assert_identifier_wire_codes(
        &DeliveryStageErrorDomain::ALL,
        DeliveryStageErrorDomain::Domain,
        DeliveryStageErrorDomain::wire_code,
        DeliveryStageErrorDomain::try_from_wire_code,
    );
    assert_identifier_wire_codes(
        &DeliveryStageDisposition::ALL,
        DeliveryStageErrorDomain::Disposition,
        DeliveryStageDisposition::wire_code,
        DeliveryStageDisposition::try_from_wire_code,
    );
    assert_identifier_wire_codes(
        &DeliveryStageCapabilityIdentifier::ALL,
        DeliveryStageErrorDomain::Capability,
        DeliveryStageCapabilityIdentifier::wire_code,
        DeliveryStageCapabilityIdentifier::try_from_wire_code,
    );
    assert_identifier_wire_codes(
        &DeliveryStageRecoveryAction::ALL,
        DeliveryStageErrorDomain::RecoveryAction,
        DeliveryStageRecoveryAction::wire_code,
        DeliveryStageRecoveryAction::try_from_wire_code,
    );
    assert_identifier_wire_codes(
        &DeliveryStageRefusalKind::ALL,
        DeliveryStageErrorDomain::RefusalKind,
        DeliveryStageRefusalKind::wire_code,
        DeliveryStageRefusalKind::try_from_wire_code,
    );
} // closed_identifiers_assign_admit_and_refuse_wire_codes

/// Covers: XA-04, BRANCH-IDENTIFIER-ERROR-DISPLAY-AND-SOURCE
/// Contract: DeliveryStageErrorIdentifierError formats both UnrecognizedName and InvalidWireCode using DeliveryStageErrorDomain::name and returns None from std::error::Error::source.
/// Arrange: one UnrecognizedName error and one InvalidWireCode error across distinct domains.
/// Act: format both via Display and query std::error::Error::source().
/// Assert: Display outputs contain domain spellings and rejected inputs, and source() returns None for both.
#[test]
fn identifier_error_formats_display_and_returns_no_source() {
    // Arrange
    let name_err = DeliveryStageErrorIdentifierError::UnrecognizedName {
        domain: DeliveryStageErrorDomain::Capability,
        unrecognized_name: String::from("bad_capability"),
    };
    let code_err = DeliveryStageErrorIdentifierError::InvalidWireCode {
        domain: DeliveryStageErrorDomain::RefusalKind,
        wire_code: 0_u8,
    };

    // Act
    let name_display = format!("{name_err}");
    let code_display = format!("{code_err}");
    let name_source_is_none = name_err.source().is_none();
    let code_source_is_none = code_err.source().is_none();

    // Assert
    assert!(name_display.contains("capability"));
    assert!(name_display.contains("bad_capability"));
    assert!(code_display.contains("refusal_kind"));
    assert!(code_display.contains('0'));
    assert!(name_source_is_none);
    assert!(code_source_is_none);
} // identifier_error_formats_display_and_returns_no_source
