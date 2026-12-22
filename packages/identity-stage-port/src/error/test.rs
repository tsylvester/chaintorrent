//! Unit tests proving closed-set ordering, canonical spellings, boundary admission, and disposition narrowings in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::single_use_wrapper::{PublicSingleUseMaterialKind, SingleUseFormDescriptor};
use protocol_products::envelope_and_pop_forms::WrapCoinsFormDescriptor;
use protocol_products::intent_and_voucher_forms::SignedIntentFormDescriptor;

use crate::declaration::{
    IdentityStageIdentifier, IdentityStageInputSlot, IdentityStageOperationKind,
};

use super::interface::{
    IdentityStageDisposition, IdentityStageDispositionNarrowing, IdentityStageErrorDomain,
    IdentityStageErrorIdentifierError, IdentityStageFailedCapability,
    IdentityStagePostEffectDisposition, IdentityStagePostEffectMemberOutcome,
    IdentityStagePreEffectDisposition, IdentityStagePreEffectRecoveryAction,
    IdentityStagePreEffectRefusalDetail, IdentityStageRecoveryAction,
    IdentityStageRefusalDetailKind, IdentityStageSettledRecoveryAction,
    IdentityStageUnconsumedInputForm,
};
use super::mock::{
    UnknownIdentityStageErrorIdentifierParamsOverrides, build_identity_stage_error_identifier_error,
};

struct ClosedSetAudit {
    domain: IdentityStageErrorDomain,
    all_len: usize,
    adjacent_ascending: bool,
    btreeset_matches_all: bool,
    all_names_valid_snake_case: bool,
    distinct_name_count: usize,
    all_try_from_name_round_trip: bool,
    all_try_from_trait_round_trip: bool,
    unknown_name_err: Option<IdentityStageErrorIdentifierError>,
    unknown_trait_err: Option<IdentityStageErrorIdentifierError>,
}

fn evaluate_closed_set_contract<T>(
    all: &[T],
    domain: IdentityStageErrorDomain,
    name_fn: fn(T) -> &'static str,
    try_from_name_fn: fn(&str) -> Result<T, IdentityStageErrorIdentifierError>,
    unknown: &'static str,
) -> ClosedSetAudit
where
    T: Copy + Ord + TryFrom<&'static str, Error = IdentityStageErrorIdentifierError>,
{
    let adjacent_ascending = all.windows(2).all(|pair| pair[0] < pair[1]);
    let collected: Vec<T> = all
        .iter()
        .copied()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    let btreeset_matches_all = collected.as_slice() == all;
    let mut distinct_names = BTreeSet::new();
    let mut all_names_valid_snake_case = true;
    let mut all_try_from_name_round_trip = true;
    let mut all_try_from_trait_round_trip = true;
    for &variant in all {
        let spelling = name_fn(variant);
        if spelling.is_empty()
            || !spelling
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            all_names_valid_snake_case = false;
        }
        distinct_names.insert(spelling);
        if try_from_name_fn(spelling) != Ok(variant) {
            all_try_from_name_round_trip = false;
        }
        if T::try_from(spelling) != Ok(variant) {
            all_try_from_trait_round_trip = false;
        }
    }
    ClosedSetAudit {
        domain,
        all_len: all.len(),
        adjacent_ascending,
        btreeset_matches_all,
        all_names_valid_snake_case,
        distinct_name_count: distinct_names.len(),
        all_try_from_name_round_trip,
        all_try_from_trait_round_trip,
        unknown_name_err: try_from_name_fn(unknown).err(),
        unknown_trait_err: T::try_from(unknown).err(),
    }
}

macro_rules! audit_closed_set {
    ($ty:ty, $domain:ident, $unknown:expr) => {
        evaluate_closed_set_contract(
            &<$ty>::ALL,
            IdentityStageErrorDomain::$domain,
            <$ty>::name,
            <$ty>::try_from_name,
            $unknown,
        )
    };
}

/// Covers: IW-01, IW-02, IW-03, IW-04, IW-05, IW-06, IW-07, EC-04, XA-04, X33, BRANCH-CLOSED-SET-ORDER, BRANCH-IDENTIFIER-SPELLING, BRANCH-IDENTIFIER-ADMIT-KNOWN-NAME, BRANCH-IDENTIFIER-REFUSE-UNKNOWN-NAME
/// Contract: all 9 parameterless closed identifier and policy enums expose strictly ascending ALL matching BTreeSet iteration, distinct lowercase snake-case spellings, round-tripping try_from_name and TryFrom<&str>, and fail-closed IdentityStageErrorIdentifierError on unknown spellings; all 4 parameterized closed enums order deterministically by variant then field.
/// Arrange: all 9 parameterless closed enums, an unrecognized boundary spelling, narrowed-vs-widened Ord pairs, and variant plus single-field pairs for all 4 parameterized closed enums.
/// Act: audit all 9 closed sets for ordering, spelling, known admission, and unknown refusal, and compare widened parent order plus parameterized enum variant and field pairs.
/// Assert: every closed set passes ascending Ord, BTreeSet parity, distinct lowercase snake-case spellings, exact admission and refusal errors, widened parent Ord parity, and strict parameterized enum ordering.
#[test]
fn closed_error_identifier_and_policy_sets_enforce_canonical_order_spellings_and_admission() {
    // Arrange
    let unknown = "not_a_valid_identity_stage_error_spelling";
    let narrowing_variants = [
        IdentityStageDispositionNarrowing::BeforeCustody(
            IdentityStagePreEffectDisposition::ValueRefusal,
        ),
        IdentityStageDispositionNarrowing::BeforeCustody(
            IdentityStagePreEffectDisposition::PreEffectFailure,
        ),
        IdentityStageDispositionNarrowing::SettledOrInFlight(
            IdentityStagePostEffectDisposition::SettledPostEffect,
        ),
        IdentityStageDispositionNarrowing::SettledOrInFlight(
            IdentityStagePostEffectDisposition::AmbiguousInFlight,
        ),
    ];
    let pre_refusal_variants = [
        IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: IdentityStageOperationKind::BindIdentity,
            expected_slot: IdentityStageInputSlot::Principal,
        },
        IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: IdentityStageOperationKind::BindIdentity,
            expected_slot: IdentityStageInputSlot::SignedIntent,
        },
        IdentityStagePreEffectRefusalDetail::UnselectedIdentifier {
            identifier: IdentityStageIdentifier::AccountLifecycle,
        },
        IdentityStagePreEffectRefusalDetail::KeyPayloadMismatch,
        IdentityStagePreEffectRefusalDetail::LiveLeaseConflictBeforeCustody,
    ];
    let post_member_variants = [
        IdentityStagePostEffectMemberOutcome::SettledPostEffect {
            recovery_action: IdentityStageSettledRecoveryAction::VerifyCustodyAndRollback,
        },
        IdentityStagePostEffectMemberOutcome::SettledPostEffect {
            recovery_action: IdentityStageSettledRecoveryAction::UseExistingSettledOutput,
        },
        IdentityStagePostEffectMemberOutcome::AmbiguousInFlight,
    ];
    let unconsumed_form_variants = [
        IdentityStageUnconsumedInputForm::None,
        IdentityStageUnconsumedInputForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712),
        IdentityStageUnconsumedInputForm::SignedIntent(SignedIntentFormDescriptor::PqNativeMlDsa87),
        IdentityStageUnconsumedInputForm::PairwisePairing {
            pairwise_wrap_coins: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            presence_confirmation: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            },
        },
        IdentityStageUnconsumedInputForm::PairwisePairing {
            pairwise_wrap_coins: WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
            presence_confirmation: SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            },
        },
    ];

    // Act
    let audits = [
        audit_closed_set!(IdentityStageErrorDomain, Domain, unknown),
        audit_closed_set!(IdentityStageDisposition, Disposition, unknown),
        audit_closed_set!(
            IdentityStagePreEffectDisposition,
            PreEffectDisposition,
            unknown
        ),
        audit_closed_set!(
            IdentityStagePostEffectDisposition,
            PostEffectDisposition,
            unknown
        ),
        audit_closed_set!(IdentityStageFailedCapability, FailedCapability, unknown),
        audit_closed_set!(IdentityStageRecoveryAction, RecoveryAction, unknown),
        audit_closed_set!(
            IdentityStagePreEffectRecoveryAction,
            PreEffectRecoveryAction,
            unknown
        ),
        audit_closed_set!(
            IdentityStageSettledRecoveryAction,
            SettledRecoveryAction,
            unknown
        ),
        audit_closed_set!(IdentityStageRefusalDetailKind, RefusalDetailKind, unknown),
    ];

    // Assert
    for audit in audits {
        assert!(audit.all_len > 0);
        assert!(audit.adjacent_ascending);
        assert!(audit.btreeset_matches_all);
        assert!(audit.all_names_valid_snake_case);
        assert_eq!(audit.distinct_name_count, audit.all_len);
        assert!(audit.all_try_from_name_round_trip);
        assert!(audit.all_try_from_trait_round_trip);
        let expected_err = build_identity_stage_error_identifier_error(
            UnknownIdentityStageErrorIdentifierParamsOverrides {
                domain: Some(audit.domain),
                unrecognized_name: Some(unknown.to_owned()),
            },
        );
        assert_eq!(audit.unknown_name_err, Some(expected_err.clone()));
        assert_eq!(audit.unknown_trait_err, Some(expected_err));
    }
    assert_eq!(
        IdentityStagePostEffectDisposition::SettledPostEffect.name(),
        "settled_post_effect"
    );
    assert_eq!(
        IdentityStagePostEffectDisposition::AmbiguousInFlight.name(),
        "ambiguous_in_flight"
    );
    assert!(
        IdentityStagePreEffectDisposition::ALL
            .windows(2)
            .all(|pair| pair[0].into_disposition() < pair[1].into_disposition())
    );
    assert!(
        IdentityStagePostEffectDisposition::ALL
            .windows(2)
            .all(|pair| pair[0].into_disposition() < pair[1].into_disposition())
    );
    assert!(
        IdentityStagePreEffectRecoveryAction::ALL
            .windows(2)
            .all(|pair| pair[0].into_recovery_action() < pair[1].into_recovery_action())
    );
    assert!(
        IdentityStageSettledRecoveryAction::ALL
            .windows(2)
            .all(|pair| pair[0].into_recovery_action() < pair[1].into_recovery_action())
    );
    assert!(narrowing_variants.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(
        pre_refusal_variants
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        post_member_variants
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
    assert!(
        unconsumed_form_variants
            .windows(2)
            .all(|pair| pair[0] < pair[1])
    );
} // closed_error_identifier_and_policy_sets_enforce_canonical_order_spellings_and_admission

/// Covers: IW-04, IW-05, XA-04, BRANCH-DISPOSITION-PRE-EFFECT-NARROWING, BRANCH-DISPOSITION-POST-EFFECT-NARROWING
/// Contract: IdentityStageDisposition reports permits_unconsumed_input_recovery as true solely on ValueRefusal and PreEffectFailure, narrows pre-effect variants to BeforeCustody and post-effect variants to SettledOrInFlight, and widens losslessly back via into_disposition.
/// Arrange: table pairing all 4 IdentityStageDisposition variants with their expected recovery-eligibility bit and narrowed IdentityStageDispositionNarrowing arm.
/// Act: evaluate permits_unconsumed_input_recovery(), into_narrowing(), and into_disposition() across all 4 variants and both narrowed enums.
/// Assert: every variant matches its expected eligibility bit, narrowed variant, and lossless widened IdentityStageDisposition.
#[test]
fn disposition_narrowing_and_widening_partition_pre_effect_from_post_effect_losslessly() {
    // Arrange
    let cases = [
        (
            "value_refusal_BRANCH-DISPOSITION-PRE-EFFECT-NARROWING",
            IdentityStageDisposition::ValueRefusal,
            true,
            IdentityStageDispositionNarrowing::BeforeCustody(
                IdentityStagePreEffectDisposition::ValueRefusal,
            ),
        ),
        (
            "pre_effect_failure_BRANCH-DISPOSITION-PRE-EFFECT-NARROWING",
            IdentityStageDisposition::PreEffectFailure,
            true,
            IdentityStageDispositionNarrowing::BeforeCustody(
                IdentityStagePreEffectDisposition::PreEffectFailure,
            ),
        ),
        (
            "settled_post_effect_BRANCH-DISPOSITION-POST-EFFECT-NARROWING",
            IdentityStageDisposition::SettledPostEffectFailure,
            false,
            IdentityStageDispositionNarrowing::SettledOrInFlight(
                IdentityStagePostEffectDisposition::SettledPostEffect,
            ),
        ),
        (
            "ambiguous_in_flight_BRANCH-DISPOSITION-POST-EFFECT-NARROWING",
            IdentityStageDisposition::AmbiguousInFlightFailure,
            false,
            IdentityStageDispositionNarrowing::SettledOrInFlight(
                IdentityStagePostEffectDisposition::AmbiguousInFlight,
            ),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|&(_, disposition, _, _)| {
            let permits = disposition.permits_unconsumed_input_recovery();
            let narrowed = disposition.into_narrowing();
            let widened = narrowed.into_disposition();
            (permits, narrowed, widened)
        })
        .collect();

    // Assert
    for (
        (case_name, disposition, expected_permits, expected_narrowing),
        (permits, narrowed, widened),
    ) in cases.into_iter().zip(results)
    {
        assert_eq!(permits, expected_permits, "case {case_name}");
        assert_eq!(narrowed, expected_narrowing, "case {case_name}");
        assert_eq!(widened, disposition, "case {case_name}");
    }
} // disposition_narrowing_and_widening_partition_pre_effect_from_post_effect_losslessly
