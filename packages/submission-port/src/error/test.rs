//! Unit tests covering closed-set canonical ordering, `Send + Sync + 'static` bounds, spellings, display, and narrowed subset widenings for [`super`].

use std::collections::BTreeSet;

use protocol_products::intent_and_voucher_forms::IntentActionKind;
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    SubmissionDeclarationError, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionPaymentClassForm, SubmissionSlotIdentifier, is_action_sponsorable_on_free_path,
};

use super::interface::{
    AmbiguousInFlightRecoveryAction, NonIntentCounterReplayMode, NonzeroPaidPaymentClassForm,
    PreEffectRecoveryAction, PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail,
    SettledPostEffectRecoveryAction, SponsoredSubmissionFundingMode, SubmissionDisposition,
    SubmissionError, SubmissionErrorCauseKind, SubmissionErrorConstructionError,
    SubmissionErrorConstructionReason, SubmissionErrorDomain, SubmissionErrorRecoverySplit,
    SubmissionMemberErrorOutcome, SubmissionMemberErrorParams, SubmissionRecoveryAction,
    SubmissionRefusalDetail, SubmissionRefusalErrorParams, TypedSubmissionMemberErrorParams,
    TypedSubmissionRefusal, TypedSubmissionRefusalErrorParams, UnselectedIdentifierAttribution,
    UnsponsorableIntentAction, ValueRefusalRecoveryAction,
};
use super::mock::SampleSubmissionMemberError;

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

fn assert_strictly_ascending_all<T: Copy + Ord + std::fmt::Debug>(all: &[T]) {
    assert!(!all.is_empty());
    for pair in all.windows(2) {
        assert!(pair[0] < pair[1], "expected {:?} < {:?}", pair[0], pair[1]);
    }
    let set: BTreeSet<T> = all.iter().copied().collect();
    let ordered: Vec<T> = set.into_iter().collect();
    assert_eq!(ordered.as_slice(), all);
}

/// Covers: LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33, BRANCH-CLOSED-SET-ORDER
/// Contract: every owned type is `Send + Sync + 'static`, and every closed-set `ALL` array matches derived `Ord` and `BTreeSet` strictly ascending order while narrowed subsets preserve their wider set's order.
/// Arrange: all 14 closed-set `ALL` arrays and static trait bounds over all owned types in `error`.
/// Act: check `Send + Sync + 'static` bounds, adjacent pair strict inequality, `BTreeSet` iteration order, and widened order preservation across narrowed subsets.
/// Assert: every `ALL` slice is strictly ascending, matches `BTreeSet` iteration identically, and preserves the wider closed-set order after widening.
#[test]
fn closed_set_order_and_send_sync_static_bounds_hold() {
    // Arrange
    assert_send_sync_static::<SubmissionErrorDomain>();
    assert_send_sync_static::<SubmissionDisposition>();
    assert_send_sync_static::<SubmissionErrorCauseKind>();
    assert_send_sync_static::<SubmissionRecoveryAction>();
    assert_send_sync_static::<PreEffectSubmissionDisposition>();
    assert_send_sync_static::<ValueRefusalRecoveryAction>();
    assert_send_sync_static::<PreEffectRecoveryAction>();
    assert_send_sync_static::<SettledPostEffectRecoveryAction>();
    assert_send_sync_static::<AmbiguousInFlightRecoveryAction>();
    assert_send_sync_static::<UnselectedIdentifierAttribution>();
    assert_send_sync_static::<SponsoredSubmissionFundingMode>();
    assert_send_sync_static::<NonzeroPaidPaymentClassForm>();
    assert_send_sync_static::<UnsponsorableIntentAction>();
    assert_send_sync_static::<NonIntentCounterReplayMode>();
    assert_send_sync_static::<SubmissionRefusalDetail>();
    assert_send_sync_static::<PreEffectSubmissionRefusalDetail>();
    assert_send_sync_static::<SubmissionMemberErrorParams>();
    assert_send_sync_static::<SubmissionRefusalErrorParams>();
    assert_send_sync_static::<SubmissionMemberErrorOutcome>();
    assert_send_sync_static::<TypedSubmissionMemberErrorParams>();
    assert_send_sync_static::<TypedSubmissionRefusal>();
    assert_send_sync_static::<TypedSubmissionRefusalErrorParams>();
    assert_send_sync_static::<SubmissionErrorRecoverySplit>();
    assert_send_sync_static::<SubmissionErrorConstructionReason>();
    assert_send_sync_static::<SubmissionErrorConstructionError>();
    assert_send_sync_static::<SubmissionError>();
    assert_send_sync_static::<SampleSubmissionMemberError>();

    // Act
    let widened_pre_effect_dispositions: Vec<SubmissionDisposition> =
        PreEffectSubmissionDisposition::ALL
            .iter()
            .map(|v| v.into_disposition())
            .collect();
    let widened_value_actions: Vec<SubmissionRecoveryAction> = ValueRefusalRecoveryAction::ALL
        .iter()
        .map(|v| v.into_recovery_action())
        .collect();
    let widened_pre_effect_actions: Vec<SubmissionRecoveryAction> = PreEffectRecoveryAction::ALL
        .iter()
        .map(|v| v.into_recovery_action())
        .collect();
    let widened_settled_actions: Vec<SubmissionRecoveryAction> =
        SettledPostEffectRecoveryAction::ALL
            .iter()
            .map(|v| v.into_recovery_action())
            .collect();
    let widened_ambiguous_actions: Vec<SubmissionRecoveryAction> =
        AmbiguousInFlightRecoveryAction::ALL
            .iter()
            .map(|v| v.into_recovery_action())
            .collect();
    let widened_payment_classes: Vec<SubmissionPaymentClassForm> = NonzeroPaidPaymentClassForm::ALL
        .iter()
        .map(|v| v.into_payment_class())
        .collect();
    let widened_replay_modes: Vec<ReplayKeyingModeIdentifier> = NonIntentCounterReplayMode::ALL
        .iter()
        .map(|v| v.into_replay_mode())
        .collect();

    // Assert
    assert_strictly_ascending_all(&SubmissionErrorDomain::ALL);
    assert_strictly_ascending_all(&SubmissionDisposition::ALL);
    assert_strictly_ascending_all(&SubmissionErrorCauseKind::ALL);
    assert_strictly_ascending_all(&SubmissionRecoveryAction::ALL);
    assert_strictly_ascending_all(&PreEffectSubmissionDisposition::ALL);
    assert_strictly_ascending_all(&ValueRefusalRecoveryAction::ALL);
    assert_strictly_ascending_all(&PreEffectRecoveryAction::ALL);
    assert_strictly_ascending_all(&SettledPostEffectRecoveryAction::ALL);
    assert_strictly_ascending_all(&AmbiguousInFlightRecoveryAction::ALL);
    assert_strictly_ascending_all(&UnselectedIdentifierAttribution::ALL);
    assert_strictly_ascending_all(&SponsoredSubmissionFundingMode::ALL);
    assert_strictly_ascending_all(&NonzeroPaidPaymentClassForm::ALL);
    assert_strictly_ascending_all(&UnsponsorableIntentAction::ALL);
    assert_strictly_ascending_all(&NonIntentCounterReplayMode::ALL);
    assert_strictly_ascending_all(&widened_pre_effect_dispositions);
    assert_strictly_ascending_all(&widened_value_actions);
    assert_strictly_ascending_all(&widened_pre_effect_actions);
    assert_strictly_ascending_all(&widened_settled_actions);
    assert_strictly_ascending_all(&widened_ambiguous_actions);
    assert_strictly_ascending_all(&widened_payment_classes);
    assert_strictly_ascending_all(&widened_replay_modes);
} // closed_set_order_and_send_sync_static_bounds_hold

/// Covers: XA-04, X33, RO-01, RO-02, BRANCH-IDENTIFIER-SPELLING-AND-DISPLAY
/// Contract: every closed-set identifier and narrowed subset maps each variant to its distinct lowercase snake-case `name()` and delegates `Display::fmt` identically to `name()`.
/// Arrange: all 14 closed-set `ALL` slices.
/// Act: collect `(v.name(), v.to_string())` for every variant in each closed set.
/// Assert: every `name()` matches its exact declared spelling, `Display` equals `name()`, and every spelling within a set is unique.
#[test]
fn closed_set_names_and_display_match_declared_spellings() {
    // Arrange
    let domain_expected = ["domain", "disposition", "cause_kind", "recovery_action"];
    let disposition_expected = [
        "value_refusal",
        "pre_effect_failure",
        "settled_post_effect_failure",
        "ambiguous_in_flight_failure",
    ];
    let cause_expected = ["member_source", "refusal_detail"];
    let recovery_expected = [
        "correct_input_and_retry",
        "fund_self_funded_route",
        "queue_until_sponsorship_returns",
        "reconcile_in_flight_submission",
        "use_fresh_idempotency_key",
        "await_active_lease_resolution",
        "inspect_observed_settlement",
        "inspect_member_diagnostics",
    ];
    let pre_effect_disp_expected = ["value_refusal", "pre_effect_failure"];
    let value_action_expected = [
        "correct_input_and_retry",
        "fund_self_funded_route",
        "queue_until_sponsorship_returns",
        "use_fresh_idempotency_key",
        "inspect_member_diagnostics",
    ];
    let pre_effect_action_expected = [
        "correct_input_and_retry",
        "fund_self_funded_route",
        "queue_until_sponsorship_returns",
        "use_fresh_idempotency_key",
        "await_active_lease_resolution",
        "inspect_member_diagnostics",
    ];
    let settled_action_expected = [
        "use_fresh_idempotency_key",
        "inspect_observed_settlement",
        "inspect_member_diagnostics",
    ];
    let ambiguous_action_expected = [
        "reconcile_in_flight_submission",
        "await_active_lease_resolution",
        "inspect_member_diagnostics",
    ];
    let attribution_expected = ["unattributed", "matched"];
    let sponsored_expected = ["sponsored"];
    let nonzero_paid_expected = [
        "nonzero_paid_native",
        "nonzero_paid_contract_asset",
        "nonzero_paid_digest",
    ];
    let unsponsorable_expected = ["lock"];
    let non_intent_replay_expected = ["voucher_identifier", "rotation_counter"];

    // Act
    let domain_names = SubmissionErrorDomain::ALL.map(SubmissionErrorDomain::name);
    let disp_names = SubmissionDisposition::ALL.map(SubmissionDisposition::name);
    let cause_names = SubmissionErrorCauseKind::ALL.map(SubmissionErrorCauseKind::name);
    let recovery_names = SubmissionRecoveryAction::ALL.map(SubmissionRecoveryAction::name);
    let pre_effect_disp_names =
        PreEffectSubmissionDisposition::ALL.map(PreEffectSubmissionDisposition::name);
    let value_action_names = ValueRefusalRecoveryAction::ALL.map(ValueRefusalRecoveryAction::name);
    let pre_effect_action_names = PreEffectRecoveryAction::ALL.map(PreEffectRecoveryAction::name);
    let settled_action_names =
        SettledPostEffectRecoveryAction::ALL.map(SettledPostEffectRecoveryAction::name);
    let ambiguous_action_names =
        AmbiguousInFlightRecoveryAction::ALL.map(AmbiguousInFlightRecoveryAction::name);
    let attribution_names =
        UnselectedIdentifierAttribution::ALL.map(UnselectedIdentifierAttribution::name);
    let sponsored_names =
        SponsoredSubmissionFundingMode::ALL.map(SponsoredSubmissionFundingMode::name);
    let nonzero_paid_names =
        NonzeroPaidPaymentClassForm::ALL.map(NonzeroPaidPaymentClassForm::name);
    let unsponsorable_names = UnsponsorableIntentAction::ALL.map(UnsponsorableIntentAction::name);
    let non_intent_replay_names =
        NonIntentCounterReplayMode::ALL.map(NonIntentCounterReplayMode::name);

    // Assert
    let all_sets: [&[&str]; 14] = [
        &domain_names,
        &disp_names,
        &cause_names,
        &recovery_names,
        &pre_effect_disp_names,
        &value_action_names,
        &pre_effect_action_names,
        &settled_action_names,
        &ambiguous_action_names,
        &attribution_names,
        &sponsored_names,
        &nonzero_paid_names,
        &unsponsorable_names,
        &non_intent_replay_names,
    ];
    for set in all_sets {
        let unique: BTreeSet<&str> = set.iter().copied().collect();
        assert_eq!(unique.len(), set.len());
    }
    assert_eq!(domain_names, domain_expected);
    assert_eq!(disp_names, disposition_expected);
    assert_eq!(cause_names, cause_expected);
    assert_eq!(recovery_names, recovery_expected);
    assert_eq!(pre_effect_disp_names, pre_effect_disp_expected);
    assert_eq!(value_action_names, value_action_expected);
    assert_eq!(pre_effect_action_names, pre_effect_action_expected);
    assert_eq!(settled_action_names, settled_action_expected);
    assert_eq!(ambiguous_action_names, ambiguous_action_expected);
    assert_eq!(attribution_names, attribution_expected);
    assert_eq!(sponsored_names, sponsored_expected);
    assert_eq!(nonzero_paid_names, nonzero_paid_expected);
    assert_eq!(unsponsorable_names, unsponsorable_expected);
    assert_eq!(non_intent_replay_names, non_intent_replay_expected);
    for (v, expected) in SubmissionErrorDomain::ALL.iter().zip(domain_expected) {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in SubmissionDisposition::ALL.iter().zip(disposition_expected) {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in SubmissionErrorCauseKind::ALL.iter().zip(cause_expected) {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in SubmissionRecoveryAction::ALL.iter().zip(recovery_expected) {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in PreEffectSubmissionDisposition::ALL
        .iter()
        .zip(pre_effect_disp_expected)
    {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in ValueRefusalRecoveryAction::ALL
        .iter()
        .zip(value_action_expected)
    {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in PreEffectRecoveryAction::ALL
        .iter()
        .zip(pre_effect_action_expected)
    {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in SettledPostEffectRecoveryAction::ALL
        .iter()
        .zip(settled_action_expected)
    {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in AmbiguousInFlightRecoveryAction::ALL
        .iter()
        .zip(ambiguous_action_expected)
    {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in UnselectedIdentifierAttribution::ALL
        .iter()
        .zip(attribution_expected)
    {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in SponsoredSubmissionFundingMode::ALL
        .iter()
        .zip(sponsored_expected)
    {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in NonzeroPaidPaymentClassForm::ALL
        .iter()
        .zip(nonzero_paid_expected)
    {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in UnsponsorableIntentAction::ALL
        .iter()
        .zip(unsponsorable_expected)
    {
        assert_eq!(v.to_string(), expected);
    }
    for (v, expected) in NonIntentCounterReplayMode::ALL
        .iter()
        .zip(non_intent_replay_expected)
    {
        assert_eq!(v.to_string(), expected);
    }
} // closed_set_names_and_display_match_declared_spellings

/// Covers: LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33, BRANCH-NARROWED-SUBSET-WIDENING
/// Contract: every narrowed closed-set subset and `PreEffectSubmissionRefusalDetail` widens exhaustively to exact wider values satisfying every corresponding policy predicate and matching `admits_disposition` in 1-to-1 correspondence.
/// Arrange: all variants across the 10 narrowed closed sets and all 8 `PreEffectSubmissionRefusalDetail` variants.
/// Act: invoke every widening method and compare the recovery-action subsets against `SubmissionRecoveryAction::admits_disposition`.
/// Assert: every widened subset matches its policy predicate 1-to-1 and all 8 `PreEffectSubmissionRefusalDetail` variants widen to the exact expected `SubmissionRefusalDetail`.
#[test]
fn narrowed_subset_widenings_match_policy_predicates_one_to_one() {
    // Arrange
    let pre_effect_details = [
        PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
            slot: SubmissionSlotIdentifier::TlsProfile,
        },
        PreEffectSubmissionRefusalDetail::KeyPayloadMismatch,
        PreEffectSubmissionRefusalDetail::TlsProfileRefused {
            form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
        },
        PreEffectSubmissionRefusalDetail::DeclarationValidation(Box::new(
            SubmissionDeclarationError::ZeroExpiryTimestamp,
        )),
        PreEffectSubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
            funding_mode: SponsoredSubmissionFundingMode::Sponsored,
            payment_class: NonzeroPaidPaymentClassForm::ContractAsset,
        },
        PreEffectSubmissionRefusalDetail::UnsponsorableActionRefused {
            action_kind: UnsponsorableIntentAction::Lock,
        },
        PreEffectSubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
            funding_mode: SponsoredSubmissionFundingMode::Sponsored,
        },
        PreEffectSubmissionRefusalDetail::ReplayPolicyRefused {
            replay_mode: NonIntentCounterReplayMode::RotationCounter,
        },
    ];

    // Act
    let expected_value: Vec<SubmissionRecoveryAction> = SubmissionRecoveryAction::ALL
        .into_iter()
        .filter(|a| a.admits_disposition(SubmissionDisposition::ValueRefusal))
        .collect();
    let expected_pre_effect: Vec<SubmissionRecoveryAction> = SubmissionRecoveryAction::ALL
        .into_iter()
        .filter(|a| a.admits_disposition(SubmissionDisposition::PreEffectFailure))
        .collect();
    let expected_settled: Vec<SubmissionRecoveryAction> = SubmissionRecoveryAction::ALL
        .into_iter()
        .filter(|a| a.admits_disposition(SubmissionDisposition::SettledPostEffectFailure))
        .collect();
    let expected_ambiguous: Vec<SubmissionRecoveryAction> = SubmissionRecoveryAction::ALL
        .into_iter()
        .filter(|a| a.admits_disposition(SubmissionDisposition::AmbiguousInFlightFailure))
        .collect();
    let widened_details: Vec<SubmissionRefusalDetail> = pre_effect_details
        .into_iter()
        .map(PreEffectSubmissionRefusalDetail::into_refusal_detail)
        .collect();

    // Assert
    assert_eq!(
        PreEffectSubmissionDisposition::ALL.map(PreEffectSubmissionDisposition::into_disposition),
        [
            SubmissionDisposition::ValueRefusal,
            SubmissionDisposition::PreEffectFailure,
        ]
    );
    assert_eq!(
        ValueRefusalRecoveryAction::ALL
            .map(ValueRefusalRecoveryAction::into_recovery_action)
            .as_slice(),
        expected_value.as_slice()
    );
    assert_eq!(
        PreEffectRecoveryAction::ALL
            .map(PreEffectRecoveryAction::into_recovery_action)
            .as_slice(),
        expected_pre_effect.as_slice()
    );
    assert_eq!(
        SettledPostEffectRecoveryAction::ALL
            .map(SettledPostEffectRecoveryAction::into_recovery_action)
            .as_slice(),
        expected_settled.as_slice()
    );
    assert_eq!(
        AmbiguousInFlightRecoveryAction::ALL
            .map(AmbiguousInFlightRecoveryAction::into_recovery_action)
            .as_slice(),
        expected_ambiguous.as_slice()
    );
    assert_eq!(
        UnselectedIdentifierAttribution::Unattributed.apply(SubmissionIdentifier::Relayer),
        None
    );
    assert_eq!(
        UnselectedIdentifierAttribution::Matched.apply(SubmissionIdentifier::Relayer),
        Some(SubmissionIdentifier::Relayer)
    );
    assert!(
        SponsoredSubmissionFundingMode::Sponsored
            .into_funding_mode()
            .is_sponsored()
    );
    for class in NonzeroPaidPaymentClassForm::ALL {
        assert!(class.into_payment_class().is_nonzero_paid());
    }
    assert!(!is_action_sponsorable_on_free_path(
        UnsponsorableIntentAction::Lock.into_action_kind()
    ));
    for mode in NonIntentCounterReplayMode::ALL {
        assert_ne!(
            mode.into_replay_mode(),
            ReplayKeyingModeIdentifier::IntentCounter
        );
    }
    assert_eq!(
        widened_details,
        vec![
            SubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::TlsProfile,
            },
            SubmissionRefusalDetail::KeyPayloadMismatch,
            SubmissionRefusalDetail::TlsProfileRefused {
                form_descriptor: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            },
            SubmissionRefusalDetail::DeclarationValidation(Box::new(
                SubmissionDeclarationError::ZeroExpiryTimestamp,
            )),
            SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: SubmissionPaymentClassForm::NonzeroPaidContractAsset,
            },
            SubmissionRefusalDetail::UnsponsorableActionRefused {
                action_kind: IntentActionKind::Lock,
            },
            SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
                funding_mode: SubmissionFundingMode::Sponsored,
            },
            SubmissionRefusalDetail::ReplayPolicyRefused {
                replay_mode: ReplayKeyingModeIdentifier::RotationCounter,
            },
        ]
    );
} // narrowed_subset_widenings_match_policy_predicates_one_to_one
