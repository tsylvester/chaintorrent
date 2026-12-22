//! Unit tests proving infallible typed-state constructors (`SubmissionError::from_typed_member_source` and `SubmissionError::from_typed_refusal`) for [`super`].

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::intent_and_voucher_forms::{
    IntentActionKind, SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};
use protocol_products::key_commitment::{
    ReplayKeyingModeIdentifier, TlsProfileDescriptorFormDescriptor,
};

use crate::declaration::{
    SubmissionDeclarationError, SubmissionFundingMode, SubmissionIdentifier,
    SubmissionPaymentClassForm, SubmissionSlotIdentifier,
};

use super::interface::{
    AmbiguousInFlightRecoveryAction, NonIntentCounterReplayMode, NonzeroPaidPaymentClassForm,
    PreEffectRecoveryAction, PreEffectSubmissionDisposition, PreEffectSubmissionRefusalDetail,
    SettledPostEffectRecoveryAction, SponsoredSubmissionFundingMode, SubmissionDisposition,
    SubmissionError, SubmissionErrorCauseKind, SubmissionMemberErrorOutcome,
    SubmissionRecoveryAction, SubmissionRefusalDetail, TypedSubmissionRefusal,
    UnselectedIdentifierAttribution, UnsponsorableIntentAction, ValueRefusalRecoveryAction,
};
use super::mock::{
    SampleSubmissionMemberError, SampleSubmissionMemberErrorOverrides,
    TypedSubmissionMemberErrorParamsOverrides, TypedSubmissionRefusalErrorParamsOverrides,
    build_sample_submission_member_error, build_typed_submission_member_error_params,
    build_typed_submission_refusal_error_params,
};

/// Covers: XA-04, X33, BRANCH-TYPED-MEMBER-ERROR-INFALLIBLE
/// Contract: `SubmissionError::from_typed_member_source` infallibly maps all 4 `SubmissionMemberErrorOutcome` arms to uniquely owned `SubmissionError` values carrying the narrowed recovery action, opaque source, and pre-effect intent.
/// Arrange: `TypedSubmissionMemberErrorParams` for `ValueRefusal`, `PreEffectFailure`, `SettledPostEffectFailure`, and `AmbiguousInFlightFailure`.
/// Act: invoke `SubmissionError::from_typed_member_source` across all 4 arms.
/// Assert: each resulting `SubmissionError` has exact disposition, identifier, recovery action, downcastable opaque member error, and expected single-use intent.
#[test]
fn from_typed_member_source_constructs_all_four_arms_infallibly() {
    // Arrange
    let outcomes = [
        (
            SubmissionDisposition::ValueRefusal,
            SubmissionRecoveryAction::FundSelfFundedRoute,
            true,
            SubmissionMemberErrorOutcome::ValueRefusal {
                recovery_action: ValueRefusalRecoveryAction::FundSelfFundedRoute,
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            },
        ),
        (
            SubmissionDisposition::PreEffectFailure,
            SubmissionRecoveryAction::AwaitActiveLeaseResolution,
            false,
            SubmissionMemberErrorOutcome::PreEffectFailure {
                recovery_action: PreEffectRecoveryAction::AwaitActiveLeaseResolution,
                unconsumed_signed_intent: None,
            },
        ),
        (
            SubmissionDisposition::SettledPostEffectFailure,
            SubmissionRecoveryAction::UseFreshIdempotencyKey,
            false,
            SubmissionMemberErrorOutcome::SettledPostEffectFailure {
                recovery_action: SettledPostEffectRecoveryAction::UseFreshIdempotencyKey,
            },
        ),
        (
            SubmissionDisposition::AmbiguousInFlightFailure,
            SubmissionRecoveryAction::InspectMemberDiagnostics,
            false,
            SubmissionMemberErrorOutcome::AmbiguousInFlightFailure {
                recovery_action: AmbiguousInFlightRecoveryAction::InspectMemberDiagnostics,
            },
        ),
    ];

    for (expected_disp, expected_action, has_intent, outcome) in outcomes {
        let member = build_sample_submission_member_error(SampleSubmissionMemberErrorOverrides {
            label: Some(format!("typed-{}", expected_disp.name())),
        });
        let expected_intent = has_intent.then(|| {
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default())
        });
        let params =
            build_typed_submission_member_error_params(TypedSubmissionMemberErrorParamsOverrides {
                identifier: Some(SubmissionIdentifier::Paymaster),
                member_source: Some(Box::new(member.clone())),
                outcome: Some(outcome),
            });

        // Act
        let err = SubmissionError::from_typed_member_source(params);

        // Assert
        assert_eq!(err.disposition(), expected_disp);
        assert_eq!(err.identifier(), Some(SubmissionIdentifier::Paymaster));
        assert_eq!(err.cause_kind(), SubmissionErrorCauseKind::MemberSource);
        assert_eq!(err.recovery_action(), expected_action);
        assert_eq!(err.has_unconsumed_signed_intent(), has_intent);
        assert_eq!(
            err.downcast_member_source::<SampleSubmissionMemberError>(),
            Some(&member)
        );
        assert_eq!(err.into_unconsumed_signed_intent(), expected_intent);
    }
} // from_typed_member_source_constructs_all_four_arms_infallibly

/// Covers: LC-13, LC07, RO-01, RO-02, XA-04, XA-11, X33, BRANCH-TYPED-REFUSAL-PRE-EFFECT-AND-UNSELECTED, BRANCH-TYPED-REFUSAL-LEASE-AND-SETTLED
/// Contract: `SubmissionError::from_typed_refusal` infallibly constructs `SubmissionError` across all `TypedSubmissionRefusal` arms (`PreEffect` for all 8 details, `UnselectedIdentifier` under both attributions, `PreEffectLiveLeaseConflict`, `AmbiguousLiveLeaseConflict`, `ReplayedFailure`, and `AlreadyClaimedSingleUseOutput`).
/// Arrange: typed refusal parameters built via `build_typed_submission_refusal_error_params` covering all 8 `PreEffectSubmissionRefusalDetail` variants, both `UnselectedIdentifierAttribution` modes, and all 4 lease/settled arms.
/// Act: invoke `SubmissionError::from_typed_refusal` on each typed refusal.
/// Assert: every resulting `SubmissionError` matches independently stated expected disposition, route attribution, refusal detail, recovery action, and single-use recovery state.
#[test]
fn from_typed_refusal_constructs_every_pre_effect_unselected_lease_and_settled_arm() {
    // Arrange
    let pre_effect_cases = [
        (
            PreEffectSubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::QuotaAllowance,
            },
            SubmissionRefusalDetail::ReceiptFormRefusal {
                slot: SubmissionSlotIdentifier::QuotaAllowance,
            },
            SubmissionRecoveryAction::CorrectInputAndRetry,
        ),
        (
            PreEffectSubmissionRefusalDetail::KeyPayloadMismatch,
            SubmissionRefusalDetail::KeyPayloadMismatch,
            SubmissionRecoveryAction::UseFreshIdempotencyKey,
        ),
        (
            PreEffectSubmissionRefusalDetail::TlsProfileRefused {
                form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            SubmissionRefusalDetail::TlsProfileRefused {
                form_descriptor: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            SubmissionRecoveryAction::CorrectInputAndRetry,
        ),
        (
            PreEffectSubmissionRefusalDetail::DeclarationValidation(Box::new(
                SubmissionDeclarationError::ZeroExpiryTimestamp,
            )),
            SubmissionRefusalDetail::DeclarationValidation(Box::new(
                SubmissionDeclarationError::ZeroExpiryTimestamp,
            )),
            SubmissionRecoveryAction::CorrectInputAndRetry,
        ),
        (
            PreEffectSubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
                funding_mode: SponsoredSubmissionFundingMode::Sponsored,
                payment_class: NonzeroPaidPaymentClassForm::Native,
            },
            SubmissionRefusalDetail::NonzeroPaidSponsorshipRefused {
                funding_mode: SubmissionFundingMode::Sponsored,
                payment_class: SubmissionPaymentClassForm::NonzeroPaidNative,
            },
            SubmissionRecoveryAction::FundSelfFundedRoute,
        ),
        (
            PreEffectSubmissionRefusalDetail::UnsponsorableActionRefused {
                action_kind: UnsponsorableIntentAction::Lock,
            },
            SubmissionRefusalDetail::UnsponsorableActionRefused {
                action_kind: IntentActionKind::Lock,
            },
            SubmissionRecoveryAction::FundSelfFundedRoute,
        ),
        (
            PreEffectSubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
                funding_mode: SponsoredSubmissionFundingMode::Sponsored,
            },
            SubmissionRefusalDetail::SponsorshipBudgetOrQuotaRefused {
                funding_mode: SubmissionFundingMode::Sponsored,
            },
            SubmissionRecoveryAction::QueueUntilSponsorshipReturns,
        ),
        (
            PreEffectSubmissionRefusalDetail::ReplayPolicyRefused {
                replay_mode: NonIntentCounterReplayMode::VoucherIdentifier,
            },
            SubmissionRefusalDetail::ReplayPolicyRefused {
                replay_mode: ReplayKeyingModeIdentifier::VoucherIdentifier,
            },
            SubmissionRecoveryAction::CorrectInputAndRetry,
        ),
    ];
    let observed = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let unselected_none_params =
        build_typed_submission_refusal_error_params(TypedSubmissionRefusalErrorParamsOverrides {
            refusal: Some(TypedSubmissionRefusal::UnselectedIdentifier {
                disposition: PreEffectSubmissionDisposition::ValueRefusal,
                identifier: SubmissionIdentifier::Relayer,
                attribution: UnselectedIdentifierAttribution::Unattributed,
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            }),
        });
    let unselected_matched_params =
        build_typed_submission_refusal_error_params(TypedSubmissionRefusalErrorParamsOverrides {
            refusal: Some(TypedSubmissionRefusal::UnselectedIdentifier {
                disposition: PreEffectSubmissionDisposition::PreEffectFailure,
                identifier: SubmissionIdentifier::Relayer,
                attribution: UnselectedIdentifierAttribution::Matched,
                unconsumed_signed_intent: None,
            }),
        });
    let pre_lease_params =
        build_typed_submission_refusal_error_params(TypedSubmissionRefusalErrorParamsOverrides {
            refusal: Some(TypedSubmissionRefusal::PreEffectLiveLeaseConflict {
                identifier: Some(SubmissionIdentifier::SelfFunded),
                unconsumed_signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides::default(),
                )),
            }),
        });
    let ambig_lease_params =
        build_typed_submission_refusal_error_params(TypedSubmissionRefusalErrorParamsOverrides {
            refusal: Some(TypedSubmissionRefusal::AmbiguousLiveLeaseConflict { identifier: None }),
        });
    let replayed_params =
        build_typed_submission_refusal_error_params(TypedSubmissionRefusalErrorParamsOverrides {
            refusal: Some(TypedSubmissionRefusal::ReplayedFailure {
                identifier: Some(SubmissionIdentifier::SelfFunded),
                outcome: Box::new(observed.clone()),
            }),
        });
    let claimed_params =
        build_typed_submission_refusal_error_params(TypedSubmissionRefusalErrorParamsOverrides {
            refusal: Some(TypedSubmissionRefusal::AlreadyClaimedSingleUseOutput {
                identifier: Some(SubmissionIdentifier::Paymaster),
            }),
        });

    // Act
    let pre_effect_results: Vec<(
        SubmissionRefusalDetail,
        SubmissionRecoveryAction,
        SubmissionError,
    )> = pre_effect_cases
        .into_iter()
        .map(|(detail, expected_detail, expected_action)| {
            let params = build_typed_submission_refusal_error_params(
                TypedSubmissionRefusalErrorParamsOverrides {
                    refusal: Some(TypedSubmissionRefusal::PreEffect {
                        disposition: PreEffectSubmissionDisposition::ValueRefusal,
                        identifier: Some(SubmissionIdentifier::Paymaster),
                        detail,
                        unconsumed_signed_intent: Some(build_signed_intent_product(
                            SignedIntentConstructorParamsOverrides::default(),
                        )),
                    }),
                },
            );
            let err = SubmissionError::from_typed_refusal(params);
            (expected_detail, expected_action, err)
        })
        .collect();
    let unselected_none = SubmissionError::from_typed_refusal(unselected_none_params);
    let unselected_matched = SubmissionError::from_typed_refusal(unselected_matched_params);
    let pre_lease = SubmissionError::from_typed_refusal(pre_lease_params);
    let ambig_lease = SubmissionError::from_typed_refusal(ambig_lease_params);
    let replayed = SubmissionError::from_typed_refusal(replayed_params);
    let claimed = SubmissionError::from_typed_refusal(claimed_params);

    // Assert
    for (expected_detail, expected_action, err) in pre_effect_results {
        assert_eq!(err.disposition(), SubmissionDisposition::ValueRefusal);
        assert_eq!(err.identifier(), Some(SubmissionIdentifier::Paymaster));
        assert_eq!(err.refusal_detail(), Some(&expected_detail));
        assert_eq!(err.recovery_action(), expected_action);
        assert!(err.has_unconsumed_signed_intent());
    }
    assert_eq!(
        unselected_none.disposition(),
        SubmissionDisposition::ValueRefusal
    );
    assert_eq!(unselected_none.identifier(), None);
    assert_eq!(
        unselected_none.refusal_detail(),
        Some(&SubmissionRefusalDetail::UnselectedIdentifier {
            identifier: SubmissionIdentifier::Relayer,
        })
    );
    assert_eq!(
        unselected_none.recovery_action(),
        SubmissionRecoveryAction::CorrectInputAndRetry
    );
    assert!(unselected_none.has_unconsumed_signed_intent());
    assert_eq!(
        unselected_matched.disposition(),
        SubmissionDisposition::PreEffectFailure
    );
    assert_eq!(
        unselected_matched.identifier(),
        Some(SubmissionIdentifier::Relayer)
    );
    assert_eq!(
        unselected_matched.refusal_detail(),
        Some(&SubmissionRefusalDetail::UnselectedIdentifier {
            identifier: SubmissionIdentifier::Relayer,
        })
    );
    assert_eq!(
        unselected_matched.recovery_action(),
        SubmissionRecoveryAction::CorrectInputAndRetry
    );
    assert!(!unselected_matched.has_unconsumed_signed_intent());

    assert_eq!(
        pre_lease.disposition(),
        SubmissionDisposition::PreEffectFailure
    );
    assert_eq!(
        pre_lease.identifier(),
        Some(SubmissionIdentifier::SelfFunded)
    );
    assert_eq!(
        pre_lease.refusal_detail(),
        Some(&SubmissionRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(
        pre_lease.recovery_action(),
        SubmissionRecoveryAction::AwaitActiveLeaseResolution
    );
    assert!(pre_lease.has_unconsumed_signed_intent());

    assert_eq!(
        ambig_lease.disposition(),
        SubmissionDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(ambig_lease.identifier(), None);
    assert_eq!(
        ambig_lease.refusal_detail(),
        Some(&SubmissionRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(
        ambig_lease.recovery_action(),
        SubmissionRecoveryAction::AwaitActiveLeaseResolution
    );
    assert!(!ambig_lease.has_unconsumed_signed_intent());

    assert_eq!(
        replayed.disposition(),
        SubmissionDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        replayed.identifier(),
        Some(SubmissionIdentifier::SelfFunded)
    );
    assert_eq!(
        replayed.recovery_action(),
        SubmissionRecoveryAction::InspectObservedSettlement
    );
    assert_eq!(replayed.replayed_observed_settlement(), Some(&observed));
    assert!(!replayed.has_unconsumed_signed_intent());

    assert_eq!(
        claimed.disposition(),
        SubmissionDisposition::SettledPostEffectFailure
    );
    assert_eq!(claimed.identifier(), Some(SubmissionIdentifier::Paymaster));
    assert_eq!(
        claimed.recovery_action(),
        SubmissionRecoveryAction::UseFreshIdempotencyKey
    );
    assert_eq!(
        claimed.refusal_detail(),
        Some(&SubmissionRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(!claimed.has_unconsumed_signed_intent());
} // from_typed_refusal_constructs_every_pre_effect_unselected_lease_and_settled_arm
