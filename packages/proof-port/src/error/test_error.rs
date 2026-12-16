//! Unit tests for [`super::DeliveryProofError`] construction, disposition/context/descriptor inspection, opaque member-source downcasting, family refusal details, and single-use move recovery.

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    FencingTokenConstructorParamsOverrides, SettlementOutcomeEnvelopeConstructorParamsOverrides,
    build_fencing_token, build_settlement_outcome_envelope,
};
use protocol_products::credential_forms::ParameterSetFormDescriptor;

use crate::declaration::{
    DeliveryProofCrossSlotRelation, DeliveryProofIdentifier, DeliveryProofInputSlot,
    DeliveryProofOperationKind,
};

use super::{
    DeliveryProofCauseView, DeliveryProofDisposition, DeliveryProofError,
    DeliveryProofErrorConstructorParamsOverrides, DeliveryProofErrorContextOverrides,
    DeliveryProofErrorOverrides, DeliveryProofFailureEnvelope, DeliveryProofPreEffectDisposition,
    DeliveryProofRefusalDetail, DeliveryProofSampleMemberError,
    DeliveryProofSampleMemberErrorOverrides, DeliveryProofSlotFormDescriptor,
    DeliveryProofUnconsumedInputDescriptorsOverrides, DeliveryProofUnconsumedInputs,
    DeliveryProofUnconsumedInputsOverrides, build_delivery_proof_error,
    build_delivery_proof_error_constructor_params, build_delivery_proof_error_context,
    build_delivery_proof_sample_member_error, build_delivery_proof_unconsumed_input_descriptors,
    build_delivery_proof_unconsumed_inputs,
};

/// Covers: CR-09, BRANCH-ERROR-NEW-PRE-EFFECT-MEMBER-SOURCE, BRANCH-ERROR-INSPECT-DISPOSITION-CONTEXT-AND-DESCRIPTORS, BRANCH-ERROR-INTO-UNCONSUMED-INPUTS
/// Contract: DeliveryProofError::new maps ValueRefusalWithMember and PreEffectWithMember onto pre-effect dispositions while preserving stage context, opaque member sources, and unconsumed single-use inputs.
/// Arrange: ValueRefusalWithMember (sequence 11) and PreEffectWithMember (sequence 12) constructor params carrying populated unconsumed inputs.
/// Act: construct both DeliveryProofError values, inspect disposition, context, has_unconsumed_inputs, unconsumed_input_descriptors, and downcast_member_source, then extract via into_unconsumed_inputs.
/// Assert: pre-effect dispositions, stage context, unconsumed-input flags and descriptors, downcast concrete member errors, and extracted move-only single-use bundles match independent expectations.
#[test]
fn error_new_pre_effect_member_source_preserves_opaque_source_and_unconsumed_inputs() {
    // Arrange
    let context = build_delivery_proof_error_context(DeliveryProofErrorContextOverrides {
        member_identifier: Some(Some(DeliveryProofIdentifier::Lnp22VeCat3)),
        operation: Some(Some(DeliveryProofOperationKind::ProveTransfer)),
        ..DeliveryProofErrorContextOverrides::default()
    });
    let expected_descriptors = build_delivery_proof_unconsumed_input_descriptors(
        DeliveryProofUnconsumedInputDescriptorsOverrides::default(),
    );
    let expected_inputs_value =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides::default());
    let expected_inputs_pre =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides::default());
    let expected_member_value =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            sample_sequence: Some(11_u32),
            ..DeliveryProofSampleMemberErrorOverrides::default()
        });
    let expected_member_pre =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            sample_sequence: Some(12_u32),
            ..DeliveryProofSampleMemberErrorOverrides::default()
        });
    let value_params = build_delivery_proof_error_constructor_params(
        DeliveryProofErrorConstructorParamsOverrides {
            context: Some(context),
            envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
                source: Box::new(expected_member_value.clone()),
                unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                    DeliveryProofUnconsumedInputsOverrides::default(),
                ),
            }),
        },
    );
    let pre_params = build_delivery_proof_error_constructor_params(
        DeliveryProofErrorConstructorParamsOverrides {
            context: Some(context),
            envelope: Some(DeliveryProofFailureEnvelope::PreEffectWithMember {
                source: Box::new(expected_member_pre.clone()),
                unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                    DeliveryProofUnconsumedInputsOverrides::default(),
                ),
            }),
        },
    );

    // Act
    let value_error = DeliveryProofError::new(value_params);
    let pre_error = DeliveryProofError::new(pre_params);

    // Assert
    assert_eq!(
        value_error.disposition(),
        DeliveryProofDisposition::ValueRefusal
    );
    assert_eq!(value_error.context(), context);
    assert!(value_error.has_unconsumed_inputs());
    assert_eq!(
        value_error.unconsumed_input_descriptors(),
        expected_descriptors
    );
    assert_eq!(
        value_error.downcast_member_source::<DeliveryProofSampleMemberError>(),
        Some(&expected_member_value)
    );
    assert_eq!(
        pre_error.disposition(),
        DeliveryProofDisposition::PreEffectFailure
    );
    assert_eq!(pre_error.context(), context);
    assert!(pre_error.has_unconsumed_inputs());
    assert_eq!(
        pre_error.unconsumed_input_descriptors(),
        expected_descriptors
    );
    assert_eq!(
        pre_error.downcast_member_source::<DeliveryProofSampleMemberError>(),
        Some(&expected_member_pre)
    );
    assert_eq!(value_error.into_unconsumed_inputs(), expected_inputs_value);
    assert_eq!(pre_error.into_unconsumed_inputs(), expected_inputs_pre);
} // error_new_pre_effect_member_source_preserves_opaque_source_and_unconsumed_inputs

/// Covers: CR-09, BRANCH-ERROR-NEW-POST-CUSTODY-MEMBER-SOURCE, BRANCH-ERROR-INTO-UNCONSUMED-INPUTS
/// Contract: DeliveryProofError::new maps SettledPostEffectWithMember and AmbiguousInFlightWithMember onto post-custody dispositions with empty unconsumed inputs.
/// Arrange: SettledPostEffectWithMember (sequence 21) and AmbiguousInFlightWithMember (sequence 22) constructor params.
/// Act: construct both DeliveryProofError values, inspect disposition(), has_unconsumed_inputs(), and downcast_member_source(), and consume both via into_unconsumed_inputs().
/// Assert: dispositions match SettledPostEffectFailure and AmbiguousInFlightFailure, has_unconsumed_inputs() is false, downcast member errors match, and recovered unconsumed inputs equal DeliveryProofUnconsumedInputs::none().
#[test]
fn error_new_post_custody_member_source_binds_empty_unconsumed_inputs() {
    // Arrange
    let settled_member =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            sample_sequence: Some(21_u32),
            ..DeliveryProofSampleMemberErrorOverrides::default()
        });
    let ambiguous_member =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            sample_sequence: Some(22_u32),
            ..DeliveryProofSampleMemberErrorOverrides::default()
        });

    // Act
    let settled_error = DeliveryProofError::new(build_delivery_proof_error_constructor_params(
        DeliveryProofErrorConstructorParamsOverrides {
            envelope: Some(DeliveryProofFailureEnvelope::SettledPostEffectWithMember {
                source: Box::new(settled_member.clone()),
            }),
            ..DeliveryProofErrorConstructorParamsOverrides::default()
        },
    ));
    let ambiguous_error = DeliveryProofError::new(build_delivery_proof_error_constructor_params(
        DeliveryProofErrorConstructorParamsOverrides {
            envelope: Some(DeliveryProofFailureEnvelope::AmbiguousInFlightWithMember {
                source: Box::new(ambiguous_member.clone()),
            }),
            ..DeliveryProofErrorConstructorParamsOverrides::default()
        },
    ));

    // Assert
    assert_eq!(
        settled_error.disposition(),
        DeliveryProofDisposition::SettledPostEffectFailure
    );
    assert!(!settled_error.has_unconsumed_inputs());
    assert_eq!(
        settled_error.downcast_member_source::<DeliveryProofSampleMemberError>(),
        Some(&settled_member)
    );
    assert_eq!(
        ambiguous_error.disposition(),
        DeliveryProofDisposition::AmbiguousInFlightFailure
    );
    assert!(!ambiguous_error.has_unconsumed_inputs());
    assert_eq!(
        ambiguous_error.downcast_member_source::<DeliveryProofSampleMemberError>(),
        Some(&ambiguous_member)
    );
    assert_eq!(
        settled_error.into_unconsumed_inputs(),
        DeliveryProofUnconsumedInputs::none()
    );
    assert_eq!(
        ambiguous_error.into_unconsumed_inputs(),
        DeliveryProofUnconsumedInputs::none()
    );
} // error_new_post_custody_member_source_binds_empty_unconsumed_inputs

/// Covers: CR-09, BRANCH-ERROR-NEW-PRE-EFFECT-FAMILY-REFUSAL-WITH-RECOVERY, BRANCH-ERROR-INTO-UNCONSUMED-INPUTS
/// Contract: ReceiptForm, UnselectedMember, LeaseConflict, and PayloadKeyMismatch construct matching pre-effect dispositions and refusal details while preserving unconsumed single-use inputs.
/// Arrange: four pre-effect family-refusal envelopes carrying populated unconsumed single-use inputs.
/// Act: construct all four DeliveryProofError values, inspect disposition() and refusal_detail(), and recover inputs via into_unconsumed_inputs().
/// Assert: each error matches its target pre-effect disposition, exact DeliveryProofRefusalDetail, and populated move-only unconsumed inputs.
#[test]
fn error_new_pre_effect_family_refusals_map_dispositions_details_and_unconsumed_inputs() {
    // Arrange
    let expected_slot_form =
        DeliveryProofSlotFormDescriptor::ParameterSet(ParameterSetFormDescriptor::C12MpCat5Asset);
    let actual_slot_form = DeliveryProofSlotFormDescriptor::ParameterSet(
        ParameterSetFormDescriptor::BonehBoyenBls12_381Asset,
    );
    let expected_bundle_a =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides::default());
    let expected_bundle_b =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides::default());
    let expected_bundle_c =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides::default());
    let expected_bundle_d =
        build_delivery_proof_unconsumed_inputs(DeliveryProofUnconsumedInputsOverrides::default());

    // Act
    let receipt_error = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::ReceiptForm {
            expected_slot: DeliveryProofInputSlot::ParameterSet,
            violated_relation: Some(DeliveryProofCrossSlotRelation::ParameterSetDigestEquality),
            expected_form: Some(expected_slot_form),
            actual_form: Some(actual_slot_form),
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides::default(),
            ),
        }),
        ..DeliveryProofErrorOverrides::default()
    });
    let unselected_error = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::UnselectedMember {
            disposition: DeliveryProofPreEffectDisposition::PreEffectFailure,
            identifier: DeliveryProofIdentifier::SchnorrBn254Halo2curves,
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides::default(),
            ),
        }),
        ..DeliveryProofErrorOverrides::default()
    });
    let lease_error = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::LeaseConflict {
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides::default(),
            ),
        }),
        ..DeliveryProofErrorOverrides::default()
    });
    let payload_error = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::PayloadKeyMismatch {
            unconsumed_inputs: build_delivery_proof_unconsumed_inputs(
                DeliveryProofUnconsumedInputsOverrides::default(),
            ),
        }),
        ..DeliveryProofErrorOverrides::default()
    });

    // Assert
    assert_eq!(
        receipt_error.disposition(),
        DeliveryProofDisposition::ValueRefusal
    );
    assert_eq!(
        receipt_error.refusal_detail(),
        Some(&DeliveryProofRefusalDetail::ReceiptFormRefusal {
            expected_slot: DeliveryProofInputSlot::ParameterSet,
            violated_relation: Some(DeliveryProofCrossSlotRelation::ParameterSetDigestEquality),
            expected_form: Some(expected_slot_form),
            actual_form: Some(actual_slot_form),
        })
    );
    assert_eq!(
        unselected_error.disposition(),
        DeliveryProofDisposition::PreEffectFailure
    );
    assert_eq!(
        unselected_error.refusal_detail(),
        Some(&DeliveryProofRefusalDetail::UnselectedIdentifier {
            identifier: DeliveryProofIdentifier::SchnorrBn254Halo2curves,
        })
    );
    assert_eq!(
        lease_error.disposition(),
        DeliveryProofDisposition::PreEffectFailure
    );
    assert_eq!(
        lease_error.refusal_detail(),
        Some(&DeliveryProofRefusalDetail::LiveLeaseConflict)
    );
    assert_eq!(
        payload_error.disposition(),
        DeliveryProofDisposition::ValueRefusal
    );
    assert_eq!(
        payload_error.refusal_detail(),
        Some(&DeliveryProofRefusalDetail::KeyPayloadMismatch)
    );
    assert_eq!(receipt_error.into_unconsumed_inputs(), expected_bundle_a);
    assert_eq!(unselected_error.into_unconsumed_inputs(), expected_bundle_b);
    assert_eq!(lease_error.into_unconsumed_inputs(), expected_bundle_c);
    assert_eq!(payload_error.into_unconsumed_inputs(), expected_bundle_d);
} // error_new_pre_effect_family_refusals_map_dispositions_details_and_unconsumed_inputs

/// Covers: CR-09, BRANCH-ERROR-NEW-REPLAYED-OR-CLAIMED-REFUSAL-WITHOUT-SINGLE-USE, BRANCH-ERROR-INTO-UNCONSUMED-INPUTS
/// Contract: ReplayedOutcome and ClaimedSingleUseOutput construct ReplayedFailure and AlreadyClaimedSingleUseOutput details with empty unconsumed inputs.
/// Arrange: a SettlementOutcomeEnvelope with fencing sequence 5 for ReplayedOutcome and a ClaimedSingleUseOutput envelope.
/// Act: construct both DeliveryProofError values, inspect disposition(), refusal_detail(), and has_unconsumed_inputs(), and consume via into_unconsumed_inputs().
/// Assert: ReplayedOutcome preserves its target disposition and ReplayedFailure outcome record, ClaimedSingleUseOutput maps to ValueRefusal and AlreadyClaimedSingleUseOutput, has_unconsumed_inputs() is false on both, and both yield empty unconsumed inputs.
#[test]
fn error_new_replayed_and_claimed_refusals_yield_zero_single_use_wrappers() {
    // Arrange
    let outcome =
        build_settlement_outcome_envelope(SettlementOutcomeEnvelopeConstructorParamsOverrides {
            fencing_token: Some(build_fencing_token(
                FencingTokenConstructorParamsOverrides {
                    sequence: Some(5_u64),
                },
            )),
            ..SettlementOutcomeEnvelopeConstructorParamsOverrides::default()
        });

    // Act
    let replayed_error = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::ReplayedOutcome {
            disposition: DeliveryProofDisposition::SettledPostEffectFailure,
            outcome: outcome.clone(),
        }),
        ..DeliveryProofErrorOverrides::default()
    });
    let claimed_error = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::ClaimedSingleUseOutput),
        ..DeliveryProofErrorOverrides::default()
    });

    // Assert
    assert_eq!(
        replayed_error.disposition(),
        DeliveryProofDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        replayed_error.refusal_detail(),
        Some(&DeliveryProofRefusalDetail::ReplayedFailure { outcome })
    );
    assert!(!replayed_error.has_unconsumed_inputs());
    assert_eq!(
        claimed_error.disposition(),
        DeliveryProofDisposition::ValueRefusal
    );
    assert_eq!(
        claimed_error.refusal_detail(),
        Some(&DeliveryProofRefusalDetail::AlreadyClaimedSingleUseOutput)
    );
    assert!(!claimed_error.has_unconsumed_inputs());
    assert_eq!(
        replayed_error.into_unconsumed_inputs(),
        DeliveryProofUnconsumedInputs::none()
    );
    assert_eq!(
        claimed_error.into_unconsumed_inputs(),
        DeliveryProofUnconsumedInputs::none()
    );
} // error_new_replayed_and_claimed_refusals_yield_zero_single_use_wrappers

/// Covers: CR-09, BRANCH-ERROR-CAUSE-AND-SOURCE-OPAQUE-MEMBER
/// Contract: DeliveryProofError holding an opaque member source exposes MemberSource via cause(), member_source(), and Error::source(), returns None from refusal_detail(), and downcasts matching types while returning None on non-matching types.
/// Arrange: a DeliveryProofError built with DeliveryProofSampleMemberError sequence 44 for DualLnp22SchnorrBls12_381.
/// Act: inspect cause(), member_source(), refusal_detail(), Error::source(), matching downcast_member_source, and non-matching downcast_member_source::<std::fmt::Error>().
/// Assert: cause, member_source, and Error::source expose the opaque error, refusal_detail is None, matching downcast recovers the exact DeliveryProofSampleMemberError, and non-matching downcast returns None.
#[test]
fn opaque_member_cause_exposes_std_error_source_and_typed_downcasting() {
    // Arrange
    let expected_member =
        build_delivery_proof_sample_member_error(DeliveryProofSampleMemberErrorOverrides {
            member_identifier: Some(DeliveryProofIdentifier::DualLnp22SchnorrBls12_381),
            operation: Some(DeliveryProofOperationKind::Verify),
            sample_sequence: Some(44_u32),
        });
    let error = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::ValueRefusalWithMember {
            source: Box::new(expected_member.clone()),
            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
        }),
        ..DeliveryProofErrorOverrides::default()
    });

    // Act
    let cause_is_member = match error.cause() {
        DeliveryProofCauseView::MemberSource(_) => true,
        DeliveryProofCauseView::RefusalDetail(_) => false,
    };
    let member_ref_text = error.member_source().map(ToString::to_string);
    let std_source_downcast = error
        .source()
        .and_then(|src| src.downcast_ref::<DeliveryProofSampleMemberError>());
    let matching_downcast = error.downcast_member_source::<DeliveryProofSampleMemberError>();
    let non_matching_downcast = error.downcast_member_source::<std::fmt::Error>();

    // Assert
    assert!(cause_is_member);
    assert_eq!(
        member_ref_text.as_deref(),
        Some(
            "sample delivery-proof member error (member=dual_lnp22_schnorr_bls12_381, operation=verify, sequence=44)"
        )
    );
    assert_eq!(error.refusal_detail(), None);
    assert_eq!(std_source_downcast, Some(&expected_member));
    assert_eq!(matching_downcast, Some(&expected_member));
    assert_eq!(non_matching_downcast, None);
} // opaque_member_cause_exposes_std_error_source_and_typed_downcasting

/// Covers: CR-09, BRANCH-ERROR-CAUSE-AND-SOURCE-FAMILY-REFUSAL
/// Contract: DeliveryProofError holding a DeliveryProofRefusalDetail exposes RefusalDetail via cause() and refusal_detail() and returns None from member_source(), Error::source(), and downcast_member_source().
/// Arrange: a DeliveryProofError constructed with UnselectedMember for SchnorrBls12_381Arkworks.
/// Act: inspect cause(), refusal_detail(), member_source(), Error::source(), and downcast_member_source::<DeliveryProofSampleMemberError>().
/// Assert: cause and refusal_detail borrow UnselectedIdentifier while member_source, Error::source, and downcast_member_source all return None.
#[test]
fn family_refusal_cause_borrows_detail_and_reports_no_opaque_member_source() {
    // Arrange
    let expected_detail = DeliveryProofRefusalDetail::UnselectedIdentifier {
        identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
    };
    let error = build_delivery_proof_error(DeliveryProofErrorOverrides {
        envelope: Some(DeliveryProofFailureEnvelope::UnselectedMember {
            disposition: DeliveryProofPreEffectDisposition::ValueRefusal,
            identifier: DeliveryProofIdentifier::SchnorrBls12_381Arkworks,
            unconsumed_inputs: DeliveryProofUnconsumedInputs::none(),
        }),
        ..DeliveryProofErrorOverrides::default()
    });

    // Act
    let cause_detail = match error.cause() {
        DeliveryProofCauseView::RefusalDetail(detail) => Some(detail),
        DeliveryProofCauseView::MemberSource(_) => None,
    };

    // Assert
    assert_eq!(cause_detail, Some(&expected_detail));
    assert_eq!(error.refusal_detail(), Some(&expected_detail));
    assert!(error.member_source().is_none());
    assert!(error.source().is_none());
    assert_eq!(
        error.downcast_member_source::<DeliveryProofSampleMemberError>(),
        None
    );
} // family_refusal_cause_borrows_detail_and_reports_no_opaque_member_source
