//! Unit tests for all seven family-refusal constructors, all three opaque-member-source constructors, pointer-sized thread-safety invariants, and `mock` builders on [`DeliveryStageError`] in [`super`].

use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::mem::size_of;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use protocol_products::credential_forms::CredentialForm;

use crate::declaration::{
    DeliveryStageFormDescriptor, DeliveryStageIdentifier, DeliveryStageInputSlot,
    DeliveryStageOperationKind, DeliveryStageOutputSlot,
    MintDeliveryFormConstructorParamsOverrides, build_mint_delivery_form,
};

use super::interface::{
    DeliveryStageCapabilityIdentifier, DeliveryStageDisposition, DeliveryStageError,
    DeliveryStageRecoveryAction, DeliveryStageRefusalDetail, DeliveryStageRefusalKind,
    PreEffectDeliveryDisposition, ReplayedFailureDisposition,
};
use super::mock::{
    AlreadyClaimedSingleUseOutputErrorParamsOverrides, AmbiguousInFlightMemberErrorParamsOverrides,
    DeliveryStageRecoveredInputsOverrides, EntitlementScopeGrantRefusalErrorParamsOverrides,
    KeyPayloadMismatchErrorParamsOverrides, LiveLeaseConflictErrorParamsOverrides,
    PreEffectMemberErrorParamsOverrides, ReceiptFormRefusalErrorParamsOverrides,
    ReplayedFailureErrorParamsOverrides, SettledPostEffectMemberErrorParamsOverrides,
    UnselectedIdentifierErrorParamsOverrides, build_already_claimed_single_use_output_error_params,
    build_ambiguous_in_flight_member_error_params, build_delivery_stage_error,
    build_delivery_stage_member_error, build_delivery_stage_recovered_inputs,
    build_entitlement_scope_grant_refusal_error_params, build_key_payload_mismatch_error_params,
    build_live_lease_conflict_error_params, build_pre_effect_member_error_params,
    build_receipt_form_refusal_error_params, build_replayed_failure_error_params,
    build_settled_post_effect_member_error_params, build_unselected_identifier_error_params,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SyntheticConcreteError {
    code: u16,
}

impl Display for SyntheticConcreteError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "synthetic_concrete_error(code={})", self.code)
    }
}

impl Error for SyntheticConcreteError {}

fn assert_send_sync_static<T: Send + Sync + 'static>() {}

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, XA-04, BRANCH-ERROR-RECEIPT-FORM-REFUSAL
/// Contract: DeliveryStageError::from_receipt_form_refusal fixes ValueRefusal, ReceiptAcceptance, AlignAcceptedFormAndRetry, ReceiptFormRefusal, normalizes empty recovered inputs to None, and keeps DeliveryStageError pointer-sized and Send + Sync + 'static.
/// Arrange: populated and empty-inputs ReceiptFormRefusalErrorParams plus explicit None builder overrides.
/// Act: construct DeliveryStageError via from_receipt_form_refusal and build_delivery_stage_error.
/// Assert: disposition, capability, recovery_action, refusal_detail, refusal_kind, member_source, size, thread safety, and single-use normalization match exactly.
#[test]
fn receipt_form_refusal_constructor_fixes_policy_and_normalizes_empty_inputs() {
    // Arrange
    let rejected_form = DeliveryStageFormDescriptor::Mint(build_mint_delivery_form(
        MintDeliveryFormConstructorParamsOverrides::default(),
    ));
    let populated_inputs =
        build_delivery_stage_recovered_inputs(DeliveryStageRecoveredInputsOverrides::default());
    let expected_forms = populated_inputs.form_descriptors();
    let populated_params =
        build_receipt_form_refusal_error_params(ReceiptFormRefusalErrorParamsOverrides {
            operation_kind: Some(DeliveryStageOperationKind::Mint),
            expected_slot: Some(DeliveryStageInputSlot::DeliveryStatement),
            rejected_form: Some(Some(rejected_form)),
            unconsumed_inputs: Some(Some(populated_inputs)),
        });
    let normalized_params =
        build_receipt_form_refusal_error_params(ReceiptFormRefusalErrorParamsOverrides {
            rejected_form: Some(None),
            unconsumed_inputs: Some(Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides {
                    issuance_secret: Some(None),
                    holder_credential: Some(None),
                    reissue_witness: Some(None),
                    wrap_coins: Some(None),
                    signed_intent: Some(None),
                    claim_voucher: Some(None),
                },
            ))),
            ..Default::default()
        });

    // Act
    let populated = DeliveryStageError::from_receipt_form_refusal(populated_params);
    let normalized = DeliveryStageError::from_receipt_form_refusal(normalized_params);
    let cleared = build_delivery_stage_error(ReceiptFormRefusalErrorParamsOverrides {
        rejected_form: Some(None),
        unconsumed_inputs: Some(None),
        ..Default::default()
    });

    // Assert
    assert_send_sync_static::<DeliveryStageError>();
    assert_eq!(size_of::<DeliveryStageError>(), size_of::<usize>());
    assert!(size_of::<DeliveryStageError>() < 128);
    assert_eq!(
        populated.disposition(),
        DeliveryStageDisposition::ValueRefusal
    );
    assert_eq!(populated.operation_kind(), DeliveryStageOperationKind::Mint);
    assert_eq!(
        populated.failed_capability(),
        DeliveryStageCapabilityIdentifier::ReceiptAcceptance
    );
    assert_eq!(
        populated.recovery_action(),
        DeliveryStageRecoveryAction::AlignAcceptedFormAndRetry
    );
    assert_eq!(
        populated.refusal_kind(),
        Some(DeliveryStageRefusalKind::ReceiptForm)
    );
    assert_eq!(
        populated.refusal_detail(),
        Some(&DeliveryStageRefusalDetail::ReceiptFormRefusal {
            operation_kind: DeliveryStageOperationKind::Mint,
            expected_slot: DeliveryStageInputSlot::DeliveryStatement,
            rejected_form: Some(rejected_form),
        })
    );
    assert!(populated.member_source().is_none());
    assert!(populated.has_unconsumed_inputs());
    assert_eq!(populated.recovered_input_forms(), Some(expected_forms));
    assert!(!normalized.has_unconsumed_inputs());
    assert_eq!(normalized.recovered_input_forms(), None);
    assert_eq!(normalized, cleared);
} // receipt_form_refusal_constructor_fixes_policy_and_normalizes_empty_inputs

/// Covers: CD-08, XA-04, BRANCH-ERROR-ENTITLEMENT-SCOPE-GRANT-REFUSAL
/// Contract: DeliveryStageError::from_entitlement_scope_grant_refusal fixes ValueRefusal, AssetScopeGrant, ReceiptAcceptance, UseIssuerMintOrAssetScopeSuite, and HolderAssistedGrantEntitlementScopeRefusal with normalized recovered inputs.
/// Arrange: populated and empty EntitlementScopeGrantRefusalErrorParams for BonehBoyenBls12_381Entitlement and BonehBoyenBn254Entitlement.
/// Act: construct DeliveryStageError via from_entitlement_scope_grant_refusal.
/// Assert: all fixed fields match CD-08 policy and empty inputs normalize to None while non-empty inputs recover intact.
#[test]
fn entitlement_scope_grant_refusal_constructor_enforces_cd08_policy() {
    // Arrange
    let populated_params = build_entitlement_scope_grant_refusal_error_params(
        EntitlementScopeGrantRefusalErrorParamsOverrides::default(),
    );
    let normalized_params = build_entitlement_scope_grant_refusal_error_params(
        EntitlementScopeGrantRefusalErrorParamsOverrides {
            credential_form: Some(CredentialForm::BonehBoyenBn254Entitlement),
            unconsumed_inputs: Some(Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides {
                    issuance_secret: Some(None),
                    holder_credential: Some(None),
                    reissue_witness: Some(None),
                    wrap_coins: Some(None),
                    signed_intent: Some(None),
                    claim_voucher: Some(None),
                },
            ))),
        },
    );
    let expected_inputs =
        build_delivery_stage_recovered_inputs(DeliveryStageRecoveredInputsOverrides::default());

    // Act
    let populated = DeliveryStageError::from_entitlement_scope_grant_refusal(populated_params);
    let normalized = DeliveryStageError::from_entitlement_scope_grant_refusal(normalized_params);

    // Assert
    assert_eq!(
        populated.disposition(),
        DeliveryStageDisposition::ValueRefusal
    );
    assert_eq!(
        populated.operation_kind(),
        DeliveryStageOperationKind::AssetScopeGrant
    );
    assert_eq!(
        populated.failed_capability(),
        DeliveryStageCapabilityIdentifier::ReceiptAcceptance
    );
    assert_eq!(
        populated.recovery_action(),
        DeliveryStageRecoveryAction::UseIssuerMintOrAssetScopeSuite
    );
    assert_eq!(
        populated.refusal_kind(),
        Some(DeliveryStageRefusalKind::EntitlementScopeGrant)
    );
    assert_eq!(
        populated.refusal_detail(),
        Some(
            &DeliveryStageRefusalDetail::HolderAssistedGrantEntitlementScopeRefusal {
                credential_form: CredentialForm::BonehBoyenBls12_381Entitlement,
            }
        )
    );
    assert_eq!(populated.into_unconsumed_inputs(), Some(expected_inputs));
    assert!(!normalized.has_unconsumed_inputs());
    assert_eq!(normalized.into_unconsumed_inputs(), None);
} // entitlement_scope_grant_refusal_constructor_enforces_cd08_policy

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, XA-04, BRANCH-ERROR-UNSELECTED-IDENTIFIER, BRANCH-ERROR-LIVE-LEASE-CONFLICT, BRANCH-ERROR-KEY-PAYLOAD-MISMATCH
/// Contract: from_unselected_identifier, from_live_lease_conflict, and from_key_payload_mismatch each fix their declared disposition, capability, recovery action, and refusal detail, normalizing empty recovered inputs to None.
/// Arrange: populated and empty-inputs parameter structs for each of the three pre-effect refusal constructors.
/// Act: construct DeliveryStageError via each constructor.
/// Assert: every constructor sets exact disposition, capability, recovery_action, refusal_detail, and single-use normalization.
#[test]
fn dispatch_and_pre_effect_custody_refusal_constructors_fix_invariants() {
    // Arrange
    let unselected_params = build_unselected_identifier_error_params(
        UnselectedIdentifierErrorParamsOverrides::default(),
    );
    let unselected_empty_params =
        build_unselected_identifier_error_params(UnselectedIdentifierErrorParamsOverrides {
            operation_kind: Some(DeliveryStageOperationKind::ArchiveEnvelopePickup),
            unconsumed_inputs: Some(Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides {
                    issuance_secret: Some(None),
                    holder_credential: Some(None),
                    reissue_witness: Some(None),
                    wrap_coins: Some(None),
                    signed_intent: Some(None),
                    claim_voucher: Some(None),
                },
            ))),
            ..Default::default()
        });
    let lease_params =
        build_live_lease_conflict_error_params(LiveLeaseConflictErrorParamsOverrides::default());
    let lease_empty_params =
        build_live_lease_conflict_error_params(LiveLeaseConflictErrorParamsOverrides {
            operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
            unconsumed_inputs: Some(Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides {
                    issuance_secret: Some(None),
                    holder_credential: Some(None),
                    reissue_witness: Some(None),
                    wrap_coins: Some(None),
                    signed_intent: Some(None),
                    claim_voucher: Some(None),
                },
            ))),
        });
    let mismatch_params =
        build_key_payload_mismatch_error_params(KeyPayloadMismatchErrorParamsOverrides::default());
    let mismatch_empty_params =
        build_key_payload_mismatch_error_params(KeyPayloadMismatchErrorParamsOverrides {
            operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
            unconsumed_inputs: Some(Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides {
                    issuance_secret: Some(None),
                    holder_credential: Some(None),
                    reissue_witness: Some(None),
                    wrap_coins: Some(None),
                    signed_intent: Some(None),
                    claim_voucher: Some(None),
                },
            ))),
        });

    // Act
    let unselected = DeliveryStageError::from_unselected_identifier(unselected_params);
    let unselected_empty = DeliveryStageError::from_unselected_identifier(unselected_empty_params);
    let lease = DeliveryStageError::from_live_lease_conflict(lease_params);
    let lease_empty = DeliveryStageError::from_live_lease_conflict(lease_empty_params);
    let mismatch = DeliveryStageError::from_key_payload_mismatch(mismatch_params);
    let mismatch_empty = DeliveryStageError::from_key_payload_mismatch(mismatch_empty_params);

    // Assert
    assert_eq!(
        unselected.disposition(),
        DeliveryStageDisposition::PreEffectFailure
    );
    assert_eq!(
        unselected.failed_capability(),
        DeliveryStageCapabilityIdentifier::StageDispatch
    );
    assert_eq!(
        unselected.recovery_action(),
        DeliveryStageRecoveryAction::SelectDeclaredStageMember
    );
    assert_eq!(
        unselected.refusal_detail(),
        Some(&DeliveryStageRefusalDetail::UnselectedIdentifier {
            identifier: DeliveryStageIdentifier::SettlementDelivery,
        })
    );
    assert!(unselected.has_unconsumed_inputs());
    assert!(!unselected_empty.has_unconsumed_inputs());

    assert_eq!(
        lease.disposition(),
        DeliveryStageDisposition::PreEffectFailure
    );
    assert_eq!(
        lease.failed_capability(),
        DeliveryStageCapabilityIdentifier::IdempotencyCustody
    );
    assert_eq!(
        lease.recovery_action(),
        DeliveryStageRecoveryAction::RetryAfterLeaseExpiryOrReconcile
    );
    assert_eq!(
        lease.refusal_detail(),
        Some(&DeliveryStageRefusalDetail::LiveLeaseConflict)
    );
    assert!(lease.has_unconsumed_inputs());
    assert!(!lease_empty.has_unconsumed_inputs());

    assert_eq!(
        mismatch.disposition(),
        DeliveryStageDisposition::ValueRefusal
    );
    assert_eq!(
        mismatch.failed_capability(),
        DeliveryStageCapabilityIdentifier::IdempotencyCustody
    );
    assert_eq!(
        mismatch.recovery_action(),
        DeliveryStageRecoveryAction::IssueFreshIdempotencyKey
    );
    assert_eq!(
        mismatch.refusal_detail(),
        Some(&DeliveryStageRefusalDetail::KeyPayloadMismatch)
    );
    assert!(mismatch.has_unconsumed_inputs());
    assert!(!mismatch_empty.has_unconsumed_inputs());
} // dispatch_and_pre_effect_custody_refusal_constructors_fix_invariants

/// Covers: CD-01, CD-02, CD-04, CD-05, CD-06, XA-04, BRANCH-ERROR-REPLAYED-FAILURE, BRANCH-ERROR-ALREADY-CLAIMED-OUTPUT
/// Contract: from_replayed_failure widens ReplayedFailureDisposition onto ValueRefusal or SettledPostEffectFailure with IdempotencyCustody and InspectSettledOutcomeWithoutReplay; from_already_claimed_single_use_output fixes SettledPostEffectFailure; both unconditionally set unconsumed_inputs to None.
/// Arrange: ReplayedFailureErrorParams for both ReplayedFailureDisposition variants and AlreadyClaimedSingleUseOutputErrorParams for HandedOverIssuanceSecret.
/// Act: construct DeliveryStageError via from_replayed_failure and from_already_claimed_single_use_output.
/// Assert: dispositions, capability, recovery action, refusal details, and absence of unconsumed inputs match exactly.
#[test]
fn replayed_failure_and_already_claimed_constructors_forbid_single_use_recovery() {
    // Arrange
    let outcome = build_observed_settlement_outcome(
        ObservedSettlementOutcomeConstructorParamsOverrides::default(),
    );
    let replay_value_params =
        build_replayed_failure_error_params(ReplayedFailureErrorParamsOverrides {
            disposition: Some(ReplayedFailureDisposition::ValueRefusal),
            outcome: Some(outcome.clone()),
            ..Default::default()
        });
    let replay_post_params =
        build_replayed_failure_error_params(ReplayedFailureErrorParamsOverrides {
            disposition: Some(ReplayedFailureDisposition::SettledPostEffectFailure),
            operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
            outcome: Some(outcome.clone()),
        });
    let claimed_params = build_already_claimed_single_use_output_error_params(
        AlreadyClaimedSingleUseOutputErrorParamsOverrides::default(),
    );
    let claimed_explicit_params = build_already_claimed_single_use_output_error_params(
        AlreadyClaimedSingleUseOutputErrorParamsOverrides {
            operation_kind: Some(DeliveryStageOperationKind::ClaimLineage),
            output_slot: Some(DeliveryStageOutputSlot::HandedOverIssuanceSecret),
        },
    );

    // Act
    let replay_value = DeliveryStageError::from_replayed_failure(replay_value_params);
    let replay_post = DeliveryStageError::from_replayed_failure(replay_post_params);
    let claimed = DeliveryStageError::from_already_claimed_single_use_output(claimed_params);
    let claimed_explicit =
        DeliveryStageError::from_already_claimed_single_use_output(claimed_explicit_params);

    // Assert
    assert_eq!(
        replay_value.disposition(),
        DeliveryStageDisposition::ValueRefusal
    );
    assert_eq!(
        replay_value.failed_capability(),
        DeliveryStageCapabilityIdentifier::IdempotencyCustody
    );
    assert_eq!(
        replay_value.recovery_action(),
        DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay
    );
    assert_eq!(
        replay_value.refusal_detail(),
        Some(&DeliveryStageRefusalDetail::ReplayedFailure { outcome })
    );
    assert!(!replay_value.has_unconsumed_inputs());
    assert_eq!(replay_value.into_unconsumed_inputs(), None);

    assert_eq!(
        replay_post.disposition(),
        DeliveryStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        replay_post.refusal_kind(),
        Some(DeliveryStageRefusalKind::ReplayedFailure)
    );
    assert!(!replay_post.has_unconsumed_inputs());
    assert_eq!(replay_post.into_unconsumed_inputs(), None);

    assert_eq!(claimed, claimed_explicit);
    assert_eq!(
        claimed.disposition(),
        DeliveryStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        claimed.failed_capability(),
        DeliveryStageCapabilityIdentifier::IdempotencyCustody
    );
    assert_eq!(
        claimed.recovery_action(),
        DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay
    );
    assert_eq!(
        claimed.refusal_detail(),
        Some(&DeliveryStageRefusalDetail::AlreadyClaimedSingleUseOutput {
            output_slot: DeliveryStageOutputSlot::HandedOverIssuanceSecret,
        })
    );
    assert!(!claimed.has_unconsumed_inputs());
    assert_eq!(claimed.into_unconsumed_inputs(), None);
} // replayed_failure_and_already_claimed_constructors_forbid_single_use_recovery

/// Covers: CD-01, CD-02, CD-03, CD-04, CD-05, CD-06, XA-04, BRANCH-ERROR-PRE-EFFECT-MEMBER-SOURCE, BRANCH-ERROR-SETTLED-POST-EFFECT-MEMBER-SOURCE, BRANCH-ERROR-AMBIGUOUS-IN-FLIGHT-MEMBER-SOURCE
/// Contract: The three opaque-member-source constructors wrap concrete member errors unchanged without concrete variants, normalize pre-effect recovered inputs, fix SettledPostEffectFailure and AmbiguousInFlightFailure (with ReconcileInFlightLease), and forbid single-use recovery post-custody.
/// Arrange: SyntheticConcreteError instances boxed as opaque member sources inside built parameter structs for all three member-source constructors.
/// Act: construct DeliveryStageError via build_delivery_stage_member_error, from_pre_effect_member_source, from_settled_post_effect_member_source, and from_ambiguous_in_flight_member_source.
/// Assert: dispositions, capabilities, recovery actions, refusal_detail == None, member_source == Some, downcast matches, and single-use recovery policy hold across all three constructors.
#[test]
fn opaque_member_source_constructors_preserve_sources_and_enforce_custody_policy() {
    // Arrange
    let pre_empty_params = build_pre_effect_member_error_params(
        Box::new(SyntheticConcreteError { code: 102 }),
        PreEffectMemberErrorParamsOverrides {
            unconsumed_inputs: Some(Some(build_delivery_stage_recovered_inputs(
                DeliveryStageRecoveredInputsOverrides {
                    issuance_secret: Some(None),
                    holder_credential: Some(None),
                    reissue_witness: Some(None),
                    wrap_coins: Some(None),
                    signed_intent: Some(None),
                    claim_voucher: Some(None),
                },
            ))),
            ..Default::default()
        },
    );
    let pre_direct_params = build_pre_effect_member_error_params(
        Box::new(SyntheticConcreteError { code: 103 }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectDeliveryDisposition::PreEffectFailure),
            failed_capability: Some(DeliveryStageCapabilityIdentifier::DeliveryProof),
            unconsumed_inputs: Some(None),
            ..Default::default()
        },
    );
    let settled_params = build_settled_post_effect_member_error_params(
        Box::new(SyntheticConcreteError { code: 201 }),
        SettledPostEffectMemberErrorParamsOverrides::default(),
    );
    let settled_explicit_params = build_settled_post_effect_member_error_params(
        Box::new(SyntheticConcreteError { code: 202 }),
        SettledPostEffectMemberErrorParamsOverrides {
            operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
            failed_capability: Some(DeliveryStageCapabilityIdentifier::LedgerChain),
            recovery_action: Some(DeliveryStageRecoveryAction::InspectSettledOutcomeWithoutReplay),
        },
    );
    let ambiguous_params = build_ambiguous_in_flight_member_error_params(
        Box::new(SyntheticConcreteError { code: 301 }),
        AmbiguousInFlightMemberErrorParamsOverrides::default(),
    );
    let ambiguous_explicit_params = build_ambiguous_in_flight_member_error_params(
        Box::new(SyntheticConcreteError { code: 302 }),
        AmbiguousInFlightMemberErrorParamsOverrides {
            operation_kind: Some(DeliveryStageOperationKind::ResaleTransfer),
            failed_capability: Some(DeliveryStageCapabilityIdentifier::PaymentSettlement),
        },
    );

    // Act
    let pre_err = build_delivery_stage_member_error(
        Box::new(SyntheticConcreteError { code: 101 }),
        PreEffectMemberErrorParamsOverrides {
            disposition: Some(PreEffectDeliveryDisposition::ValueRefusal),
            ..Default::default()
        },
    );
    let pre_empty = DeliveryStageError::from_pre_effect_member_source(pre_empty_params);
    let pre_direct = DeliveryStageError::from_pre_effect_member_source(pre_direct_params);
    let settled = DeliveryStageError::from_settled_post_effect_member_source(settled_params);
    let settled_explicit =
        DeliveryStageError::from_settled_post_effect_member_source(settled_explicit_params);
    let ambiguous = DeliveryStageError::from_ambiguous_in_flight_member_source(ambiguous_params);
    let ambiguous_explicit =
        DeliveryStageError::from_ambiguous_in_flight_member_source(ambiguous_explicit_params);

    // Assert
    assert_eq!(
        pre_err.disposition(),
        DeliveryStageDisposition::ValueRefusal
    );
    assert!(pre_err.refusal_detail().is_none());
    assert!(pre_err.refusal_kind().is_none());
    assert!(pre_err.member_source().is_some());
    assert_eq!(
        pre_err.downcast_member_source::<SyntheticConcreteError>(),
        Some(&SyntheticConcreteError { code: 101 })
    );
    assert!(pre_err.has_unconsumed_inputs());
    assert!(!pre_empty.has_unconsumed_inputs());
    assert_eq!(
        pre_direct.disposition(),
        DeliveryStageDisposition::PreEffectFailure
    );

    assert_eq!(
        settled.disposition(),
        DeliveryStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(settled, settled_explicit);
    assert_eq!(
        settled.downcast_member_source::<SyntheticConcreteError>(),
        Some(&SyntheticConcreteError { code: 201 })
    );
    assert!(!settled.has_unconsumed_inputs());
    assert_eq!(settled.into_unconsumed_inputs(), None);

    assert_eq!(
        ambiguous.disposition(),
        DeliveryStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        ambiguous.recovery_action(),
        DeliveryStageRecoveryAction::ReconcileInFlightLease
    );
    assert_eq!(ambiguous, ambiguous_explicit);
    assert_eq!(
        ambiguous.downcast_member_source::<SyntheticConcreteError>(),
        Some(&SyntheticConcreteError { code: 301 })
    );
    assert!(!ambiguous.has_unconsumed_inputs());
    assert_eq!(ambiguous.into_unconsumed_inputs(), None);
} // opaque_member_source_constructors_preserve_sources_and_enforce_custody_policy
