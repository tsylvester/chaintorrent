//! Unit tests proving capability mapping, recovery-action guidance and widening, refusal-detail discriminants, and unconsumed-input form summaries in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ObservedSettlementOutcomeConstructorParamsOverrides, build_observed_settlement_outcome,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor, build_signed_intent_product,
};

use crate::declaration::{
    IdentityStageIdentifier, IdentityStageInputSlot, IdentityStageOperationKind,
    IdentityStageUnconsumedInputs,
};

use super::interface::{
    IdentityStageFailedCapability, IdentityStagePreEffectRecoveryAction,
    IdentityStageRecoveryAction, IdentityStageRefusalDetail, IdentityStageRefusalDetailKind,
    IdentityStageSettledRecoveryAction, IdentityStageUnconsumedInputForm,
};

/// Covers: IW-01, IW-02, IW-03, IW-05, IW-06, IW-07, EC-04, XA-04, X33, BRANCH-CAPABILITY-FROM-OPERATION
/// Contract: IdentityStageFailedCapability::from_operation_kind deterministically maps all 11 closed IdentityStageOperationKind variants to their concrete-independent capability.
/// Arrange: table covering all 11 IdentityStageOperationKind variants paired with their expected IdentityStageFailedCapability.
/// Act: invoke IdentityStageFailedCapability::from_operation_kind on every operation in the table.
/// Assert: the table covers IdentityStageOperationKind::ALL exhaustively and every operation maps to its exact expected IdentityStageFailedCapability.
#[test]
fn failed_capability_from_operation_kind_maps_all_eleven_operations_deterministically() {
    // Arrange
    let expected_mappings = [
        (
            IdentityStageOperationKind::BindIdentity,
            IdentityStageFailedCapability::IdentityBinding,
        ),
        (
            IdentityStageOperationKind::RegisterEnvelopeKeys,
            IdentityStageFailedCapability::EnvelopeKeyRegistration,
        ),
        (
            IdentityStageOperationKind::RotatePqKeyCommitment,
            IdentityStageFailedCapability::PqKeyCommitmentRotation,
        ),
        (
            IdentityStageOperationKind::CoordinateQ17gPairing,
            IdentityStageFailedCapability::Q17gReaderPairing,
        ),
        (
            IdentityStageOperationKind::AdmitDevice,
            IdentityStageFailedCapability::DeviceRegistryControl,
        ),
        (
            IdentityStageOperationKind::RescopeDevice,
            IdentityStageFailedCapability::DeviceRegistryControl,
        ),
        (
            IdentityStageOperationKind::RevokeDevice,
            IdentityStageFailedCapability::DeviceRegistryControl,
        ),
        (
            IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
            IdentityStageFailedCapability::RevokedDeviceLocalPurge,
        ),
        (
            IdentityStageOperationKind::UpgradeCustodyInPlace,
            IdentityStageFailedCapability::CustodyInPlaceUpgrade,
        ),
        (
            IdentityStageOperationKind::RecoverIdentity,
            IdentityStageFailedCapability::IdentityRecovery,
        ),
        (
            IdentityStageOperationKind::RotateAuthority,
            IdentityStageFailedCapability::AuthorityRotation,
        ),
    ];

    // Act
    let actual_operations: Vec<_> = expected_mappings.iter().map(|&(op, _)| op).collect();
    let mapped: Vec<_> = expected_mappings
        .iter()
        .map(|&(op, _)| IdentityStageFailedCapability::from_operation_kind(op))
        .collect();

    // Assert
    assert_eq!(
        actual_operations.as_slice(),
        &IdentityStageOperationKind::ALL
    );
    for ((_, expected_capability), actual_capability) in expected_mappings.into_iter().zip(mapped) {
        assert_eq!(actual_capability, expected_capability);
    }
} // failed_capability_from_operation_kind_maps_all_eleven_operations_deterministically

/// Covers: IW-02, IW-04, IW-05, IW-06, IW-07, EC-04, XA-04, X33, BRANCH-RECOVERY-ACTION-GUIDANCE-AND-WIDENING
/// Contract: every IdentityStageRecoveryAction returns distinct, non-empty, secret-free, bypass-free guidance text, and every narrowed pre-effect and settled recovery action widens bijectively to its matching IdentityStageRecoveryAction.
/// Arrange: all 9 IdentityStageRecoveryAction variants, forbidden bypass/concrete substrings, and expected widening pairs for all 6 pre-effect and 5 settled recovery actions.
/// Act: collect guidance() across all 9 actions and widen every pre-effect and settled recovery action via into_recovery_action().
/// Assert: all 9 guidance strings are non-empty, pairwise distinct, free of forbidden bypass or concrete terms, and every narrowed variant widens to its exact parent IdentityStageRecoveryAction.
#[test]
fn recovery_action_guidance_is_distinct_safe_and_narrowed_subsets_widen_bijectively() {
    // Arrange
    let forbidden_terms = ["bypass", "skip", "disable", "force", "ignore", "concrete-"];
    let pre_effect_pairs = [
        (
            IdentityStagePreEffectRecoveryAction::FixPlanOrReceiptForm,
            IdentityStageRecoveryAction::FixPlanOrReceiptForm,
        ),
        (
            IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
            IdentityStageRecoveryAction::RetryAfterResolvingDependency,
        ),
        (
            IdentityStagePreEffectRecoveryAction::VerifyCustodyAndRollback,
            IdentityStageRecoveryAction::VerifyCustodyAndRollback,
        ),
        (
            IdentityStagePreEffectRecoveryAction::ReauthenticateOnRootDevice,
            IdentityStageRecoveryAction::ReauthenticateOnRootDevice,
        ),
        (
            IdentityStagePreEffectRecoveryAction::CompleteRevokedDevicePurge,
            IdentityStageRecoveryAction::CompleteRevokedDevicePurge,
        ),
        (
            IdentityStagePreEffectRecoveryAction::VerifyPrincipalAndAuthorityBindings,
            IdentityStageRecoveryAction::VerifyPrincipalAndAuthorityBindings,
        ),
    ];
    let settled_pairs = [
        (
            IdentityStageSettledRecoveryAction::VerifyCustodyAndRollback,
            IdentityStageRecoveryAction::VerifyCustodyAndRollback,
        ),
        (
            IdentityStageSettledRecoveryAction::CompleteRevokedDevicePurge,
            IdentityStageRecoveryAction::CompleteRevokedDevicePurge,
        ),
        (
            IdentityStageSettledRecoveryAction::VerifyPrincipalAndAuthorityBindings,
            IdentityStageRecoveryAction::VerifyPrincipalAndAuthorityBindings,
        ),
        (
            IdentityStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
            IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan,
        ),
        (
            IdentityStageSettledRecoveryAction::UseExistingSettledOutput,
            IdentityStageRecoveryAction::UseExistingSettledOutput,
        ),
    ];

    // Act
    let guidances: Vec<&'static str> = IdentityStageRecoveryAction::ALL
        .iter()
        .map(|action| action.guidance())
        .collect();
    let distinct_guidances: BTreeSet<&'static str> = guidances.iter().copied().collect();
    let pre_widened: Vec<_> = pre_effect_pairs
        .iter()
        .map(|&(narrow, _)| narrow.into_recovery_action())
        .collect();
    let settled_widened: Vec<_> = settled_pairs
        .iter()
        .map(|&(narrow, _)| narrow.into_recovery_action())
        .collect();

    // Assert
    assert_eq!(
        distinct_guidances.len(),
        IdentityStageRecoveryAction::ALL.len()
    );
    for guidance in guidances {
        assert!(!guidance.trim().is_empty());
        let lower = guidance.to_ascii_lowercase();
        for forbidden in forbidden_terms {
            assert!(!lower.contains(forbidden));
        }
    }
    assert_eq!(
        pre_effect_pairs.len(),
        IdentityStagePreEffectRecoveryAction::ALL.len()
    );
    for ((_, expected), actual) in pre_effect_pairs.into_iter().zip(pre_widened) {
        assert_eq!(actual, expected);
    }
    assert_eq!(
        settled_pairs.len(),
        IdentityStageSettledRecoveryAction::ALL.len()
    );
    for ((_, expected), actual) in settled_pairs.into_iter().zip(settled_widened) {
        assert_eq!(actual, expected);
    }
} // recovery_action_guidance_is_distinct_safe_and_narrowed_subsets_widen_bijectively

/// Covers: IW-01, IW-05, XA-04, BRANCH-REFUSAL-DETAIL-KIND
/// Contract: IdentityStageRefusalDetail::kind maps all 6 refusal detail variants one-to-one onto IdentityStageRefusalDetailKind.
/// Arrange: table of all 6 IdentityStageRefusalDetail variants paired with their expected IdentityStageRefusalDetailKind.
/// Act: invoke kind() on every refusal detail variant.
/// Assert: every variant returns its exact matching IdentityStageRefusalDetailKind and covers IdentityStageRefusalDetailKind::ALL completely.
#[test]
fn refusal_detail_kind_maps_all_six_variants_one_to_one() {
    // Arrange
    let cases = [
        (
            IdentityStageRefusalDetail::ReceiptFormRefusal {
                operation: IdentityStageOperationKind::BindIdentity,
                expected_slot: IdentityStageInputSlot::SignedIntent,
            },
            IdentityStageRefusalDetailKind::ReceiptFormRefusal,
        ),
        (
            IdentityStageRefusalDetail::UnselectedIdentifier {
                identifier: IdentityStageIdentifier::AccountLifecycle,
            },
            IdentityStageRefusalDetailKind::UnselectedIdentifier,
        ),
        (
            IdentityStageRefusalDetail::ReplayedFailure {
                outcome: build_observed_settlement_outcome(
                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                ),
            },
            IdentityStageRefusalDetailKind::ReplayedFailure,
        ),
        (
            IdentityStageRefusalDetail::LiveLeaseConflict,
            IdentityStageRefusalDetailKind::LiveLeaseConflict,
        ),
        (
            IdentityStageRefusalDetail::KeyPayloadMismatch,
            IdentityStageRefusalDetailKind::KeyPayloadMismatch,
        ),
        (
            IdentityStageRefusalDetail::AlreadyClaimedSingleUseOutput,
            IdentityStageRefusalDetailKind::AlreadyClaimedSingleUseOutput,
        ),
    ];

    // Act
    let kinds: Vec<_> = cases.iter().map(|(detail, _)| detail.kind()).collect();

    // Assert
    assert_eq!(kinds.as_slice(), &IdentityStageRefusalDetailKind::ALL);
    for ((_, expected), actual) in cases.into_iter().zip(kinds) {
        assert_eq!(actual, expected);
    }
} // refusal_detail_kind_maps_all_six_variants_one_to_one

/// Covers: IW-04, IW-05, X33, BRANCH-UNCONSUMED-INPUT-FORM-NONE, BRANCH-UNCONSUMED-INPUT-FORM-SIGNED-INTENT, BRANCH-UNCONSUMED-INPUT-FORM-PAIRWISE-PAIRING
/// Contract: IdentityStageUnconsumedInputForm::from_unconsumed_inputs projects None, SignedIntent, and PairwisePairing into their closed form descriptors and sets is_empty solely on None without reading payload bytes.
/// Arrange: three IdentityStageUnconsumedInputs values covering None, SignedIntent(PqNativeMlDsa87), and PairwisePairing(MlKem1024P384PairwiseSecretSync + 32-byte PresenceConfirmationNonce).
/// Act: invoke IdentityStageUnconsumedInputForm::from_unconsumed_inputs and is_empty() on all three values.
/// Assert: None projects to None with is_empty() == true; SignedIntent projects to SignedIntent(PqNativeMlDsa87) with is_empty() == false; PairwisePairing projects to matching WrapCoinsFormDescriptor and SingleUseFormDescriptor with is_empty() == false.
#[test]
fn unconsumed_input_form_projects_none_signed_intent_and_pairwise_pairing() {
    // Arrange
    let none_inputs = IdentityStageUnconsumedInputs::None;
    let intent_inputs = IdentityStageUnconsumedInputs::SignedIntent(Box::new(
        build_signed_intent_product(SignedIntentConstructorParamsOverrides {
            form_descriptor: Some(SignedIntentFormDescriptor::PqNativeMlDsa87),
            view: None,
        }),
    ));
    let presence_descriptor = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let pairwise_inputs = IdentityStageUnconsumedInputs::PairwisePairing {
        pairwise_wrap_coins: Box::new(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync),
                view: None,
            },
        )),
        presence_confirmation: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_descriptor),
                material: None,
            },
        ),
    };

    // Act
    let none_form = IdentityStageUnconsumedInputForm::from_unconsumed_inputs(&none_inputs);
    let intent_form = IdentityStageUnconsumedInputForm::from_unconsumed_inputs(&intent_inputs);
    let pairwise_form = IdentityStageUnconsumedInputForm::from_unconsumed_inputs(&pairwise_inputs);

    // Assert
    assert_eq!(none_form, IdentityStageUnconsumedInputForm::None);
    assert!(none_form.is_empty());
    assert_eq!(
        intent_form,
        IdentityStageUnconsumedInputForm::SignedIntent(SignedIntentFormDescriptor::PqNativeMlDsa87)
    );
    assert!(!intent_form.is_empty());
    assert_eq!(
        pairwise_form,
        IdentityStageUnconsumedInputForm::PairwisePairing {
            pairwise_wrap_coins: WrapCoinsFormDescriptor::MlKem1024P384PairwiseSecretSync,
            presence_confirmation: presence_descriptor,
        }
    );
    assert!(!pairwise_form.is_empty());
} // unconsumed_input_form_projects_none_signed_intent_and_pairwise_pairing
