//! Unit tests covering `into_identity_stage_error` projection with by-move `IdentityStageUnconsumedInputs` recovery across pre-effect, settled post-effect, and ambiguous in-flight failures for [`super`].

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use entropy_port::error::{
    EntropyDisposition, EntropyErrorConstructorParamsOverrides, build_entropy_error,
};
use identity_stage_port::declaration::{IdentityStageOperationKind, IdentityStageUnconsumedInputs};
use identity_stage_port::error::{
    IdentityStageDisposition, IdentityStageFailedCapability, IdentityStageRecoveryAction,
    IdentityStageUnconsumedInputForm,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use super::{
    IdentityLifecycleError, IdentityLifecycleProjectionParamsOverrides, LifecycleStageRefusal,
    RecoveryBundleRefusal, RestoreFsmRefusal, build_identity_lifecycle_projection_params,
};

/// Covers: IW-04, IW-05, XA-04, X33, BRANCH-PROJECT-PRE-EFFECT-WITH-UNCONSUMED-INPUTS
/// Contract: into_identity_stage_error on pre-effect ValueRefusal and PreEffectFailure preserves IdentityLifecycleError for downcast_member_source_ref and moves unconsumed SignedIntent and PairwisePairing inputs intact.
/// Arrange: pre-effect errors paired with SignedIntent and PairwisePairing IdentityStageUnconsumedInputs via build_identity_lifecycle_projection_params.
/// Act: project both errors via into_identity_stage_error, inspect downcast_member_source_ref, and extract unconsumed inputs via into_unconsumed_inputs.
/// Assert: disposition, capability, recovery action, unconsumed_input_form, downcast member source, and moved unconsumed single-use inputs match identically.
#[test]
fn pre_effect_projection_preserves_opaque_source_and_moves_unconsumed_inputs() {
    // Arrange
    let signed_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let intent_form = signed_intent.form_descriptor();
    let intent_params =
        build_identity_lifecycle_projection_params(IdentityLifecycleProjectionParamsOverrides {
            operation: Some(IdentityStageOperationKind::BindIdentity),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                signed_intent,
            ))),
        });
    let value_err = IdentityLifecycleError::from(RecoveryBundleRefusal::PassphrasePolicyRefused);
    let expected_value_err =
        IdentityLifecycleError::from(RecoveryBundleRefusal::PassphrasePolicyRefused);

    let presence_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 16,
    };
    let presence = build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(presence_form),
        material: Some(SingleUseMaterial::Public(vec![0x42_u8; 16])),
    });
    let expected_presence =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(presence_form),
            material: Some(SingleUseMaterial::Public(vec![0x42_u8; 16])),
        });
    let wrap_coins = build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
        ..WrapCoinsProductConstructorParamsOverrides::default()
    });
    let expected_wrap_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            ..WrapCoinsProductConstructorParamsOverrides::default()
        });
    let pairing_params =
        build_identity_lifecycle_projection_params(IdentityLifecycleProjectionParamsOverrides {
            operation: Some(IdentityStageOperationKind::CoordinateQ17gPairing),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(wrap_coins),
                presence_confirmation: presence,
            }),
        });
    let pre_effect_err = IdentityLifecycleError::from(build_entropy_error(
        EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            ..Default::default()
        },
    ));
    let expected_pre_effect_err = IdentityLifecycleError::from(build_entropy_error(
        EntropyErrorConstructorParamsOverrides {
            disposition: Some(EntropyDisposition::PreEffectFailure),
            ..Default::default()
        },
    ));

    // Act
    let projected_value = value_err.into_identity_stage_error(intent_params);
    let projected_pre = pre_effect_err.into_identity_stage_error(pairing_params);

    // Assert
    assert_eq!(
        projected_value.disposition(),
        IdentityStageDisposition::ValueRefusal
    );
    assert_eq!(
        projected_value.failed_capability(),
        IdentityStageFailedCapability::IdentityRecovery
    );
    assert_eq!(
        projected_value.recovery_action(),
        IdentityStageRecoveryAction::FixPlanOrReceiptForm
    );
    assert_eq!(
        projected_value.unconsumed_input_form(),
        IdentityStageUnconsumedInputForm::SignedIntent(intent_form)
    );
    assert_eq!(
        projected_value.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_value_err)
    );
    assert_eq!(
        projected_value.into_unconsumed_inputs(),
        IdentityStageUnconsumedInputs::SignedIntent(Box::new(expected_intent))
    );

    assert_eq!(
        projected_pre.disposition(),
        IdentityStageDisposition::PreEffectFailure
    );
    assert_eq!(
        projected_pre.failed_capability(),
        IdentityStageFailedCapability::Q17gReaderPairing
    );
    assert_eq!(
        projected_pre.recovery_action(),
        IdentityStageRecoveryAction::RetryAfterResolvingDependency
    );
    assert_eq!(
        projected_pre.unconsumed_input_form(),
        IdentityStageUnconsumedInputForm::PairwisePairing {
            pairwise_wrap_coins: WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync,
            presence_confirmation: presence_form,
        }
    );
    assert_eq!(
        projected_pre.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_pre_effect_err)
    );
    assert_eq!(
        projected_pre.into_unconsumed_inputs(),
        IdentityStageUnconsumedInputs::PairwisePairing {
            pairwise_wrap_coins: Box::new(expected_wrap_coins),
            presence_confirmation: expected_presence,
        }
    );
} // pre_effect_projection_preserves_opaque_source_and_moves_unconsumed_inputs

/// Covers: IW-02, IW-04, IW-05, LC-13, XA-04, X33, BRANCH-PROJECT-SETTLED-POST-EFFECT, BRANCH-PROJECT-AMBIGUOUS-IN-FLIGHT
/// Contract: into_identity_stage_error on SettledPostEffectFailure and AmbiguousInFlightFailure drops any supplied unconsumed inputs, preserves opaque IdentityLifecycleError downcasting, and fixes empty IdentityStageUnconsumedInputs::None.
/// Arrange: a settled CustodyUpgradeVerificationFailed error and an ambiguous OverflowBackfillInterrupted error, each paired with a non-empty SignedIntent in projection params.
/// Act: project both errors via into_identity_stage_error and inspect disposition, capability, recovery action, downcast_member_source_ref, and into_unconsumed_inputs.
/// Assert: dispositions and recovery actions match settled/ambiguous semantics, downcast recovers both concrete errors intact, and into_unconsumed_inputs returns IdentityStageUnconsumedInputs::None.
#[test]
fn post_effect_and_ambiguous_projections_drop_inputs_and_preserve_opaque_source() {
    // Arrange
    let settled_err =
        IdentityLifecycleError::from(LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
            previous_version: 1,
            target_version: 2,
        });
    let expected_settled =
        IdentityLifecycleError::from(LifecycleStageRefusal::CustodyUpgradeVerificationFailed {
            previous_version: 1,
            target_version: 2,
        });
    let settled_params =
        build_identity_lifecycle_projection_params(IdentityLifecycleProjectionParamsOverrides {
            operation: Some(IdentityStageOperationKind::UpgradeCustodyInPlace),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            ))),
        });

    let ambiguous_err =
        IdentityLifecycleError::from(RestoreFsmRefusal::OverflowBackfillInterrupted {
            chunk_index: 3,
            total_chunks: 8,
        });
    let expected_ambiguous =
        IdentityLifecycleError::from(RestoreFsmRefusal::OverflowBackfillInterrupted {
            chunk_index: 3,
            total_chunks: 8,
        });
    let ambiguous_params =
        build_identity_lifecycle_projection_params(IdentityLifecycleProjectionParamsOverrides {
            operation: Some(IdentityStageOperationKind::RecoverIdentity),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            ))),
        });

    // Act
    let projected_settled = settled_err.into_identity_stage_error(settled_params);
    let projected_ambiguous = ambiguous_err.into_identity_stage_error(ambiguous_params);

    // Assert
    assert_eq!(
        projected_settled.disposition(),
        IdentityStageDisposition::SettledPostEffectFailure
    );
    assert_eq!(
        projected_settled.failed_capability(),
        IdentityStageFailedCapability::CustodyInPlaceUpgrade
    );
    assert_eq!(
        projected_settled.recovery_action(),
        IdentityStageRecoveryAction::VerifyCustodyAndRollback
    );
    assert_eq!(
        projected_settled.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_settled)
    );
    assert_eq!(
        projected_settled.into_unconsumed_inputs(),
        IdentityStageUnconsumedInputs::None
    );

    assert_eq!(
        projected_ambiguous.disposition(),
        IdentityStageDisposition::AmbiguousInFlightFailure
    );
    assert_eq!(
        projected_ambiguous.failed_capability(),
        IdentityStageFailedCapability::IdentityRecovery
    );
    assert_eq!(
        projected_ambiguous.recovery_action(),
        IdentityStageRecoveryAction::ReconcileInFlightStage
    );
    assert_eq!(
        projected_ambiguous.downcast_member_source_ref::<IdentityLifecycleError>(),
        Some(&expected_ambiguous)
    );
    assert_eq!(
        projected_ambiguous.into_unconsumed_inputs(),
        IdentityStageUnconsumedInputs::None
    );
} // post_effect_and_ambiguous_projections_drop_inputs_and_preserve_opaque_source
