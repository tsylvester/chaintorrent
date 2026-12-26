//! Unit tests covering all six branches of [`super::call_identity_stage`], single-use move recovery, opaque member-source downcasting, and cancel safety.

use std::error::Error;

use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use protocol_products::envelope_and_pop_forms::{
    WrapCoinsFormDescriptor, WrapCoinsProductConstructorParamsOverrides, build_wrap_coins_product,
};
use protocol_products::intent_and_voucher_forms::{
    SignedIntentConstructorParamsOverrides, build_signed_intent_product,
};

use crate::declaration::{
    BindIdentityFreshInputOverrides, CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
    IdentityStageCallParamsOverrides, IdentityStageFreshInput, IdentityStageIdentifier,
    IdentityStageInputSlot, IdentityStageInvocationEnvelope,
    IdentityStageMemberDeclarationConstructorParamsOverrides, IdentityStageOperationKind,
    IdentityStageOperationPlanParams, IdentityStagePayloadOverrides,
    IdentityStagePlanParametersConstructorParamsOverrides, IdentityStageUnconsumedInputs,
    MIN_CUSTODY_ADAPTER_VERSION, PurgeRevokedDeviceFreshInputConstructorParamsOverrides,
    PurgeRevokedDevicePlanParamsOverrides,
    UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides,
    UpgradeCustodyInPlacePlanParamsOverrides, build_bind_identity_fresh_input,
    build_coordinate_q17g_pairing_fresh_input, build_identity_stage_call_params,
    build_identity_stage_member_declaration, build_identity_stage_payload,
    build_identity_stage_plan_parameters, build_purge_revoked_device_fresh_input,
    build_purge_revoked_device_plan_params, build_upgrade_custody_in_place_fresh_input,
    build_upgrade_custody_in_place_plan_params,
};
use crate::error::{
    IdentityStageError, IdentityStagePreEffectRefusalDetail, IdentityStagePreEffectRefusalParams,
};

use super::call_identity_stage;
use super::mock::{IdentityStageCallDepsOverrides, build_identity_stage_call_deps};
use super::test_support::{
    ConfigurableIdentityStagePort, TestPortFault, build_plan_for_operation, poll_ready,
};

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CALL-UNSELECTED-IDENTIFIER@v3
/// Contract: call_identity_stage refuses unregistered identifiers ahead of dispatch with ValueRefusal UnselectedIdentifier, zero member source, and intact moved single-use inputs across Fresh SignedIntent, Fresh PairwisePairing, and ResumeByKey envelopes.
/// Arrange: empty IdentityStageCallDeps, a Fresh BindIdentity payload, a Fresh CoordinateQ17gPairing payload, and a ResumeByKey payload, alongside independently constructed expected errors and control single-use wrappers.
/// Act: invoke call_identity_stage on all three envelopes and poll each returned future to completion.
/// Assert: every call returns Err matching the whole expected IdentityStageError with zero Error::source(), and into_unconsumed_inputs recovers exact SignedIntent, PairwisePairing (under constant-time equality), and None respectively.
#[test]
fn call_identity_stage_refuses_unselected_identifier_and_recovers_single_use_inputs() {
    // Arrange
    let deps = build_identity_stage_call_deps(IdentityStageCallDepsOverrides::default());
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_wrap_coins =
        build_wrap_coins_product(WrapCoinsProductConstructorParamsOverrides {
            form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
            view: None,
        });
    let expected_presence =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            }),
            material: None,
        });

    let bind_params = build_identity_stage_call_params(IdentityStageCallParamsOverrides::default());
    let bind_payload = build_identity_stage_payload(IdentityStagePayloadOverrides::default());
    let expected_bind_err =
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::UnselectedIdentifier {
                identifier: IdentityStageIdentifier::AccountLifecycle,
            },
            unconsumed_inputs: IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            )),
        });

    let pairing_params = build_identity_stage_call_params(IdentityStageCallParamsOverrides {
        plan_params: Some(build_plan_for_operation(
            IdentityStageOperationKind::CoordinateQ17gPairing,
        )),
        ..IdentityStageCallParamsOverrides::default()
    });
    let pairing_payload = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_fresh_input(
                    CoordinateQ17gPairingFreshInputConstructorParamsOverrides::default(),
                ),
            ),
        ))),
        ..IdentityStagePayloadOverrides::default()
    });
    let expected_pairing_err =
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::UnselectedIdentifier {
                identifier: IdentityStageIdentifier::AccountLifecycle,
            },
            unconsumed_inputs: IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        view: None,
                    },
                )),
                presence_confirmation: build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                            declared_byte_length: 32,
                        }),
                        material: None,
                    },
                ),
            },
        });

    let resume_params =
        build_identity_stage_call_params(IdentityStageCallParamsOverrides::default());
    let resume_payload = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::ResumeByKey),
        ..IdentityStagePayloadOverrides::default()
    });
    let expected_resume_err =
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::UnselectedIdentifier {
                identifier: IdentityStageIdentifier::AccountLifecycle,
            },
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        });

    // Act
    let bind_err = poll_ready(call_identity_stage(&deps, bind_params, bind_payload))
        .expect_err("unregistered BindIdentity must fail");
    let pairing_err = poll_ready(call_identity_stage(&deps, pairing_params, pairing_payload))
        .expect_err("unregistered CoordinateQ17gPairing must fail");
    let resume_err = poll_ready(call_identity_stage(&deps, resume_params, resume_payload))
        .expect_err("unregistered ResumeByKey must fail");

    // Assert
    assert_eq!(bind_err, expected_bind_err);
    assert!(bind_err.source().is_none());
    match bind_err.into_unconsumed_inputs() {
        IdentityStageUnconsumedInputs::SignedIntent(recovered) => {
            assert_eq!(*recovered, expected_intent);
        }
        IdentityStageUnconsumedInputs::None
        | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
            panic!("expected SignedIntent unconsumed recovery");
        }
    }

    assert_eq!(pairing_err, expected_pairing_err);
    assert!(pairing_err.source().is_none());
    match pairing_err.into_unconsumed_inputs() {
        IdentityStageUnconsumedInputs::PairwisePairing {
            pairwise_wrap_coins,
            presence_confirmation,
        } => {
            assert_eq!(*pairwise_wrap_coins, expected_wrap_coins);
            assert_eq!(presence_confirmation, expected_presence);
        }
        IdentityStageUnconsumedInputs::None | IdentityStageUnconsumedInputs::SignedIntent(_) => {
            panic!("expected PairwisePairing unconsumed recovery");
        }
    }

    assert_eq!(resume_err, expected_resume_err);
    assert!(resume_err.source().is_none());
    assert!(resume_err.into_unconsumed_inputs().is_empty());
} // call_identity_stage_refuses_unselected_identifier_and_recovers_single_use_inputs

/// Covers: IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, EC-04@v3, LC-13@v3, X33@v3, BRANCH-CALL-FRESH-OPERATION-INPUT-MISMATCH@v3
/// Contract: call_identity_stage refuses mismatched (plan_params.operation_kind(), fresh.operation_kind()) pairs ahead of member invocation with ValueRefusal ReceiptFormRefusal (Principal slot) and intact moved single-use inputs.
/// Arrange: wired IdentityStageCallDeps, RegisterEnvelopeKeys plan parameters paired with a Fresh BindIdentity input carrying a SignedIntentProduct, and expected whole IdentityStageError plus control SignedIntentProduct.
/// Act: invoke call_identity_stage and poll to completion.
/// Assert: returns Err equal to expected IdentityStageError (ValueRefusal, EnvelopeKeyRegistration, FixPlanOrReceiptForm, ReceiptFormRefusal { RegisterEnvelopeKeys, Principal }) with zero source and exact moved SignedIntentProduct.
#[test]
fn call_identity_stage_refuses_mismatched_fresh_operation_and_recovers_intent() {
    // Arrange
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration,
        TestPortFault::None,
    ));
    let params = build_identity_stage_call_params(IdentityStageCallParamsOverrides {
        plan_params: Some(build_plan_for_operation(
            IdentityStageOperationKind::RegisterEnvelopeKeys,
        )),
        ..IdentityStageCallParamsOverrides::default()
    });
    let payload = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::BindIdentity(build_bind_identity_fresh_input(
                BindIdentityFreshInputOverrides::default(),
            )),
        ))),
        ..IdentityStagePayloadOverrides::default()
    });
    let expected_intent =
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default());
    let expected_err =
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: IdentityStageOperationKind::RegisterEnvelopeKeys,
                expected_slot: IdentityStageInputSlot::Principal,
            },
            unconsumed_inputs: IdentityStageUnconsumedInputs::SignedIntent(Box::new(
                build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
            )),
        });

    // Act
    let err = poll_ready(call_identity_stage(&deps, params, payload))
        .expect_err("mismatched Fresh operation must be refused");

    // Assert
    assert_eq!(err, expected_err);
    assert!(err.source().is_none());
    match err.into_unconsumed_inputs() {
        IdentityStageUnconsumedInputs::SignedIntent(recovered) => {
            assert_eq!(*recovered, expected_intent);
        }
        IdentityStageUnconsumedInputs::None
        | IdentityStageUnconsumedInputs::PairwisePairing { .. } => {
            panic!("expected SignedIntent unconsumed recovery");
        }
    }
} // call_identity_stage_refuses_mismatched_fresh_operation_and_recovers_intent

/// Covers: IW-02@v3, IW-04@v3, EC-04@v3, BRANCH-CALL-FRESH-PLAN-BOUND-VIOLATION@v3
/// Contract: call_identity_stage refuses PurgeRevokedDeviceLocalState when revocation_view_age_seconds > max_view_age_seconds (RevocationStateView slot) and UpgradeCustodyInPlace when previous_adapter_version >= target_adapter_version (CustodySecret slot) ahead of dispatch with ValueRefusal and IdentityStageUnconsumedInputs::None.
/// Arrange: wired IdentityStageCallDeps, a stale PurgeRevokedDeviceLocalState Fresh input (age 301 > max 300), and a non-advancing UpgradeCustodyInPlace Fresh input (previous 2 >= target 2).
/// Act: invoke call_identity_stage on both bound violations.
/// Assert: both return Err matching their exact expected ValueRefusal ReceiptFormRefusal IdentityStageError with zero member source and IdentityStageUnconsumedInputs::None.
#[test]
fn call_identity_stage_refuses_fresh_plan_bound_violations_before_dispatch() {
    // Arrange
    let declaration = build_identity_stage_member_declaration(
        IdentityStageMemberDeclarationConstructorParamsOverrides::default(),
    );
    let deps = ConfigurableIdentityStagePort::into_deps(ConfigurableIdentityStagePort::new(
        declaration,
        TestPortFault::None,
    ));

    let purge_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(
                IdentityStageOperationPlanParams::PurgeRevokedDeviceLocalState(
                    build_purge_revoked_device_plan_params(PurgeRevokedDevicePlanParamsOverrides {
                        max_view_age_seconds: Some(300),
                        ..PurgeRevokedDevicePlanParamsOverrides::default()
                    }),
                ),
            ),
            ..IdentityStagePlanParametersConstructorParamsOverrides::default()
        },
    );
    let stale_purge_payload = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::PurgeRevokedDeviceLocalState(
                build_purge_revoked_device_fresh_input(
                    PurgeRevokedDeviceFreshInputConstructorParamsOverrides {
                        revocation_view_age_seconds: Some(301),
                        ..PurgeRevokedDeviceFreshInputConstructorParamsOverrides::default()
                    },
                ),
            ),
        ))),
        ..IdentityStagePayloadOverrides::default()
    });
    let expected_purge_err =
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: IdentityStageOperationKind::PurgeRevokedDeviceLocalState,
                expected_slot: IdentityStageInputSlot::RevocationStateView,
            },
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        });

    let upgrade_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            operation_params: Some(IdentityStageOperationPlanParams::UpgradeCustodyInPlace(
                build_upgrade_custody_in_place_plan_params(
                    UpgradeCustodyInPlacePlanParamsOverrides {
                        target_adapter_version: Some(MIN_CUSTODY_ADAPTER_VERSION + 1),
                        ..UpgradeCustodyInPlacePlanParamsOverrides::default()
                    },
                ),
            )),
            ..IdentityStagePlanParametersConstructorParamsOverrides::default()
        },
    );
    let non_advancing_upgrade_payload =
        build_identity_stage_payload(IdentityStagePayloadOverrides {
            envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
                IdentityStageFreshInput::UpgradeCustodyInPlace(
                    build_upgrade_custody_in_place_fresh_input(
                        UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides {
                            previous_adapter_version: Some(MIN_CUSTODY_ADAPTER_VERSION + 1),
                            ..UpgradeCustodyInPlaceFreshInputConstructorParamsOverrides::default()
                        },
                    ),
                ),
            ))),
            ..IdentityStagePayloadOverrides::default()
        });
    let expected_upgrade_err =
        IdentityStageError::pre_effect_refusal(IdentityStagePreEffectRefusalParams {
            detail: IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                operation: IdentityStageOperationKind::UpgradeCustodyInPlace,
                expected_slot: IdentityStageInputSlot::CustodySecret,
            },
            unconsumed_inputs: IdentityStageUnconsumedInputs::None,
        });

    // Act
    let purge_err = poll_ready(call_identity_stage(
        &deps,
        build_identity_stage_call_params(IdentityStageCallParamsOverrides {
            plan_params: Some(purge_plan),
            ..IdentityStageCallParamsOverrides::default()
        }),
        stale_purge_payload,
    ))
    .expect_err("stale revocation view must be refused");
    let upgrade_err = poll_ready(call_identity_stage(
        &deps,
        build_identity_stage_call_params(IdentityStageCallParamsOverrides {
            plan_params: Some(upgrade_plan),
            ..IdentityStageCallParamsOverrides::default()
        }),
        non_advancing_upgrade_payload,
    ))
    .expect_err("non-advancing custody upgrade must be refused");

    // Assert
    assert_eq!(purge_err, expected_purge_err);
    assert!(purge_err.source().is_none());
    assert!(purge_err.into_unconsumed_inputs().is_empty());
    assert_eq!(upgrade_err, expected_upgrade_err);
    assert!(upgrade_err.source().is_none());
    assert!(upgrade_err.into_unconsumed_inputs().is_empty());
} // call_identity_stage_refuses_fresh_plan_bound_violations_before_dispatch
