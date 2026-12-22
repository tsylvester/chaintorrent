//! Unit tests for concrete-independent [`crate::error::IdentityStageError`] refusal, opaque member-source downcasting, and single-use recovery propagation across [`IIdentityStagePort`].

use std::error::Error as _;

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
    CoordinateQ17gPairingFreshInputConstructorParamsOverrides,
    CoordinateQ17gPairingPlanParamsOverrides, IdentityStageFreshInput, IdentityStageInputSlot,
    IdentityStageInvocationEnvelope, IdentityStageOperationKind, IdentityStageOperationPlanParams,
    IdentityStagePayload, IdentityStagePayloadOverrides,
    IdentityStagePlanParametersConstructorParamsOverrides, IdentityStagePortParams,
    IdentityStagePortParamsOverrides, IdentityStageUnconsumedInputs,
    RotatePqKeyCommitmentFreshInputOverrides, build_coordinate_q17g_pairing_fresh_input,
    build_coordinate_q17g_pairing_plan_params, build_identity_stage_payload,
    build_identity_stage_plan_parameters, build_identity_stage_port_params,
    build_rotate_pq_key_commitment_fresh_input,
};
use crate::error::{
    IdentityStageDisposition, IdentityStageError, IdentityStageFailedCapability,
    IdentityStagePostEffectMemberErrorParamsOverrides, IdentityStagePostEffectMemberOutcome,
    IdentityStagePreEffectDisposition, IdentityStagePreEffectMemberErrorParamsOverrides,
    IdentityStagePreEffectRecoveryAction, IdentityStagePreEffectRefusalDetail,
    IdentityStagePreEffectRefusalParamsOverrides, IdentityStageRecoveryAction,
    IdentityStageRefusalDetail, IdentityStageSettledOrInFlightRefusalDetail,
    IdentityStageSettledOrInFlightRefusalParamsOverrides, IdentityStageSettledRecoveryAction,
    IdentityStageUnconsumedInputForm, StubIdentityStageMemberError,
    StubIdentityStageMemberErrorParamsOverrides, build_identity_stage_error,
    build_identity_stage_post_effect_member_error, build_identity_stage_pre_effect_member_error,
    build_identity_stage_settled_or_in_flight_refusal_error,
    build_stub_identity_stage_member_error,
};

use super::interface::IIdentityStagePort;
use super::interface_types::IdentityStageCallFuture;
use super::test::poll_immediate;

enum RefusalMode {
    PreDecodeReceiptFormRefusal,
    PreEffectOpaqueMemberSource { label: String, detail_code: u16 },
    SettledReplayedFailure,
    SettledAlreadyClaimedOutput,
    AmbiguousLiveLeaseConflict,
    PostEffectSettledMemberSource { label: String, detail_code: u16 },
    PostEffectAmbiguousMemberSource { label: String, detail_code: u16 },
}

struct RefusingIdentityStagePort {
    mode: RefusalMode,
}

impl IIdentityStagePort for RefusingIdentityStagePort {
    fn invoke<'a>(
        &'a self,
        params: IdentityStagePortParams,
        payload: IdentityStagePayload,
    ) -> IdentityStageCallFuture<'a> {
        let operation = params.plan_params.operation_kind();
        let failed_capability = IdentityStageFailedCapability::from_operation_kind(operation);
        let unconsumed_inputs = match payload.envelope {
            IdentityStageInvocationEnvelope::Fresh(input) => {
                input.into_unconsumed_single_use_inputs()
            }
            IdentityStageInvocationEnvelope::ResumeByKey => IdentityStageUnconsumedInputs::None,
        };
        let error: IdentityStageError = match &self.mode {
            RefusalMode::PreDecodeReceiptFormRefusal => {
                build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
                    detail: Some(IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
                        operation,
                        expected_slot: IdentityStageInputSlot::SignedIntent,
                    }),
                    unconsumed_inputs: Some(unconsumed_inputs),
                })
            }
            RefusalMode::PreEffectOpaqueMemberSource { label, detail_code } => {
                build_identity_stage_pre_effect_member_error(
                    IdentityStagePreEffectMemberErrorParamsOverrides {
                        disposition: Some(IdentityStagePreEffectDisposition::PreEffectFailure),
                        failed_capability: Some(failed_capability),
                        recovery_action: Some(
                            IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
                        ),
                        member_source: Some(Box::new(build_stub_identity_stage_member_error(
                            StubIdentityStageMemberErrorParamsOverrides {
                                label: Some(label.clone()),
                                detail_code: Some(*detail_code),
                            },
                        ))),
                        unconsumed_inputs: Some(unconsumed_inputs),
                    },
                )
            }
            RefusalMode::SettledReplayedFailure => {
                build_identity_stage_settled_or_in_flight_refusal_error(
                    IdentityStageSettledOrInFlightRefusalParamsOverrides {
                        detail: Some(
                            IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                                outcome: build_observed_settlement_outcome(
                                    ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                                ),
                            },
                        ),
                        failed_capability: Some(failed_capability),
                    },
                )
            }
            RefusalMode::SettledAlreadyClaimedOutput => {
                build_identity_stage_settled_or_in_flight_refusal_error(
                    IdentityStageSettledOrInFlightRefusalParamsOverrides {
                        detail: Some(
                            IdentityStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput,
                        ),
                        failed_capability: Some(failed_capability),
                    },
                )
            }
            RefusalMode::AmbiguousLiveLeaseConflict => {
                build_identity_stage_settled_or_in_flight_refusal_error(
                    IdentityStageSettledOrInFlightRefusalParamsOverrides {
                        detail: Some(
                            IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                        ),
                        failed_capability: Some(failed_capability),
                    },
                )
            }
            RefusalMode::PostEffectSettledMemberSource { label, detail_code } => {
                build_identity_stage_post_effect_member_error(
                    IdentityStagePostEffectMemberErrorParamsOverrides {
                        outcome: Some(IdentityStagePostEffectMemberOutcome::SettledPostEffect {
                            recovery_action:
                                IdentityStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
                        }),
                        failed_capability: Some(failed_capability),
                        member_source: Some(Box::new(build_stub_identity_stage_member_error(
                            StubIdentityStageMemberErrorParamsOverrides {
                                label: Some(label.clone()),
                                detail_code: Some(*detail_code),
                            },
                        ))),
                    },
                )
            }
            RefusalMode::PostEffectAmbiguousMemberSource { label, detail_code } => {
                build_identity_stage_post_effect_member_error(
                    IdentityStagePostEffectMemberErrorParamsOverrides {
                        outcome: Some(IdentityStagePostEffectMemberOutcome::AmbiguousInFlight),
                        failed_capability: Some(failed_capability),
                        member_source: Some(Box::new(build_stub_identity_stage_member_error(
                            StubIdentityStageMemberErrorParamsOverrides {
                                label: Some(label.clone()),
                                detail_code: Some(*detail_code),
                            },
                        ))),
                    },
                )
            }
        };
        Box::pin(async move { Err(error) })
    }
}

/// Covers: IW-01, IW-03, IW-04, IW-05, IW-07, LC-13, X33
/// Contract: IIdentityStagePort::invoke propagates concrete-independent pre-decode ValueRefusal IdentityStageError with ReceiptFormRefusal, secret-free Display/Debug diagnostics, None Error::source, and intact move recovery of SignedIntentProduct.
/// Arrange: a RefusingIdentityStagePort in PreDecodeReceiptFormRefusal mode dispatched through &dyn IIdentityStagePort with a mismatched Fresh RotatePqKeyCommitment payload under BindIdentity plan params, paired with independent expected outer error and expected SignedIntentProduct.
/// Act: invoke &dyn IIdentityStagePort and format Display and Debug.
/// Assert: outer IdentityStageError equals the expected ValueRefusal ReceiptFormRefusal whole with SignedIntent unconsumed form, Error::source() is None and has_member_source() is false, Display and Debug carry non-secret descriptors and omit RefusingIdentityStagePort, and recovered unconsumed inputs equal the exact original SignedIntentProduct under constant-time equality.
#[test]
fn i_identity_stage_port_propagates_pre_effect_receipt_form_refusal_returning_signed_intent_intact()
{
    // Arrange
    let implementer = RefusingIdentityStagePort {
        mode: RefusalMode::PreDecodeReceiptFormRefusal,
    };
    let port: &dyn IIdentityStagePort = &implementer;
    let params = build_identity_stage_port_params(IdentityStagePortParamsOverrides::default());
    let payload = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_fresh_input(
                    RotatePqKeyCommitmentFreshInputOverrides::default(),
                ),
            ),
        ))),
        ..IdentityStagePayloadOverrides::default()
    });
    let expected_unconsumed = IdentityStageUnconsumedInputs::SignedIntent(Box::new(
        build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
    ));
    let expected_error = build_identity_stage_error(IdentityStagePreEffectRefusalParamsOverrides {
        detail: Some(IdentityStagePreEffectRefusalDetail::ReceiptFormRefusal {
            operation: IdentityStageOperationKind::BindIdentity,
            expected_slot: IdentityStageInputSlot::SignedIntent,
        }),
        unconsumed_inputs: Some(IdentityStageUnconsumedInputs::SignedIntent(Box::new(
            build_signed_intent_product(SignedIntentConstructorParamsOverrides::default()),
        ))),
    });

    // Act
    let actual_error = poll_immediate(port.invoke(params, payload))
        .expect_err("RefusingIdentityStagePort returns pre-decode ValueRefusal");
    let display_text = actual_error.to_string();
    let debug_text = format!("{actual_error:?}");

    // Assert
    assert_eq!(actual_error, expected_error);
    assert_eq!(
        actual_error.disposition(),
        IdentityStageDisposition::ValueRefusal
    );
    assert_eq!(
        actual_error.refusal_detail(),
        Some(&IdentityStageRefusalDetail::ReceiptFormRefusal {
            operation: IdentityStageOperationKind::BindIdentity,
            expected_slot: IdentityStageInputSlot::SignedIntent,
        })
    );
    assert_eq!(
        actual_error.unconsumed_input_form(),
        IdentityStageUnconsumedInputForm::SignedIntent(SignedIntentFormDescriptor::EvmEip712)
    );
    assert!(actual_error.source().is_none());
    assert!(!actual_error.has_member_source());
    assert!(display_text.contains("value_refusal"));
    assert!(debug_text.contains("SignedIntent"));
    assert!(!display_text.contains("RefusingIdentityStagePort"));
    assert!(!debug_text.contains("RefusingIdentityStagePort"));
    let recovered = actual_error.into_unconsumed_inputs();
    assert_eq!(recovered, expected_unconsumed);
} // i_identity_stage_port_propagates_pre_effect_receipt_form_refusal_returning_signed_intent_intact

/// Covers: IW-04, IW-05, X33
/// Contract: IIdentityStagePort::invoke propagates concrete-independent PreEffectFailure carrying a uniquely owned opaque StubIdentityStageMemberError source, preserving typed reference downcasting, Error::source chaining, concrete-type omission in Display/Debug, and intact PairwisePairing move recovery.
/// Arrange: a RefusingIdentityStagePort in PreEffectOpaqueMemberSource mode dispatched through Box<dyn IIdentityStagePort> with a Fresh CoordinateQ17gPairing payload, paired with independent expected outer error, expected StubIdentityStageMemberError, and expected PairwisePairing unconsumed inputs.
/// Act: invoke Box<dyn IIdentityStagePort>, inspect Display/Debug, compare whole outer IdentityStageError, downcast via downcast_member_source_ref and Error::source, and extract unconsumed PairwisePairing inputs via into_unconsumed_inputs().
/// Assert: outer IdentityStageError equals expected PreEffectFailure whole, both downcasts recover the exact StubIdentityStageMemberError, Display and Debug omit StubIdentityStageMemberError, and recovered PairwisePairing wrappers equal the expected wrappers under constant-time equality.
#[test]
fn i_identity_stage_port_propagates_pre_effect_opaque_member_source_returning_pairwise_pairing_intact()
 {
    // Arrange
    let expected_member =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("q17g_pre_effect_member_diag".to_owned()),
            detail_code: Some(307),
        });
    let port: Box<dyn IIdentityStagePort> = Box::new(RefusingIdentityStagePort {
        mode: RefusalMode::PreEffectOpaqueMemberSource {
            label: expected_member.label().to_owned(),
            detail_code: expected_member.detail_code(),
        },
    });
    let params = build_identity_stage_port_params(IdentityStagePortParamsOverrides {
        plan_params: Some(build_identity_stage_plan_parameters(
            IdentityStagePlanParametersConstructorParamsOverrides {
                operation_params: Some(IdentityStageOperationPlanParams::CoordinateQ17gPairing(
                    build_coordinate_q17g_pairing_plan_params(
                        CoordinateQ17gPairingPlanParamsOverrides::default(),
                    ),
                )),
                ..IdentityStagePlanParametersConstructorParamsOverrides::default()
            },
        )),
    });
    let payload = build_identity_stage_payload(IdentityStagePayloadOverrides {
        envelope: Some(IdentityStageInvocationEnvelope::Fresh(Box::new(
            IdentityStageFreshInput::CoordinateQ17gPairing(
                build_coordinate_q17g_pairing_fresh_input(
                    CoordinateQ17gPairingFreshInputConstructorParamsOverrides::default(),
                ),
            ),
        ))),
        ..IdentityStagePayloadOverrides::default()
    });
    let presence_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32,
    };
    let expected_unconsumed = IdentityStageUnconsumedInputs::PairwisePairing {
        pairwise_wrap_coins: Box::new(build_wrap_coins_product(
            WrapCoinsProductConstructorParamsOverrides {
                form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                view: None,
            },
        )),
        presence_confirmation: build_public_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(presence_form),
                material: None,
            },
        ),
    };
    let expected_outer = build_identity_stage_pre_effect_member_error(
        IdentityStagePreEffectMemberErrorParamsOverrides {
            disposition: Some(IdentityStagePreEffectDisposition::PreEffectFailure),
            failed_capability: Some(IdentityStageFailedCapability::Q17gReaderPairing),
            recovery_action: Some(
                IdentityStagePreEffectRecoveryAction::RetryAfterResolvingDependency,
            ),
            member_source: Some(Box::new(expected_member.clone())),
            unconsumed_inputs: Some(IdentityStageUnconsumedInputs::PairwisePairing {
                pairwise_wrap_coins: Box::new(build_wrap_coins_product(
                    WrapCoinsProductConstructorParamsOverrides {
                        form_descriptor: Some(WrapCoinsFormDescriptor::MlKem1024PairwiseSecretSync),
                        view: None,
                    },
                )),
                presence_confirmation: build_public_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(presence_form),
                        material: None,
                    },
                ),
            }),
        },
    );

    // Act
    let actual_error = poll_immediate(port.invoke(params, payload))
        .expect_err("RefusingIdentityStagePort returns PreEffectFailure");
    let display_text = actual_error.to_string();
    let debug_text = format!("{actual_error:?}");
    let downcast_direct = actual_error.downcast_member_source_ref::<StubIdentityStageMemberError>();
    let downcast_source = actual_error
        .source()
        .and_then(|source| source.downcast_ref::<StubIdentityStageMemberError>());

    // Assert
    assert_eq!(actual_error, expected_outer);
    assert_eq!(
        actual_error.disposition(),
        IdentityStageDisposition::PreEffectFailure
    );
    assert!(actual_error.has_member_source());
    assert!(actual_error.refusal_detail().is_none());
    assert_eq!(downcast_direct, Some(&expected_member));
    assert_eq!(downcast_source, Some(&expected_member));
    assert!(!display_text.contains("StubIdentityStageMemberError"));
    assert!(!debug_text.contains("StubIdentityStageMemberError"));
    let recovered = actual_error.into_unconsumed_inputs();
    assert_eq!(recovered, expected_unconsumed);
} // i_identity_stage_port_propagates_pre_effect_opaque_member_source_returning_pairwise_pairing_intact

/// Covers: IW-01, IW-02, IW-04, IW-05, IW-06, EC-04, LC-13
/// Contract: IIdentityStagePort::invoke over ResumeByKey propagates SettledPostEffectFailure and AmbiguousInFlightFailure (both refusal-detail and opaque-member-source forms) with IdentityStageUnconsumedInputs::None and intact opaque-source downcasting.
/// Arrange: five RefusingIdentityStagePort instances covering ReplayedFailure, AlreadyClaimedSingleUseOutput, LiveLeaseConflictInFlight, PostEffectSettledMemberSource, and PostEffectAmbiguousMemberSource, each invoked with ResumeByKey.
/// Act: dispatch each port through &dyn IIdentityStagePort, compare whole outer IdentityStageError values, downcast member sources where present, and consume into_unconsumed_inputs().
/// Assert: every outer IdentityStageError equals its expected value whole, carries IdentityStageUnconsumedInputForm::None and empty IdentityStageUnconsumedInputs::None, and opaque member-source cases downcast to the exact StubIdentityStageMemberError.
#[test]
fn i_identity_stage_port_propagates_settled_and_ambiguous_post_effect_errors_on_resume_by_key_with_empty_unconsumed_inputs()
 {
    // Arrange
    let settled_member =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("settled_post_effect_diag".to_owned()),
            detail_code: Some(410),
        });
    let ambiguous_member =
        build_stub_identity_stage_member_error(StubIdentityStageMemberErrorParamsOverrides {
            label: Some("ambiguous_in_flight_diag".to_owned()),
            detail_code: Some(509),
        });
    struct PostEffectErrorCase {
        case_name: &'static str,
        mode: RefusalMode,
        expected_error: IdentityStageError,
        expected_disp: IdentityStageDisposition,
        expected_action: IdentityStageRecoveryAction,
        expected_member: Option<StubIdentityStageMemberError>,
    }

    let cases = vec![
        PostEffectErrorCase {
            case_name: "settled_replayed_failure",
            mode: RefusalMode::SettledReplayedFailure,
            expected_error: build_identity_stage_settled_or_in_flight_refusal_error(
                IdentityStageSettledOrInFlightRefusalParamsOverrides {
                    detail: Some(
                        IdentityStageSettledOrInFlightRefusalDetail::ReplayedFailure {
                            outcome: build_observed_settlement_outcome(
                                ObservedSettlementOutcomeConstructorParamsOverrides::default(),
                            ),
                        },
                    ),
                    failed_capability: Some(IdentityStageFailedCapability::IdentityBinding),
                },
            ),
            expected_disp: IdentityStageDisposition::SettledPostEffectFailure,
            expected_action: IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan,
            expected_member: None,
        },
        PostEffectErrorCase {
            case_name: "settled_already_claimed_output",
            mode: RefusalMode::SettledAlreadyClaimedOutput,
            expected_error: build_identity_stage_settled_or_in_flight_refusal_error(
                IdentityStageSettledOrInFlightRefusalParamsOverrides {
                    detail: Some(
                        IdentityStageSettledOrInFlightRefusalDetail::AlreadyClaimedSingleUseOutput,
                    ),
                    failed_capability: Some(IdentityStageFailedCapability::IdentityBinding),
                },
            ),
            expected_disp: IdentityStageDisposition::SettledPostEffectFailure,
            expected_action: IdentityStageRecoveryAction::UseExistingSettledOutput,
            expected_member: None,
        },
        PostEffectErrorCase {
            case_name: "ambiguous_live_lease_conflict",
            mode: RefusalMode::AmbiguousLiveLeaseConflict,
            expected_error: build_identity_stage_settled_or_in_flight_refusal_error(
                IdentityStageSettledOrInFlightRefusalParamsOverrides {
                    detail: Some(
                        IdentityStageSettledOrInFlightRefusalDetail::LiveLeaseConflictInFlight,
                    ),
                    failed_capability: Some(IdentityStageFailedCapability::IdentityBinding),
                },
            ),
            expected_disp: IdentityStageDisposition::AmbiguousInFlightFailure,
            expected_action: IdentityStageRecoveryAction::ReconcileInFlightStage,
            expected_member: None,
        },
        PostEffectErrorCase {
            case_name: "post_effect_settled_member_source",
            mode: RefusalMode::PostEffectSettledMemberSource {
                label: settled_member.label().to_owned(),
                detail_code: settled_member.detail_code(),
            },
            expected_error: build_identity_stage_post_effect_member_error(
                IdentityStagePostEffectMemberErrorParamsOverrides {
                    outcome: Some(IdentityStagePostEffectMemberOutcome::SettledPostEffect {
                        recovery_action:
                            IdentityStageSettledRecoveryAction::InspectSettledOutcomeAndReplan,
                    }),
                    failed_capability: Some(IdentityStageFailedCapability::IdentityBinding),
                    member_source: Some(Box::new(settled_member.clone())),
                },
            ),
            expected_disp: IdentityStageDisposition::SettledPostEffectFailure,
            expected_action: IdentityStageRecoveryAction::InspectSettledOutcomeAndReplan,
            expected_member: Some(settled_member),
        },
        PostEffectErrorCase {
            case_name: "post_effect_ambiguous_member_source",
            mode: RefusalMode::PostEffectAmbiguousMemberSource {
                label: ambiguous_member.label().to_owned(),
                detail_code: ambiguous_member.detail_code(),
            },
            expected_error: build_identity_stage_post_effect_member_error(
                IdentityStagePostEffectMemberErrorParamsOverrides {
                    outcome: Some(IdentityStagePostEffectMemberOutcome::AmbiguousInFlight),
                    failed_capability: Some(IdentityStageFailedCapability::IdentityBinding),
                    member_source: Some(Box::new(ambiguous_member.clone())),
                },
            ),
            expected_disp: IdentityStageDisposition::AmbiguousInFlightFailure,
            expected_action: IdentityStageRecoveryAction::ReconcileInFlightStage,
            expected_member: Some(ambiguous_member),
        },
    ];

    // Act
    let mut results = Vec::with_capacity(cases.len());
    for case in cases {
        let implementer = RefusingIdentityStagePort { mode: case.mode };
        let port: &dyn IIdentityStagePort = &implementer;
        let params = build_identity_stage_port_params(IdentityStagePortParamsOverrides::default());
        let payload = build_identity_stage_payload(IdentityStagePayloadOverrides {
            envelope: Some(IdentityStageInvocationEnvelope::ResumeByKey),
            ..IdentityStagePayloadOverrides::default()
        });
        let actual_error = poll_immediate(port.invoke(params, payload))
            .expect_err("ResumeByKey refusing port returns error");
        results.push((
            case.case_name,
            actual_error,
            case.expected_error,
            case.expected_disp,
            case.expected_action,
            case.expected_member,
        ));
    }

    // Assert
    for (
        case_name,
        actual_error,
        expected_error,
        expected_disp,
        expected_action,
        expected_member,
    ) in results
    {
        assert_eq!(actual_error, expected_error, "{case_name}: outer error");
        assert_eq!(
            actual_error.disposition(),
            expected_disp,
            "{case_name}: disposition"
        );
        assert_eq!(
            actual_error.recovery_action(),
            expected_action,
            "{case_name}: recovery_action"
        );
        assert_eq!(
            actual_error.unconsumed_input_form(),
            IdentityStageUnconsumedInputForm::None,
            "{case_name}: unconsumed_input_form"
        );
        assert!(
            !actual_error.has_unconsumed_inputs(),
            "{case_name}: has_unconsumed_inputs"
        );
        match expected_member {
            Some(expected_stub) => {
                assert_eq!(
                    actual_error.downcast_member_source_ref::<StubIdentityStageMemberError>(),
                    Some(&expected_stub),
                    "{case_name}: downcast_member_source_ref"
                );
                assert_eq!(
                    actual_error
                        .source()
                        .and_then(|source| source.downcast_ref::<StubIdentityStageMemberError>()),
                    Some(&expected_stub),
                    "{case_name}: Error::source downcast"
                );
            }
            None => {
                assert!(
                    actual_error.source().is_none(),
                    "{case_name}: Error::source is None"
                );
            }
        }
        assert_eq!(
            actual_error.into_unconsumed_inputs(),
            IdentityStageUnconsumedInputs::None,
            "{case_name}: into_unconsumed_inputs"
        );
    }
} // i_identity_stage_port_propagates_settled_and_ambiguous_post_effect_errors_on_resume_by_key_with_empty_unconsumed_inputs
