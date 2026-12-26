//! Unit tests covering plan, member, envelope-operation, and `ResumeByKey` pre-dispatch validation branches of [`super::call_payment`].

use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_products::deployment_identity::{
    DeploymentIdentityError, EntitlementIdFormDescriptor, PaymentAssetIdConstructorParamsOverrides,
    PaymentAssetIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, ChainPqCaip2ChainIdConstructorParamsOverrides,
    SignedIntentConstructorParamsOverrides, SignedIntentFormDescriptor,
    build_chain_pq_caip2_chain_id, build_signed_intent_product,
};

use crate::declaration::{
    CheckedPaymentAmountConstructorParamsOverrides, ExpiryRefundTrigger, PaymentCallEnvelope,
    PaymentCallPayloadOverrides, PaymentDeclarationError, PaymentFundingMode, PaymentIdentifier,
    PaymentLockLifecycleState, PaymentMemberDeclarationOverrides, PaymentOperationKind,
    PaymentOutputFormDescriptor, PaymentPlanParamsOverrides, PaymentResumeByKeyRequestOverrides,
    build_checked_payment_amount, build_payment_call_payload, build_payment_member_declaration,
    build_payment_plan_params, build_payment_resume_by_key_request,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentReceiptSlot, PaymentRefusalDetail,
    PaymentRefusalErrorParams,
};
use crate::port::IPaymentPort;

use super::test_harness::{HarnessFault, HarnessPaymentPort, poll_ready, v1_version};
use super::{
    PaymentCallDeps, PaymentCallDepsOverrides, PaymentCallParamsOverrides, build_payment_call_deps,
    build_payment_call_params, call_payment,
};

pub(super) fn build_single_member_deps(
    member_id: PaymentIdentifier,
) -> (PaymentCallDeps, Arc<HarnessPaymentPort>) {
    let decl = build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        member_id: Some(member_id),
        ..PaymentMemberDeclarationOverrides::default()
    });
    let min_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(1_000),
    });
    let max_amount = build_checked_payment_amount(CheckedPaymentAmountConstructorParamsOverrides {
        minor_units: Some(10_000_000),
    });
    let port = Arc::new(HarnessPaymentPort::new(
        decl,
        min_amount,
        max_amount,
        HarnessFault::None,
    ));
    let cloned: Arc<HarnessPaymentPort> = Arc::clone(&port);
    let trait_handle: Arc<dyn IPaymentPort> = cloned;
    let deps = build_payment_call_deps(
        BTreeMap::from([(member_id, trait_handle)]),
        PaymentCallDepsOverrides::default(),
    );
    (deps, port)
}

pub(super) fn expected_refusal(
    disposition: PaymentDisposition,
    member_id: PaymentIdentifier,
    operation_kind: PaymentOperationKind,
    lock_id: crate::declaration::PaymentLockId,
    detail: PaymentRefusalDetail,
    with_unconsumed_form: Option<SignedIntentFormDescriptor>,
) -> PaymentError {
    let unconsumed_inputs = with_unconsumed_form.map(|form| {
        crate::declaration::build_unconsumed_payment_inputs(
            crate::declaration::UnconsumedPaymentInputsConstructorParamsOverrides {
                signed_intent: Some(build_signed_intent_product(
                    SignedIntentConstructorParamsOverrides {
                        form_descriptor: Some(form),
                        view: None,
                    },
                )),
            },
        )
    });
    match PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
        disposition,
        member_id: Some(member_id),
        operation_kind: Some(operation_kind),
        lock_id: Some(lock_id),
        detail,
        unconsumed_inputs,
    }) {
        Ok(err) => err,
        Err(_) => unreachable!("test expected refusal parameters satisfy invariants"),
    }
}

/// Covers: LC-10@v2, BS28@v2, BRANCH-CALL-MEMBER-ID-MISMATCH@v2
/// Contract: call_payment refuses plan_params.member_id != params.identifier before port lookup, emitting PreEffectFailure Declaration(MemberIdentifierMismatch) with intact UnconsumedPaymentInputs on Fresh and None on ResumeByKey.
/// Arrange: PaymentCallParams with identifier ContractAsset and plan_params targeting Native, plus one Fresh payload and one ResumeByKey payload.
/// Act: invoke call_payment on both payloads and poll each returned future to Ready.
/// Assert: port invoke count stays 0, both errors match exact whole PaymentError values, Fresh recovers EvmEip712 UnconsumedPaymentInputs by move, and ResumeByKey carries None.
#[test]
fn call_payment_refuses_member_id_mismatch_before_dispatch() {
    // Arrange
    let (deps, port) = build_single_member_deps(PaymentIdentifier::ContractAsset);
    let params = build_payment_call_params(PaymentCallParamsOverrides {
        identifier: Some(PaymentIdentifier::ContractAsset),
        plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            member_id: Some(PaymentIdentifier::Native),
            ..PaymentPlanParamsOverrides::default()
        })),
    });
    let fresh_payload = build_payment_call_payload(PaymentCallPayloadOverrides::default());
    let lock_id = fresh_payload.envelope.lock_id();
    let resume_payload = build_payment_call_payload(PaymentCallPayloadOverrides {
        envelope: Some(PaymentCallEnvelope::ResumeByKey(
            build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides::default()),
        )),
        ..PaymentCallPayloadOverrides::default()
    });

    // Act
    let fresh_res = poll_ready(call_payment(&deps, params.clone(), fresh_payload));
    let resume_res = poll_ready(call_payment(&deps, params, resume_payload));

    // Assert
    assert_eq!(port.invoke_call_count(), 0);
    let expected_detail =
        PaymentRefusalDetail::Declaration(PaymentDeclarationError::MemberIdentifierMismatch {
            expected_member: PaymentIdentifier::ContractAsset,
            actual_member: PaymentIdentifier::Native,
        });
    assert!(matches!(fresh_res, Ok(Err(_))));
    if let Ok(Err(actual)) = fresh_res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::PreEffectFailure,
                PaymentIdentifier::ContractAsset,
                PaymentOperationKind::CreateLock,
                lock_id,
                expected_detail.clone(),
                Some(SignedIntentFormDescriptor::EvmEip712),
            )
        );
        let recovered = actual.into_unconsumed_inputs();
        assert_eq!(
            recovered.as_ref().map(|u| u.signed_intent_form()),
            Some(SignedIntentFormDescriptor::EvmEip712)
        );
    }
    assert!(matches!(resume_res, Ok(Err(_))));
    if let Ok(Err(actual)) = resume_res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::PreEffectFailure,
                PaymentIdentifier::ContractAsset,
                PaymentOperationKind::CreateLock,
                lock_id,
                expected_detail,
                None,
            )
        );
        assert!(actual.into_unconsumed_inputs().is_none());
    }
} // call_payment_refuses_member_id_mismatch_before_dispatch

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, BS28@v2, BRANCH-CALL-INVALID-PLAN-PARAMS@v2
/// Contract: call_payment refuses invalid PaymentPlanParams (SponsoredSubsidy, raw Digest asset, Included tier, out-of-bounds expiry/deadline) with PreEffectFailure Declaration(err) and single-use recovery on Fresh and None on ResumeByKey.
/// Arrange: five invalid PaymentPlanParams cases aligned to Native alongside Fresh and ResumeByKey payloads.
/// Act: invoke call_payment across every invalid plan case.
/// Assert: port invoke count remains 0, each error equals the exact expected PreEffectFailure PaymentError propagating PaymentDeclarationError unchanged, Fresh recovers EvmEip712 inputs, and ResumeByKey carries None.
#[test]
fn call_payment_refuses_invalid_plan_params_before_dispatch() {
    // Arrange
    let (deps, port) = build_single_member_deps(PaymentIdentifier::Native);
    let digest_asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Digest),
        view: None,
    });
    let cases = [
        (
            build_payment_plan_params(PaymentPlanParamsOverrides {
                funding_mode: Some(PaymentFundingMode::SponsoredSubsidy),
                ..PaymentPlanParamsOverrides::default()
            }),
            PaymentDeclarationError::SponsoredPaidAcquisitionRefused {
                funding_mode: PaymentFundingMode::SponsoredSubsidy,
            },
        ),
        (
            build_payment_plan_params(PaymentPlanParamsOverrides {
                payment_asset_id: Some(digest_asset),
                ..PaymentPlanParamsOverrides::default()
            }),
            PaymentDeclarationError::PaymentAssetFormMismatch {
                payment_identifier: PaymentIdentifier::Native,
                expected_form: PaymentAssetIdFormDescriptor::Caip19Native,
                actual_form: PaymentAssetIdFormDescriptor::Digest,
            },
        ),
        (
            build_payment_plan_params(PaymentPlanParamsOverrides {
                minimum_settlement_tier: Some(SettlementTierIdentifier::Included),
                ..PaymentPlanParamsOverrides::default()
            }),
            PaymentDeclarationError::DeploymentIdentity(
                DeploymentIdentityError::PricedDeploymentRequiresSoftOrHigherTier {
                    attempted_tier: SettlementTierIdentifier::Included,
                },
            ),
        ),
        (
            build_payment_plan_params(PaymentPlanParamsOverrides {
                max_lock_expiry_window_seconds: Some(10),
                ..PaymentPlanParamsOverrides::default()
            }),
            PaymentDeclarationError::ExpiryWindowBelowMinimum {
                duration_seconds: 10,
                min_seconds: crate::declaration::MIN_LOCK_EXPIRY_WINDOW_SECONDS,
            },
        ),
        (
            build_payment_plan_params(PaymentPlanParamsOverrides {
                call_deadline_millis: Some(10),
                ..PaymentPlanParamsOverrides::default()
            }),
            PaymentDeclarationError::CallDeadlineOutOfBounds {
                deadline_millis: 10,
                min_millis: crate::declaration::MIN_CALL_DEADLINE_MILLIS,
                max_millis: crate::declaration::MAX_CALL_DEADLINE_MILLIS,
            },
        ),
    ];

    // Act & Assert
    for (bad_plan, expected_decl_err) in cases {
        let params = build_payment_call_params(PaymentCallParamsOverrides {
            identifier: Some(PaymentIdentifier::Native),
            plan_params: Some(bad_plan),
        });
        let fresh = build_payment_call_payload(PaymentCallPayloadOverrides::default());
        let lock_id = fresh.envelope.lock_id();
        let fresh_res = poll_ready(call_payment(&deps, params.clone(), fresh));
        assert!(matches!(fresh_res, Ok(Err(_))));
        if let Ok(Err(actual)) = fresh_res {
            assert_eq!(
                actual,
                expected_refusal(
                    PaymentDisposition::PreEffectFailure,
                    PaymentIdentifier::Native,
                    PaymentOperationKind::CreateLock,
                    lock_id,
                    PaymentRefusalDetail::Declaration(expected_decl_err.clone()),
                    Some(SignedIntentFormDescriptor::EvmEip712),
                )
            );
            assert!(actual.into_unconsumed_inputs().is_some());
        }
        let resume = build_payment_call_payload(PaymentCallPayloadOverrides {
            envelope: Some(PaymentCallEnvelope::ResumeByKey(
                build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides::default()),
            )),
            ..PaymentCallPayloadOverrides::default()
        });
        let resume_res = poll_ready(call_payment(&deps, params, resume));
        assert!(matches!(resume_res, Ok(Err(_))));
        if let Ok(Err(actual)) = resume_res {
            assert_eq!(
                actual,
                expected_refusal(
                    PaymentDisposition::PreEffectFailure,
                    PaymentIdentifier::Native,
                    PaymentOperationKind::CreateLock,
                    lock_id,
                    PaymentRefusalDetail::Declaration(expected_decl_err),
                    None,
                )
            );
            assert!(actual.into_unconsumed_inputs().is_none());
        }
    }
    assert_eq!(port.invoke_call_count(), 0);
} // call_payment_refuses_invalid_plan_params_before_dispatch

/// Covers: LC-10@v2, BS28@v2, BRANCH-CALL-UNSELECTED-IDENTIFIER@v2
/// Contract: call_payment fails closed with PreEffectFailure UnselectedIdentifier when params.identifier is absent from deps.members, without touching any other registered member, recovering Fresh inputs by move.
/// Arrange: PaymentCallDeps registering only Native, with params selecting ContractAsset across Fresh and ResumeByKey payloads.
/// Act: invoke call_payment on both payloads.
/// Assert: Native port invoke count remains 0, both errors match exact PreEffectFailure UnselectedIdentifier { ContractAsset }, Fresh recovers EvmEip712 inputs, and ResumeByKey carries None.
#[test]
fn call_payment_refuses_unselected_identifier_without_touching_other_members() {
    // Arrange
    let (deps, native_port) = build_single_member_deps(PaymentIdentifier::Native);
    let params = build_payment_call_params(PaymentCallParamsOverrides {
        identifier: Some(PaymentIdentifier::ContractAsset),
        plan_params: None,
    });
    let fresh = build_payment_call_payload(PaymentCallPayloadOverrides::default());
    let lock_id = fresh.envelope.lock_id();
    let resume = build_payment_call_payload(PaymentCallPayloadOverrides {
        envelope: Some(PaymentCallEnvelope::ResumeByKey(
            build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides::default()),
        )),
        ..PaymentCallPayloadOverrides::default()
    });

    // Act
    let fresh_res = poll_ready(call_payment(&deps, params.clone(), fresh));
    let resume_res = poll_ready(call_payment(&deps, params, resume));

    // Assert
    assert_eq!(native_port.invoke_call_count(), 0);
    let detail = PaymentRefusalDetail::UnselectedIdentifier {
        identifier: PaymentIdentifier::ContractAsset,
    };
    assert!(matches!(fresh_res, Ok(Err(_))));
    if let Ok(Err(actual)) = fresh_res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::PreEffectFailure,
                PaymentIdentifier::ContractAsset,
                PaymentOperationKind::CreateLock,
                lock_id,
                detail.clone(),
                Some(SignedIntentFormDescriptor::EvmEip712),
            )
        );
        assert!(actual.into_unconsumed_inputs().is_some());
    }
    assert!(matches!(resume_res, Ok(Err(_))));
    if let Ok(Err(actual)) = resume_res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::PreEffectFailure,
                PaymentIdentifier::ContractAsset,
                PaymentOperationKind::CreateLock,
                lock_id,
                detail,
                None,
            )
        );
        assert!(actual.into_unconsumed_inputs().is_none());
    }
} // call_payment_refuses_unselected_identifier_without_touching_other_members

/// Covers: LC-05@v2, LC-10@v2, BRANCH-CALL-ENVELOPE-OPERATION-MISMATCH@v2
/// Contract: call_payment refuses Fresh or ResumeByKey envelopes whose operation_kind disagrees with plan_params.operation_kind, returning ValueRefusal ReceiptFormRefusal(InputForm on Fresh, OutputForm on ResumeByKey).
/// Arrange: Native PaymentCallParams targeting ReleaseOnDelivery paired with a CreateLock Fresh payload and a CreateLock ResumeByKey payload.
/// Act: invoke call_payment on both payloads.
/// Assert: port invoke count stays 0, Fresh fails with ValueRefusal ReceiptFormRefusal(InputForm) + EvmEip712 recovery, and ResumeByKey fails with ValueRefusal ReceiptFormRefusal(OutputForm) + None unconsumed inputs.
#[test]
fn call_payment_refuses_envelope_operation_mismatch() {
    // Arrange
    let (deps, port) = build_single_member_deps(PaymentIdentifier::Native);
    let params = build_payment_call_params(PaymentCallParamsOverrides {
        identifier: Some(PaymentIdentifier::Native),
        plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            operation_kind: Some(PaymentOperationKind::ReleaseOnDelivery),
            ..PaymentPlanParamsOverrides::default()
        })),
    });
    let fresh = build_payment_call_payload(PaymentCallPayloadOverrides::default());
    let lock_id = fresh.envelope.lock_id();
    let resume = build_payment_call_payload(PaymentCallPayloadOverrides {
        envelope: Some(PaymentCallEnvelope::ResumeByKey(
            build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides {
                operation_kind: Some(PaymentOperationKind::CreateLock),
                ..PaymentResumeByKeyRequestOverrides::default()
            }),
        )),
        ..PaymentCallPayloadOverrides::default()
    });

    // Act
    let fresh_res = poll_ready(call_payment(&deps, params.clone(), fresh));
    let resume_res = poll_ready(call_payment(&deps, params, resume));

    // Assert
    assert_eq!(port.invoke_call_count(), 0);
    assert!(matches!(fresh_res, Ok(Err(_))));
    if let Ok(Err(actual)) = fresh_res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::ValueRefusal,
                PaymentIdentifier::Native,
                PaymentOperationKind::CreateLock,
                lock_id,
                PaymentRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PaymentReceiptSlot::InputForm,
                },
                Some(SignedIntentFormDescriptor::EvmEip712),
            )
        );
        assert!(actual.into_unconsumed_inputs().is_some());
    }
    assert!(matches!(resume_res, Ok(Err(_))));
    if let Ok(Err(actual)) = resume_res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::ValueRefusal,
                PaymentIdentifier::Native,
                PaymentOperationKind::CreateLock,
                lock_id,
                PaymentRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PaymentReceiptSlot::OutputForm,
                },
                None,
            )
        );
        assert!(actual.into_unconsumed_inputs().is_none());
    }
} // call_payment_refuses_envelope_operation_mismatch

/// Covers: LC-05@v2, LC-10@v2, BS28@v2, BRANCH-CALL-RESUME-OUTPUT-FORM-INVALID@v2, BRANCH-CALL-RESUME-OUTPUT-FORM-MISMATCH@v2
/// Contract: call_payment refuses invalid ResumeByKey expected_output_form with PreEffectFailure Declaration(err) and refuses valid but plan-misaligned expected_output_form with PreEffectFailure ReceiptFormRefusal(OutputForm), carrying None unconsumed inputs.
/// Arrange: an invalid LockedFunds output form with ReleasedToSeller state plus misaligned valid output forms (wrong operation, wrong member, wrong chain namespace).
/// Act: invoke call_payment across all ResumeByKey payloads.
/// Assert: port invoke count remains 0, each error equals the exact expected PreEffectFailure PaymentError, and unconsumed_inputs is None.
#[test]
fn call_payment_refuses_invalid_and_misaligned_resume_output_forms() {
    // Arrange
    let (deps, port) = build_single_member_deps(PaymentIdentifier::Native);
    let params = build_payment_call_params(PaymentCallParamsOverrides::default());
    let invalid_output_form = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::ReleasedToSeller,
        finality_mode: crate::declaration::PaymentFinalityMode::Compensable,
        outcome_record_version: v1_version(),
    };
    let wrong_op_output = PaymentOutputFormDescriptor::RefundedLock {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::RefundedToBuyer,
        finality_mode: crate::declaration::PaymentFinalityMode::Terminal,
        outcome_record_version: v1_version(),
    };
    let wrong_member_output = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
        finality_mode: crate::declaration::PaymentFinalityMode::Compensable,
        outcome_record_version: v1_version(),
    };
    let wrong_chain_output = PaymentOutputFormDescriptor::LockedFunds {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::ChainPq,
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
        resulting_state: PaymentLockLifecycleState::ProvisionalLocked,
        finality_mode: crate::declaration::PaymentFinalityMode::Compensable,
        outcome_record_version: v1_version(),
    };

    // Act & Assert: invalid output form
    let invalid_req = build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides {
        operation_kind: Some(PaymentOperationKind::CreateLock),
        expected_output_form: Some(invalid_output_form),
        ..PaymentResumeByKeyRequestOverrides::default()
    });
    let lock_id = invalid_req.lock_id;
    let invalid_res = poll_ready(call_payment(
        &deps,
        params.clone(),
        build_payment_call_payload(PaymentCallPayloadOverrides {
            envelope: Some(PaymentCallEnvelope::ResumeByKey(invalid_req)),
            ..PaymentCallPayloadOverrides::default()
        }),
    ));
    assert!(matches!(invalid_res, Ok(Err(_))));
    if let Ok(Err(actual)) = invalid_res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::PreEffectFailure,
                PaymentIdentifier::Native,
                PaymentOperationKind::CreateLock,
                lock_id,
                PaymentRefusalDetail::Declaration(
                    PaymentDeclarationError::OutputLifecycleStateMismatch {
                        operation_kind: PaymentOperationKind::CreateLock,
                        expected_state: PaymentLockLifecycleState::ProvisionalLocked,
                        actual_state: PaymentLockLifecycleState::ReleasedToSeller,
                    }
                ),
                None,
            )
        );
        assert!(actual.into_unconsumed_inputs().is_none());
    }

    // Act & Assert: valid but plan-misaligned output forms
    for mismatched_output in [wrong_op_output, wrong_member_output, wrong_chain_output] {
        let req = build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides {
            operation_kind: Some(PaymentOperationKind::CreateLock),
            expected_output_form: Some(mismatched_output),
            ..PaymentResumeByKeyRequestOverrides::default()
        });
        let res = poll_ready(call_payment(
            &deps,
            params.clone(),
            build_payment_call_payload(PaymentCallPayloadOverrides {
                envelope: Some(PaymentCallEnvelope::ResumeByKey(req)),
                ..PaymentCallPayloadOverrides::default()
            }),
        ));
        assert!(matches!(res, Ok(Err(_))));
        if let Ok(Err(actual)) = res {
            assert_eq!(
                actual,
                expected_refusal(
                    PaymentDisposition::PreEffectFailure,
                    PaymentIdentifier::Native,
                    PaymentOperationKind::CreateLock,
                    req.lock_id,
                    PaymentRefusalDetail::ReceiptFormRefusal {
                        expected_slot: PaymentReceiptSlot::OutputForm,
                    },
                    None,
                )
            );
            assert!(actual.into_unconsumed_inputs().is_none());
        }
    }

    // Also verify ChainPq plan rejects Eip155 ResumeByKey output form
    let pq_params = build_payment_call_params(PaymentCallParamsOverrides {
        plan_params: Some(build_payment_plan_params(PaymentPlanParamsOverrides {
            chain_id: Some(
                build_chain_pq_caip2_chain_id(
                    ChainPqCaip2ChainIdConstructorParamsOverrides::default(),
                )
                .into_caip2_chain_id(),
            ),
            ..PaymentPlanParamsOverrides::default()
        })),
        ..PaymentCallParamsOverrides::default()
    });
    let eip155_req =
        build_payment_resume_by_key_request(PaymentResumeByKeyRequestOverrides::default());
    let pq_mismatch_res = poll_ready(call_payment(
        &deps,
        pq_params,
        build_payment_call_payload(PaymentCallPayloadOverrides {
            envelope: Some(PaymentCallEnvelope::ResumeByKey(eip155_req)),
            ..PaymentCallPayloadOverrides::default()
        }),
    ));
    assert!(matches!(pq_mismatch_res, Ok(Err(_))));
    if let Ok(Err(actual)) = pq_mismatch_res {
        assert_eq!(
            actual,
            expected_refusal(
                PaymentDisposition::PreEffectFailure,
                PaymentIdentifier::Native,
                PaymentOperationKind::CreateLock,
                eip155_req.lock_id,
                PaymentRefusalDetail::ReceiptFormRefusal {
                    expected_slot: PaymentReceiptSlot::OutputForm,
                },
                None,
            )
        );
    }
    assert_eq!(port.invoke_call_count(), 0);
} // call_payment_refuses_invalid_and_misaligned_resume_output_forms
