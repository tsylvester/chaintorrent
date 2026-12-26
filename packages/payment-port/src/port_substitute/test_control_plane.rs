//! Unit tests covering [`super::PaymentPortSubstitute`] control-plane mutations and snapshot inspection.

use boundary_wrappers::idempotency_primitives::{
    ObservedServiceSettlement, ObservedServiceSettlementConstructorParams,
    ObservedSettlementFactKind, SettlementOutcomeEnvelope,
    SettlementOutcomeEnvelopeConstructorParams, SettlementOutcomeNarrowing,
    SettlementOutcomePayload, SettlementOutcomeRecordVersion,
};
use proptest::strategy::{Strategy, ValueTree};
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, EntitlementIdFormDescriptor, IntervalIndexConstructorParamsOverrides,
    IntervalIndexFormDescriptor, IntervalIndexViewOverrides, PaymentAssetIdFormDescriptor,
    PrincipalIdFormDescriptor, SettlementTierIdentifier, arb_malformed_principal_id,
    build_interval_index, build_interval_index_view,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::declaration::{
    ExpiryRefundTrigger, PaymentDeclarationError, PaymentIdentifier, PaymentInputFormDescriptor,
    PaymentLockLifecycleState, PaymentOperationKind,
};
use crate::port::{IPaymentPort, PaymentPortParams};

use super::test::{
    TEST_BASE_UNIX_SECONDS, poll_ready, test_amount, test_context, test_evm_principal,
    test_lock_id, test_lock_payload, test_native_asset, test_native_plan,
};
use super::{
    AdvancePaymentClockParams, AdvancePaymentClockPayload, InspectPaymentSubstituteParams,
    InspectPaymentSubstitutePayload, PaymentAccountAssetKey, PaymentAccountBalanceUpdated,
    PaymentClockAdvanced, PaymentServiceStateTransitioned, PaymentSettlementTierUpdated,
    PaymentSubstituteControlError, PaymentSubstituteServiceState, ResumablePaymentSeeded,
    SeedResumablePaymentParamsOverrides, SeedResumablePaymentPayload,
    SetPaymentAccountBalanceParams, SetPaymentAccountBalancePayload,
    SetPaymentSettlementTierParams, SetPaymentSettlementTierPayload,
    TransitionPaymentServiceStateParams, TransitionPaymentServiceStatePayload,
    build_payment_port_substitute, build_seed_resumable_payment_params,
};

fn malformed_evm_principal() -> protocol_products::deployment_identity::PrincipalId {
    let rng = TestRng::from_seed(RngAlgorithm::ChaCha, &[0x2B_u8; 32]);
    let mut runner = TestRunner::new_with_rng(Config::default(), rng);
    arb_malformed_principal_id(PrincipalIdFormDescriptor::EvmBytes20)
        .new_tree(&mut runner)
        .expect("malformed principal strategy produces sample")
        .current()
}

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-CONTROL-TRANSITION-SERVICE-STATE, BRANCH-CONTROL-CLOCK-OVERFLOW, BRANCH-CONTROL-CLOCK-ADVANCED, BRANCH-CONTROL-BALANCE-REFUSED, BRANCH-CONTROL-BALANCE-UPDATED, BRANCH-CONTROL-SETTLEMENT-TIER-UPDATED, BRANCH-CONTROL-SETTLEMENT-TIER-LOCK-MISSING, BRANCH-CONTROL-SEED-RESUMABLE-INVALID, BRANCH-CONTROL-SEED-RESUMABLE-STORED, BRANCH-CONTROL-INSPECT-SNAPSHOT
/// Contract: all six control and inspection methods on PaymentPortSubstitute enforce checked clock arithmetic, asset/principal admission, lock tier updates, resumable template validation, and secret-free snapshot projections.
/// Arrange: healthy PaymentPortSubstitute with one created lock, invalid/valid balance keys, clock overflow delta, missing/present tier lock targets, and invalid/valid resumable seed templates.
/// Act: invoke transition_service_state, advance_virtual_clock, set_account_balance, set_observed_settlement_tier, seed_resumable_lock_operation, and inspect_substitute_snapshot.
/// Assert: every control success returns its exact delta/state report, every invalid control call returns its exact PaymentSubstituteControlError without mutating state, and snapshot reflects all mutations accurately.
#[test]
fn substitute_control_plane_and_snapshot_inspection_cover_all_branches() {
    // Arrange
    let sub = build_payment_port_substitute(Default::default());
    let lock_id = test_lock_id(0x41);
    let missing_lock_id = test_lock_id(0x42);
    let _ = poll_ready(sub.invoke(
        PaymentPortParams {
            plan_params: test_native_plan(PaymentOperationKind::CreateLock),
        },
        test_lock_payload(
            lock_id,
            test_amount(2_000),
            1,
            test_context(1, 1, TEST_BASE_UNIX_SECONDS),
        ),
    ))
    .expect("seed lock succeeds");

    let valid_key = PaymentAccountAssetKey {
        principal: test_evm_principal(0x11),
        asset_key: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
    };
    let unadmitted_key = PaymentAccountAssetKey {
        principal: test_evm_principal(0x11),
        asset_key: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
    };
    let bad_principal_key = PaymentAccountAssetKey {
        principal: malformed_evm_principal(),
        asset_key: [0x71_u8; BYTES64_IDENTIFIER_BYTES],
    };

    let release_form = PaymentInputFormDescriptor::DeliveryRelease {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        delivery_statement_form: DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
        delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let refund_form = PaymentInputFormDescriptor::ExpiryRefund {
        payment_identifier: PaymentIdentifier::Native,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19Native,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };
    let wrong_member_form = PaymentInputFormDescriptor::LockCreation {
        payment_identifier: PaymentIdentifier::ContractAsset,
        chain_namespace: Caip2ChainNamespace::Eip155,
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
        payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
        signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
        minimum_settlement_tier: SettlementTierIdentifier::Soft,
    };

    let obs = ObservedServiceSettlement::try_new(ObservedServiceSettlementConstructorParams {
        fact_kind: ObservedSettlementFactKind::NoEffectObserved,
        observed_at_unix_millis: 1_700_000_000_000,
        observed_fact_bytes: vec![1, 2],
    })
    .expect("valid observed service settlement");
    let obs_env = SettlementOutcomeEnvelope::try_new(SettlementOutcomeEnvelopeConstructorParams {
        record_version: SettlementOutcomeRecordVersion::V1,
        fencing_token: test_context(9, 1, TEST_BASE_UNIX_SECONDS).fencing_token,
        settled_at_unix_millis: 1_700_000_000_500,
        payload: SettlementOutcomePayload::ObservedSettlement(obs),
    })
    .expect("valid observed envelope");
    let observed_outcome = match obs_env.into_narrowing() {
        SettlementOutcomeNarrowing::ObservedSettlement(o) => o,
        SettlementOutcomeNarrowing::OutputProducts(_) => panic!("expected ObservedSettlement"),
    };

    // Act
    let trans = sub.transition_service_state(
        TransitionPaymentServiceStateParams {
            target_state: PaymentSubstituteServiceState::PolicyRefused,
        },
        TransitionPaymentServiceStatePayload {},
    );
    let clock_overflow = sub.advance_virtual_clock(
        AdvancePaymentClockParams {
            delta_seconds: u64::MAX,
        },
        AdvancePaymentClockPayload {},
    );
    let clock_ok = sub.advance_virtual_clock(
        AdvancePaymentClockParams { delta_seconds: 90 },
        AdvancePaymentClockPayload {},
    );
    let bal_bad_asset = sub.set_account_balance(
        SetPaymentAccountBalanceParams {
            account_key: unadmitted_key,
            minor_units: 100,
        },
        SetPaymentAccountBalancePayload {},
    );
    let bal_bad_principal = sub.set_account_balance(
        SetPaymentAccountBalanceParams {
            account_key: bad_principal_key,
            minor_units: 100,
        },
        SetPaymentAccountBalancePayload {},
    );
    let bal_ok = sub.set_account_balance(
        SetPaymentAccountBalanceParams {
            account_key: valid_key.clone(),
            minor_units: 7_500,
        },
        SetPaymentAccountBalancePayload {},
    );
    let tier_missing = sub.set_observed_settlement_tier(
        SetPaymentSettlementTierParams {
            settled_tier: SettlementTierIdentifier::Included,
            target_lock_id: Some(missing_lock_id),
        },
        SetPaymentSettlementTierPayload {},
    );
    let tier_ok = sub.set_observed_settlement_tier(
        SetPaymentSettlementTierParams {
            settled_tier: SettlementTierIdentifier::Hard,
            target_lock_id: Some(lock_id),
        },
        SetPaymentSettlementTierPayload {},
    );
    let seed_bad_member = sub.seed_resumable_lock_operation(
        build_seed_resumable_payment_params(SeedResumablePaymentParamsOverrides {
            input_form: Some(wrong_member_form),
            ..Default::default()
        }),
        SeedResumablePaymentPayload {},
    );
    let seed_bad_asset = sub.seed_resumable_lock_operation(
        build_seed_resumable_payment_params(SeedResumablePaymentParamsOverrides {
            payment_asset_id: Some(test_native_asset(0xEE)),
            ..Default::default()
        }),
        SeedResumablePaymentPayload {},
    );
    let seed_missing_iv = sub.seed_resumable_lock_operation(
        build_seed_resumable_payment_params(SeedResumablePaymentParamsOverrides {
            input_form: Some(release_form),
            ..Default::default()
        }),
        SeedResumablePaymentPayload {},
    );
    let seed_bad_trigger = sub.seed_resumable_lock_operation(
        build_seed_resumable_payment_params(SeedResumablePaymentParamsOverrides {
            input_form: Some(refund_form),
            refund_trigger: Some(Some(ExpiryRefundTrigger::FreezeCutover)),
            ..Default::default()
        }),
        SeedResumablePaymentPayload {},
    );
    let seed_ok = sub.seed_resumable_lock_operation(
        build_seed_resumable_payment_params(SeedResumablePaymentParamsOverrides {
            input_form: Some(release_form),
            old_interval: Some(Some(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::GenesisZero),
                    view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                        interval: Some(0),
                    })),
                },
            ))),
            new_interval: Some(Some(build_interval_index(
                IntervalIndexConstructorParamsOverrides {
                    form_descriptor: Some(IntervalIndexFormDescriptor::PostGenesisPositive),
                    view: Some(build_interval_index_view(IntervalIndexViewOverrides {
                        interval: Some(1),
                    })),
                },
            ))),
            pre_recorded_observed_failure: Some(Some(observed_outcome)),
            ..Default::default()
        }),
        SeedResumablePaymentPayload {},
    );
    let snap = sub.inspect_substitute_snapshot(
        InspectPaymentSubstituteParams {
            account_filter: Some(valid_key),
            lock_filter: Some(lock_id),
        },
        InspectPaymentSubstitutePayload {},
    );

    // Assert
    assert_eq!(
        trans,
        PaymentServiceStateTransitioned {
            previous_state: PaymentSubstituteServiceState::Healthy,
            active_state: PaymentSubstituteServiceState::PolicyRefused,
        }
    );
    assert_eq!(
        clock_overflow,
        Err(PaymentSubstituteControlError::VirtualClockOverflow {
            current_unix_seconds: TEST_BASE_UNIX_SECONDS,
            delta_seconds: u64::MAX,
        })
    );
    assert_eq!(
        clock_ok,
        Ok(PaymentClockAdvanced {
            previous_unix_seconds: TEST_BASE_UNIX_SECONDS,
            current_unix_seconds: TEST_BASE_UNIX_SECONDS + 90,
        })
    );
    assert_eq!(
        bal_bad_asset,
        Err(PaymentSubstituteControlError::UnadmittedBalanceAsset {
            asset_key: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
        })
    );
    assert!(matches!(
        bal_bad_principal,
        Err(PaymentSubstituteControlError::InvalidBalancePrincipal(_))
    ));
    assert_eq!(
        bal_ok,
        Ok(PaymentAccountBalanceUpdated {
            previous_balance_minor_units: 100_000_000_000 - 2_000,
            current_balance_minor_units: 7_500,
        })
    );
    assert_eq!(
        tier_missing,
        Err(PaymentSubstituteControlError::TargetLockNotFound {
            lock_id: missing_lock_id,
        })
    );
    assert_eq!(
        tier_ok,
        Ok(PaymentSettlementTierUpdated {
            previous_tier: SettlementTierIdentifier::Settled,
            active_tier: SettlementTierIdentifier::Hard,
        })
    );
    assert_eq!(
        seed_bad_member,
        Err(PaymentSubstituteControlError::InvalidSeededOperation(
            PaymentDeclarationError::MemberIdentifierMismatch {
                expected_member: PaymentIdentifier::Native,
                actual_member: PaymentIdentifier::ContractAsset,
            },
        ))
    );
    assert_eq!(
        seed_bad_asset,
        Err(PaymentSubstituteControlError::UnadmittedBalanceAsset {
            asset_key: [0xEE_u8; BYTES64_IDENTIFIER_BYTES],
        })
    );
    assert_eq!(
        seed_missing_iv,
        Err(
            PaymentSubstituteControlError::SeededOperationParametersMismatch {
                operation_kind: PaymentOperationKind::ReleaseOnDelivery,
            }
        )
    );
    assert_eq!(
        seed_bad_trigger,
        Err(
            PaymentSubstituteControlError::SeededOperationParametersMismatch {
                operation_kind: PaymentOperationKind::RefundOnExpiry,
            }
        )
    );
    assert_eq!(
        seed_ok,
        Ok(ResumablePaymentSeeded {
            lock_id,
            operation_kind: PaymentOperationKind::ReleaseOnDelivery,
        })
    );
    assert_eq!(
        snap.active_state,
        PaymentSubstituteServiceState::PolicyRefused
    );
    assert_eq!(snap.current_unix_seconds, TEST_BASE_UNIX_SECONDS + 90);
    assert_eq!(
        snap.observed_settlement_tier,
        SettlementTierIdentifier::Hard
    );
    assert_eq!(snap.tracked_lock_count, 1);
    assert_eq!(snap.spent_intent_nonce_count, 1);
    assert_eq!(snap.queried_account_balance, Some(7_500));
    let lock_snap = snap.queried_lock_snapshot.expect("lock snapshot present");
    assert_eq!(
        lock_snap.lifecycle_state,
        PaymentLockLifecycleState::ProvisionalLocked
    );
    assert_eq!(lock_snap.settled_tier, Some(SettlementTierIdentifier::Hard));
} // substitute_control_plane_and_snapshot_inspection_cover_all_branches
