//! Unit tests covering [`super::run_payment_port_contract`] across valid Native and ContractAsset substitutes and injected runner/subject/driver/baseline/behavioral violations, plus [`super::mock_run_payment_port_contract`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use boundary_wrappers::idempotency_primitives::SettlementOutcomeRecordVersion;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams,
};
use protocol_products::delivery_statements::{
    DeliveryProofFormDescriptor, DeliveryStatementFormDescriptor,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, Caip19PaymentAssetViewOverrides, EntitlementIdFormDescriptor,
    PaymentAssetIdConstructorParamsOverrides, PaymentAssetIdFormDescriptor, PaymentAssetIdView,
    PaymentAssetKindIdentifier, PrincipalIdFormDescriptor, SettlementTierIdentifier,
    build_caip19_payment_asset_view, build_payment_asset_id,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainNamespace, SignedIntentFormDescriptor,
};

use crate::declaration::{
    ExpiryRefundTrigger, PaymentCrashRepetitionPolicy, PaymentFinalityMode, PaymentIdentifier,
    PaymentInputFormDescriptor, PaymentMemberDeclaration, PaymentMemberDeclarationOverrides,
    PaymentOperationKind, build_payment_member_declaration,
};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentRefusalDetail, PaymentRefusalErrorParams,
};
use crate::port::{
    IPaymentPort, PaymentPortInvokeFuture, PaymentPortLockStatusFuture, PaymentPortParams,
};

use super::test::{TEST_BASE_UNIX_SECONDS, poll_ready};
use super::{
    AdvancePortContractClockParams, AdvancePortContractClockPayload,
    AdvancePortContractClockReturn, ConfigurePortContractBalanceParams,
    ConfigurePortContractBalancePayload, ConfigurePortContractBalanceReturn,
    IPaymentPortContractDriver, IPaymentPortContractSubjectFactory, PaymentPortContractCheck,
    PaymentPortContractRunnerDeps, PaymentPortContractRunnerDepsOverrides,
    PaymentPortContractRunnerParamsOverrides, PaymentPortContractRunnerPayload,
    PaymentPortContractViolation, PaymentSubstituteSubjectFactory,
    PaymentSubstituteSubjectFactoryConstructorParamsOverrides,
    PreparePaymentPortContractSubjectParams, PreparePaymentPortContractSubjectPayload,
    PreparePaymentPortContractSubjectReturn, QueryPortContractBalanceParams,
    QueryPortContractBalancePayload, QueryPortContractBalanceReturn, RunPaymentPortContractFn,
    SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES, build_payment_port_contract_runner_deps,
    build_payment_port_contract_runner_params, build_payment_substitute_subject_factory,
    mock_run_payment_port_contract, run_payment_port_contract,
};

struct FailingPrepareFactory;

impl IPaymentPortContractSubjectFactory for FailingPrepareFactory {
    fn prepare_port_contract_subject(
        &self,
        _params: PreparePaymentPortContractSubjectParams,
        _payload: PreparePaymentPortContractSubjectPayload,
    ) -> PreparePaymentPortContractSubjectReturn {
        let err = PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
            disposition: PaymentDisposition::PreEffectFailure,
            member_id: Some(PaymentIdentifier::Native),
            operation_kind: None,
            lock_id: None,
            detail: PaymentRefusalDetail::LiveLeaseConflict,
            unconsumed_inputs: None,
        })
        .expect("valid refusal error");
        Err(err)
    }
}

struct FailingDriverWrapper {
    inner: Arc<dyn IPaymentPortContractDriver>,
    fail_configure: bool,
}

impl IPaymentPortContractDriver for FailingDriverWrapper {
    fn advance_settlement_clock(
        &self,
        params: AdvancePortContractClockParams,
        payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        self.inner.advance_settlement_clock(params, payload)
    }

    fn configure_buyer_balance(
        &self,
        params: ConfigurePortContractBalanceParams,
        payload: ConfigurePortContractBalancePayload,
    ) -> ConfigurePortContractBalanceReturn {
        if self.fail_configure {
            let err = PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
                disposition: PaymentDisposition::PreEffectFailure,
                member_id: Some(PaymentIdentifier::Native),
                operation_kind: None,
                lock_id: None,
                detail: PaymentRefusalDetail::LiveLeaseConflict,
                unconsumed_inputs: None,
            })
            .expect("valid driver error");
            return Err(err);
        }
        self.inner.configure_buyer_balance(params, payload)
    }

    fn query_account_balance(
        &self,
        params: QueryPortContractBalanceParams,
        payload: QueryPortContractBalancePayload,
    ) -> QueryPortContractBalanceReturn {
        self.inner.query_account_balance(params, payload)
    }
}

struct InterceptingFactory {
    inner: PaymentSubstituteSubjectFactory,
    prepare_count: AtomicUsize,
    fail_driver_on_call: Option<usize>,
    corrupt_decl_on_first: bool,
    corrupt_balance_check_on_call: Option<usize>,
}

struct MisbehavingBalanceDriver {
    inner: Arc<dyn IPaymentPortContractDriver>,
}

impl IPaymentPortContractDriver for MisbehavingBalanceDriver {
    fn advance_settlement_clock(
        &self,
        params: AdvancePortContractClockParams,
        payload: AdvancePortContractClockPayload,
    ) -> AdvancePortContractClockReturn {
        self.inner.advance_settlement_clock(params, payload)
    }

    fn configure_buyer_balance(
        &self,
        params: ConfigurePortContractBalanceParams,
        payload: ConfigurePortContractBalancePayload,
    ) -> ConfigurePortContractBalanceReturn {
        self.inner.configure_buyer_balance(params, payload)
    }

    fn query_account_balance(
        &self,
        _params: QueryPortContractBalanceParams,
        _payload: QueryPortContractBalancePayload,
    ) -> QueryPortContractBalanceReturn {
        Ok(999_999_999)
    }
}

struct BrokenBaselinePort;

impl IPaymentPort for BrokenBaselinePort {
    fn invoke<'a>(
        &'a self,
        _params: PaymentPortParams,
        _payload: crate::declaration::PaymentCallPayload,
    ) -> PaymentPortInvokeFuture<'a> {
        let err = PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
            disposition: PaymentDisposition::PreEffectFailure,
            member_id: Some(PaymentIdentifier::Native),
            operation_kind: None,
            lock_id: None,
            detail: PaymentRefusalDetail::LiveLeaseConflict,
            unconsumed_inputs: None,
        })
        .expect("valid error");
        Box::pin(std::future::ready(Err(err)))
    }

    fn inspect_lock_status<'a>(
        &'a self,
        _params: PaymentPortParams,
        _payload: crate::declaration::PaymentLockStatusQuery,
    ) -> PaymentPortLockStatusFuture<'a> {
        let err = PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
            disposition: PaymentDisposition::PreEffectFailure,
            member_id: Some(PaymentIdentifier::Native),
            operation_kind: None,
            lock_id: None,
            detail: PaymentRefusalDetail::LiveLeaseConflict,
            unconsumed_inputs: None,
        })
        .expect("valid error");
        Box::pin(std::future::ready(Err(err)))
    }
}

impl IPaymentPortContractSubjectFactory for InterceptingFactory {
    fn prepare_port_contract_subject(
        &self,
        params: PreparePaymentPortContractSubjectParams,
        payload: PreparePaymentPortContractSubjectPayload,
    ) -> PreparePaymentPortContractSubjectReturn {
        let call_num = self.prepare_count.fetch_add(1, Ordering::SeqCst);
        let mut subject = self.inner.prepare_port_contract_subject(params, payload)?;
        if self.corrupt_decl_on_first && call_num == 0 {
            subject.port = Arc::new(BrokenBaselinePort);
        }
        if self.fail_driver_on_call == Some(call_num) {
            subject.driver = Arc::new(FailingDriverWrapper {
                inner: subject.driver,
                fail_configure: true,
            });
        }
        if self.corrupt_balance_check_on_call == Some(call_num) {
            subject.driver = Arc::new(MisbehavingBalanceDriver {
                inner: subject.driver,
            });
        }
        Ok(subject)
    }
}

fn build_contract_asset_multi_chain_declaration() -> PaymentMemberDeclaration {
    let asset_key = [0x72_u8; BYTES64_IDENTIFIER_BYTES];
    let asset = build_payment_asset_id(PaymentAssetIdConstructorParamsOverrides {
        form_descriptor: Some(PaymentAssetIdFormDescriptor::Caip19ContractAsset),
        view: Some(PaymentAssetIdView::Caip19ContractAsset(
            build_caip19_payment_asset_view(Caip19PaymentAssetViewOverrides {
                asset_kind: Some(PaymentAssetKindIdentifier::ContractAsset),
                asset_id: Some(asset_key),
                caip19_asset_type: Some("chainpq:512001/asset:0x01".to_owned()),
            }),
        )),
    });
    let forms = BTreeSet::from([
        PaymentInputFormDescriptor::LockCreation {
            payment_identifier: PaymentIdentifier::ContractAsset,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        },
        PaymentInputFormDescriptor::DeliveryRelease {
            payment_identifier: PaymentIdentifier::ContractAsset,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            delivery_statement_form:
                DeliveryStatementFormDescriptor::ChainedSchnorrBls12_381AssetMint,
            delivery_proof_form: DeliveryProofFormDescriptor::SchnorrG2DirectMint,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        },
        PaymentInputFormDescriptor::ExpiryRefund {
            payment_identifier: PaymentIdentifier::ContractAsset,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        },
        PaymentInputFormDescriptor::ExpiryRefund {
            payment_identifier: PaymentIdentifier::ContractAsset,
            chain_namespace: Caip2ChainNamespace::Eip155,
            principal_form: PrincipalIdFormDescriptor::EvmBytes20,
            entitlement_form: EntitlementIdFormDescriptor::EvmUint256,
            payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            signed_intent_form: SignedIntentFormDescriptor::EvmEip712,
            refund_trigger: ExpiryRefundTrigger::FreezeCutover,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        },
        PaymentInputFormDescriptor::LockCreation {
            payment_identifier: PaymentIdentifier::ContractAsset,
            chain_namespace: Caip2ChainNamespace::ChainPq,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        },
        PaymentInputFormDescriptor::ExpiryRefund {
            payment_identifier: PaymentIdentifier::ContractAsset,
            chain_namespace: Caip2ChainNamespace::ChainPq,
            principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            entitlement_form: EntitlementIdFormDescriptor::ProtocolBytes64,
            payment_asset_form: PaymentAssetIdFormDescriptor::Caip19ContractAsset,
            signed_intent_form: SignedIntentFormDescriptor::PqNativeMlDsa87,
            refund_trigger: ExpiryRefundTrigger::DeadlineLapsed,
            minimum_settlement_tier: SettlementTierIdentifier::Soft,
        },
    ]);
    let outputs = forms
        .iter()
        .map(|f| f.expected_output_form(SettlementOutcomeRecordVersion::V1))
        .collect();
    build_payment_member_declaration(PaymentMemberDeclarationOverrides {
        member_id: Some(PaymentIdentifier::ContractAsset),
        supported_chain_namespaces: Some(BTreeSet::from([
            Caip2ChainNamespace::Eip155,
            Caip2ChainNamespace::ChainPq,
        ])),
        accepted_input_forms: Some(forms),
        emitted_output_forms: Some(outputs),
        admitted_payment_assets: Some(BTreeMap::from([(asset_key, asset)])),
        finality_by_operation: Some(BTreeMap::from([
            (
                PaymentOperationKind::CreateLock,
                PaymentFinalityMode::Compensable,
            ),
            (
                PaymentOperationKind::ReleaseOnDelivery,
                PaymentFinalityMode::Terminal,
            ),
            (
                PaymentOperationKind::RefundOnExpiry,
                PaymentFinalityMode::Terminal,
            ),
        ])),
        crash_repetition_by_operation: Some(BTreeMap::from([
            (
                PaymentOperationKind::CreateLock,
                PaymentCrashRepetitionPolicy::ReconcileByKey,
            ),
            (
                PaymentOperationKind::ReleaseOnDelivery,
                PaymentCrashRepetitionPolicy::ReconcileByKey,
            ),
            (
                PaymentOperationKind::RefundOnExpiry,
                PaymentCrashRepetitionPolicy::ReconcileByKey,
            ),
        ])),
        ..Default::default()
    })
}

/// Covers: XA-03@v2, LC-10@v2, BRANCH-PORT-CONTRACT-INVALID-RUNNER-PARAMS
/// Contract: run_payment_port_contract fails closed ahead of subject preparation on zero initial_unix_seconds, wrong-form idempotency_wrapping_key, or all-zero idempotency_wrapping_key.
/// Arrange: valid PaymentSubstituteSubjectFactory paired with runner params having initial_unix_seconds == 0, HolderSeed wrapping key, and all-zero 32-byte wrapping key.
/// Act: invoke run_payment_port_contract across all three invalid param sets.
/// Assert: returns ZeroInitialTimestampConfigured, InvalidIdempotencyWrappingKey, and AllZeroIdempotencyWrappingKey.
#[test]
fn run_payment_port_contract_refuses_invalid_runner_params() {
    // Arrange
    let factory: Arc<dyn IPaymentPortContractSubjectFactory> =
        Arc::new(build_payment_substitute_subject_factory(Default::default()));
    let deps = build_payment_port_contract_runner_deps(
        factory,
        PaymentPortContractRunnerDepsOverrides::default(),
    );
    let wrong_form = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::HolderSeed {
            declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
        },
        secret_bytes: vec![0x44_u8; SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES],
    })
    .expect("valid holder seed");
    let all_zero = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
        },
        secret_bytes: vec![0_u8; SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES],
    })
    .expect("valid all-zero key");

    // Act
    let err_zero_ts = poll_ready(run_payment_port_contract(
        &deps,
        build_payment_port_contract_runner_params(PaymentPortContractRunnerParamsOverrides {
            initial_unix_seconds: Some(0),
            ..Default::default()
        }),
        PaymentPortContractRunnerPayload {},
    ));
    let err_wrong_form = poll_ready(run_payment_port_contract(
        &deps,
        build_payment_port_contract_runner_params(PaymentPortContractRunnerParamsOverrides {
            idempotency_wrapping_key: Some(wrong_form),
            ..Default::default()
        }),
        PaymentPortContractRunnerPayload {},
    ));
    let err_all_zero = poll_ready(run_payment_port_contract(
        &deps,
        build_payment_port_contract_runner_params(PaymentPortContractRunnerParamsOverrides {
            idempotency_wrapping_key: Some(all_zero),
            ..Default::default()
        }),
        PaymentPortContractRunnerPayload {},
    ));

    // Assert
    assert_eq!(
        err_zero_ts,
        Err(PaymentPortContractViolation::ZeroInitialTimestampConfigured)
    );
    assert_eq!(
        err_wrong_form,
        Err(
            PaymentPortContractViolation::InvalidIdempotencyWrappingKey {
                actual_form: SecretFormDescriptor::HolderSeed {
                    declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
                },
            }
        )
    );
    assert_eq!(
        err_all_zero,
        Err(PaymentPortContractViolation::AllZeroIdempotencyWrappingKey)
    );
} // run_payment_port_contract_refuses_invalid_runner_params

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-PORT-CONTRACT-SUBJECT-OR-DRIVER-FAILURE, BRANCH-PORT-CONTRACT-BASELINE-FAILED, BRANCH-PORT-CONTRACT-BEHAVIORAL-OR-RECONCILE-VIOLATION
/// Contract: run_payment_port_contract halts with SubjectPreparation, DriverFailure, BaselineContract, or BalanceInvariantMismatch when subject preparation, driver controls, baseline runners, or behavioral invariants fail.
/// Arrange: four fault-injecting factories targeting subject preparation, driver balance configuration, baseline contract failure, and balance query mismatch.
/// Act: invoke run_payment_port_contract against each fault-injecting factory.
/// Assert: each run fails with its exact PaymentPortContractViolation variant and active PaymentPortContractCheck.
#[test]
fn run_payment_port_contract_surfaces_preparation_driver_baseline_and_behavioral_violations() {
    // Arrange
    let params = build_payment_port_contract_runner_params(Default::default());
    let prep_deps = PaymentPortContractRunnerDeps {
        subject_factory: Arc::new(FailingPrepareFactory),
    };
    let baseline_deps = PaymentPortContractRunnerDeps {
        subject_factory: Arc::new(InterceptingFactory {
            inner: build_payment_substitute_subject_factory(Default::default()),
            prepare_count: AtomicUsize::new(0),
            fail_driver_on_call: None,
            corrupt_decl_on_first: true,
            corrupt_balance_check_on_call: None,
        }),
    };
    // Call 0 = producer baseline, Call 1 = consumer baseline, Call 2 = InsufficientBalanceAndFunding
    let driver_deps = PaymentPortContractRunnerDeps {
        subject_factory: Arc::new(InterceptingFactory {
            inner: build_payment_substitute_subject_factory(Default::default()),
            prepare_count: AtomicUsize::new(0),
            fail_driver_on_call: Some(2),
            corrupt_decl_on_first: false,
            corrupt_balance_check_on_call: None,
        }),
    };
    let balance_deps = PaymentPortContractRunnerDeps {
        subject_factory: Arc::new(InterceptingFactory {
            inner: build_payment_substitute_subject_factory(Default::default()),
            prepare_count: AtomicUsize::new(0),
            fail_driver_on_call: None,
            corrupt_decl_on_first: false,
            corrupt_balance_check_on_call: Some(2),
        }),
    };

    // Act
    let err_prep = poll_ready(run_payment_port_contract(
        &prep_deps,
        params.clone(),
        PaymentPortContractRunnerPayload {},
    ));
    let err_base = poll_ready(run_payment_port_contract(
        &baseline_deps,
        params.clone(),
        PaymentPortContractRunnerPayload {},
    ));
    let err_drv = poll_ready(run_payment_port_contract(
        &driver_deps,
        params.clone(),
        PaymentPortContractRunnerPayload {},
    ));
    let err_bal = poll_ready(run_payment_port_contract(
        &balance_deps,
        params,
        PaymentPortContractRunnerPayload {},
    ));

    // Assert
    assert!(matches!(
        err_prep,
        Err(PaymentPortContractViolation::SubjectPreparation {
            check: PaymentPortContractCheck::BaselineProducerAndConsumer,
            ..
        })
    ));
    assert!(matches!(
        err_base,
        Err(PaymentPortContractViolation::BaselineContract(_))
    ));
    assert!(matches!(
        err_drv,
        Err(PaymentPortContractViolation::DriverFailure {
            check: PaymentPortContractCheck::InsufficientBalanceAndFunding,
            ..
        })
    ));
    assert!(matches!(
        err_bal,
        Err(PaymentPortContractViolation::BalanceInvariantMismatch {
            check: PaymentPortContractCheck::InsufficientBalanceAndFunding,
            actual_minor_units: 999_999_999,
            ..
        })
    ));
} // run_payment_port_contract_surfaces_preparation_driver_baseline_and_behavioral_violations

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-PORT-CONTRACT-PASSED
/// Contract: run_payment_port_contract passes all eight PaymentPortContractCheck invariants over both Native (Base Eip155) and ContractAsset (Eip155 + ChainPq) PaymentSubstituteSubjectFactory instances, and mock_run_payment_port_contract coerces to RunPaymentPortContractFn.
/// Arrange: default Native factory, multi-chain ContractAsset factory, and RunPaymentPortContractFn pointers for both real runner and function mock.
/// Act: execute run_payment_port_contract over both factories and invoke mock_run_payment_port_contract via RunPaymentPortContractFn.
/// Assert: both real runs pass all eight checks with >= 6 reconciliation cases verified and expected member_id, and the function mock resolves cleanly.
#[test]
fn run_payment_port_contract_passes_for_native_and_contract_asset_and_mock_matches_signature() {
    // Arrange
    let native_factory: Arc<dyn IPaymentPortContractSubjectFactory> =
        Arc::new(build_payment_substitute_subject_factory(Default::default()));
    let native_deps = PaymentPortContractRunnerDeps {
        subject_factory: native_factory,
    };
    let contract_factory: Arc<dyn IPaymentPortContractSubjectFactory> =
        Arc::new(build_payment_substitute_subject_factory(
            PaymentSubstituteSubjectFactoryConstructorParamsOverrides {
                declaration: Some(build_contract_asset_multi_chain_declaration()),
                ..Default::default()
            },
        ));
    let contract_deps = PaymentPortContractRunnerDeps {
        subject_factory: contract_factory,
    };
    let params =
        build_payment_port_contract_runner_params(PaymentPortContractRunnerParamsOverrides {
            initial_unix_seconds: Some(TEST_BASE_UNIX_SECONDS),
            ..Default::default()
        });
    let real_fn: RunPaymentPortContractFn = run_payment_port_contract;
    let mock_fn: RunPaymentPortContractFn = mock_run_payment_port_contract;

    // Act
    let native_report = poll_ready(real_fn(
        &native_deps,
        params.clone(),
        PaymentPortContractRunnerPayload {},
    ))
    .expect("Native port contract passes");
    let contract_report = poll_ready(real_fn(
        &contract_deps,
        params.clone(),
        PaymentPortContractRunnerPayload {},
    ))
    .expect("ContractAsset port contract passes");
    let mock_report = poll_ready(mock_fn(
        &native_deps,
        params,
        PaymentPortContractRunnerPayload {},
    ))
    .expect("mock_run_payment_port_contract succeeds");

    // Assert
    let all_checks = BTreeSet::from(PaymentPortContractCheck::ALL);
    assert_eq!(native_report.member_id, PaymentIdentifier::Native);
    assert_eq!(native_report.verified_checks, all_checks);
    assert!(native_report.reconciliation_cases_verified >= 6);
    assert_eq!(contract_report.member_id, PaymentIdentifier::ContractAsset);
    assert_eq!(contract_report.verified_checks, all_checks);
    assert!(contract_report.reconciliation_cases_verified >= 6);
    assert_eq!(mock_report.verified_checks, all_checks);
} // run_payment_port_contract_passes_for_native_and_contract_asset_and_mock_matches_signature
