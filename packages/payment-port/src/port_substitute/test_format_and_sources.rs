//! Unit tests covering secret-free `Debug`/`Display` formatting and `std::error::Error::source` delegation across all types in [`super`].

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParams, SecretWrapperError,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStoreErrorConstructorParamsOverrides,
    build_idempotency_store_error,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteSetupError,
};
use protocol_products::deployment_identity::{DeploymentIdentityError, PrincipalIdFormDescriptor};

use crate::acceptance::PaymentCompositionRefusal;
use crate::call::PaymentContractViolation;
use crate::declaration::{PaymentDeclarationError, PaymentIdentifier, PaymentOperationKind};
use crate::error::{
    PaymentDisposition, PaymentError, PaymentRefusalDetail, PaymentRefusalErrorParams,
};
use crate::reconcile::PaymentReconcileError;

use super::{
    IPaymentPortContractDriver, IPaymentPortContractSubjectFactory, PaymentPortContractCheck,
    PaymentPortContractRunnerDeps, PaymentPortContractRunnerParamsOverrides,
    PaymentPortContractViolation, PaymentPortSubstitute,
    PaymentPortSubstituteConstructorParamsOverrides, PaymentSubstituteControlError,
    PaymentSubstituteMemberError, PaymentSubstituteSetupError, PaymentSubstituteSubjectFactory,
    PaymentSubstituteSubjectFactoryConstructorParamsOverrides,
    PreparedPaymentPortContractSubjectOverrides, SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
    build_payment_port_contract_runner_params, build_payment_port_substitute,
    build_payment_port_substitute_constructor_params, build_payment_substitute_subject_factory,
    build_payment_substitute_subject_factory_constructor_params,
    build_prepared_payment_port_contract_subject,
};

fn build_sample_payment_error() -> PaymentError {
    PaymentError::try_from_refusal_detail(PaymentRefusalErrorParams {
        disposition: PaymentDisposition::PreEffectFailure,
        member_id: Some(PaymentIdentifier::Native),
        operation_kind: Some(PaymentOperationKind::CreateLock),
        lock_id: None,
        detail: PaymentRefusalDetail::LiveLeaseConflict,
        unconsumed_inputs: None,
    })
    .expect("valid PaymentError")
}

/// Covers: LC-05@v2, LC-10@v2, RO-02@v2, XA-03@v2, BS28@v2, BRANCH-FORMAT-SECRET-FREE-AND-ERROR-SOURCE
/// Contract: Debug and Display across substitute, harness, runner, and error types never leak raw secret bytes and delegate Error::source solely on wrapped callee-error variants.
/// Arrange: secret sentinel bytes inside digest_key/idempotency_wrapping_key, substitute, factory, subject, runner deps/params, and representative wrapped vs leaf variants of all four error enums.
/// Act: format every type with Debug/Display and inspect Error::source() on wrapped and leaf error variants.
/// Assert: zero formatted strings contain the secret sentinel, all wrapped variants expose exact downcastable sources, and all leaf variants return None from Error::source().
#[test]
fn formatting_is_secret_free_and_error_sources_delegate_strictly_on_wrapped_variants() {
    // Arrange
    let sentinel = b"SECRET_PAY_SENTINEL_32BYTES_XYZW";
    let key = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: SecretFormDescriptor::WrappingKey {
            declared_byte_length: SUBSTITUTE_SETTLEMENT_DIGEST_KEY_BYTES,
        },
        secret_bytes: sentinel.to_vec(),
    })
    .expect("valid 32-byte sentinel wrapping key");
    let sub_params = build_payment_port_substitute_constructor_params(
        PaymentPortSubstituteConstructorParamsOverrides {
            digest_key: Some(key.clone()),
            ..Default::default()
        },
    );
    let sub = PaymentPortSubstitute::try_new(sub_params.clone()).expect("valid substitute");
    let factory_params = build_payment_substitute_subject_factory_constructor_params(
        PaymentSubstituteSubjectFactoryConstructorParamsOverrides {
            digest_key: Some(key.clone()),
            ..Default::default()
        },
    );
    let factory =
        PaymentSubstituteSubjectFactory::try_new(factory_params.clone()).expect("valid factory");
    let shared_sub = Arc::new(sub.clone());
    let shared_port: crate::reconcile::SharedPaymentPort = shared_sub.clone();
    let shared_driver: Arc<dyn IPaymentPortContractDriver> = shared_sub;
    let prepared = build_prepared_payment_port_contract_subject(
        shared_port,
        shared_driver,
        PreparedPaymentPortContractSubjectOverrides::default(),
    );
    let shared_factory: Arc<dyn IPaymentPortContractSubjectFactory> = Arc::new(factory.clone());
    let runner_deps = PaymentPortContractRunnerDeps {
        subject_factory: shared_factory,
    };
    let runner_params =
        build_payment_port_contract_runner_params(PaymentPortContractRunnerParamsOverrides {
            idempotency_wrapping_key: Some(key),
            ..Default::default()
        });

    let store_err =
        build_idempotency_store_error(IdempotencyStoreErrorConstructorParamsOverrides::default());
    let zero_principal_err = DeploymentIdentityError::ZeroPrincipalId {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
    };
    let setup_wrapped_decl =
        PaymentSubstituteSetupError::Declaration(PaymentDeclarationError::ZeroPaymentAmount);
    let setup_wrapped_id =
        PaymentSubstituteSetupError::InvalidInitialBalancePrincipal(zero_principal_err.clone());
    let setup_leaf = PaymentSubstituteSetupError::ZeroInitialTimestamp;

    let ctrl_wrapped_id =
        PaymentSubstituteControlError::InvalidBalancePrincipal(zero_principal_err.clone());
    let ctrl_wrapped_decl = PaymentSubstituteControlError::InvalidSeededOperation(
        PaymentDeclarationError::ZeroPaymentAmount,
    );
    let ctrl_leaf = PaymentSubstituteControlError::VirtualClockOverflow {
        current_unix_seconds: u64::MAX,
        delta_seconds: 1,
    };

    let mem_wrapped_digest =
        PaymentSubstituteMemberError::DigestDerivationFailed(SecretWrapperError::EmptyDigestKey);
    let mem_wrapped_env = PaymentSubstituteMemberError::OutcomeEnvelopeConstructionFailed(
        IdempotencyPrimitiveError::ZeroFencingToken,
    );
    let mem_leaf = PaymentSubstituteMemberError::BalanceOverflow;

    let viol_sub = PaymentPortContractViolation::SubjectPreparation {
        check: PaymentPortContractCheck::BaselineProducerAndConsumer,
        source: Box::new(build_sample_payment_error()),
    };
    let viol_drv = PaymentPortContractViolation::DriverFailure {
        check: PaymentPortContractCheck::LapsedDeadlineExpiryRefund,
        source: Box::new(build_sample_payment_error()),
    };
    let viol_base = PaymentPortContractViolation::BaselineContract(Box::new(
        PaymentContractViolation::Declaration(PaymentDeclarationError::ZeroPaymentAmount),
    ));
    let viol_comp = PaymentPortContractViolation::Composition {
        check: PaymentPortContractCheck::UnboundPaymentAssetRefusal,
        source: Box::new(PaymentCompositionRefusal::Declaration(
            PaymentDeclarationError::ZeroPaymentAmount,
        )),
    };
    let viol_pay = PaymentPortContractViolation::UnexpectedPaymentError {
        check: PaymentPortContractCheck::InsufficientBalanceAndFunding,
        operation_kind: PaymentOperationKind::CreateLock,
        source: Box::new(build_sample_payment_error()),
    };
    let viol_rec = PaymentPortContractViolation::ReconcileFailure {
        check: PaymentPortContractCheck::LapsedLeaseReconciliation,
        source: Box::new(PaymentReconcileError::UnselectedMember {
            identifier: PaymentIdentifier::Native,
        }),
    };
    let viol_ss = PaymentPortContractViolation::IdempotencyStoreSetup {
        check: PaymentPortContractCheck::LapsedLeaseReconciliation,
        source: IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp,
    };
    let viol_st = PaymentPortContractViolation::IdempotencyStore {
        check: PaymentPortContractCheck::LapsedLeaseReconciliation,
        source: Box::new(store_err),
    };
    let viol_sc = PaymentPortContractViolation::IdempotencyStoreControl {
        check: PaymentPortContractCheck::LapsedLeaseReconciliation,
        source: IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: u64::MAX,
            delta_millis: 1,
        },
    };
    let viol_leaf = PaymentPortContractViolation::ZeroInitialTimestampConfigured;

    // Act
    let rendered = [
        format!("{sub_params:?}"),
        format!("{sub:?}"),
        format!("{factory_params:?}"),
        format!("{factory:?}"),
        format!("{prepared:?}"),
        format!("{runner_deps:?}"),
        format!("{runner_params:?}"),
        format!("{setup_wrapped_decl}"),
        format!("{setup_leaf}"),
        format!("{ctrl_wrapped_decl}"),
        format!("{ctrl_leaf}"),
        format!("{mem_wrapped_digest}"),
        format!("{mem_leaf}"),
        format!("{viol_sub}"),
        format!("{viol_leaf}"),
    ];

    // Assert
    for text in &rendered {
        assert!(!text.contains("SECRET_PAY_SENTINEL"));
    }
    assert!(
        setup_wrapped_decl
            .source()
            .and_then(|s| s.downcast_ref::<PaymentDeclarationError>())
            == Some(&PaymentDeclarationError::ZeroPaymentAmount)
    );
    assert!(
        setup_wrapped_id
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>())
            == Some(&zero_principal_err)
    );
    assert!(setup_leaf.source().is_none());

    assert!(
        ctrl_wrapped_id
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>())
            == Some(&zero_principal_err)
    );
    assert!(
        ctrl_wrapped_decl
            .source()
            .and_then(|s| s.downcast_ref::<PaymentDeclarationError>())
            == Some(&PaymentDeclarationError::ZeroPaymentAmount)
    );
    assert!(ctrl_leaf.source().is_none());

    assert!(
        mem_wrapped_digest
            .source()
            .and_then(|s| s.downcast_ref::<SecretWrapperError>())
            == Some(&SecretWrapperError::EmptyDigestKey)
    );
    assert!(
        mem_wrapped_env
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>())
            == Some(&IdempotencyPrimitiveError::ZeroFencingToken)
    );
    assert!(mem_leaf.source().is_none());

    assert!(
        viol_sub
            .source()
            .and_then(|s| s.downcast_ref::<PaymentError>())
            .is_some()
    );
    assert!(
        viol_drv
            .source()
            .and_then(|s| s.downcast_ref::<PaymentError>())
            .is_some()
    );
    assert!(
        viol_base
            .source()
            .and_then(|s| s.downcast_ref::<PaymentContractViolation>())
            .is_some()
    );
    assert!(
        viol_comp
            .source()
            .and_then(|s| s.downcast_ref::<PaymentCompositionRefusal>())
            .is_some()
    );
    assert!(
        viol_pay
            .source()
            .and_then(|s| s.downcast_ref::<PaymentError>())
            .is_some()
    );
    assert!(
        viol_rec
            .source()
            .and_then(|s| s.downcast_ref::<PaymentReconcileError>())
            .is_some()
    );
    assert!(
        viol_ss
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreSubstituteSetupError>())
            .is_some()
    );
    assert!(
        viol_st
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>())
            .is_some()
    );
    assert!(
        viol_sc
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreSubstituteControlError>())
            .is_some()
    );
    assert!(viol_leaf.source().is_none());

    let built_sub = build_payment_port_substitute(Default::default());
    let built_factory = build_payment_substitute_subject_factory(Default::default());
    assert_eq!(built_sub.declaration.member_id, PaymentIdentifier::Native);
    assert_eq!(
        built_factory.declaration.member_id,
        PaymentIdentifier::Native
    );
} // formatting_is_secret_free_and_error_sources_delegate_strictly_on_wrapped_variants
