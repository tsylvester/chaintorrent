//! Unit tests for secret-free `Debug`, `Display`, `std::error::Error::source` chains, and `PartialEq` across substitute, harness, and error types.

use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapper, SecretWrapperConstructorParamsOverrides,
    build_secret_wrapper,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePreCustodyDisposition,
    IdempotencyStorePreCustodyRefusal, PreCustodyRefusalErrorParams,
};
use idempotency_store_port::port_substitute::{
    IdempotencyStoreSubstituteControlError, IdempotencyStoreSubstituteSetupError,
};
use protocol_products::merkle_commitment::MerkleCodecKind;

use crate::call::{RedirectContractViolationOverrides, build_redirect_contract_violation};
use crate::declaration::{
    RedirectDeclarationError, RedirectIdentifier, RedirectOperationKind, RedirectPresentRootForm,
    RedirectScope, RedirectScopeForm, RedirectScopeFormOverrides, build_redirect_scope_form,
};
use crate::error::{
    RedirectDisposition, RedirectError, RedirectLiveRefusalDetail, RedirectPreEffectDisposition,
    RedirectPreEffectRefusalDetailParams,
};
use crate::reconcile::{RedirectReconcileError, RedirectSettledSlotDecodeError};

use super::*;

/// Covers: SI-07@v3, IC-06@v4, XA-03@v4, BRANCH-SUBSTITUTE-DEBUG-DISPLAY-SOURCE-AND-EQUALITY
/// Contract: Secret-bearing substitute, params, factory, prepared subject, and runner deps format form-descriptor-only Debug without leaking sentinel bytes, and all error enums render secret-free Display with exact Error::source chains and deterministic PartialEq.
/// Arrange: digest and wrapping keys containing ASCII sentinel bytes, substitute/factory/subject/runner structs, and every wrapping and local error variant across Admission, Setup, Control, Member, and Violation errors.
/// Act: format Debug and Display, inspect std::error::Error::source on every variant, and evaluate PartialEq.
/// Assert: zero ASCII sentinel bytes appear in Debug/Display output, wrapping variants delegate Error::source to exact inner error types, local variants return None, and PartialEq evaluates deterministically.
#[test]
fn debug_display_source_chains_and_equality_are_secret_free_and_exact() {
    // Arrange
    let digest_sentinel = *b"SECRET_REDIRECT_DIGEST_KEY_32B!!";
    let wrap_sentinel = *b"SECRET_STORE_WRAPPING_KEY_32BY!!";
    let digest_key: SecretWrapper = build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
        form_descriptor: Some(SecretFormDescriptor::DerivedKeyMaterial {
            declared_byte_length: SUBSTITUTE_REDIRECT_DIGEST_KEY_BYTES,
        }),
        secret_bytes: Some(digest_sentinel.to_vec()),
    });
    let store_wrapping_key: SecretWrapper =
        build_secret_wrapper(SecretWrapperConstructorParamsOverrides {
            form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                declared_byte_length: 32,
            }),
            secret_bytes: Some(wrap_sentinel.to_vec()),
        });
    let factory_params = build_redirect_port_substitute_subject_factory_constructor_params(
        RedirectPortSubstituteSubjectFactoryConstructorParamsOverrides {
            digest_key: Some(digest_key.clone()),
            store_wrapping_key: Some(store_wrapping_key),
            ..Default::default()
        },
    );
    let factory = RedirectPortSubstituteSubjectFactory::try_new(factory_params.clone())
        .expect("factory should construct");
    let from_factory_params = build_redirect_substitute_from_factory_params(
        RedirectSubstituteFromFactoryParamsOverrides {
            factory: Some(factory.clone()),
            ..Default::default()
        },
    );
    let sub_params = build_redirect_port_substitute_constructor_params(
        RedirectPortSubstituteConstructorParamsOverrides {
            digest_key: Some(digest_key),
            ..Default::default()
        },
    );
    let substitute = RedirectPortSubstitute::from_subject_factory(from_factory_params.clone());
    let prepared = factory
        .prepare_port_contract_subject(
            build_prepare_redirect_port_contract_subject_params(Default::default()),
            build_prepare_redirect_port_contract_subject_payload(Default::default()),
        )
        .expect("subject preparation should succeed");
    let runner_deps = build_redirect_port_contract_runner_deps(
        Arc::new(factory.clone()),
        RedirectPortContractRunnerDepsOverrides,
    );

    // Act
    let rendered_debugs = [
        format!("{factory_params:?}"),
        format!("{factory:?}"),
        format!("{from_factory_params:?}"),
        format!("{sub_params:?}"),
        format!("{substitute:?}"),
        format!("{prepared:?}"),
        format!("{runner_deps:?}"),
    ];

    // Assert
    for text in &rendered_debugs {
        assert!(!text.contains("SECRET_REDIRECT_DIGEST_KEY"));
        assert!(!text.contains("SECRET_STORE_WRAPPING_KEY"));
    }

    let admission = RedirectSubstituteAdmissionError::OutOfRangeTag {
        domain: RedirectSubstituteDomain::Domain,
        tag: 0,
    };
    assert!(admission.to_string().contains("domain"));
    assert!(admission.source().is_none());

    let setup_store = RedirectSubstituteSetupError::StoreSetup(
        IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp,
    );
    assert!(setup_store.to_string().contains("store"));
    assert_eq!(
        setup_store
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreSubstituteSetupError>()),
        Some(&IdempotencyStoreSubstituteSetupError::ZeroInitialTimestamp)
    );
    assert!(
        RedirectSubstituteSetupError::ZeroInitialTimestamp
            .source()
            .is_none()
    );
    assert!(
        RedirectSubstituteSetupError::UnregisteredStoreMember {
            store_member: IdempotencyStoreIdentifier::Redb,
        }
        .to_string()
        .contains("redb")
    );

    let ctrl_store = RedirectSubstituteControlError::StoreClockControl(
        IdempotencyStoreSubstituteControlError::VirtualClockOverflow {
            current_unix_millis: u64::MAX,
            delta_millis: 1,
        },
    );
    assert!(ctrl_store.to_string().contains("clock"));
    assert!(
        ctrl_store
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreSubstituteControlError>())
            .is_some()
    );
    let ctrl_decl = RedirectSubstituteControlError::HostConfigReceipt(Box::new(
        RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 80 },
    ));
    assert_eq!(
        ctrl_decl
            .source()
            .and_then(|s| s.downcast_ref::<RedirectDeclarationError>()),
        Some(&RedirectDeclarationError::PrivilegedOrZeroLoopbackPort { port: 80 })
    );
    assert!(
        RedirectSubstituteControlError::TargetScopeMismatch {
            target_scope: RedirectScope::User,
            binding_scope: RedirectScope::Project,
        }
        .source()
        .is_none()
    );

    let store_err = IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
        disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
        operation_kind: IdempotencyStoreOperationKind::AcquireStageLease,
        member_identifier: Some(IdempotencyStoreIdentifier::Redb),
        refusal: IdempotencyStorePreCustodyRefusal::UnselectedIdentifier {
            identifier: IdempotencyStoreIdentifier::Redb,
        },
        unconsumed_single_use_slots: Vec::new(),
    });
    let member_store = RedirectSubstituteMemberError::StoreOperationFailed(Box::new(store_err));
    assert!(
        member_store
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>())
            .is_some()
    );
    let member_decode = RedirectSubstituteMemberError::SettledRecordDecodeFailed(Box::new(
        RedirectSettledSlotDecodeError::EmptySlotPayload,
    ));
    assert_eq!(
        member_decode
            .source()
            .and_then(|s| s.downcast_ref::<RedirectSettledSlotDecodeError>()),
        Some(&RedirectSettledSlotDecodeError::EmptySlotPayload)
    );
    let member_outcome = RedirectSubstituteMemberError::OutcomeRecordAssemblyFailed(Box::new(
        IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp,
    ));
    assert_eq!(
        member_outcome
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreDeclarationError>()),
        Some(&IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp)
    );
    let member_sim = RedirectSubstituteMemberError::SimulatedOutputAssemblyFailed(Box::new(
        RedirectDeclarationError::TranscriptLengthOverflow,
    ));
    assert_eq!(
        member_sim
            .source()
            .and_then(|s| s.downcast_ref::<RedirectDeclarationError>()),
        Some(&RedirectDeclarationError::TranscriptLengthOverflow)
    );
    let member_arm = RedirectSubstituteMemberError::UnexpectedStoreResponseArm {
        expected_operation: IdempotencyStoreOperationKind::AcquireStageLease,
        actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
    };
    assert!(member_arm.source().is_none());
    assert!(member_arm.to_string().contains("acquire_stage_lease"));
    let tok_a = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let tok_b = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(5) });
    assert_eq!(
        RedirectSubstituteMemberError::SupersededReclaimedLeaseToken {
            presented_token: tok_a,
            active_token: tok_b,
        },
        RedirectSubstituteMemberError::SupersededReclaimedLeaseToken {
            presented_token: tok_a,
            active_token: tok_b,
        }
    );

    let baseline_v = RedirectPortContractViolation::BaselineCallContract(Box::new(
        build_redirect_contract_violation(RedirectContractViolationOverrides::default()),
    ));
    assert!(
        baseline_v
            .source()
            .and_then(|s| s.downcast_ref::<crate::call::RedirectContractViolation>())
            .is_some()
    );
    let sample_redirect_err = || {
        RedirectError::from_pre_effect_refusal_detail(RedirectPreEffectRefusalDetailParams {
            disposition: RedirectPreEffectDisposition::ValueRefusal,
            detail: RedirectLiveRefusalDetail::LiveLeaseConflict,
            unconsumed_single_use: None,
        })
    };
    let prep_v = RedirectPortContractViolation::SubjectPreparation {
        check: RedirectPortContractCheck::BaselineProducerAndConsumer,
        source: Box::new(sample_redirect_err()),
    };
    assert!(
        prep_v
            .source()
            .and_then(|s| s.downcast_ref::<RedirectError>())
            .is_some()
    );
    let driver_v = RedirectPortContractViolation::DriverControl {
        check: RedirectPortContractCheck::FailClosedDriftRefusal,
        source: Box::new(sample_redirect_err()),
    };
    assert!(
        driver_v
            .source()
            .and_then(|s| s.downcast_ref::<RedirectError>())
            .is_some()
    );
    let port_v = RedirectPortContractViolation::UnexpectedPortError {
        check: RedirectPortContractCheck::PriorAbsentApplyAndRestore,
        operation: RedirectOperationKind::BackupAndApply,
        source: Box::new(sample_redirect_err()),
    };
    assert!(
        port_v
            .source()
            .and_then(|s| s.downcast_ref::<RedirectError>())
            .is_some()
    );
    let recon_v = RedirectPortContractViolation::UnexpectedReconcileError {
        check: RedirectPortContractCheck::LapsedLeaseReconciliation,
        operation: RedirectOperationKind::BackupAndApply,
        source: Box::new(RedirectReconcileError::ZeroStartTimestamp),
    };
    assert!(
        recon_v
            .source()
            .and_then(|s| s.downcast_ref::<RedirectReconcileError>())
            .is_some()
    );
    let receipt_v = RedirectPortContractViolation::OutputReceiptFailure {
        check: RedirectPortContractCheck::PriorAbsentApplyAndRestore,
        operation: RedirectOperationKind::BackupAndApply,
        source: Box::new(RedirectDeclarationError::TranscriptLengthOverflow),
    };
    assert!(
        receipt_v
            .source()
            .and_then(|s| s.downcast_ref::<RedirectDeclarationError>())
            .is_some()
    );
    let missing_v = RedirectPortContractViolation::ExpectedRefusalMissing {
        check: RedirectPortContractCheck::FailClosedDriftRefusal,
        operation: RedirectOperationKind::CompensateRestore,
        expected_disposition: RedirectDisposition::ValueRefusal,
    };
    assert!(missing_v.source().is_none());
    assert!(missing_v.to_string().contains("fail_closed_drift_refusal"));
    let _scope_form: RedirectScopeForm = build_redirect_scope_form(RedirectScopeFormOverrides {
        applied_config_root_form: Some(RedirectPresentRootForm::PlaintextPublicCtMerkle512 {
            codec_kind: MerkleCodecKind::FieldFrame,
        }),
        ..Default::default()
    });
    let _ = RedirectIdentifier::Npm;
    let _ = FencingToken::initial();
} // debug_display_source_chains_and_equality_are_secret_free_and_exact
