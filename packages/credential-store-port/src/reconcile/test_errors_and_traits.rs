//! Unit tests for error byte-size ceiling, exhaustive recovery classification, opaque-source downcasting, single-use input recovery, secret-free formatting, and `test-support` outer equality in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, SettlementOutcomeRecordVersion,
};
use boundary_wrappers::secret_wrapper::{SecretWrapper, SecretWrapperConstructorParams};
use boundary_wrappers::single_use_wrapper::{
    SingleUseScope, SingleUseWrapper, SingleUseWrapperError,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreIdentifier, IdempotencyStoreOperationKind,
    build_observed_settlement_outcome_record,
};
use idempotency_store_port::error::{
    IdempotencyStoreError, IdempotencyStorePostCustodyDisposition,
    IdempotencyStorePreCustodyDisposition, IdempotencyStorePreCustodyRefusal,
    PostCustodyEmittedOutputRefusalParams, PostCustodyMemberErrorParams,
    PreCustodyMemberErrorParams, PreCustodyReceiptRefusalErrorParams, PreCustodyRefusalErrorParams,
    ReplayedFailureErrorParams, build_key_payload_mismatch_context,
    build_live_lease_conflict_context, build_receipt_form_refusal_context,
    build_sample_idempotency_member_error,
};

use crate::acceptance::CredentialStoreCompositionRefusal;
use crate::declaration::{
    CredentialStoreIdentifier, CredentialStoreOperationKind, WrappingKeyWidthClass,
};
use crate::error::{
    CredentialStoreError, CredentialStoreUnconsumedInputs, PostCustodyCredentialStoreDisposition,
    PreEffectCredentialStoreDisposition, PreEffectCredentialStoreRefusalDetail,
    PreEffectRefusalErrorParams, SyntheticCredentialStoreMemberError,
    build_synthetic_credential_store_member_error,
};
use crate::port::CredentialStorePortValidationError;

use super::interface::{
    CredentialStoreCustodiedSlotViolation, CredentialStoreEmittedOutputViolation,
    CredentialStoreReconcileError, CredentialStoreReconcileOutcomeValidationError,
    CredentialStoreReconcileRecoveryClassification, CustodiedWrapperConformanceContext,
    EmittedOutputVerificationContext, FencedCredentialStoreError, FencedCredentialStoreErrorParams,
    MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES,
};
use super::mock::{
    build_custodied_wrapper_conformance_context, build_emitted_output_verification_context,
    build_incompatible_settled_outcome_context, build_observed_slot_fencing_conflict_context,
    build_settled_observed_conflict_context, build_slot_inspection_mismatch_context,
};
use super::test_harness::{ReconcileUnitTestReturn, make_wrapping_key_single_use};

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-ERROR-SIZE-UNDER-128-BYTES
/// Contract: std::mem::size_of::<CredentialStoreReconcileError>() and std::mem::size_of::<CredentialStoreReconcileOutcomeValidationError>() are strictly less than MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES (128).
/// Arrange: both error enum types and MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES.
/// Act: evaluate std::mem::size_of for both types.
/// Assert: both byte sizes are strictly less than 128.
#[test]
fn reconcile_error_and_outcome_validation_error_stay_strictly_under_128_bytes() {
    // Arrange
    let ceiling = MAX_CREDENTIAL_STORE_RECONCILE_ERROR_BYTES;

    // Act
    let reconcile_size = std::mem::size_of::<CredentialStoreReconcileError>();
    let validation_size = std::mem::size_of::<CredentialStoreReconcileOutcomeValidationError>();

    // Assert
    assert_eq!(ceiling, 128);
    assert!(reconcile_size < ceiling);
    assert!(validation_size < ceiling);
} // reconcile_error_and_outcome_validation_error_stay_strictly_under_128_bytes

/// Covers: XA-03@v2, IW-04@v2, BRANCH-ERROR-RECOVERY-CLASSIFICATION-MAPPING
/// Contract: recovery_classification(), requires_operator_escalation(), and is_durably_settled_failure() map every CredentialStoreReconcileError variant and inner IdempotencyStore/CredentialStore disposition and refusal kind deterministically.
/// Arrange: representative errors spanning all four recovery classifications across pre-flight, acceptance, store refusals/member errors, keystore errors, conflicts, and integrity/custody/output failures.
/// Act: evaluate recovery_classification(), requires_operator_escalation(), and is_durably_settled_failure() on each error.
/// Assert: every case returns the exact documented classification and boolean pair.
#[test]
fn error_recovery_classification_maps_every_variant_and_inner_disposition() {
    // Arrange
    let inspect_cases = [
        CredentialStoreReconcileError::ZeroCallStartTimestamp,
        CredentialStoreReconcileError::CallStartPrecedesStageKeyIssue {
            stage_key_issued_at_unix_millis: 100,
            call_started_at_unix_millis: 50,
        },
        CredentialStoreReconcileError::NonIrreversibleOperation {
            operation_kind: CredentialStoreOperationKind::LoadWrappingKey,
        },
        CredentialStoreReconcileError::StageKeyScopeMismatch {
            expected_scope: ExecutionIdempotencyScopeKind::StageExecution,
            actual_scope: ExecutionIdempotencyScopeKind::SagaFinalizer,
        },
        CredentialStoreReconcileError::UnselectedCredentialStoreMember {
            identifier: CredentialStoreIdentifier::WindowsDpapi,
        },
        CredentialStoreReconcileError::RegisteredMemberIdentifierMismatch {
            requested_identifier: CredentialStoreIdentifier::WindowsDpapi,
            declared_identifier: CredentialStoreIdentifier::MacosKeychain,
        },
        CredentialStoreReconcileError::UnsupportedOutcomeRecordVersion {
            identifier: CredentialStoreIdentifier::MacosKeychain,
            record_version: SettlementOutcomeRecordVersion::V1,
        },
        CredentialStoreReconcileError::Acceptance(Box::new(
            CredentialStoreCompositionRefusal::UnsupportedOperation {
                identifier: CredentialStoreIdentifier::MacosKeychain,
                operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            },
        )),
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_pre_custody_receipt_refusal(
                PreCustodyReceiptRefusalErrorParams {
                    disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    receipt_refusal: build_receipt_form_refusal_context(Default::default()),
                    unconsumed_single_use_slots: Vec::new(),
                },
            ),
        )),
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal: IdempotencyStorePreCustodyRefusal::KeyPayloadMismatch(Box::new(
                    build_key_payload_mismatch_context(Default::default()),
                )),
                unconsumed_single_use_slots: Vec::new(),
            }),
        )),
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(build_sample_idempotency_member_error(Default::default())),
                unconsumed_single_use_slots: Vec::new(),
            }),
        )),
        CredentialStoreReconcileError::CredentialStore(Box::new(FencedCredentialStoreError::new(
            FencedCredentialStoreErrorParams {
                error: CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                }),
                unconsumed_inputs_releasable: true,
            },
        ))),
    ];

    let retry_cases = [
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_pre_custody_refusal(PreCustodyRefusalErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                refusal: IdempotencyStorePreCustodyRefusal::LiveLeaseConflict(Box::new(
                    build_live_lease_conflict_context(Default::default()),
                )),
                unconsumed_single_use_slots: Vec::new(),
            }),
        )),
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(build_sample_idempotency_member_error(Default::default())),
                unconsumed_single_use_slots: Vec::new(),
            }),
        )),
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                disposition: IdempotencyStorePostCustodyDisposition::AmbiguousInFlight,
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(build_sample_idempotency_member_error(Default::default())),
            }),
        )),
        CredentialStoreReconcileError::CredentialStore(Box::new(FencedCredentialStoreError::new(
            FencedCredentialStoreErrorParams {
                error: CredentialStoreError::new_post_custody_member_source(
                    crate::error::PostCustodyMemberErrorParams {
                        disposition:
                            PostCustodyCredentialStoreDisposition::AmbiguousInFlightFailure,
                        operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                        member_identifier: CredentialStoreIdentifier::MacosKeychain,
                        source: Box::new(build_synthetic_credential_store_member_error(
                            Default::default(),
                        )),
                    },
                ),
                unconsumed_inputs_releasable: false,
            },
        ))),
    ];

    let settled_cases = [
        CredentialStoreReconcileError::SettledObservedConflict(Box::new(
            build_settled_observed_conflict_context(Default::default()),
        )),
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_replayed_failure(ReplayedFailureErrorParams {
                disposition: IdempotencyStorePreCustodyDisposition::ValueRefusal,
                operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                observed_outcome: build_observed_settlement_outcome_record(Default::default()),
            }),
        )),
    ];

    let escalate_cases = [
        CredentialStoreReconcileError::UnexpectedIdempotencyStoreOutput {
            expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
            received_operation: IdempotencyStoreOperationKind::RenewStageLease,
        },
        CredentialStoreReconcileError::IncompatibleSettledOutcomeRecord(Box::new(
            build_incompatible_settled_outcome_context(Default::default()),
        )),
        CredentialStoreReconcileError::SlotInspectionIdentityMismatch(Box::new(
            build_slot_inspection_mismatch_context(Default::default()),
        )),
        CredentialStoreReconcileError::ObservedSlotFencingConflict(Box::new(
            build_observed_slot_fencing_conflict_context(Default::default()),
        )),
        CredentialStoreReconcileError::InvalidCustodiedInputs {
            operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
            expected_slots: 1,
            actual_slots: 0,
        },
        CredentialStoreReconcileError::CustodiedWrapperConformance(Box::new(
            build_custodied_wrapper_conformance_context(Default::default()),
        )),
        CredentialStoreReconcileError::OutcomeRecordAssembly(Box::new(
            IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp,
        )),
        CredentialStoreReconcileError::EmittedOutputVerification(Box::new(
            build_emitted_output_verification_context(Default::default()),
        )),
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_post_custody_emitted_output_refusal(
                PostCustodyEmittedOutputRefusalParams {
                    disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                    operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                    member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                    declaration_error: None,
                },
            ),
        )),
        CredentialStoreReconcileError::IdempotencyStore(Box::new(
            IdempotencyStoreError::from_post_custody_member(PostCustodyMemberErrorParams {
                disposition: IdempotencyStorePostCustodyDisposition::SettledPostEffect,
                operation_kind: IdempotencyStoreOperationKind::SettleStageOutcome,
                member_identifier: Some(IdempotencyStoreIdentifier::Redb),
                source: Box::new(build_sample_idempotency_member_error(Default::default())),
            }),
        )),
        CredentialStoreReconcileError::CredentialStore(Box::new(FencedCredentialStoreError::new(
            FencedCredentialStoreErrorParams {
                error: CredentialStoreError::new_post_custody_member_source(
                    crate::error::PostCustodyMemberErrorParams {
                        disposition:
                            PostCustodyCredentialStoreDisposition::SettledPostEffectFailure,
                        operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                        member_identifier: CredentialStoreIdentifier::MacosKeychain,
                        source: Box::new(build_synthetic_credential_store_member_error(
                            Default::default(),
                        )),
                    },
                ),
                unconsumed_inputs_releasable: false,
            },
        ))),
    ];

    // Act
    let inspect_results: Vec<_> = inspect_cases
        .iter()
        .map(|err| {
            (
                err.recovery_classification(),
                err.requires_operator_escalation(),
                err.is_durably_settled_failure(),
            )
        })
        .collect();
    let retry_results: Vec<_> = retry_cases
        .iter()
        .map(|err| {
            (
                err.recovery_classification(),
                err.requires_operator_escalation(),
                err.is_durably_settled_failure(),
            )
        })
        .collect();
    let settled_results: Vec<_> = settled_cases
        .iter()
        .map(|err| {
            (
                err.recovery_classification(),
                err.requires_operator_escalation(),
                err.is_durably_settled_failure(),
            )
        })
        .collect();
    let escalate_results: Vec<_> = escalate_cases
        .iter()
        .map(|err| {
            (
                err.recovery_classification(),
                err.requires_operator_escalation(),
                err.is_durably_settled_failure(),
            )
        })
        .collect();

    // Assert
    for (classification, requires_escalation, is_settled_failure) in inspect_results {
        assert_eq!(
            classification,
            CredentialStoreReconcileRecoveryClassification::InspectCallerPreconditions
        );
        assert!(!requires_escalation);
        assert!(!is_settled_failure);
    }
    for (classification, requires_escalation, is_settled_failure) in retry_results {
        assert_eq!(
            classification,
            CredentialStoreReconcileRecoveryClassification::RetryAfterLeaseOrKeystoreRecovery
        );
        assert!(!requires_escalation);
        assert!(!is_settled_failure);
    }
    for (classification, requires_escalation, is_settled_failure) in settled_results {
        assert_eq!(
            classification,
            CredentialStoreReconcileRecoveryClassification::DurablySettledObservedFailure
        );
        assert!(!requires_escalation);
        assert!(is_settled_failure);
    }
    for (classification, requires_escalation, is_settled_failure) in escalate_results {
        assert_eq!(
            classification,
            CredentialStoreReconcileRecoveryClassification::EscalateToOperator
        );
        assert!(requires_escalation);
        assert!(!is_settled_failure);
    }
} // error_recovery_classification_maps_every_variant_and_inner_disposition

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-ERROR-UPSTREAM-BORROWS-AND-OPAQUE-DOWNCAST
/// Contract: CredentialStoreReconcileError exposes borrowed upstream errors, downcasts opaque store and keystore member sources, and surfaces exact std::error::Error::source arms.
/// Arrange: Acceptance, IdempotencyStore(MemberSource), CredentialStore(MemberSource), OutcomeRecordAssembly, CustodiedWrapperConformance(ReceiptInspection vs UnexpectedSlotIndex), EmittedOutputVerification(SlotFormConformance vs MemberIdentifierDisagreement), and ZeroCallStartTimestamp.
/// Act: query acceptance_refusal, idempotency_store_error, credential_store_error, downcast_idempotency_member_source, downcast_credential_store_member_source, and Error::source.
/// Assert: each method returns Some with exact matching type on its owning arm and None on mismatched types or non-source variants.
#[test]
fn error_upstream_borrows_opaque_downcast_and_source_chain_match_contract() {
    // Arrange
    let sample_store_member = build_sample_idempotency_member_error(Default::default());
    let sample_cred_member = build_synthetic_credential_store_member_error(Default::default());
    let err_accept = CredentialStoreReconcileError::Acceptance(Box::new(
        CredentialStoreCompositionRefusal::UnsupportedOperation {
            identifier: CredentialStoreIdentifier::MacosKeychain,
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        },
    ));
    let err_store = CredentialStoreReconcileError::IdempotencyStore(Box::new(
        IdempotencyStoreError::from_pre_custody_member(PreCustodyMemberErrorParams {
            disposition: IdempotencyStorePreCustodyDisposition::PreEffectFailure,
            operation_kind: IdempotencyStoreOperationKind::ResumeStageByKey,
            member_identifier: Some(IdempotencyStoreIdentifier::Redb),
            source: Box::new(sample_store_member.clone()),
            unconsumed_single_use_slots: Vec::new(),
        }),
    ));
    let err_cred = CredentialStoreReconcileError::CredentialStore(Box::new(
        FencedCredentialStoreError::new(FencedCredentialStoreErrorParams {
            error: CredentialStoreError::new_pre_effect_member_source(
                crate::error::PreEffectMemberErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                    operation_kind: CredentialStoreOperationKind::RotateWrappingKey,
                    member_identifier: CredentialStoreIdentifier::MacosKeychain,
                    source: Box::new(sample_cred_member.clone()),
                    unconsumed_inputs: CredentialStoreUnconsumedInputs::empty(),
                },
            ),
            unconsumed_inputs_releasable: false,
        }),
    ));
    let err_assembly = CredentialStoreReconcileError::OutcomeRecordAssembly(Box::new(
        IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp,
    ));
    let wrap_err = SingleUseWrapperError::HolderAssistedGrantRefusedForScope {
        scope: SingleUseScope::EntitlementScope,
    };
    let err_custody_src = CredentialStoreReconcileError::CustodiedWrapperConformance(Box::new(
        CustodiedWrapperConformanceContext {
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            expected_width: WrappingKeyWidthClass::Bits256,
            violation: CredentialStoreCustodiedSlotViolation::ReceiptInspection(wrap_err),
        },
    ));
    let err_custody_local = CredentialStoreReconcileError::CustodiedWrapperConformance(Box::new(
        build_custodied_wrapper_conformance_context(Default::default()),
    ));
    let port_val_err =
        CredentialStorePortValidationError::MissingFencingTokenForIrreversibleOperation {
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
        };
    let err_emitted_src = CredentialStoreReconcileError::EmittedOutputVerification(Box::new(
        EmittedOutputVerificationContext {
            operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
            active_fencing_token: boundary_wrappers::idempotency_primitives::FencingToken::initial(
            ),
            violation: CredentialStoreEmittedOutputViolation::SlotFormConformance(port_val_err),
        },
    ));
    let err_emitted_local = CredentialStoreReconcileError::EmittedOutputVerification(Box::new(
        build_emitted_output_verification_context(Default::default()),
    ));
    let err_local = CredentialStoreReconcileError::ZeroCallStartTimestamp;

    // Act
    let accept_borrow = err_accept.acceptance_refusal();
    let store_borrow = err_store.idempotency_store_error();
    let store_hit = err_store.downcast_idempotency_member_source::<idempotency_store_port::error::SampleIdempotencyMemberError>();
    let store_miss =
        err_store.downcast_idempotency_member_source::<SyntheticCredentialStoreMemberError>();
    let cred_borrow = err_cred.credential_store_error();
    let cred_hit =
        err_cred.downcast_credential_store_member_source::<SyntheticCredentialStoreMemberError>();
    let cred_miss = err_cred.downcast_credential_store_member_source::<std::io::Error>();
    let custody_downcast = err_custody_src
        .source()
        .and_then(|s| s.downcast_ref::<SingleUseWrapperError>());
    let emitted_downcast = err_emitted_src
        .source()
        .and_then(|s| s.downcast_ref::<CredentialStorePortValidationError>());

    // Assert
    assert!(accept_borrow.is_some());
    assert!(err_accept.source().is_some());
    assert!(store_borrow.is_some());
    assert_eq!(store_hit, Some(&sample_store_member));
    assert!(store_miss.is_none());
    assert!(err_store.source().is_some());
    assert!(cred_borrow.is_some());
    assert_eq!(cred_hit, Some(&sample_cred_member));
    assert!(cred_miss.is_none());
    assert!(err_cred.source().is_some());
    assert!(err_assembly.source().is_some());
    assert_eq!(custody_downcast, Some(&wrap_err));
    assert!(err_custody_local.source().is_none());
    assert_eq!(emitted_downcast, Some(&port_val_err));
    assert!(err_emitted_local.source().is_none());
    assert!(err_local.source().is_none());
    assert!(err_local.acceptance_refusal().is_none());
    assert!(err_local.idempotency_store_error().is_none());
    assert!(err_local.credential_store_error().is_none());
} // error_upstream_borrows_opaque_downcast_and_source_chain_match_contract

/// Covers: XA-03@v2, IW-04@v2, CR-07@v2, BRANCH-ERROR-UNCONSUMED-INPUTS-RECOVERY, BRANCH-ERROR-DEBUG-DISPLAY-AND-DROP-SECRET-FREE, BRANCH-ERROR-TEST-OUTER-EQ-MATCH-AND-MISMATCH
/// Contract: Unconsumed inputs move out solely on releasable ValueRefusal CredentialStore errors, Debug/Display omit secret bytes and include recovery classification, and outer PartialEq compares variants, contexts, releasability, and unconsumed wrappers while ignoring opaque member source internals.
/// Arrange: releasable ValueRefusal CredentialStore errors (matching and differing wrapper bytes/releasability), unsettled PreEffectFailure error carrying a secret sentinel, and non-CredentialStore error variants.
/// Act: format Debug/Display, compare pairs via PartialEq, query FencedCredentialStoreError::source, and extract via into_unconsumed_inputs().
/// Assert: secret sentinel never appears in Debug or Display, releasable ValueRefusal yields intact wrapper, unsettled PreEffectFailure yields empty bundle, and PartialEq distinguishes every difference while matching equal outer errors.
#[test]
fn error_recovery_secret_free_diagnostics_and_outer_equality_match_contract()
-> ReconcileUnitTestReturn {
    // Arrange
    let secret_sentinel_str = "RECONCILE_SECRET_BYTES_SENTINEL!";
    let secret_wrapper = SecretWrapper::try_new(SecretWrapperConstructorParams {
        form_descriptor: WrappingKeyWidthClass::Bits256.secret_form_descriptor(),
        secret_bytes: secret_sentinel_str.as_bytes().to_vec(),
    })?;
    let key_a = make_wrapping_key_single_use(WrappingKeyWidthClass::Bits256, 0xAA)?;
    let key_a_clone = make_wrapping_key_single_use(WrappingKeyWidthClass::Bits256, 0xAA)?;
    let expected_unconsumed = CredentialStoreUnconsumedInputs {
        single_use_wrapping_key: Some(make_wrapping_key_single_use(
            WrappingKeyWidthClass::Bits256,
            0xAA,
        )?),
        secret_material: None,
    };
    let key_b = make_wrapping_key_single_use(WrappingKeyWidthClass::Bits256, 0xBB)?;

    let make_val_err = |key: SingleUseWrapper, releasable: bool| {
        CredentialStoreReconcileError::CredentialStore(Box::new(FencedCredentialStoreError::new(
            FencedCredentialStoreErrorParams {
                error: CredentialStoreError::new_pre_effect_refusal(PreEffectRefusalErrorParams {
                    disposition: PreEffectCredentialStoreDisposition::ValueRefusal,
                    operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                    detail: PreEffectCredentialStoreRefusalDetail::KeyPayloadMismatch,
                    unconsumed_inputs: CredentialStoreUnconsumedInputs {
                        single_use_wrapping_key: Some(key),
                        secret_material: None,
                    },
                }),
                unconsumed_inputs_releasable: releasable,
            },
        )))
    };

    let releasable_a1 = make_val_err(key_a, true);
    let releasable_a2 = make_val_err(key_a_clone, true);
    let releasable_b = make_val_err(key_b, true);
    let non_releasable = make_val_err(
        make_wrapping_key_single_use(WrappingKeyWidthClass::Bits256, 0xAA)?,
        false,
    );

    let fenced_params_with_secret = FencedCredentialStoreErrorParams {
        error: CredentialStoreError::new_pre_effect_member_source(
            crate::error::PreEffectMemberErrorParams {
                disposition: PreEffectCredentialStoreDisposition::PreEffectFailure,
                operation_kind: CredentialStoreOperationKind::StoreWrappingKey,
                member_identifier: CredentialStoreIdentifier::MacosKeychain,
                source: Box::new(build_synthetic_credential_store_member_error(
                    Default::default(),
                )),
                unconsumed_inputs: CredentialStoreUnconsumedInputs {
                    single_use_wrapping_key: None,
                    secret_material: Some(secret_wrapper),
                },
            },
        ),
        unconsumed_inputs_releasable: true,
    };
    let params_debug = format!("{fenced_params_with_secret:?}");
    let fenced_secret = FencedCredentialStoreError::new(fenced_params_with_secret);
    let fenced_source_present = fenced_secret.source().is_some();
    let err_secret = CredentialStoreReconcileError::CredentialStore(Box::new(fenced_secret));

    // Act
    let secret_debug = format!("{err_secret:?}");
    let secret_display = format!("{err_secret}");
    let eq_match = releasable_a1 == releasable_a2;
    let eq_diff_bytes = releasable_a1 == releasable_b;
    let eq_diff_flag = releasable_a1 == non_releasable;
    let eq_diff_variant = releasable_a1 == CredentialStoreReconcileError::ZeroCallStartTimestamp;
    let recovered_ok = releasable_a1.into_unconsumed_inputs();
    let recovered_clamped = err_secret.into_unconsumed_inputs();
    let recovered_local =
        CredentialStoreReconcileError::ZeroCallStartTimestamp.into_unconsumed_inputs();

    // Assert
    assert!(!params_debug.contains(secret_sentinel_str));
    assert!(!secret_debug.contains(secret_sentinel_str));
    assert!(!secret_display.contains(secret_sentinel_str));
    assert!(secret_display.contains("retry_after_lease_or_keystore_recovery"));
    assert!(fenced_source_present);
    assert!(eq_match);
    assert!(!eq_diff_bytes);
    assert!(!eq_diff_flag);
    assert!(!eq_diff_variant);
    assert_eq!(recovered_ok, expected_unconsumed);
    assert!(recovered_clamped.is_empty());
    assert!(recovered_local.is_empty());
    Ok(())
} // error_recovery_secret_free_diagnostics_and_outer_equality_match_contract
