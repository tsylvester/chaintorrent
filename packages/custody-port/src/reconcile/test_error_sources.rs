//! Unit tests for `CustodyEscalationReason` projection and `std::error::Error::source` delegation across all error types in [`super`].

use std::error::Error;

use boundary_wrappers::idempotency_primitives::{
    IdempotencyPrimitiveError, IdempotencyScopeKind, ObservedSettlementFactKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::SecretMaterialKind;
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind, SingleUseCustodySlotForm,
};
use idempotency_store_port::error::{
    IdempotencyStoreCause, IdempotencyStoreDisposition, IdempotencyStoreError,
    IdempotencyStoreErrorOverrides, SampleIdempotencyMemberError,
    SampleIdempotencyMemberErrorOverrides, build_idempotency_store_error,
    build_sample_idempotency_member_error,
};
use protocol_products::credential_forms::IssuanceSecretFormDescriptor;
use protocol_products::deployment_identity::{
    DeploymentIdentityDomain, DeploymentIdentityError, EVM_PRINCIPAL_ID_BYTES,
    EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams, PrincipalIdFormDescriptor,
    PrincipalIdView,
};
use protocol_products::envelope_and_pop_forms::EnvelopeFormsError;
use protocol_products::key_commitment::{KeyCommitmentDomain, KeyCommitmentError};

use crate::acceptance::CustodyCompositionRefusal;
use crate::declaration::{
    CustodyBlobVersion, CustodyDeclarationError, CustodyIdentifier, CustodyOperationKind,
    CustodyOutputFormDescriptor, CustodyRecoveryMode, DeviceRole,
};
use crate::error::{
    CustodyError, CustodyErrorInfallibleParams, CustodyErrorSpec, CustodyFailedCapability,
    CustodyRecoveryAction, CustodyRefusalDetail, CustodyUnconsumedInputs,
    CustodyUnconsumedInputsInfallibleParams, CustodyUnconsumedSlotSet, PreCustodyDisposition,
    SampleCustodyMemberErrorOverrides, build_opaque_custody_member_error,
};

use super::{
    CustodyDefinitiveRefusalError, CustodyDefinitiveRefusalErrorOverrides, CustodyEscalationReason,
    CustodyOutputConformanceViolation, CustodyReconcileError, CustodyReconcileSlotRefusal,
    CustodySettledPostEffectError, CustodySettledPostEffectErrorOverrides,
    CustodySettlementStoreFailure, CustodySettlementStoreFailureOverrides,
    CustodyUnresolvableCause, CustodyUnresolvableReconcileError,
    CustodyUnresolvableReconcileErrorOverrides, build_custody_definitive_refusal_error,
    build_custody_settled_post_effect_error, build_custody_settlement_store_failure,
    build_custody_unresolvable_reconcile_error,
};

fn sample_member_custody_error(generation: u64) -> CustodyError {
    CustodyError::new(CustodyErrorInfallibleParams {
        member_identifier: Some(CustodyIdentifier::Keyring),
        operation_kind: Some(CustodyOperationKind::StoreErasedRzIssuanceSecret),
        spec: CustodyErrorSpec::PreCustodyMemberSource {
            disposition: PreCustodyDisposition::PreEffectFailure,
            failed_capability: CustodyFailedCapability::WrappingKeyAndUserPresence,
            recovery_action: CustodyRecoveryAction::UnlockKeystoreOrConfirmPresence,
            source: build_opaque_custody_member_error(SampleCustodyMemberErrorOverrides {
                capability: Some(CustodyFailedCapability::WrappingKeyAndUserPresence),
                generation: Some(generation),
            }),
            unconsumed_inputs: CustodyUnconsumedInputs::new(
                CustodyUnconsumedInputsInfallibleParams {
                    slots: CustodyUnconsumedSlotSet::Empty,
                },
            ),
        },
    })
}

/// Covers: XA-03@v3, IW-02@v3, IW-04@v3, IW-05@v3, BRANCH-RECONCILE-ERROR-SOURCE-DELEGATION
/// Contract: escalation_reason() maps every CustodyOutputConformanceViolation and CustodyUnresolvableCause deterministically, and Error::source() delegates callee errors with typed downcasting while returning None on local and data-only arms.
/// Arrange: every variant of CustodyReconcileSlotRefusal, CustodyOutputConformanceViolation (including ProjectedForm with Declaration vs data-only detail), nested error records, and representative local vs callee-error CustodyReconcileError arms.
/// Act: evaluate escalation_reason() and Error::source() with typed downcast_ref across every arm.
/// Assert: every escalation_reason matches its closed CustodyEscalationReason and every source() returns the exact downcastable callee error or None.
#[test]
fn escalation_reasons_and_error_source_delegation_preserve_typed_downcasts() {
    // Arrange
    let stage_key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::StageExecution),
        ..Default::default()
    });
    let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x22_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("valid principal");

    let slot_decl_err = CustodyReconcileSlotRefusal::IdempotencyDeclaration(Box::new(
        IdempotencyStoreDeclarationError::MemoryOnlyCustodyForbidden {
            material_kind: SecretMaterialKind::DecryptedCredential,
        },
    ));
    let slot_local_err = CustodyReconcileSlotRefusal::DuplicatePresenceNonceSlot;

    let projected_decl = CustodyOutputConformanceViolation::ProjectedForm(Box::new(
        CustodyRefusalDetail::Declaration(CustodyDeclarationError::EmptyBlobHeaderBytes),
    ));
    let projected_data_only = CustodyOutputConformanceViolation::ProjectedForm(Box::new(
        CustodyRefusalDetail::UnselectedIdentifier {
            identifier: CustodyIdentifier::Keyring,
        },
    ));
    let expected_mismatch = CustodyOutputConformanceViolation::ExpectedFormMismatch {
        expected_form: Box::new(CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role: DeviceRole::Root,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
        actual_form: Box::new(CustodyOutputFormDescriptor::PurgeRevokedDeviceCustody {
            device_role: DeviceRole::Reader,
            principal_id_form: PrincipalIdFormDescriptor::EvmBytes20,
        }),
    };
    let blob_hdr = CustodyOutputConformanceViolation::BlobHeader(
        CustodyDeclarationError::EmptyBlobHeaderBytes,
    );
    let dep_err = CustodyOutputConformanceViolation::DeploymentIdentity(Box::new(
        DeploymentIdentityError::UnknownIdentifierName {
            domain: DeploymentIdentityDomain::PrincipalIdForm,
            unrecognized_name: "bad".to_owned(),
        },
    ));
    let key_err = CustodyOutputConformanceViolation::KeyCommitment(Box::new(
        KeyCommitmentError::UnknownIdentifierName {
            domain: KeyCommitmentDomain::SignatureScheme,
            unrecognized_name: "bad".to_owned(),
        },
    ));
    let env_err = CustodyOutputConformanceViolation::EnvelopeForms(Box::new(
        EnvelopeFormsError::EmptyProductEncoding,
    ));
    let upg_err = CustodyOutputConformanceViolation::UpgradeExpectationMismatch {
        expected_principal: principal.clone(),
        actual_principal: principal.clone(),
        verified_held_envelope_count: 0,
        min_expected_count: 1,
    };
    let fin_err = CustodyOutputConformanceViolation::FinalizeExpectationMismatch {
        expected_principal: principal.clone(),
        actual_principal: principal.clone(),
        expected_active_version: CustodyBlobVersion::V1,
        actual_active_version: CustodyBlobVersion::V1,
        retired_wrapping_key_generation: 0,
    };
    let rec_err = CustodyOutputConformanceViolation::RootRecoveryExpectationMismatch {
        expected_principal: principal.clone(),
        actual_principal: principal,
        expected_mode: CustodyRecoveryMode::PreserveBindings,
        actual_mode: CustodyRecoveryMode::ExplicitRotation,
    };

    let sample_store_member =
        build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides::default());
    let store_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
            sample_store_member,
        ))),
        ..Default::default()
    });
    let settlement_store_failure =
        build_custody_settlement_store_failure(CustodySettlementStoreFailureOverrides {
            attempted_fact_kind: Some(ObservedSettlementFactKind::NoEffectObserved),
            custody_error: Some(sample_member_custody_error(9)),
            store_error: Some(store_err),
            ..Default::default()
        });
    let unres_port: CustodyUnresolvableReconcileError =
        build_custody_unresolvable_reconcile_error(CustodyUnresolvableReconcileErrorOverrides {
            cause: Some(CustodyUnresolvableCause::PortAmbiguous(
                sample_member_custody_error(11),
            )),
            ..Default::default()
        });
    let unres_conf: CustodyUnresolvableReconcileError =
        build_custody_unresolvable_reconcile_error(CustodyUnresolvableReconcileErrorOverrides {
            cause: Some(CustodyUnresolvableCause::OutputConformance(Box::new(
                CustodyOutputConformanceViolation::BlobHeader(
                    CustodyDeclarationError::EmptyBlobHeaderBytes,
                ),
            ))),
            ..Default::default()
        });

    // Act & Assert
    assert!(
        slot_decl_err
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreDeclarationError>())
            .is_some()
    );
    assert!(slot_local_err.source().is_none());

    assert_eq!(
        projected_decl.escalation_reason(),
        CustodyEscalationReason::EmittedOutputFormRejected
    );
    assert_eq!(
        projected_decl
            .source()
            .and_then(|s| s.downcast_ref::<CustodyDeclarationError>()),
        Some(&CustodyDeclarationError::EmptyBlobHeaderBytes)
    );
    assert_eq!(
        projected_data_only.escalation_reason(),
        CustodyEscalationReason::EmittedOutputFormRejected
    );
    assert!(projected_data_only.source().is_none());
    assert_eq!(
        expected_mismatch.escalation_reason(),
        CustodyEscalationReason::EmittedOutputFormRejected
    );
    assert!(expected_mismatch.source().is_none());
    assert_eq!(
        blob_hdr.escalation_reason(),
        CustodyEscalationReason::OutputReceiptDecodeFailed
    );
    assert!(
        blob_hdr
            .source()
            .and_then(|s| s.downcast_ref::<CustodyDeclarationError>())
            .is_some()
    );
    assert_eq!(
        dep_err.escalation_reason(),
        CustodyEscalationReason::OutputReceiptDecodeFailed
    );
    assert!(
        dep_err
            .source()
            .and_then(|s| s.downcast_ref::<DeploymentIdentityError>())
            .is_some()
    );
    assert_eq!(
        key_err.escalation_reason(),
        CustodyEscalationReason::OutputReceiptDecodeFailed
    );
    assert!(
        key_err
            .source()
            .and_then(|s| s.downcast_ref::<KeyCommitmentError>())
            .is_some()
    );
    assert_eq!(
        env_err.escalation_reason(),
        CustodyEscalationReason::OutputReceiptDecodeFailed
    );
    assert!(
        env_err
            .source()
            .and_then(|s| s.downcast_ref::<EnvelopeFormsError>())
            .is_some()
    );
    assert_eq!(
        upg_err.escalation_reason(),
        CustodyEscalationReason::UpgradeBindingOrEnvelopeMismatch
    );
    assert!(upg_err.source().is_none());
    assert_eq!(
        fin_err.escalation_reason(),
        CustodyEscalationReason::UpgradeBindingOrEnvelopeMismatch
    );
    assert!(fin_err.source().is_none());
    assert_eq!(
        rec_err.escalation_reason(),
        CustodyEscalationReason::RecoveryPrincipalOrAnchorMismatch
    );
    assert!(rec_err.source().is_none());

    assert_eq!(
        unres_port.escalation_reason(),
        CustodyEscalationReason::AmbiguousPortFailure
    );
    assert!(
        unres_port
            .source()
            .and_then(|s| s.downcast_ref::<CustodyError>())
            .is_some()
    );
    assert_eq!(
        unres_conf.escalation_reason(),
        CustodyEscalationReason::OutputReceiptDecodeFailed
    );
    assert!(
        unres_conf
            .source()
            .and_then(|s| s.downcast_ref::<CustodyOutputConformanceViolation>())
            .is_some()
    );
    assert!(
        settlement_store_failure
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>())
            .and_then(|e| e.downcast_member_source::<SampleIdempotencyMemberError>())
            .is_some()
    );

    let def_refusal =
        build_custody_definitive_refusal_error(CustodyDefinitiveRefusalErrorOverrides {
            custody_error: Some(sample_member_custody_error(13)),
            ..Default::default()
        });
    let post_effect =
        build_custody_settled_post_effect_error(CustodySettledPostEffectErrorOverrides {
            custody_error: Some(sample_member_custody_error(14)),
            ..Default::default()
        });
    let standalone_store_err = build_idempotency_store_error(IdempotencyStoreErrorOverrides {
        disposition: Some(IdempotencyStoreDisposition::PreEffectFailure),
        cause: Some(IdempotencyStoreCause::MemberSource(Box::new(
            build_sample_idempotency_member_error(SampleIdempotencyMemberErrorOverrides::default()),
        ))),
        ..Default::default()
    });
    assert!(
        def_refusal
            .source()
            .and_then(|s| s.downcast_ref::<CustodyError>())
            .is_some()
    );
    assert!(
        post_effect
            .source()
            .and_then(|s| s.downcast_ref::<CustodyError>())
            .is_some()
    );

    let top_local = CustodyReconcileError::UnexpectedStoreOutputVariant {
        expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        actual_operation: IdempotencyStoreOperationKind::RenewStageLease,
    };
    let top_acceptance = CustodyReconcileError::CustodyAcceptance(Box::new(
        CustodyCompositionRefusal::PublisherSeedUnsupported {
            identifier: CustodyIdentifier::Keyring,
        },
    ));
    let top_prim =
        CustodyReconcileError::IdempotencyPrimitive(IdempotencyPrimitiveError::ZeroFencingToken);
    let top_decl = CustodyReconcileError::IdempotencyDeclaration(Box::new(
        IdempotencyStoreDeclarationError::ZeroGrantOrSettlementTimestamp,
    ));
    let top_store = CustodyReconcileError::IdempotencyStore(Box::new(standalone_store_err));
    let top_slot = CustodyReconcileError::IneligibleCustodiedSlot {
        slot_index: 0,
        reason: Box::new(CustodyReconcileSlotRefusal::ForbiddenForOperation {
            operation: CustodyOperationKind::ProvisionRootAuthority,
            slot_form: SingleUseCustodySlotForm::IssuanceSecret(
                IssuanceSecretFormDescriptor::C12MpCat5Asset,
            ),
        }),
    };
    let top_live = CustodyReconcileError::CustodyLiveLeaseConflict(sample_member_custody_error(3));
    let top_def_refusal = CustodyReconcileError::DefinitiveNoEffectSettled(Box::new(def_refusal));
    let top_post_effect = CustodyReconcileError::SettledPostEffectObserved(Box::new(post_effect));
    let top_store_fail = CustodyReconcileError::SettlementStoreAfterCustodyFailure(Box::new(
        settlement_store_failure,
    ));
    let top_unres = CustodyReconcileError::UnresolvableInFlight(Box::new(unres_port));
    let top_incompat = CustodyReconcileError::IncompatibleExpectedOutcomeForm {
        stage_key: Box::new(stage_key),
    };

    assert!(top_local.source().is_none());
    assert!(top_incompat.source().is_none());
    assert!(
        top_acceptance
            .source()
            .and_then(|s| s.downcast_ref::<CustodyCompositionRefusal>())
            .is_some()
    );
    assert!(
        top_prim
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyPrimitiveError>())
            .is_some()
    );
    assert!(
        top_decl
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreDeclarationError>())
            .is_some()
    );
    assert!(
        top_store
            .source()
            .and_then(|s| s.downcast_ref::<IdempotencyStoreError>())
            .and_then(|e| e.downcast_member_source::<SampleIdempotencyMemberError>())
            .is_some()
    );
    assert!(
        top_slot
            .source()
            .and_then(|s| s.downcast_ref::<CustodyReconcileSlotRefusal>())
            .is_some()
    );
    assert!(
        top_live
            .source()
            .and_then(|s| s.downcast_ref::<CustodyError>())
            .is_some()
    );
    assert!(
        top_def_refusal
            .source()
            .and_then(|s| s.downcast_ref::<CustodyDefinitiveRefusalError>())
            .is_some()
    );
    assert!(
        top_post_effect
            .source()
            .and_then(|s| s.downcast_ref::<CustodySettledPostEffectError>())
            .is_some()
    );
    assert!(
        top_store_fail
            .source()
            .and_then(|s| s.downcast_ref::<CustodySettlementStoreFailure>())
            .is_some()
    );
    assert!(
        top_unres
            .source()
            .and_then(|s| s.downcast_ref::<CustodyUnresolvableReconcileError>())
            .is_some()
    );
} // escalation_reasons_and_error_source_delegation_preserve_typed_downcasts
