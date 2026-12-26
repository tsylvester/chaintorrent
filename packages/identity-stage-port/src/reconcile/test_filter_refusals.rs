//! Unit tests covering all eight `IdentityStageReconcileFilterRefusal` pre-scan filter conflict cases for [`super::reconcile_lapsed_identity_stage_leases`].

use boundary_wrappers::secret_wrapper::SecretCustodyClass;
use idempotency_store_port::declaration::ServiceDeduplicationForm;
use idempotency_store_port::port::{LapsedRecordFilterOverrides, build_lapsed_record_filter};
use protocol_products::compatibility_suite::SuiteChainFormsIdentifier;
use protocol_products::deployment_identity::PrincipalIdFormDescriptor;
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};

use crate::declaration::{
    IdentityStageOperationPlanParams, IdentityStagePlanParametersConstructorParamsOverrides,
    build_identity_stage_plan_parameters, build_rotate_pq_key_commitment_plan_params,
};

use super::interface::{IdentityStageReconcileError, IdentityStageReconcileFilterRefusal};
use super::mock::{
    IdentityStageReconcileParamsOverrides, IdentityStageReconcilePayloadOverrides,
    build_identity_stage_reconcile_params, build_identity_stage_reconcile_payload,
};
use super::reconcile_lapsed_identity_stage_leases;
use super::test_harness::{
    ScriptedIdentityStagePort, ScriptedStorePort, poll_ready, wire_reconcile_deps,
};

/// Covers: XA-03@v4, IW-01@v3, IW-02@v3, IW-03@v3, IW-04@v3, IW-05@v3, IW-06@v3, IW-07@v3, LC-13@v3, X33@v3, BRANCH-RECONCILE-INVALID-RECORD-FILTER@v3
/// Contract: `reconcile_lapsed_identity_stage_leases` refuses every policy-conflicting caller `LapsedRecordFilter` across `MemoryOnly` custody, principal width, `X33` `RotatePqKeyCommitment` guards, and `LC-13` `ChainIntent` guards ahead of store scanning.
/// Arrange: table of all 8 `IdentityStageReconcileFilterRefusal` cases spanning `BindIdentity` (`Evm`/`eip155`) and `RotatePqKeyCommitment` (`ChainPq`/`chainpq`).
/// Act: invoke `reconcile_lapsed_identity_stage_leases` for each conflicting filter case.
/// Assert: every case resolves to its exact expected `Err(InvalidRecordFilter(refusal))` with zero store or stage invocations.
#[test]
fn reconcile_refuses_all_policy_conflicting_record_filters() {
    // Arrange
    let store_port = ScriptedStorePort::new(Vec::new());
    let stage_port = ScriptedIdentityStagePort::new(Vec::new());
    let deps = wire_reconcile_deps(store_port.clone(), None, stage_port.clone(), None);
    let bind_params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides::default());
    let rotate_plan = build_identity_stage_plan_parameters(
        IdentityStagePlanParametersConstructorParamsOverrides {
            chain_forms: Some(SuiteChainFormsIdentifier::ChainPq),
            caip2_chain_id: Some(build_caip2_chain_id(
                Caip2ChainIdConstructorParamsOverrides {
                    namespace: Some(Caip2ChainNamespace::ChainPq),
                    chain_id: Some(512_001),
                },
            )),
            operation_params: Some(IdentityStageOperationPlanParams::RotatePqKeyCommitment(
                build_rotate_pq_key_commitment_plan_params(Default::default()),
            )),
            ..Default::default()
        },
    );
    let rotate_params =
        build_identity_stage_reconcile_params(IdentityStageReconcileParamsOverrides {
            identity_stage_plan_params: Some(rotate_plan),
            ..Default::default()
        });
    let expected_rot_dedup = ServiceDeduplicationForm::KeyRotationCounter {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
        pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        signer_scheme: SignatureSchemeId::MlDsa87,
    };
    let expected_bind_dedup = ServiceDeduplicationForm::ChainIntentNonce {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
    };

    let cases = vec![
        (
            "memory_only_custody_class_forbidden",
            bind_params.clone(),
            build_lapsed_record_filter(LapsedRecordFilterOverrides {
                custody_class: Some(Some(SecretCustodyClass::MemoryOnly)),
                ..Default::default()
            }),
            IdentityStageReconcileFilterRefusal::MemoryOnlyCustodyClassForbidden,
        ),
        (
            "bind_principal_form_conflict",
            bind_params.clone(),
            build_lapsed_record_filter(LapsedRecordFilterOverrides {
                principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
                ..Default::default()
            }),
            IdentityStageReconcileFilterRefusal::PrincipalFormConflict {
                expected_form: PrincipalIdFormDescriptor::EvmBytes20,
                requested_form: PrincipalIdFormDescriptor::ProtocolBytes64,
            },
        ),
        (
            "bind_caip2_namespace_conflict",
            bind_params.clone(),
            build_lapsed_record_filter(LapsedRecordFilterOverrides {
                caip2_namespace: Some(Some(Caip2ChainNamespace::ChainPq)),
                ..Default::default()
            }),
            IdentityStageReconcileFilterRefusal::Caip2NamespaceConflict {
                expected_namespace: Caip2ChainNamespace::Eip155,
                requested_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "bind_replay_keying_mode_conflict",
            bind_params.clone(),
            build_lapsed_record_filter(LapsedRecordFilterOverrides {
                replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::RotationCounter)),
                ..Default::default()
            }),
            IdentityStageReconcileFilterRefusal::ReplayKeyingModeConflict {
                expected_mode: ReplayKeyingModeIdentifier::IntentCounter,
                requested_mode: ReplayKeyingModeIdentifier::RotationCounter,
            },
        ),
        (
            "bind_deduplication_form_conflict",
            bind_params,
            build_lapsed_record_filter(LapsedRecordFilterOverrides {
                deduplication_form: Some(Some(ServiceDeduplicationForm::HostScopedLabel)),
                ..Default::default()
            }),
            IdentityStageReconcileFilterRefusal::DeduplicationFormConflict {
                expected_form: expected_bind_dedup,
                requested_form: ServiceDeduplicationForm::HostScopedLabel,
            },
        ),
        (
            "rotate_key_rotation_namespace_unsupported",
            rotate_params.clone(),
            build_lapsed_record_filter(LapsedRecordFilterOverrides {
                caip2_namespace: Some(Some(Caip2ChainNamespace::ChainPq)),
                ..Default::default()
            }),
            IdentityStageReconcileFilterRefusal::KeyRotationNamespaceUnsupported {
                requested_namespace: Caip2ChainNamespace::ChainPq,
            },
        ),
        (
            "rotate_non_ml_dsa_87_signer_scheme",
            rotate_params.clone(),
            build_lapsed_record_filter(LapsedRecordFilterOverrides {
                rotation_signer_scheme: Some(Some(SignatureSchemeId::Ed25519)),
                ..Default::default()
            }),
            IdentityStageReconcileFilterRefusal::NonMlDsa87RotationSignerScheme {
                requested_scheme: SignatureSchemeId::Ed25519,
            },
        ),
        (
            "rotate_invalid_pq_commitment_form",
            rotate_params.clone(),
            build_lapsed_record_filter(LapsedRecordFilterOverrides {
                pq_commitment_form: Some(Some(PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor)),
                ..Default::default()
            }),
            IdentityStageReconcileFilterRefusal::InvalidRotationPqCommitmentForm {
                requested_form: PqKeyCommitmentFormDescriptor::InitialMlDsa87Anchor,
            },
        ),
        (
            "rotate_replay_keying_mode_conflict",
            rotate_params.clone(),
            build_lapsed_record_filter(LapsedRecordFilterOverrides {
                replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::IntentCounter)),
                ..Default::default()
            }),
            IdentityStageReconcileFilterRefusal::ReplayKeyingModeConflict {
                expected_mode: ReplayKeyingModeIdentifier::RotationCounter,
                requested_mode: ReplayKeyingModeIdentifier::IntentCounter,
            },
        ),
        (
            "rotate_deduplication_form_conflict",
            rotate_params,
            build_lapsed_record_filter(LapsedRecordFilterOverrides {
                deduplication_form: Some(Some(ServiceDeduplicationForm::HostScopedLabel)),
                ..Default::default()
            }),
            IdentityStageReconcileFilterRefusal::DeduplicationFormConflict {
                expected_form: expected_rot_dedup,
                requested_form: ServiceDeduplicationForm::HostScopedLabel,
            },
        ),
    ];

    // Act & Assert
    for (case_name, params, filter, expected_refusal) in cases {
        let payload =
            build_identity_stage_reconcile_payload(IdentityStageReconcilePayloadOverrides {
                record_filter: Some(Some(filter)),
                ..Default::default()
            });
        let res = poll_ready(reconcile_lapsed_identity_stage_leases(
            &deps, params, payload,
        ));
        assert_eq!(
            res,
            Err(IdentityStageReconcileError::InvalidRecordFilter(
                expected_refusal
            )),
            "filter refusal mismatch for case {case_name}"
        );
    }
    assert!(store_port.captured_requests().is_empty());
    assert!(stage_port.recorded_calls().is_empty());
} // reconcile_refuses_all_policy_conflicting_record_filters
