//! Unit tests for reclaimed in-flight record integrity refusal branch of [`super::reconcile_seed_host`].

use std::collections::BTreeMap;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, IdempotencyScopeKind,
    StageIdempotencyKeyConstructorParamsOverrides, build_fencing_token,
    build_stage_idempotency_key,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreIdentifier, IdempotencyStoreOutputForm, ServiceDeduplicationForm,
    ServiceDeduplicationIdentityConstructorParams, ServiceDeduplicationIdentityOverrides,
    SingleUseCustodySlotForm, SingleUseCustodySlotOverrides, SingleUseCustodyValue,
    build_input_fingerprint_record, build_service_deduplication_identity,
    build_single_use_custody_slot,
};
use idempotency_store_port::error::RecoveredSingleUseSlotSummary;
use idempotency_store_port::port::{
    IdempotencyStoreOutput, ResumedInFlightStageOverrides, StageResumeDecision,
    StageResumedOrReplayResponseOverrides, build_resumed_in_flight_stage,
    build_stage_resumed_or_replay_response,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, DeploymentIdFormDescriptor, DeploymentIdReceiptParams,
    DeploymentIdViewOverrides, SettlementTierIdentifier,
    SingleUseDeploymentIdConstructorParamsOverrides, VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    arb_malformed_deployment_id, arb_malformed_single_use_deployment_id, build_deployment_id_view,
    build_single_use_deployment_id,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    SeedHostIdentifier, SeedHostInputFormOverrides, build_seed_host_input_form,
};
use crate::error::SeedHostBoundaryError;

use super::interface::{
    SeedHostReconcileError, SeedHostReconcileFailureDisposition, SeedHostStoreRecordIntegrityError,
    SeedHostStoreRecordIntegrityKind,
};
use super::mock::{
    SeedHostReconcileDepsOverrides, SeedHostReconcilePayloadOverrides,
    build_seed_host_reconcile_deps, build_seed_host_reconcile_params,
    build_seed_host_reconcile_payload, build_seed_host_reconcile_registered_member,
};
use super::reconcile_seed_host;
use super::test_harness::{
    ScriptedSeedHostPort, ScriptedStorePort, TestResult, deterministic_sample, poll_ready,
};

/// Covers: XA-03@v3, SW-03@v3, BRANCH-RECONCILE-RECLAIMED-RECORD-INTEGRITY-REFUSED@v3
/// Contract: reconcile_seed_host refuses corrupted ReclaimedInFlight records across stage_key mismatch, non-monotonic fencing grant, custody slot count/index/form mismatches, custody payload decode failure, foreign deduplication domain, deduplication scheme mismatch, and deduplication payload decode failure while preserving encounter-ordered secret-free RecoveredSingleUseSlotSummary metadata and skipping ISeedHostPort::invoke.
/// Arrange: nine scripted ReclaimedInFlight responses covering each integrity violation (including duplicate custody slots, malformed SingleUseDeploymentId, and malformed RegistryDeployment DeploymentId).
/// Act: invoke reconcile_seed_host for each corrupted ReclaimedInFlight response.
/// Assert: every call equals the whole expected Err(StoreRecordIntegrity) with exact stage_key, active_fencing_token, integrity_kind, encounter-ordered custodied_slot_summaries (omitting raw payload bytes from Debug/Display), and boundary_source, carries UnresolvableEscalationRequired disposition, and makes zero seed-host calls.
#[test]
fn reconcile_refuses_corrupted_reclaimed_in_flight_records_with_secret_free_summaries() -> TestResult
{
    // Arrange
    let params = build_seed_host_reconcile_params(Default::default());
    let base_payload = build_seed_host_reconcile_payload(Default::default());
    let expected_ns = params.store_plan_params.namespace().clone();
    let scope_kind = base_payload.stage_key.scope_kind();
    let token_1 = FencingToken::initial();
    let token_2 = build_fencing_token(FencingTokenConstructorParamsOverrides {
        sequence: Some(2_u64),
    });
    let other_stage_key =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(IdempotencyScopeKind::StageExecution),
            stage_identity_digest: Some([0xAB_u8; 64]),
            ..Default::default()
        });
    let fp_record = build_input_fingerprint_record(Default::default());

    let dup_bytes_a = b"RAW_TICKET_MARKER_01".to_vec();
    let dup_bytes_b = b"RAW_TICKET_MARKER_02".to_vec();
    let dup_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: dup_bytes_a.len(),
    };
    let dup_slot_a = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(dup_form)),
        value: Some(SingleUseCustodyValue::RawWrapper(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(dup_form),
                material: Some(SingleUseMaterial::Public(dup_bytes_a)),
            }),
        )),
    });
    let dup_slot_b = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(dup_form)),
        value: Some(SingleUseCustodyValue::RawWrapper(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(dup_form),
                material: Some(SingleUseMaterial::Public(dup_bytes_b)),
            }),
        )),
    });
    let dup_summary = RecoveredSingleUseSlotSummary::from_slot_form(
        0_u16,
        SingleUseCustodySlotForm::RawWrapper(dup_form),
    );

    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: 32_usize,
    };
    let wrong_index_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(1_u16),
        slot_form: Some(SingleUseCustodySlotForm::RawWrapper(nonce_form)),
        value: Some(SingleUseCustodyValue::RawWrapper(
            build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(nonce_form),
                material: Some(SingleUseMaterial::Public(vec![0x44_u8; 32])),
            }),
        )),
    });
    let wrong_index_summary = RecoveredSingleUseSlotSummary::from_slot_form(
        1_u16,
        SingleUseCustodySlotForm::RawWrapper(nonce_form),
    );
    let nonce_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        stage_key: Some(base_payload.stage_key),
        seed_host_input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            single_use_ticket_form: Some(Some(nonce_form)),
            ..Default::default()
        })),
        ..Default::default()
    });

    let dep_alloc =
        build_single_use_deployment_id(SingleUseDeploymentIdConstructorParamsOverrides {
            form_descriptor: Some(DeploymentIdFormDescriptor::CanonicalBytes64),
            view: Some(build_deployment_id_view(DeploymentIdViewOverrides {
                bytes: Some([0x22_u8; BYTES64_IDENTIFIER_BYTES]),
            })),
        });
    let dep_slot_form = SingleUseCustodySlotForm::DeploymentAllocation(
        DeploymentIdFormDescriptor::CanonicalBytes64,
    );
    let dep_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(dep_slot_form),
        value: Some(SingleUseCustodyValue::DeploymentAllocation(dep_alloc)),
    });
    let dep_slot_summary = RecoveredSingleUseSlotSummary::from_slot_form(0_u16, dep_slot_form);

    let malformed_su_dep = deterministic_sample(
        arb_malformed_single_use_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
        [0x31_u8; 32],
    )?;
    let expected_su_dep_err = malformed_su_dep
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .err()
        .ok_or("expected malformed SingleUseDeploymentId decode_receipt failure")?;
    let malformed_dep_slot = build_single_use_custody_slot(SingleUseCustodySlotOverrides {
        slot_index: Some(0_u16),
        slot_form: Some(dep_slot_form),
        value: Some(SingleUseCustodyValue::DeploymentAllocation(
            malformed_su_dep,
        )),
    });
    let dep_ticket_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::DeploymentId,
        declared_byte_length: VERSIONED_BYTES64_PRODUCT_ENCODED_BYTES,
    };
    let dep_ticket_payload = build_seed_host_reconcile_payload(SeedHostReconcilePayloadOverrides {
        stage_key: Some(base_payload.stage_key),
        seed_host_input_form: Some(build_seed_host_input_form(SeedHostInputFormOverrides {
            deployment_id_form: Some(None),
            locator_form: Some(Some(
                protocol_products::swarm_locators::SwarmLocatorForm::BitTorrentV1DeploymentCiphertext {
                    scheme_id: CommitmentSchemeId::CtMerkle512_4kV1,
                    codec_kind: protocol_products::swarm_locators::SwarmCodecKind::FieldFrame,
                },
            )),
            single_use_ticket_form: Some(Some(dep_ticket_form)),
            ..Default::default()
        })),
        ..Default::default()
    });

    let foreign_dedup =
        build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
            form: Some(ServiceDeduplicationForm::ClaimVoucherIdentifier),
            ..Default::default()
        });
    let wrong_scheme_dedup =
        build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
            form: Some(ServiceDeduplicationForm::MerkleArtifactRoot {
                commitment_scheme: CommitmentSchemeId::Blake3Bao1k,
            }),
            ..Default::default()
        });
    let malformed_dep = deterministic_sample(
        arb_malformed_deployment_id(DeploymentIdFormDescriptor::CanonicalBytes64),
        [0x53_u8; 32],
    )?;
    let expected_dedup_err = malformed_dep
        .decode_receipt(DeploymentIdReceiptParams {
            accepted_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        })
        .err()
        .ok_or("expected malformed DeploymentId decode_receipt failure")?;
    let malformed_reg_dedup =
        build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
            candidate: Some(
                ServiceDeduplicationIdentityConstructorParams::RegistryDeployment {
                    deployment_id: malformed_dep,
                    entitlement_id: None,
                    interval_index: None,
                    minimum_tier: SettlementTierIdentifier::Hard,
                },
            ),
            ..Default::default()
        });

    let cases = [
        (
            "stage_key_mismatch",
            build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                stage_key: Some(other_stage_key),
                active_fencing_token: Some(token_2),
                previous_lapsed_token: Some(token_1),
                recorded_fingerprint: Some(fp_record.clone()),
                recorded_deduplication: Some(None),
                in_flight_custody_slots: Some(Vec::new()),
                ..Default::default()
            }),
            base_payload,
            Vec::new(),
            SeedHostStoreRecordIntegrityError {
                stage_key: base_payload.stage_key,
                active_fencing_token: Some(token_2),
                integrity_kind: SeedHostStoreRecordIntegrityKind::StageKeyMismatch,
                custodied_slot_summaries: Vec::new(),
                boundary_source: None,
            },
        ),
        (
            "non_monotonic_fencing_grant",
            build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                stage_key: Some(base_payload.stage_key),
                active_fencing_token: Some(token_1),
                previous_lapsed_token: Some(token_1),
                recorded_fingerprint: Some(fp_record.clone()),
                recorded_deduplication: Some(None),
                in_flight_custody_slots: Some(Vec::new()),
                ..Default::default()
            }),
            base_payload,
            Vec::new(),
            SeedHostStoreRecordIntegrityError {
                stage_key: base_payload.stage_key,
                active_fencing_token: Some(token_1),
                integrity_kind: SeedHostStoreRecordIntegrityKind::NonMonotonicFencingGrant,
                custodied_slot_summaries: Vec::new(),
                boundary_source: None,
            },
        ),
        (
            "custody_slot_count_mismatch",
            build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                stage_key: Some(base_payload.stage_key),
                active_fencing_token: Some(token_2),
                previous_lapsed_token: Some(token_1),
                recorded_fingerprint: Some(fp_record.clone()),
                recorded_deduplication: Some(None),
                in_flight_custody_slots: Some(vec![dup_slot_a, dup_slot_b]),
                ..Default::default()
            }),
            base_payload,
            Vec::new(),
            SeedHostStoreRecordIntegrityError {
                stage_key: base_payload.stage_key,
                active_fencing_token: Some(token_2),
                integrity_kind: SeedHostStoreRecordIntegrityKind::CustodySlotCountMismatch,
                custodied_slot_summaries: vec![dup_summary, dup_summary],
                boundary_source: None,
            },
        ),
        (
            "custody_slot_index_mismatch",
            build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                stage_key: Some(base_payload.stage_key),
                active_fencing_token: Some(token_2),
                previous_lapsed_token: Some(token_1),
                recorded_fingerprint: Some(fp_record.clone()),
                recorded_deduplication: Some(None),
                in_flight_custody_slots: Some(vec![wrong_index_slot]),
                ..Default::default()
            }),
            nonce_payload,
            vec![SingleUseCustodySlotForm::RawWrapper(nonce_form)],
            SeedHostStoreRecordIntegrityError {
                stage_key: base_payload.stage_key,
                active_fencing_token: Some(token_2),
                integrity_kind: SeedHostStoreRecordIntegrityKind::CustodySlotIndexMismatch,
                custodied_slot_summaries: vec![wrong_index_summary],
                boundary_source: None,
            },
        ),
        (
            "custody_slot_form_mismatch",
            build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                stage_key: Some(base_payload.stage_key),
                active_fencing_token: Some(token_2),
                previous_lapsed_token: Some(token_1),
                recorded_fingerprint: Some(fp_record.clone()),
                recorded_deduplication: Some(None),
                in_flight_custody_slots: Some(vec![dep_slot]),
                ..Default::default()
            }),
            nonce_payload,
            vec![SingleUseCustodySlotForm::RawWrapper(nonce_form)],
            SeedHostStoreRecordIntegrityError {
                stage_key: base_payload.stage_key,
                active_fencing_token: Some(token_2),
                integrity_kind: SeedHostStoreRecordIntegrityKind::CustodySlotFormMismatch,
                custodied_slot_summaries: vec![dep_slot_summary],
                boundary_source: None,
            },
        ),
        (
            "custody_payload_conformance_failed",
            build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                stage_key: Some(base_payload.stage_key),
                active_fencing_token: Some(token_2),
                previous_lapsed_token: Some(token_1),
                recorded_fingerprint: Some(fp_record.clone()),
                recorded_deduplication: Some(None),
                in_flight_custody_slots: Some(vec![malformed_dep_slot]),
                ..Default::default()
            }),
            dep_ticket_payload,
            vec![dep_slot_form],
            SeedHostStoreRecordIntegrityError {
                stage_key: base_payload.stage_key,
                active_fencing_token: Some(token_2),
                integrity_kind: SeedHostStoreRecordIntegrityKind::CustodyPayloadConformanceFailed,
                custodied_slot_summaries: vec![dep_slot_summary],
                boundary_source: Some(SeedHostBoundaryError::DeploymentIdentity(
                    expected_su_dep_err,
                )),
            },
        ),
        (
            "foreign_deduplication_domain",
            build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                stage_key: Some(base_payload.stage_key),
                active_fencing_token: Some(token_2),
                previous_lapsed_token: Some(token_1),
                recorded_fingerprint: Some(fp_record.clone()),
                recorded_deduplication: Some(Some(foreign_dedup)),
                in_flight_custody_slots: Some(Vec::new()),
                ..Default::default()
            }),
            base_payload,
            Vec::new(),
            SeedHostStoreRecordIntegrityError {
                stage_key: base_payload.stage_key,
                active_fencing_token: Some(token_2),
                integrity_kind: SeedHostStoreRecordIntegrityKind::ForeignDeduplicationDomain,
                custodied_slot_summaries: Vec::new(),
                boundary_source: None,
            },
        ),
        (
            "deduplication_scheme_mismatch",
            build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                stage_key: Some(base_payload.stage_key),
                active_fencing_token: Some(token_2),
                previous_lapsed_token: Some(token_1),
                recorded_fingerprint: Some(fp_record.clone()),
                recorded_deduplication: Some(Some(wrong_scheme_dedup)),
                in_flight_custody_slots: Some(Vec::new()),
                ..Default::default()
            }),
            base_payload,
            Vec::new(),
            SeedHostStoreRecordIntegrityError {
                stage_key: base_payload.stage_key,
                active_fencing_token: Some(token_2),
                integrity_kind: SeedHostStoreRecordIntegrityKind::DeduplicationSchemeMismatch,
                custodied_slot_summaries: Vec::new(),
                boundary_source: None,
            },
        ),
        (
            "deduplication_payload_conformance_failed",
            build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                stage_key: Some(base_payload.stage_key),
                active_fencing_token: Some(token_2),
                previous_lapsed_token: Some(token_1),
                recorded_fingerprint: Some(fp_record),
                recorded_deduplication: Some(Some(malformed_reg_dedup)),
                in_flight_custody_slots: Some(Vec::new()),
                ..Default::default()
            }),
            base_payload,
            Vec::new(),
            SeedHostStoreRecordIntegrityError {
                stage_key: base_payload.stage_key,
                active_fencing_token: Some(token_2),
                integrity_kind:
                    SeedHostStoreRecordIntegrityKind::DeduplicationPayloadConformanceFailed,
                custodied_slot_summaries: Vec::new(),
                boundary_source: Some(SeedHostBoundaryError::DeploymentIdentity(
                    expected_dedup_err,
                )),
            },
        ),
    ];

    for (case_name, resumed, case_payload, expected_slots, expected_inner) in cases {
        let response =
            build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
                output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                    namespace: expected_ns.clone(),
                    scope_kind,
                    custodied_input_slots: expected_slots,
                    expected_outcome_form: params.expected_outcome_form.clone(),
                }),
                decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(resumed))),
            });
        let store_port = ScriptedStorePort::new(vec![Ok(
            IdempotencyStoreOutput::StageResumedOrReplay(Box::new(response)),
        )]);
        let seed_port = ScriptedSeedHostPort::new(SeedHostIdentifier::Owned, Vec::new());
        let deps = build_seed_host_reconcile_deps(SeedHostReconcileDepsOverrides {
            idempotency_store: Some(build_idempotency_store_call_deps(
                IdempotencyStoreCallDepsOverrides {
                    members: Some(BTreeMap::from([(
                        IdempotencyStoreIdentifier::Redb,
                        build_idempotency_store_registered_member(
                            store_port.clone(),
                            Default::default(),
                        ),
                    )])),
                },
            )),
            seed_hosts: Some(BTreeMap::from([(
                SeedHostIdentifier::Owned,
                build_seed_host_reconcile_registered_member(seed_port.clone(), Default::default()),
            )])),
        });

        // Act
        let outcome = poll_ready(reconcile_seed_host(&deps, params.clone(), case_payload));

        // Assert
        let rendered = format!("{outcome:?}");
        assert!(
            !rendered.contains("RAW_TICKET_MARKER"),
            "{case_name}: Debug output leaked raw ticket bytes"
        );
        assert_eq!(
            outcome
                .as_ref()
                .err()
                .map(SeedHostReconcileError::failure_disposition),
            Some(SeedHostReconcileFailureDisposition::UnresolvableEscalationRequired),
            "{case_name}"
        );
        assert_eq!(
            outcome
                .as_ref()
                .err()
                .map(SeedHostReconcileError::requires_operator_escalation),
            Some(true),
            "{case_name}"
        );
        assert_eq!(
            outcome,
            Err(SeedHostReconcileError::StoreRecordIntegrity(Box::new(
                expected_inner
            ))),
            "{case_name}"
        );
        assert!(seed_port.recorded_calls().is_empty(), "{case_name}");
    }
    Ok(())
} // reconcile_refuses_corrupted_reclaimed_in_flight_records_with_secret_free_summaries
