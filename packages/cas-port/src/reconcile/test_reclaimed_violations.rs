//! Unit tests for reclaimed in-flight CAS stage lease invariant violations in [`super`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, FencingTokenConstructorParamsOverrides, SettlementOutcomeRecordVersion,
    build_fencing_token,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use idempotency_store_port::call::{
    IdempotencyStoreCallDepsOverrides, build_idempotency_store_call_deps,
    build_idempotency_store_registered_member,
};
use idempotency_store_port::declaration::{
    IdempotencyOutcomeRecordForm, IdempotencyStoreIdentifier, IdempotencyStoreOutputForm,
    OutcomeOutputSlotDeclaration, ServiceDeduplicationIdentity,
    SingleOutputOutcomeFormParamsOverrides, SingleUseCustodySlotConstructorParamsOverrides,
    SingleUseCustodySlotForm, SingleUseCustodyValue, ValidatedDeduplicationIdentityParamsOverrides,
    ValidatedDeduplicationProduct, build_input_fingerprint_record,
    build_single_output_outcome_form_params, build_single_use_custody_slot,
    build_valid_outcome_output_slot_params, build_validated_deduplication_identity_params,
};
use idempotency_store_port::port::{
    IIdempotencyStorePort, IdempotencyStoreOutput, ResumedInFlightStageOverrides,
    StageResumeDecision, StageResumedOrReplayResponseOverrides, build_resumed_in_flight_stage,
    build_stage_resumed_or_replay_response,
};
use protocol_products::merkle_commitment::{
    CommitmentSchemeId, MERKLE_ROOT_BYTE_LENGTH, MerkleRootConstructorParamsOverrides,
    build_merkle_root,
};

use crate::declaration::{CasIdentifier, CasInputSlotFormsOverrides, build_cas_input_slot_forms};

use super::engine::reconcile_cas;
use super::interface::{CasReconcileError, CasReconcileRecordViolation, SharedCasPort};
use super::mock::{
    CasReconcileDepsOverrides, CasReconcilePayloadOverrides, build_cas_reconcile_deps,
    build_cas_reconcile_params, build_cas_reconcile_payload, build_cas_reconcile_registered_member,
};
use super::test_harness::{
    ScriptedCasPort, ScriptedStorePort, TEST_LEASE_LAPSED_UNIX_MILLIS, poll_ready,
};

/// Covers: XA-03@v3, PR-04@v3, BRANCH-RECONCILE-RECLAIMED-RECORD-INVARIANT-VIOLATION@v3
/// Contract: reconcile_cas refuses non-monotonic fencing grants, non-CT-MERKLE-512 deduplication identities, custody slot count mismatches, and secret-bearing custody wrappers ahead of ICasPort::invoke.
/// Arrange: ScriptedStorePort returning corrupted ReclaimedInFlight responses built via owning builders for each invariant violation.
/// Act: invoke reconcile_cas against each corrupted store response.
/// Assert: each returns the exact ReclaimedRecordViolation variant with zero ICasPort invocations.
#[test]
fn reconcile_reclaimed_record_invariant_violations_fail_closed_before_cas_invoke() {
    // Arrange
    let params = build_cas_reconcile_params(Default::default());
    let payload = build_cas_reconcile_payload(CasReconcilePayloadOverrides {
        observed_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
        ..Default::default()
    });
    let cas_port = ScriptedCasPort::new(Vec::new());
    let cloned_cas = Arc::clone(&cas_port);
    let shared_cas: SharedCasPort = cloned_cas;
    let tok_2 = build_fencing_token(FencingTokenConstructorParamsOverrides { sequence: Some(2) });
    let slot_decl = OutcomeOutputSlotDeclaration::from_valid_slot(
        build_valid_outcome_output_slot_params(Default::default()),
    );
    let expected_outcome_form = IdempotencyOutcomeRecordForm::from_single_output_slot(
        build_single_output_outcome_form_params(SingleOutputOutcomeFormParamsOverrides {
            minimum_record_version: Some(SettlementOutcomeRecordVersion::V1),
            output_slot: Some(slot_decl),
        }),
    );
    let base_output_form = IdempotencyStoreOutputForm::StageResumedOrReplay {
        namespace: params.store_plan_params.namespace().clone(),
        scope_kind: payload.stage_key.scope_kind(),
        custodied_input_slots: Vec::new(),
        expected_outcome_form: expected_outcome_form.clone(),
    };

    // 1. Non-monotonic fencing grant (previous == active)
    let non_mono_resp =
        build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
            output_form: Some(base_output_form.clone()),
            decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(
                build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                    stage_key: Some(payload.stage_key),
                    active_fencing_token: Some(tok_2),
                    previous_lapsed_token: Some(tok_2),
                    granted_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
                    lease_expires_at_unix_millis: Some(
                        TEST_LEASE_LAPSED_UNIX_MILLIS.saturating_add(30_000),
                    ),
                    recorded_fingerprint: Some(build_input_fingerprint_record(Default::default())),
                    recorded_deduplication: Some(None),
                    in_flight_custody_slots: Some(Vec::new()),
                }),
            ))),
        });
    let non_mono_store: Arc<dyn IIdempotencyStorePort> = ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(non_mono_resp)),
    )]);
    let deps_non_mono = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(non_mono_store, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(Arc::clone(&shared_cas), Default::default()),
        )])),
    });

    // 2. Non-CT-MERKLE-512 deduplication identity (Blake3Bao1k — 32 non-zero bytes + 32 zero padding bytes)
    let mut blake3_bytes = [0_u8; MERKLE_ROOT_BYTE_LENGTH];
    blake3_bytes[..32].fill(0x33_u8);
    let blake3_root = build_merkle_root(MerkleRootConstructorParamsOverrides {
        scheme_id: Some(CommitmentSchemeId::Blake3Bao1k),
        bytes: Some(blake3_bytes),
    });
    let bad_dedup_resp =
        build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
            output_form: Some(base_output_form.clone()),
            decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(
                build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                    stage_key: Some(payload.stage_key),
                    active_fencing_token: Some(tok_2),
                    previous_lapsed_token: Some(FencingToken::initial()),
                    granted_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
                    lease_expires_at_unix_millis: Some(
                        TEST_LEASE_LAPSED_UNIX_MILLIS.saturating_add(30_000),
                    ),
                    recorded_fingerprint: Some(build_input_fingerprint_record(Default::default())),
                    recorded_deduplication: Some(Some(
                        ServiceDeduplicationIdentity::from_validated_product(
                            build_validated_deduplication_identity_params(
                                ValidatedDeduplicationIdentityParamsOverrides {
                                    product: Some(ValidatedDeduplicationProduct::MerkleArtifact {
                                        artifact_root: blake3_root,
                                    }),
                                },
                            ),
                        ),
                    )),
                    in_flight_custody_slots: Some(Vec::new()),
                }),
            ))),
        });
    let bad_dedup_store: Arc<dyn IIdempotencyStorePort> = ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(bad_dedup_resp)),
    )]);
    let deps_bad_dedup = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(bad_dedup_store, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(Arc::clone(&shared_cas), Default::default()),
        )])),
    });

    // 3. Secret custody wrapper forbidden in plaintext CAS (PR-04)
    let secret_form = SecretFormDescriptor::IdentitySigningKey {
        declared_byte_length: 16,
    };
    let secret_su_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let secret_wrapper = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(secret_su_form),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(vec![0xAB_u8; 16]),
            },
        ))),
    });
    let secret_slot =
        build_single_use_custody_slot(SingleUseCustodySlotConstructorParamsOverrides {
            slot_index: Some(0),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(secret_su_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(secret_wrapper)),
        });
    let pub_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::SignedIntent,
        declared_byte_length: 16,
    };
    let payload_with_ticket = build_cas_reconcile_payload(CasReconcilePayloadOverrides {
        observed_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
        input_forms: Some(build_cas_input_slot_forms(CasInputSlotFormsOverrides {
            single_use_ticket_form: Some(Some(pub_form)),
            ..Default::default()
        })),
        ..Default::default()
    });
    let secret_resp =
        build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
            output_form: Some(IdempotencyStoreOutputForm::StageResumedOrReplay {
                namespace: params.store_plan_params.namespace().clone(),
                scope_kind: payload_with_ticket.stage_key.scope_kind(),
                custodied_input_slots: vec![SingleUseCustodySlotForm::RawWrapper(pub_form)],
                expected_outcome_form,
            }),
            decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(
                build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                    stage_key: Some(payload_with_ticket.stage_key),
                    active_fencing_token: Some(tok_2),
                    previous_lapsed_token: Some(FencingToken::initial()),
                    granted_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
                    lease_expires_at_unix_millis: Some(
                        TEST_LEASE_LAPSED_UNIX_MILLIS.saturating_add(30_000),
                    ),
                    recorded_fingerprint: Some(build_input_fingerprint_record(Default::default())),
                    recorded_deduplication: Some(None),
                    in_flight_custody_slots: Some(vec![secret_slot]),
                }),
            ))),
        });
    let secret_store: Arc<dyn IIdempotencyStorePort> = ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(secret_resp)),
    )]);
    let deps_secret = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(secret_store, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(Arc::clone(&shared_cas), Default::default()),
        )])),
    });

    // 4. Custody slot count mismatch (expected 0, got 1)
    let extra_ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(pub_form),
        material: Some(SingleUseMaterial::Public(b"EXTRA_TICKET_16!".to_vec())),
    });
    let extra_slot =
        build_single_use_custody_slot(SingleUseCustodySlotConstructorParamsOverrides {
            slot_index: Some(0),
            slot_form: Some(SingleUseCustodySlotForm::RawWrapper(pub_form)),
            value: Some(SingleUseCustodyValue::RawWrapper(extra_ticket)),
        });
    let count_resp =
        build_stage_resumed_or_replay_response(StageResumedOrReplayResponseOverrides {
            output_form: Some(base_output_form),
            decision: Some(StageResumeDecision::ReclaimedInFlight(Box::new(
                build_resumed_in_flight_stage(ResumedInFlightStageOverrides {
                    stage_key: Some(payload.stage_key),
                    active_fencing_token: Some(tok_2),
                    previous_lapsed_token: Some(FencingToken::initial()),
                    granted_at_unix_millis: Some(TEST_LEASE_LAPSED_UNIX_MILLIS),
                    lease_expires_at_unix_millis: Some(
                        TEST_LEASE_LAPSED_UNIX_MILLIS.saturating_add(30_000),
                    ),
                    recorded_fingerprint: Some(build_input_fingerprint_record(Default::default())),
                    recorded_deduplication: Some(None),
                    in_flight_custody_slots: Some(vec![extra_slot]),
                }),
            ))),
        });
    let count_store: Arc<dyn IIdempotencyStorePort> = ScriptedStorePort::new(vec![Ok(
        IdempotencyStoreOutput::StageResumedOrReplay(Box::new(count_resp)),
    )]);
    let deps_count = build_cas_reconcile_deps(CasReconcileDepsOverrides {
        store_call_deps: Some(build_idempotency_store_call_deps(
            IdempotencyStoreCallDepsOverrides {
                members: Some(BTreeMap::from([(
                    IdempotencyStoreIdentifier::Redb,
                    build_idempotency_store_registered_member(count_store, Default::default()),
                )])),
            },
        )),
        cas_members: Some(BTreeMap::from([(
            CasIdentifier::Filesystem,
            build_cas_reconcile_registered_member(shared_cas, Default::default()),
        )])),
    });

    // Act
    let err_non_mono = poll_ready(reconcile_cas(
        &deps_non_mono,
        params.clone(),
        payload.clone(),
    ))
    .expect_err("non-monotonic fencing grant must fail");
    let err_bad_dedup = poll_ready(reconcile_cas(
        &deps_bad_dedup,
        params.clone(),
        payload.clone(),
    ))
    .expect_err("Blake3 dedup root must fail");
    let err_secret = poll_ready(reconcile_cas(
        &deps_secret,
        params.clone(),
        payload_with_ticket,
    ))
    .expect_err("secret custody wrapper must be refused in plaintext CAS");
    let err_count = poll_ready(reconcile_cas(&deps_count, params, payload.clone()))
        .expect_err("unexpected custody slot count must fail");

    // Assert
    assert_eq!(
        err_non_mono,
        CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::NonMonotonicFencingGrant {
                previous_lapsed_token: tok_2,
                active_fencing_token: tok_2,
            }
        ))
    );
    assert_eq!(
        err_bad_dedup,
        CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::DeduplicationSchemeOrRootMismatch {
                expected_root: payload.expected_target_root.map(Box::new),
            }
        ))
    );
    assert_eq!(
        err_secret,
        CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::SecretCustodyForbiddenInPlaintextCas { secret_form }
        ))
    );
    assert_eq!(
        err_count,
        CasReconcileError::ReclaimedRecordViolation(Box::new(
            CasReconcileRecordViolation::CustodySlotCountMismatch {
                expected_count: 0,
                actual_count: 1,
            }
        ))
    );
    assert!(cas_port.calls().is_empty());
} // reconcile_reclaimed_record_invariant_violations_fail_closed_before_cas_invoke
