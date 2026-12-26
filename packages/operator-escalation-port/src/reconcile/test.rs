//! Unit tests covering closed enum spellings, `Ord`/`BTreeSet` ordering, union projections, metadata-only `Debug`, `Display`/`Error::source` across protocol and top-level reconciliation errors, and builders / function mock for [`super`].

use std::collections::BTreeSet;
use std::error::Error;
use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    FencingToken, IdempotencyPrimitiveError, InputFingerprintConstructorParamsOverrides,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use idempotency_store_port::declaration::{
    IdempotencyStoreDeclarationError, IdempotencyStoreOperationKind,
};
use idempotency_store_port::error::{IdempotencyStoreError, build_idempotency_store_error};

use crate::acceptance::OperatorEscalationCompositionRefusal;
use crate::declaration::{
    OperatorEscalationDeclarationError, OperatorEscalationDomain, OperatorEscalationIdentifier,
};
use crate::error::{OperatorEscalationError, build_operator_escalation_error};

use super::interface::{
    EscalationDescriptorConflictField, EscalationReconcileExecutionContext,
    EscalationReconcileResolutionKind, EscalationRecordReconcileOutcome,
    OperatorEscalationAbsentSinkPolicy, OperatorEscalationReconcileErrorReturn,
    OperatorEscalationReconcileMode, OperatorEscalationReconcileParams,
    OperatorEscalationReconcileProtocolError, OperatorEscalationReconcileRequest,
    OperatorEscalationReconcileSuccessReturn, ReconcileOperatorEscalationFn,
    ReconciledReceiptViolationKind,
};
use super::mock::{
    CommittedEscalationReceiptRecordOverrides, EscalationDigestKeyMaterialOverrides,
    EscalationReconcileExecutionContextOverrides, NoEffectEscalationSettledRecordOverrides,
    OperatorEscalationReconcileDepsOverrides, OperatorEscalationReconcileMemberOverrides,
    OperatorEscalationReconcileParamsOverrides, OperatorEscalationReconcilePayloadOverrides,
    PendingEscalationRetryRecordOverrides, SettledEscalationReplayRecordOverrides,
    build_committed_escalation_receipt_record, build_escalation_digest_key_material,
    build_escalation_reconcile_execution_context, build_lapsed_escalation_batch_reconcile_report,
    build_lapsed_escalation_batch_reconcile_request, build_no_effect_escalation_settled_record,
    build_operator_escalation_reconcile_deps, build_operator_escalation_reconcile_error_return,
    build_operator_escalation_reconcile_member, build_operator_escalation_reconcile_params,
    build_operator_escalation_reconcile_payload,
    build_operator_escalation_reconcile_protocol_error,
    build_operator_escalation_reconcile_request,
    build_operator_escalation_reconcile_success_return, build_pending_escalation_retry_record,
    build_settled_escalation_replay_record, build_single_escalation_reconcile_request,
    mock_reconcile_operator_escalation,
};
use super::test_harness::{ScriptedEscalationPort, poll_ready_future};

fn assert_btree_set_preserves_order<T: Copy + Ord + std::fmt::Debug>(items: &[T]) {
    let ordered: Vec<T> = items
        .iter()
        .copied()
        .rev()
        .collect::<BTreeSet<T>>()
        .into_iter()
        .collect();
    assert_eq!(ordered.as_slice(), items);
}

/// Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-ENUM-SPELLING, BRANCH-CLOSED-SET-ORDER
/// Contract: every closed enum in reconcile exposes strictly ascending ALL slices matching BTreeSet iteration and distinct canonical lowercase snake-case name() spellings.
/// Arrange: ALL slices of OperatorEscalationAbsentSinkPolicy, OperatorEscalationReconcileMode, EscalationReconcileResolutionKind, EscalationDescriptorConflictField, and ReconciledReceiptViolationKind.
/// Act: collect each ALL slice into a BTreeSet, verify strict ascending ordering, and project canonical name() spellings.
/// Assert: BTreeSet iteration reproduces each ALL slice verbatim and every spelling matches its declared snake-case name with zero duplicates.
#[test]
fn closed_enums_expose_ascending_order_and_canonical_spellings() {
    // Arrange
    let policies = OperatorEscalationAbsentSinkPolicy::ALL;
    let modes = OperatorEscalationReconcileMode::ALL;
    let resolutions = EscalationReconcileResolutionKind::ALL;
    let conflicts = EscalationDescriptorConflictField::ALL;
    let violations = ReconciledReceiptViolationKind::ALL;

    // Act
    let policy_names = policies.map(OperatorEscalationAbsentSinkPolicy::name);
    let mode_names = modes.map(OperatorEscalationReconcileMode::name);
    let resolution_names = resolutions.map(EscalationReconcileResolutionKind::name);
    let conflict_names = conflicts.map(EscalationDescriptorConflictField::name);
    let violation_names = violations.map(ReconciledReceiptViolationKind::name);

    // Assert
    assert_eq!(policy_names, ["await_retry", "settle_no_effect"]);
    assert_eq!(mode_names, ["single_key", "lapsed_batch"]);
    assert_eq!(
        resolution_names,
        [
            "settled_replay",
            "receipt_committed",
            "no_effect_settled",
            "retry_pending",
        ]
    );
    assert_eq!(
        conflict_names,
        [
            "key_scope",
            "durable_job_state",
            "custodied_secret",
            "custodied_single_use",
            "content_commitment_root",
            "caip2_namespace",
            "principal",
            "entitlement",
            "handshake_key_commitment",
            "credential",
            "signed_intent",
            "claim_voucher",
        ]
    );
    assert_eq!(
        violation_names,
        [
            "form_descriptor_mismatch",
            "idempotency_key_mismatch",
            "alert_fingerprint_mismatch",
            "fencing_token_mismatch_on_new_record",
            "unexpected_new_record_without_retry_alert",
        ]
    );
    assert_btree_set_preserves_order(&policies);
    assert_btree_set_preserves_order(&modes);
    assert_btree_set_preserves_order(&resolutions);
    assert_btree_set_preserves_order(&conflicts);
    assert_btree_set_preserves_order(&violations);
} // closed_enums_expose_ascending_order_and_canonical_spellings

/// Covers: XA-03@v3, XA-04@v4, BRANCH-CLOSED-SET-ORDER
/// Contract: OperatorEscalationReconcileParams and EscalationReconcileExecutionContext derive deterministic total Ord across declared fields.
/// Arrange: two OperatorEscalationReconcileParams differing in absent_sink_policy and two EscalationReconcileExecutionContext values differing in reconcile_started_at_unix_millis.
/// Act: insert each pair in reverse order into a BTreeSet.
/// Assert: BTreeSet iteration orders AwaitRetry before SettleNoEffect and earlier start timestamp before later start timestamp.
#[test]
fn ordered_params_and_execution_context_sort_deterministically() {
    // Arrange
    let params_low =
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            absent_sink_policy: Some(OperatorEscalationAbsentSinkPolicy::AwaitRetry),
            ..Default::default()
        });
    let params_high =
        build_operator_escalation_reconcile_params(OperatorEscalationReconcileParamsOverrides {
            absent_sink_policy: Some(OperatorEscalationAbsentSinkPolicy::SettleNoEffect),
            ..Default::default()
        });
    let ctx_low = build_escalation_reconcile_execution_context(
        EscalationReconcileExecutionContextOverrides {
            reconcile_started_at_unix_millis: Some(1_700_000_010_000),
            ..Default::default()
        },
    );
    let ctx_high = build_escalation_reconcile_execution_context(
        EscalationReconcileExecutionContextOverrides {
            reconcile_started_at_unix_millis: Some(1_700_000_020_000),
            ..Default::default()
        },
    );

    // Act
    let ordered_params: Vec<OperatorEscalationReconcileParams> =
        BTreeSet::from([params_high.clone(), params_low.clone()])
            .into_iter()
            .collect();
    let ordered_ctx: Vec<EscalationReconcileExecutionContext> =
        BTreeSet::from([ctx_high, ctx_low]).into_iter().collect();

    // Assert
    assert_eq!(ordered_params, vec![params_low, params_high]);
    assert_eq!(ordered_ctx, vec![ctx_low, ctx_high]);
} // ordered_params_and_execution_context_sort_deterministically

/// Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-UNION-PROJECTIONS
/// Contract: OperatorEscalationReconcileRequest::mode, EscalationRecordReconcileOutcome::resolution_kind and stage_key, and OperatorEscalationReconcileSuccessReturn::mode project every closed variant accurately.
/// Arrange: SingleKey and LapsedBatch requests, all four EscalationRecordReconcileOutcome variants with distinct keys, and both OperatorEscalationReconcileSuccessReturn variants.
/// Act: project mode(), resolution_kind(), and stage_key() across every variant.
/// Assert: every projection returns the exact matching mode, resolution kind, and carried StageIdempotencyKey.
#[test]
fn union_projections_map_all_request_outcome_and_success_arms() {
    // Arrange
    let single_req = OperatorEscalationReconcileRequest::SingleKey(
        build_single_escalation_reconcile_request(Default::default()),
    );
    let batch_req = OperatorEscalationReconcileRequest::LapsedBatch(
        build_lapsed_escalation_batch_reconcile_request(Default::default()),
    );
    let key_settled = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        stage_identity_digest: Some([0xA1_u8; 64]),
        ..Default::default()
    });
    let key_committed =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            stage_identity_digest: Some([0xA2_u8; 64]),
            ..Default::default()
        });
    let key_no_effect =
        build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
            stage_identity_digest: Some([0xA3_u8; 64]),
            ..Default::default()
        });
    let key_pending = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        stage_identity_digest: Some([0xA4_u8; 64]),
        ..Default::default()
    });
    let settled = EscalationRecordReconcileOutcome::SettledReplay(
        build_settled_escalation_replay_record(SettledEscalationReplayRecordOverrides {
            stage_key: Some(key_settled),
            ..Default::default()
        }),
    );
    let committed = EscalationRecordReconcileOutcome::ReceiptCommitted(
        build_committed_escalation_receipt_record(CommittedEscalationReceiptRecordOverrides {
            stage_key: Some(key_committed),
            ..Default::default()
        }),
    );
    let no_effect = EscalationRecordReconcileOutcome::NoEffectSettled(
        build_no_effect_escalation_settled_record(NoEffectEscalationSettledRecordOverrides {
            stage_key: Some(key_no_effect),
            ..Default::default()
        }),
    );
    let pending = EscalationRecordReconcileOutcome::RetryPending(
        build_pending_escalation_retry_record(PendingEscalationRetryRecordOverrides {
            stage_key: Some(key_pending),
            ..Default::default()
        }),
    );
    let single_success =
        OperatorEscalationReconcileSuccessReturn::SingleKey(Box::new(settled.clone()));
    let batch_success = OperatorEscalationReconcileSuccessReturn::LapsedBatch(
        build_lapsed_escalation_batch_reconcile_report(Default::default()),
    );

    // Act
    let req_modes = (single_req.mode(), batch_req.mode());
    let resolution_kinds = [
        settled.resolution_kind(),
        committed.resolution_kind(),
        no_effect.resolution_kind(),
        pending.resolution_kind(),
    ];
    let stage_keys = [
        settled.stage_key(),
        committed.stage_key(),
        no_effect.stage_key(),
        pending.stage_key(),
    ];
    let success_modes = (single_success.mode(), batch_success.mode());

    // Assert
    assert_eq!(
        req_modes,
        (
            OperatorEscalationReconcileMode::SingleKey,
            OperatorEscalationReconcileMode::LapsedBatch,
        )
    );
    assert_eq!(resolution_kinds, EscalationReconcileResolutionKind::ALL);
    assert_eq!(
        stage_keys,
        [key_settled, key_committed, key_no_effect, key_pending]
    );
    assert_eq!(
        success_modes,
        (
            OperatorEscalationReconcileMode::SingleKey,
            OperatorEscalationReconcileMode::LapsedBatch,
        )
    );
} // union_projections_map_all_request_outcome_and_success_arms

/// Covers: XA-03@v3, XA-04@v4, BRANCH-MEMBER-DEBUG-METADATA-ONLY
/// Contract: OperatorEscalationReconcileMember (and enclosing Deps), EscalationDigestKeyMaterial, and OperatorEscalationReconcilePayload format metadata and form descriptors only via Debug without exposing opaque adapter state or raw secret/key/context bytes.
/// Arrange: OperatorEscalationReconcileMember over ScriptedEscalationPort, EscalationDigestKeyMaterial with recognizable ASCII markers, and OperatorEscalationReconcilePayload carrying that digest witness.
/// Act: format member, deps, digest material, and payload via Debug.
/// Assert: formatted Debug strings include type and form/length metadata while omitting all raw secret, digest-key, and transcript-context marker text.
#[test]
fn debug_formatting_exposes_metadata_and_form_descriptors_only() {
    // Arrange
    let port = Arc::new(ScriptedEscalationPort::new(Vec::new()));
    let member = build_operator_escalation_reconcile_member(
        port.handle(),
        OperatorEscalationReconcileMemberOverrides::default(),
    );
    let deps = build_operator_escalation_reconcile_deps(OperatorEscalationReconcileDepsOverrides {
        escalation_members: Some(std::collections::BTreeMap::from([(
            OperatorEscalationIdentifier::Ipc,
            member.clone(),
        )])),
        ..Default::default()
    });
    let witness = build_escalation_digest_key_material(EscalationDigestKeyMaterialOverrides {
        key_secret: Some(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(SecretFormDescriptor::WrappingKey {
                    declared_byte_length: 32,
                }),
                secret_bytes: Some(b"RAW_SECRET_PAYLOAD_MARKER_012345".to_vec()),
            },
        )),
        digest_key: Some(b"RAW_DIGEST_KEY_MARKER".to_vec()),
        transcript_context: Some(b"RAW_TRANSCRIPT_CTX_MARKER".to_vec()),
    });
    let payload =
        build_operator_escalation_reconcile_payload(OperatorEscalationReconcilePayloadOverrides {
            digest_witness: Some(Some(witness.clone())),
            ..Default::default()
        });

    // Act
    let member_dbg = format!("{member:?}");
    let deps_dbg = format!("{deps:?}");
    let witness_dbg = format!("{witness:?}");
    let payload_dbg = format!("{payload:?}");

    // Assert
    assert!(member_dbg.contains("OperatorEscalationReconcileMember"));
    assert!(member_dbg.contains("declaration"));
    assert!(deps_dbg.contains("OperatorEscalationReconcileDeps"));
    assert!(witness_dbg.contains("EscalationDigestKeyMaterial"));
    assert!(witness_dbg.contains("WrappingKey"));
    assert!(witness_dbg.contains("21"));
    assert!(witness_dbg.contains("25"));
    assert!(!witness_dbg.contains("RAW_SECRET_PAYLOAD_MARKER"));
    assert!(!witness_dbg.contains("RAW_DIGEST_KEY_MARKER"));
    assert!(!witness_dbg.contains("RAW_TRANSCRIPT_CTX_MARKER"));
    assert!(payload_dbg.contains("OperatorEscalationReconcilePayload"));
    assert!(!payload_dbg.contains("RAW_SECRET_PAYLOAD_MARKER"));
    assert!(!payload_dbg.contains("RAW_DIGEST_KEY_MARKER"));
    assert!(!payload_dbg.contains("RAW_TRANSCRIPT_CTX_MARKER"));
} // debug_formatting_exposes_metadata_and_form_descriptors_only

/// Covers: XA-03@v3, XA-04@v4, BRANCH-PROTOCOL-ERROR-DISPLAY-AND-SOURCE
/// Contract: every OperatorEscalationReconcileProtocolError variant renders deterministic secret-free Display text and exposes Error::source solely on the four upstream-wrapped variants.
/// Arrange: all fifteen OperatorEscalationReconcileProtocolError variants including untrusted text inside UnknownIdentifierName to verify secret-free rendering.
/// Act: format each variant via Display and inspect std::error::Error::source on all fifteen variants.
/// Assert: Display messages omit untrusted text and use canonical snake-case names; source() is Some on AlertDigestCalculation, IdempotencyPrimitive, StoreDeclaration, and SettledReceiptDecode and None on all eleven local invariant variants.
#[test]
fn protocol_error_display_is_secret_free_and_source_matches_upstream_variants() {
    // Arrange
    let key_a = build_stage_idempotency_key(Default::default());
    let key_b = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        issued_at_unix_millis: Some(1_700_000_005_000),
        ..Default::default()
    });
    let fp_a = build_input_fingerprint(Default::default());
    let fp_b = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(boundary_wrappers::secret_wrapper::KeyedDigest {
            bytes: [0x99_u8; 64],
        }),
    });
    let decl_err = OperatorEscalationDeclarationError::UnknownIdentifierName {
        domain: OperatorEscalationDomain::RecoveryAction,
        unrecognized_name: "RAW_UNTRUSTED_PROTOCOL_TOKEN".to_owned(),
    };
    let variants = [
        (
            OperatorEscalationReconcileProtocolError::ZeroStartTimestamp,
            false,
            "zero",
        ),
        (
            OperatorEscalationReconcileProtocolError::AlertStageKeyMismatch {
                expected_key: key_a,
                alert_key: key_b,
            },
            false,
            "stage_execution",
        ),
        (
            OperatorEscalationReconcileProtocolError::AlertDigestCalculation(decl_err.clone()),
            true,
            "recovery_action",
        ),
        (
            OperatorEscalationReconcileProtocolError::IdempotencyPrimitive(
                IdempotencyPrimitiveError::EmptyOutcomePayload,
            ),
            true,
            "empty",
        ),
        (
            OperatorEscalationReconcileProtocolError::StoreDeclaration(
                IdempotencyStoreDeclarationError::EmptyOutcomeOutputSlots,
            ),
            true,
            "output",
        ),
        (
            OperatorEscalationReconcileProtocolError::AlertDigestFingerprintMismatch {
                expected_fingerprint: fp_a,
                computed_fingerprint: fp_b,
            },
            false,
            "fingerprint",
        ),
        (
            OperatorEscalationReconcileProtocolError::ConflictingUpstreamDescriptors {
                field_name: EscalationDescriptorConflictField::HandshakeKeyCommitment,
            },
            false,
            "handshake_key_commitment",
        ),
        (
            OperatorEscalationReconcileProtocolError::UnexpectedStoreOutput {
                expected_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
                actual_operation: IdempotencyStoreOperationKind::ListLapsedRecords,
            },
            false,
            "resume_stage_by_key",
        ),
        (
            OperatorEscalationReconcileProtocolError::UnexpectedSagaEntryInStageScan {
                run_key: key_a,
            },
            false,
            "saga",
        ),
        (
            OperatorEscalationReconcileProtocolError::UnexpectedSingleUseCustody {
                stage_key: key_a,
                slot_count: 2,
            },
            false,
            "2",
        ),
        (
            OperatorEscalationReconcileProtocolError::SettledReplaySlotInvalid {
                stage_key: key_a,
                slot_count: 3,
            },
            false,
            "3",
        ),
        (
            OperatorEscalationReconcileProtocolError::SettledReceiptDecode(decl_err),
            true,
            "recovery_action",
        ),
        (
            OperatorEscalationReconcileProtocolError::ReconciledReceiptInvariantViolation {
                stage_key: key_a,
                reason: ReconciledReceiptViolationKind::FencingTokenMismatchOnNewRecord,
            },
            false,
            "fencing_token_mismatch_on_new_record",
        ),
        (
            OperatorEscalationReconcileProtocolError::MissingReceiptAfterRetry {
                identifier: OperatorEscalationIdentifier::Ipc,
                stage_key: key_a,
                fencing_token: FencingToken::initial(),
            },
            false,
            "operator_escalation_ipc",
        ),
        (
            OperatorEscalationReconcileProtocolError::CrashRepeatingNoEffectUnprovable {
                identifier: OperatorEscalationIdentifier::Ipc,
                stage_key: key_a,
                fencing_token: FencingToken::initial(),
            },
            false,
            "operator_escalation_ipc",
        ),
    ];

    // Act
    let evaluated: Vec<_> = variants
        .into_iter()
        .map(|(variant, expects_source, expected_substr)| {
            (
                variant.to_string(),
                variant.source().is_some(),
                expects_source,
                expected_substr,
            )
        })
        .collect();

    // Assert
    for (rendered, has_source, expects_source, expected_substr) in evaluated {
        assert!(
            rendered.to_ascii_lowercase().contains(expected_substr),
            "Display {rendered:?} missing {expected_substr:?}"
        );
        assert!(!rendered.contains("RAW_UNTRUSTED_PROTOCOL_TOKEN"));
        assert_eq!(has_source, expects_source);
    }
} // protocol_error_display_is_secret_free_and_source_matches_upstream_variants

/// Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-ERROR-DISPLAY-AND-SOURCE
/// Contract: OperatorEscalationReconcileErrorReturn delegates Display to the unchanged inner error and exposes every arm intact via std::error::Error::source.
/// Arrange: all four arms of OperatorEscalationReconcileErrorReturn (IdempotencyStore, OperatorEscalation, Composition, Protocol).
/// Act: format Display and downcast std::error::Error::source on all four arms.
/// Assert: Display equals inner Display verbatim and source() downcasts to IdempotencyStoreError, OperatorEscalationError, OperatorEscalationCompositionRefusal, and OperatorEscalationReconcileProtocolError respectively.
#[test]
fn reconcile_error_return_preserves_display_and_typed_source_across_all_four_arms() {
    // Arrange
    let store_inner = build_idempotency_store_error(Default::default());
    let expected_store_inner = build_idempotency_store_error(Default::default());
    let store_expected_msg = store_inner.to_string();
    let store_err = OperatorEscalationReconcileErrorReturn::IdempotencyStore(Box::new(store_inner));

    let esc_inner = build_operator_escalation_error(Default::default());
    let expected_esc_inner = build_operator_escalation_error(Default::default());
    let esc_expected_msg = esc_inner.to_string();
    let esc_err = OperatorEscalationReconcileErrorReturn::OperatorEscalation(Box::new(esc_inner));

    let comp_inner = OperatorEscalationCompositionRefusal::ResumableOrderingViolation;
    let comp_expected_msg = comp_inner.to_string();
    let comp_err = OperatorEscalationReconcileErrorReturn::Composition(comp_inner);

    let proto_inner = build_operator_escalation_reconcile_protocol_error(None);
    let proto_expected_msg = proto_inner.to_string();
    let proto_err = OperatorEscalationReconcileErrorReturn::Protocol(proto_inner.clone());

    // Act
    let store_src = store_err
        .source()
        .and_then(|e| e.downcast_ref::<IdempotencyStoreError>());
    let esc_src = esc_err
        .source()
        .and_then(|e| e.downcast_ref::<OperatorEscalationError>());
    let comp_src = comp_err
        .source()
        .and_then(|e| e.downcast_ref::<OperatorEscalationCompositionRefusal>());
    let proto_src = proto_err
        .source()
        .and_then(|e| e.downcast_ref::<OperatorEscalationReconcileProtocolError>());

    // Assert
    assert_eq!(store_err.to_string(), store_expected_msg);
    assert_eq!(store_src, Some(&expected_store_inner));
    assert_eq!(esc_err.to_string(), esc_expected_msg);
    assert_eq!(esc_src, Some(&expected_esc_inner));
    assert_eq!(comp_err.to_string(), comp_expected_msg);
    assert_eq!(comp_src, Some(&comp_inner));
    assert_eq!(proto_err.to_string(), proto_expected_msg);
    assert_eq!(proto_src, Some(&proto_inner));
} // reconcile_error_return_preserves_display_and_typed_source_across_all_four_arms

/// Covers: XA-03@v3, XA-04@v4, BRANCH-RECONCILE-UNION-PROJECTIONS
/// Contract: mock_reconcile_operator_escalation implements ReconcileOperatorEscalationFn with zero extra parameters and builders return valid defaults.
/// Arrange: ReconcileOperatorEscalationFn pointer bound to mock_reconcile_operator_escalation and default built deps, params, payload, request, success, and error returns.
/// Act: invoke mock_reconcile_operator_escalation through ReconcileOperatorEscalationFn and poll the returned Send future.
/// Assert: function returns Ok matching build_operator_escalation_reconcile_success_return(None), default request is SingleKey, and default error return is Protocol(ZeroStartTimestamp).
#[test]
fn builders_and_function_mock_conform_to_production_signature() {
    // Arrange
    let mock_fn: ReconcileOperatorEscalationFn = mock_reconcile_operator_escalation;
    let deps = build_operator_escalation_reconcile_deps(Default::default());
    let params = build_operator_escalation_reconcile_params(Default::default());
    let payload = build_operator_escalation_reconcile_payload(Default::default());
    let default_req = build_operator_escalation_reconcile_request(None);
    let default_err = build_operator_escalation_reconcile_error_return(None);

    // Act
    let outcome = poll_ready_future(mock_fn(&deps, params, payload));

    // Assert
    assert_eq!(
        outcome,
        Ok(build_operator_escalation_reconcile_success_return(None))
    );
    assert_eq!(
        default_req.mode(),
        OperatorEscalationReconcileMode::SingleKey
    );
    assert_eq!(
        default_err,
        OperatorEscalationReconcileErrorReturn::Protocol(
            OperatorEscalationReconcileProtocolError::ZeroStartTimestamp
        )
    );
} // builders_and_function_mock_conform_to_production_signature
