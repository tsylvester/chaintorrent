//! Unit tests proving deduplication descriptor summaries, `KeyPayloadMismatchContext`, lifecycle refusal contexts, `IdempotencyStorePreCustodyRefusal`, and `IdempotencyStoreRefusalDetail` in [`super`].

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, InputFingerprintConstructorParamsOverrides, OutputSlotCustodyMode,
    StageIdempotencyKeyConstructorParamsOverrides, build_input_fingerprint,
    build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, build_keyed_digest,
};
use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, PrincipalIdFormDescriptor, SettlementTierIdentifier,
};
use protocol_products::intent_and_voucher_forms::Caip2ChainNamespace;
use protocol_products::key_commitment::{
    PqKeyCommitmentFormDescriptor, ReplayKeyingModeIdentifier, SignatureSchemeId,
};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IdempotencyRecordTableKind, ServiceDeduplicationForm,
    ServiceDeduplicationIdentityConstructorParams, ServiceDeduplicationIdentityOverrides,
    build_idempotency_outcome_record, build_in_flight_stage_lease, build_namespaced_record_key,
    build_namespaced_stage_key, build_saga_run_progress_record,
    build_service_deduplication_identity, build_stage_payload_mismatch_witness,
};

use super::interface::{
    AlreadyClaimedOutputContext, DeduplicationConflictProjection, DeduplicationDescriptorSummary,
    IdempotencyStoreErrorBuildReason, KeyPayloadMismatchContext,
    KeyPayloadMismatchContextConstructorParams, KeyPayloadMismatchContextReturn,
    RecordAlreadySettledContext, RecordNotFoundContext, RecordNotSettledContext,
    SettledRecordConflictSource, SingleUseOutputCustodyMode,
};
use super::mock::{
    AlreadyClaimedOutputFromSlotParamsOverrides, DeduplicationDescriptorSummaryOverrides,
    KeyPayloadMismatchContextConstructorParamsOverrides,
    KeyPayloadMismatchFromWitnessParamsOverrides, RecordAlreadySettledFromRecordParamsOverrides,
    RecordNotFoundFromKeyParamsOverrides, RecordNotSettledFromStageLeaseParamsOverrides,
    build_already_claimed_output_from_slot_params, build_deduplication_descriptor_summary,
    build_key_payload_mismatch_context, build_key_payload_mismatch_context_constructor_params,
    build_key_payload_mismatch_from_witness_params,
    build_record_already_settled_from_record_params, build_record_not_found_from_key_params,
    build_record_not_settled_from_stage_lease_params,
};

struct DedupSummaryRow {
    case_name: &'static str,
    identity: crate::declaration::ServiceDeduplicationIdentity,
    expected: DeduplicationDescriptorSummary,
}

/// Covers: XA-03, BRANCH-DEDUPLICATION-SUMMARY-PROJECTION
/// Contract: DeduplicationDescriptorSummary::from_identity summarizes all six closed ServiceDeduplicationIdentity variants exclusively into closed identifiers and form descriptors without exposing raw principal bytes or host resource labels.
/// Arrange: table of all six ServiceDeduplicationIdentity variants (ChainIntent, ClaimVoucher, KeyRotation, RegistryDeployment, MerkleArtifact, HostResource) including a sentinel host resource label.
/// Act: invoke DeduplicationDescriptorSummary::from_identity and format the summary via Debug.
/// Assert: each row matches its whole expected DeduplicationDescriptorSummary and formatted Debug contains zero sentinel host label text.
#[test]
fn deduplication_descriptor_summary_projects_all_six_identity_variants_without_raw_labels() {
    // Arrange
    let sentinel_host_label = "sensitive-host-socket-path-sentinel-9942";
    let intent_form = ServiceDeduplicationForm::ChainIntentNonce {
        principal_form: PrincipalIdFormDescriptor::ProtocolBytes64,
    };
    let rotation_form = ServiceDeduplicationForm::KeyRotationCounter {
        principal_form: PrincipalIdFormDescriptor::EvmBytes20,
        pq_commitment_form: PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
        signer_scheme: SignatureSchemeId::MlDsa87,
    };
    let registry_form = ServiceDeduplicationForm::RegistryDeploymentAllocation {
        deployment_id_form: DeploymentIdFormDescriptor::CanonicalBytes64,
        minimum_tier: SettlementTierIdentifier::Settled,
    };
    let merkle_form = ServiceDeduplicationForm::MerkleArtifactRoot {
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let rows = [
        DedupSummaryRow {
            case_name: "BRANCH-DEDUPLICATION-SUMMARY-PROJECTION: ChainIntent projects namespace, principal_form, and IntentCounter",
            identity: build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
                form: Some(intent_form),
                candidate: None,
            }),
            expected: build_deduplication_descriptor_summary(
                DeduplicationDescriptorSummaryOverrides {
                    deduplication_form: Some(intent_form),
                    replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::IntentCounter)),
                    caip2_namespace: Some(Some(Caip2ChainNamespace::ChainPq)),
                    principal_form: Some(Some(PrincipalIdFormDescriptor::ProtocolBytes64)),
                    ..Default::default()
                },
            ),
        },
        DedupSummaryRow {
            case_name: "BRANCH-DEDUPLICATION-SUMMARY-PROJECTION: ClaimVoucher projects namespace and VoucherIdentifier",
            identity: build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
                form: Some(ServiceDeduplicationForm::ClaimVoucherIdentifier),
                candidate: None,
            }),
            expected: build_deduplication_descriptor_summary(
                DeduplicationDescriptorSummaryOverrides {
                    deduplication_form: Some(ServiceDeduplicationForm::ClaimVoucherIdentifier),
                    replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::VoucherIdentifier)),
                    caip2_namespace: Some(Some(Caip2ChainNamespace::Eip155)),
                    ..Default::default()
                },
            ),
        },
        DedupSummaryRow {
            case_name: "BRANCH-DEDUPLICATION-SUMMARY-PROJECTION: KeyRotation projects principal_form, pq_commitment_form, MlDsa87, and RotationCounter",
            identity: build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
                form: Some(rotation_form),
                candidate: None,
            }),
            expected: build_deduplication_descriptor_summary(
                DeduplicationDescriptorSummaryOverrides {
                    deduplication_form: Some(rotation_form),
                    replay_keying_mode: Some(Some(ReplayKeyingModeIdentifier::RotationCounter)),
                    principal_form: Some(Some(PrincipalIdFormDescriptor::EvmBytes20)),
                    pq_commitment_form: Some(Some(
                        PqKeyCommitmentFormDescriptor::RotationGuardedMlDsa87,
                    )),
                    rotation_signer_scheme: Some(Some(SignatureSchemeId::MlDsa87)),
                    ..Default::default()
                },
            ),
        },
        DedupSummaryRow {
            case_name: "BRANCH-DEDUPLICATION-SUMMARY-PROJECTION: RegistryDeployment projects deployment_id_form and minimum_settlement_tier",
            identity: build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
                form: Some(registry_form),
                candidate: None,
            }),
            expected: build_deduplication_descriptor_summary(
                DeduplicationDescriptorSummaryOverrides {
                    deduplication_form: Some(registry_form),
                    deployment_id_form: Some(Some(DeploymentIdFormDescriptor::CanonicalBytes64)),
                    minimum_settlement_tier: Some(Some(SettlementTierIdentifier::Settled)),
                    ..Default::default()
                },
            ),
        },
        DedupSummaryRow {
            case_name: "BRANCH-DEDUPLICATION-SUMMARY-PROJECTION: MerkleArtifact projects commitment_scheme",
            identity: build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
                form: Some(merkle_form),
                candidate: None,
            }),
            expected: build_deduplication_descriptor_summary(
                DeduplicationDescriptorSummaryOverrides {
                    deduplication_form: Some(merkle_form),
                    commitment_scheme: Some(Some(CommitmentSchemeId::CtMerkle512_4kV1)),
                    ..Default::default()
                },
            ),
        },
        DedupSummaryRow {
            case_name: "BRANCH-DEDUPLICATION-SUMMARY-PROJECTION: HostResource omits host resource label text",
            identity: build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
                form: None,
                candidate: Some(
                    ServiceDeduplicationIdentityConstructorParams::HostResource {
                        resource_label: sentinel_host_label.to_owned(),
                    },
                ),
            }),
            expected: build_deduplication_descriptor_summary(
                DeduplicationDescriptorSummaryOverrides {
                    deduplication_form: Some(ServiceDeduplicationForm::HostScopedLabel),
                    ..Default::default()
                },
            ),
        },
    ];

    for row in &rows {
        // Act
        let actual = DeduplicationDescriptorSummary::from_identity(&row.identity);
        let formatted = format!("{actual:?}");

        // Assert
        assert_eq!(actual, row.expected, "{}", row.case_name);
        assert!(
            !formatted.contains(sentinel_host_label),
            "{}",
            row.case_name
        );
    }
} // deduplication_descriptor_summary_projects_all_six_identity_variants_without_raw_labels

struct KeyMismatchRow {
    case_name: &'static str,
    params: KeyPayloadMismatchContextConstructorParams,
    expected: KeyPayloadMismatchContextReturn,
}

struct KeyMismatchEvaluatedRow {
    case_name: &'static str,
    actual: KeyPayloadMismatchContextReturn,
    expected: KeyPayloadMismatchContextReturn,
}

/// Covers: XA-03, BRANCH-MISMATCH-AND-LIFECYCLE-CONTEXTS-INFALLIBLE, BRANCH-KEY-PAYLOAD-MISMATCH-INVALID-SCOPE-OR-IDENTICAL, BRANCH-KEY-PAYLOAD-MISMATCH-VALID
/// Contract: infallible from_* constructors project mismatch, record-not-found, record-not-settled, record-already-settled (StageOutcome and SagaRun), and already-claimed-output witnesses directly, while KeyPayloadMismatchContext::try_new refuses SagaRun keys and identical payloads and admits divergent fingerprints or deduplication identities.
/// Arrange: validated declaration witnesses for all five infallible constructors plus SagaRun, identical, fingerprint-divergent, and deduplication-divergent KeyPayloadMismatchContextConstructorParams rows.
/// Act: invoke all five infallible from_* constructors, SettledRecordConflictSource accessors, and KeyPayloadMismatchContext::try_new across all rows.
/// Assert: infallible contexts expose exact witness fields, SettledRecordConflictSource maps StageOutcome to Some(outcome_kind) and SagaRun to None, and KeyPayloadMismatchContext::try_new matches each whole expected outcome and DeduplicationConflictProjection.
#[test]
fn infallible_mismatch_and_lifecycle_constructors_and_key_payload_mismatch_try_new_hold() {
    // Arrange
    let mismatch_witness = build_stage_payload_mismatch_witness(Default::default());
    let rec_key = build_namespaced_record_key(Default::default());
    let stage_lease = build_in_flight_stage_lease(Default::default());
    let settled_stage = build_idempotency_outcome_record(Default::default());
    let settled_saga = build_saga_run_progress_record(Default::default());
    let stage_source = SettledRecordConflictSource::StageOutcome(Box::new(settled_stage.clone()));
    let saga_source = SettledRecordConflictSource::SagaRun(Box::new(settled_saga.clone()));
    let namespaced_stage = build_namespaced_stage_key(Default::default());
    let fp_a = build_input_fingerprint(InputFingerprintConstructorParamsOverrides {
        digest: Some(build_keyed_digest(KeyedDigestOverrides {
            bytes: Some([0x11_u8; KEYED_DIGEST_BYTE_LENGTH]),
        })),
    });
    let dedup_host = build_service_deduplication_identity(ServiceDeduplicationIdentityOverrides {
        form: Some(ServiceDeduplicationForm::HostScopedLabel),
        candidate: None,
    });
    let saga_raw = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(IdempotencyScopeKind::SagaRun),
        ..Default::default()
    });
    let valid_dedup_mismatch_params = build_key_payload_mismatch_context_constructor_params(
        KeyPayloadMismatchContextConstructorParamsOverrides {
            recorded_fingerprint: Some(fp_a),
            presented_fingerprint: Some(fp_a),
            recorded_deduplication: Some(Some(dedup_host.clone())),
            presented_deduplication: Some(None),
            ..Default::default()
        },
    );
    let expected_dedup_mismatch =
        build_key_payload_mismatch_context(KeyPayloadMismatchContextConstructorParamsOverrides {
            namespace: Some(valid_dedup_mismatch_params.namespace.clone()),
            stage_key: Some(valid_dedup_mismatch_params.stage_key),
            recorded_fingerprint: Some(fp_a),
            presented_fingerprint: Some(fp_a),
            recorded_deduplication: Some(Some(dedup_host.clone())),
            presented_deduplication: Some(None),
        });
    let rows = [
        KeyMismatchRow {
            case_name: "BRANCH-KEY-PAYLOAD-MISMATCH-INVALID-SCOPE-OR-IDENTICAL: SagaRun scope refused",
            params: build_key_payload_mismatch_context_constructor_params(
                KeyPayloadMismatchContextConstructorParamsOverrides {
                    stage_key: Some(saga_raw),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorBuildReason::ScopeNotAdmittedByTable {
                table_kind: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
                scope_kind: IdempotencyScopeKind::SagaRun,
            }),
        },
        KeyMismatchRow {
            case_name: "BRANCH-KEY-PAYLOAD-MISMATCH-INVALID-SCOPE-OR-IDENTICAL: identical fingerprint and deduplication refused",
            params: build_key_payload_mismatch_context_constructor_params(
                KeyPayloadMismatchContextConstructorParamsOverrides {
                    recorded_fingerprint: Some(fp_a),
                    presented_fingerprint: Some(fp_a),
                    recorded_deduplication: Some(Some(dedup_host.clone())),
                    presented_deduplication: Some(Some(dedup_host.clone())),
                    ..Default::default()
                },
            ),
            expected: Err(IdempotencyStoreErrorBuildReason::IdenticalKeyPayloadNotMismatched),
        },
        KeyMismatchRow {
            case_name: "BRANCH-KEY-PAYLOAD-MISMATCH-VALID: deduplication-only divergence admitted",
            params: valid_dedup_mismatch_params,
            expected: Ok(expected_dedup_mismatch),
        },
    ];

    // Act
    let mismatch_ctx = KeyPayloadMismatchContext::from_mismatch_witness(
        build_key_payload_mismatch_from_witness_params(
            KeyPayloadMismatchFromWitnessParamsOverrides {
                witness: Some(mismatch_witness.clone()),
            },
        ),
    );
    let not_found_ctx = RecordNotFoundContext::from_record_key(
        build_record_not_found_from_key_params(RecordNotFoundFromKeyParamsOverrides {
            record_key: Some(rec_key.clone()),
        }),
    );
    let not_settled_ctx = RecordNotSettledContext::from_in_flight_stage(
        build_record_not_settled_from_stage_lease_params(
            RecordNotSettledFromStageLeaseParamsOverrides {
                lease: Some(stage_lease.clone()),
            },
        ),
    );
    let already_stage_ctx = RecordAlreadySettledContext::from_settled_record(
        build_record_already_settled_from_record_params(
            RecordAlreadySettledFromRecordParamsOverrides {
                source: Some(stage_source.clone()),
            },
        ),
    );
    let already_saga_ctx = RecordAlreadySettledContext::from_settled_record(
        build_record_already_settled_from_record_params(
            RecordAlreadySettledFromRecordParamsOverrides {
                source: Some(saga_source.clone()),
            },
        ),
    );
    let claimed_ctx = AlreadyClaimedOutputContext::from_claimed_slot(
        build_already_claimed_output_from_slot_params(
            AlreadyClaimedOutputFromSlotParamsOverrides {
                stage_key: Some(namespaced_stage.clone()),
                slot_index: Some(7),
                custody_mode: Some(SingleUseOutputCustodyMode::EncryptedClaimOnce),
            },
        ),
    );
    let mismatch_outcomes: Vec<KeyMismatchEvaluatedRow> = rows
        .into_iter()
        .map(|row| KeyMismatchEvaluatedRow {
            case_name: row.case_name,
            actual: KeyPayloadMismatchContext::try_new(row.params),
            expected: row.expected,
        })
        .collect();

    // Assert
    assert_eq!(mismatch_ctx.namespace(), mismatch_witness.namespace());
    assert_eq!(mismatch_ctx.stage_key(), mismatch_witness.stage_key());
    assert_eq!(
        mismatch_ctx.recorded_fingerprint(),
        mismatch_witness.recorded_fingerprint()
    );
    assert_eq!(
        mismatch_ctx.presented_fingerprint(),
        mismatch_witness.presented_fingerprint()
    );
    assert!(mismatch_ctx.fingerprints_differ());
    assert_eq!(not_found_ctx.namespace(), rec_key.namespace());
    assert_eq!(not_found_ctx.table_kind(), rec_key.table_kind());
    assert_eq!(not_found_ctx.stage_key(), rec_key.key());
    assert_eq!(not_settled_ctx.namespace(), stage_lease.namespace());
    assert_eq!(not_settled_ctx.stage_key(), stage_lease.stage_key());
    assert_eq!(
        not_settled_ctx.current_grant(),
        stage_lease.active_fencing_token()
    );
    assert_eq!(
        not_settled_ctx.lease_expires_at_unix_millis(),
        stage_lease.lease_expires_at_unix_millis()
    );
    assert_eq!(stage_source.namespace(), settled_stage.namespace());
    assert_eq!(
        stage_source.table_kind(),
        IdempotencyRecordTableKind::StageLeasesAndOutcomes
    );
    assert_eq!(stage_source.stage_key(), settled_stage.stage_key());
    assert_eq!(
        stage_source.settled_fencing_token(),
        settled_stage.fencing_token()
    );
    assert_eq!(
        stage_source.settled_at_unix_millis(),
        settled_stage.settled_at_unix_millis()
    );
    assert_eq!(
        stage_source.outcome_kind(),
        Some(settled_stage.outcome_kind())
    );
    assert_eq!(
        already_stage_ctx.outcome_kind(),
        Some(settled_stage.outcome_kind())
    );
    assert_eq!(
        saga_source.table_kind(),
        IdempotencyRecordTableKind::SagaRuns
    );
    assert_eq!(saga_source.outcome_kind(), None);
    assert_eq!(
        already_saga_ctx.table_kind(),
        IdempotencyRecordTableKind::SagaRuns
    );
    assert_eq!(already_saga_ctx.outcome_kind(), None);
    assert_eq!(
        already_saga_ctx.settled_at_unix_millis(),
        settled_saga.updated_at_unix_millis()
    );
    assert_eq!(claimed_ctx.namespace(), namespaced_stage.namespace());
    assert_eq!(claimed_ctx.stage_key(), namespaced_stage.stage_key());
    assert_eq!(claimed_ctx.slot_index(), 7);
    assert_eq!(
        claimed_ctx.custody_mode(),
        OutputSlotCustodyMode::EncryptedSingleUseClaimOnce
    );
    for outcome in mismatch_outcomes {
        let case_name = outcome.case_name;
        assert_eq!(outcome.actual, outcome.expected, "{case_name}");
        if let Ok(ctx) = outcome.actual {
            assert!(!ctx.fingerprints_differ(), "{case_name}");
            assert!(ctx.deduplication_identities_differ(), "{case_name}");
            assert_eq!(
                ctx.recorded_deduplication(),
                Some(&dedup_host),
                "{case_name}"
            );
            assert_eq!(ctx.presented_deduplication(), None, "{case_name}");
            assert_eq!(
                ctx.project_deduplication_descriptors(),
                DeduplicationConflictProjection {
                    recorded: Some(DeduplicationDescriptorSummary::from_identity(&dedup_host)),
                    presented: None,
                },
                "{case_name}"
            );
        }
    }
} // infallible_mismatch_and_lifecycle_constructors_and_key_payload_mismatch_try_new_hold
