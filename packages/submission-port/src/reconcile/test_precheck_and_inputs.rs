//! Unit tests covering pre-dispatch operation/timing/authority checks, member/version checks, TLS/dedup/sponsorship/quota checks, and pre-dispatch composition acceptance refusals.

#![allow(clippy::expect_used, clippy::arithmetic_side_effects)]

use std::collections::{BTreeMap, BTreeSet};

use idempotency_store_port::call::{
    IdempotencyCallExecutionContextOverrides, IdempotencyStoreCallParamsOverrides,
    build_idempotency_call_execution_context, build_idempotency_store_call_params,
};
use idempotency_store_port::declaration::{
    DerivedTablePlanParams, IdempotencyRecordTableKind, IdempotencyStoreOperationKind,
    IdempotencyStorePlanParams, build_idempotency_namespace, build_retention_and_lease_policy,
};
use protocol_products::intent_and_voucher_forms::{
    Caip2ChainIdConstructorParamsOverrides, Caip2ChainNamespace, IntentActionKind,
    build_caip2_chain_id,
};
use protocol_products::key_commitment::{
    TlsProfileDescriptorConstructorParamsOverrides, TlsProfileDescriptorFormDescriptor,
    build_tls_profile_descriptor,
};

use crate::acceptance::SubmissionCompositionRefusal;
use crate::declaration::{
    AllowedActionsQuotaViewOverrides, QuotaAllowanceConstructorParamsOverrides,
    QuotaAllowanceFormDescriptor, QuotaAllowanceView,
    SponsorshipEnvelopeConstructorParamsOverrides, SponsorshipEnvelopeFormDescriptor,
    SponsorshipEnvelopeViewOverrides, SubmissionDeclarationError, SubmissionFinalityMode,
    SubmissionFundingMode, SubmissionIdentifier,
    SubmissionMemberDeclarationConstructorParamsOverrides, SubmissionOperationKind,
    SubmissionPaymentClassForm, SubmissionPlanParametersConstructorParamsOverrides,
    SubmissionSlotIdentifier, build_allowed_actions_quota_view, build_quota_allowance,
    build_sponsorship_envelope, build_sponsorship_envelope_view,
    build_submission_deduplication_key, build_submission_member_declaration,
    build_submission_plan_parameters,
};

use super::super::{
    SubmissionReconcileAbsencePolicy, SubmissionReconcileDepsOverrides, SubmissionReconcileError,
    SubmissionReconcileParamsOverrides, SubmissionReconcilePayloadOverrides,
    SubmissionReconcileRegisteredMemberOverrides, build_submission_reconcile_deps,
    build_submission_reconcile_params, build_submission_reconcile_payload,
    build_submission_reconcile_registered_member, reconcile_submission_lapsed_lease,
};
use super::harness::{
    INITIAL_STORE_TIME_MILLIS, ScriptedSubmissionPort, block_on_future,
    build_aligned_base_signed_intent_and_dedup, build_default_reconcile_deps,
    build_store_substitute_and_deps,
};

/// Covers: XA-03@v2, LC-13@v2, BRANCH-RECONCILE-PRECHECK-OPERATION-OR-TIMING-REFUSED@v2
/// Contract: reconcile_submission_lapsed_lease refuses QueryReceipt, zero call_started_at_unix_millis, and store holders missing StageLeasesAndOutcomes, ResumeStageByKey, or SettleStageOutcome ahead of invoking idempotency-store-port.
/// Arrange: valid deps with a scripted submission port, plus params/payload variants violating operation irreversibility, call_started_at_unix_millis, and store holder authority.
/// Act: invoke reconcile_submission_lapsed_lease on each invalid input.
/// Assert: each invocation returns its exact expected SubmissionReconcileError variant and performs zero submission port calls.
#[test]
fn precheck_refuses_query_receipt_zero_timestamp_and_insufficient_store_authority() {
    // Arrange
    let (_sub, store_deps) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let port = ScriptedSubmissionPort::new(Vec::new());
    let decl = build_submission_member_declaration(Default::default());
    let deps = build_default_reconcile_deps(port.clone(), decl, store_deps);

    let query_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            operation_kind: Some(SubmissionOperationKind::QueryReceipt),
            finality_mode: Some(SubmissionFinalityMode::Resumable),
            ..Default::default()
        });
    let query_params = build_submission_reconcile_params(SubmissionReconcileParamsOverrides {
        submission_plan_params: Some(query_plan),
        ..Default::default()
    });
    let base_payload = build_submission_reconcile_payload(Default::default());

    let zero_ts_payload = build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides {
        execution_context: Some(build_idempotency_call_execution_context(
            IdempotencyCallExecutionContextOverrides {
                call_started_at_unix_millis: Some(0),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    let resume_only_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::StageLeasesAndOutcomes,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::ResumeStageByKey,
        additional_operations: BTreeSet::new(),
    });
    let missing_settle_params =
        build_submission_reconcile_params(SubmissionReconcileParamsOverrides {
            store_call_params: Some(build_idempotency_store_call_params(
                IdempotencyStoreCallParamsOverrides {
                    plan_params: Some(resume_only_plan),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    let saga_only_plan = IdempotencyStorePlanParams::from_operations(DerivedTablePlanParams {
        namespace: build_idempotency_namespace(Default::default()),
        timing_policy: build_retention_and_lease_policy(Default::default()),
        primary_table: IdempotencyRecordTableKind::SagaRuns,
        additional_tables: BTreeSet::new(),
        primary_operation: IdempotencyStoreOperationKind::CheckpointSagaRun,
        additional_operations: BTreeSet::new(),
    });
    let missing_table_params =
        build_submission_reconcile_params(SubmissionReconcileParamsOverrides {
            store_call_params: Some(build_idempotency_store_call_params(
                IdempotencyStoreCallParamsOverrides {
                    plan_params: Some(saga_only_plan),
                    ..Default::default()
                },
            )),
            ..Default::default()
        });

    // Act
    let err_query = block_on_future(reconcile_submission_lapsed_lease(
        &deps,
        query_params,
        base_payload.clone(),
    ))
    .expect_err("QueryReceipt refused");
    let err_zero_ts = block_on_future(reconcile_submission_lapsed_lease(
        &deps,
        build_submission_reconcile_params(Default::default()),
        zero_ts_payload,
    ))
    .expect_err("zero timestamp refused");
    let err_missing_settle = block_on_future(reconcile_submission_lapsed_lease(
        &deps,
        missing_settle_params,
        base_payload.clone(),
    ))
    .expect_err("missing SettleStageOutcome refused");
    let err_missing_table = block_on_future(reconcile_submission_lapsed_lease(
        &deps,
        missing_table_params,
        base_payload,
    ))
    .expect_err("missing StageLeasesAndOutcomes refused");

    // Assert
    assert_eq!(
        err_query,
        SubmissionReconcileError::NonIrreversibleOperationDisallowed {
            operation_kind: SubmissionOperationKind::QueryReceipt,
        }
    );
    assert_eq!(
        err_zero_ts,
        SubmissionReconcileError::ZeroCallStartTimestamp
    );
    assert_eq!(
        err_missing_settle,
        SubmissionReconcileError::StoreHolderAuthorityInsufficient {
            missing_table: None,
            missing_operation: Some(IdempotencyStoreOperationKind::SettleStageOutcome),
        }
    );
    assert_eq!(
        err_missing_table,
        SubmissionReconcileError::StoreHolderAuthorityInsufficient {
            missing_table: Some(IdempotencyRecordTableKind::StageLeasesAndOutcomes),
            missing_operation: Some(IdempotencyStoreOperationKind::ResumeStageByKey),
        }
    );
    assert!(port.recorded_calls().is_empty());
} // precheck_refuses_query_receipt_zero_timestamp_and_insufficient_store_authority

/// Covers: XA-03@v2, LC-13@v2, BRANCH-RECONCILE-MEMBER-OR-VERSION-REFUSED@v2
/// Contract: reconcile_submission_lapsed_lease refuses unselected members and map-key-to-declaration identifier mismatches without invoking downstream ports (V1 is the sole SettlementOutcomeRecordVersion admitted on non-empty emitted sets).
/// Arrange: empty deps for UnselectedSubmissionMember and a Paymaster-keyed SelfFunded declaration for MemberDeclarationIdentifierMismatch.
/// Act: invoke reconcile_submission_lapsed_lease on unselected member and mismatched declaration identifier.
/// Assert: exact UnselectedSubmissionMember and MemberDeclarationIdentifierMismatch errors are returned with zero submission port calls.
#[test]
fn member_and_declaration_identity_checks_refuse_mismatches() {
    // Arrange
    let (_sub, store_deps) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let port = ScriptedSubmissionPort::new(Vec::new());
    let empty_deps = build_submission_reconcile_deps(SubmissionReconcileDepsOverrides {
        submission_members: Some(BTreeMap::new()),
        idempotency_store_deps: Some(store_deps.clone()),
    });
    let self_decl = build_submission_member_declaration(Default::default());
    let mismatched_deps = build_submission_reconcile_deps(SubmissionReconcileDepsOverrides {
        submission_members: Some(BTreeMap::from([(
            SubmissionIdentifier::Paymaster,
            build_submission_reconcile_registered_member(
                port.clone(),
                SubmissionReconcileRegisteredMemberOverrides {
                    declaration: Some(self_decl),
                },
            ),
        )])),
        idempotency_store_deps: Some(store_deps),
    });
    let paymaster_params = build_submission_reconcile_params(SubmissionReconcileParamsOverrides {
        identifier: Some(SubmissionIdentifier::Paymaster),
        ..Default::default()
    });
    let payload = build_submission_reconcile_payload(Default::default());

    // Act
    let err_unselected = block_on_future(reconcile_submission_lapsed_lease(
        &empty_deps,
        paymaster_params.clone(),
        payload.clone(),
    ))
    .expect_err("unselected member refused");
    let err_mismatch = block_on_future(reconcile_submission_lapsed_lease(
        &mismatched_deps,
        paymaster_params,
        payload,
    ))
    .expect_err("mismatched declaration identifier refused");

    // Assert
    assert_eq!(
        err_unselected,
        SubmissionReconcileError::UnselectedSubmissionMember {
            identifier: SubmissionIdentifier::Paymaster,
        }
    );
    assert_eq!(
        err_mismatch,
        SubmissionReconcileError::MemberDeclarationIdentifierMismatch {
            expected_identifier: SubmissionIdentifier::Paymaster,
            actual_identifier: SubmissionIdentifier::SelfFunded,
        }
    );
    assert!(port.recorded_calls().is_empty());
} // member_and_declaration_identity_checks_refuse_mismatches

/// Covers: XA-03@v2, LC-13@v2, LC07@v2, X33@v2, BRANCH-RECONCILE-TLS-DEDUP-OR-SPONSOR-INPUT-REFUSED@v2
/// Contract: reconcile_submission_lapsed_lease refuses unaccepted TLS profiles, CAIP-2 chain mismatches, unexpected sponsorship/quota slots on SelfFunded plans, missing rerun sponsorship/quota slots on Sponsored plans, misaligned sponsorship/quota forms and deduplication bindings, and disallowed quota actions ahead of touching idempotency-store-port.
/// Arrange: SelfFunded and Sponsored Paymaster members with Base plans and targeted invalid TLS, chain, sponsorship, and quota payloads.
/// Act: invoke reconcile_submission_lapsed_lease for each violation.
/// Assert: each returns its exact expected SubmissionReconcileError variant with zero port invocations.
#[test]
fn tls_dedup_and_sponsorship_input_validation_refuses_violations() {
    // Arrange
    let (_sub, store_deps) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let port = ScriptedSubmissionPort::new(Vec::new());
    let self_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            accepted_tls_profile_forms: Some(BTreeSet::from([
                TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            ])),
            ..Default::default()
        },
    );
    let self_deps = build_default_reconcile_deps(port.clone(), self_decl, store_deps.clone());

    let bad_tls_profile =
        build_tls_profile_descriptor(TlsProfileDescriptorConstructorParamsOverrides {
            form_descriptor: Some(TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint),
            ..Default::default()
        });
    let (_, base_dedup) = build_aligned_base_signed_intent_and_dedup(IntentActionKind::Grant, 2);
    let pq_chain = build_caip2_chain_id(Caip2ChainIdConstructorParamsOverrides {
        namespace: Some(Caip2ChainNamespace::ChainPq),
        chain_id: Some(512_001),
    });
    let pq_dedup = build_submission_deduplication_key(
        crate::declaration::SubmissionDeduplicationKeyConstructorParamsOverrides {
            chain_id: Some(pq_chain.clone()),
            ..Default::default()
        },
    );
    let sample_sponsorship = build_sponsorship_envelope(Default::default());
    let sample_quota = build_quota_allowance(Default::default());

    let self_params = build_submission_reconcile_params(Default::default());
    let expected_plan_chain = self_params.submission_plan_params.target_chain_id().clone();

    // Sponsored member & plan requiring both sponsorship and AllowedActions quota
    let sponsored_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            identifier: Some(SubmissionIdentifier::Paymaster),
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            accepted_sponsorship_envelope_forms: Some(BTreeSet::from([
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            ])),
            accepted_quota_allowance_forms: Some(BTreeSet::from([
                QuotaAllowanceFormDescriptor::AllowedActions,
            ])),
            accepted_payment_classes: Some(BTreeSet::from([
                SubmissionPaymentClassForm::ZeroPricedFreePath,
            ])),
            accepted_actions: Some(BTreeSet::from([
                IntentActionKind::Grant,
                IntentActionKind::RequestGrants,
            ])),
            max_sponsor_units: Some(1_000),
            ..Default::default()
        },
    );
    let sponsored_deps = build_default_reconcile_deps(port.clone(), sponsored_decl, store_deps);
    let sponsored_plan =
        build_submission_plan_parameters(SubmissionPlanParametersConstructorParamsOverrides {
            funding_mode: Some(SubmissionFundingMode::Sponsored),
            payment_class: Some(SubmissionPaymentClassForm::ZeroPricedFreePath),
            sponsorship_envelope_form: Some(Some(
                SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster,
            )),
            quota_allowance_form: Some(Some(QuotaAllowanceFormDescriptor::AllowedActions)),
            max_sponsor_units: Some(500),
            ..Default::default()
        });
    let sponsored_params = build_submission_reconcile_params(SubmissionReconcileParamsOverrides {
        identifier: Some(SubmissionIdentifier::Paymaster),
        submission_plan_params: Some(sponsored_plan),
        absence_policy: Some(SubmissionReconcileAbsencePolicy::RerunUnderDeduplicationKey),
        ..Default::default()
    });

    let aligned_sponsorship =
        build_sponsorship_envelope(SponsorshipEnvelopeConstructorParamsOverrides {
            form_descriptor: Some(SponsorshipEnvelopeFormDescriptor::BaseErc4337Paymaster),
            view: Some(build_sponsorship_envelope_view(
                SponsorshipEnvelopeViewOverrides {
                    chain_id: Some(base_dedup.chain_id().clone()),
                    beneficiary_principal: Some(base_dedup.acting_identity().clone()),
                    intent_nonce: Some(base_dedup.intent_nonce()),
                    unsigned_intent_digest: Some(*base_dedup.unsigned_intent_commitment()),
                    ..Default::default()
                },
            )),
        });
    let wrong_form_quota = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::PeriodicWindow),
        ..Default::default()
    });
    let revoke_only_quota = build_quota_allowance(QuotaAllowanceConstructorParamsOverrides {
        form_descriptor: Some(QuotaAllowanceFormDescriptor::AllowedActions),
        view: Some(QuotaAllowanceView::AllowedActions(
            build_allowed_actions_quota_view(AllowedActionsQuotaViewOverrides {
                chain_id: Some(base_dedup.chain_id().clone()),
                grantee_principal: Some(base_dedup.acting_identity().clone()),
                allowed_actions: Some(BTreeSet::from([IntentActionKind::RequestGrants])),
                ..Default::default()
            }),
        )),
    });

    // Act
    let err_tls = block_on_future(reconcile_submission_lapsed_lease(
        &self_deps,
        self_params.clone(),
        build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides {
            tls_profile: Some(bad_tls_profile),
            ..Default::default()
        }),
    ))
    .expect_err("unaccepted TLS refused");

    let err_chain = block_on_future(reconcile_submission_lapsed_lease(
        &self_deps,
        self_params.clone(),
        build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides {
            deduplication_key: Some(pq_dedup),
            ..Default::default()
        }),
    ))
    .expect_err("chain mismatch refused");

    let err_unexpected_sponsor = block_on_future(reconcile_submission_lapsed_lease(
        &self_deps,
        self_params.clone(),
        build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides {
            sponsorship_envelope: Some(Some(sample_sponsorship.clone())),
            ..Default::default()
        }),
    ))
    .expect_err("SelfFunded sponsorship refused");

    let err_unexpected_quota = block_on_future(reconcile_submission_lapsed_lease(
        &self_deps,
        self_params,
        build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides {
            quota_allowance: Some(Some(sample_quota)),
            ..Default::default()
        }),
    ))
    .expect_err("SelfFunded quota refused");

    let err_missing_rerun_sponsor = block_on_future(reconcile_submission_lapsed_lease(
        &sponsored_deps,
        sponsored_params.clone(),
        build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides {
            deduplication_key: Some(base_dedup.clone()),
            ..Default::default()
        }),
    ))
    .expect_err("missing rerun sponsorship refused");

    let err_sponsor_dedup = block_on_future(reconcile_submission_lapsed_lease(
        &sponsored_deps,
        sponsored_params.clone(),
        build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides {
            deduplication_key: Some(base_dedup.clone()),
            sponsorship_envelope: Some(Some(sample_sponsorship)),
            quota_allowance: Some(Some(revoke_only_quota.clone())),
            ..Default::default()
        }),
    ))
    .expect_err("sponsorship dedup mismatch refused");

    let err_quota_form = block_on_future(reconcile_submission_lapsed_lease(
        &sponsored_deps,
        sponsored_params.clone(),
        build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides {
            deduplication_key: Some(base_dedup.clone()),
            sponsorship_envelope: Some(Some(aligned_sponsorship.clone())),
            quota_allowance: Some(Some(wrong_form_quota)),
            ..Default::default()
        }),
    ))
    .expect_err("quota form mismatch refused");

    let err_quota_action = block_on_future(reconcile_submission_lapsed_lease(
        &sponsored_deps,
        sponsored_params,
        build_submission_reconcile_payload(SubmissionReconcilePayloadOverrides {
            deduplication_key: Some(base_dedup),
            sponsorship_envelope: Some(Some(aligned_sponsorship)),
            quota_allowance: Some(Some(revoke_only_quota)),
            ..Default::default()
        }),
    ))
    .expect_err("disallowed quota action refused");

    // Assert
    assert_eq!(
        err_tls,
        SubmissionReconcileError::Declaration(Box::new(
            SubmissionDeclarationError::TlsProfileFormNotAccepted {
                actual_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
            }
        ))
    );
    assert_eq!(
        err_chain,
        SubmissionReconcileError::DeduplicationChainMismatch {
            plan_chain_id: Box::new(expected_plan_chain),
            dedup_chain_id: Box::new(pq_chain),
        }
    );
    assert_eq!(
        err_unexpected_sponsor,
        SubmissionReconcileError::UnexpectedSponsorSlotOnInput {
            slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
        }
    );
    assert_eq!(
        err_unexpected_quota,
        SubmissionReconcileError::UnexpectedSponsorSlotOnInput {
            slot: SubmissionSlotIdentifier::QuotaAllowance,
        }
    );
    assert_eq!(
        err_missing_rerun_sponsor,
        SubmissionReconcileError::MissingRerunSponsorSlot {
            slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
        }
    );
    assert_eq!(
        err_sponsor_dedup,
        SubmissionReconcileError::SponsorSlotDeduplicationMismatch {
            slot: SubmissionSlotIdentifier::SponsorshipEnvelope,
        }
    );
    assert_eq!(
        err_quota_form,
        SubmissionReconcileError::SponsorSlotFormMismatch {
            slot: SubmissionSlotIdentifier::QuotaAllowance,
        }
    );
    assert_eq!(
        err_quota_action,
        SubmissionReconcileError::QuotaActionDisallowed {
            action_kind: IntentActionKind::Grant,
        }
    );
    assert!(port.recorded_calls().is_empty());
} // tls_dedup_and_sponsorship_input_validation_refuses_violations

/// Covers: XA-03@v2, LC-13@v2, BRANCH-RECONCILE-ACCEPTANCE-REFUSED@v2
/// Contract: reconcile_submission_lapsed_lease runs admit_submission_composition for both derived Resumable QueryReceipt and original submission plans ahead of touching idempotency-store-port.
/// Arrange: a SelfFunded member whose supported_operations omits QueryReceipt, and a second SelfFunded member whose max_call_payload_bytes is smaller than submission_plan_params.max_call_payload_bytes().
/// Act: invoke reconcile_submission_lapsed_lease against both declarations.
/// Assert: returns exact Composition(OperationNotSupported { QueryReceipt }) and Composition(CallPayloadBoundExceedsDeclaration { .. }) errors.
#[test]
fn acceptance_checks_both_query_and_submission_plans_before_store() {
    // Arrange
    let (_sub, store_deps) = build_store_substitute_and_deps(INITIAL_STORE_TIME_MILLIS);
    let port = ScriptedSubmissionPort::new(Vec::new());
    let no_query_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            supported_operations: Some(BTreeSet::from([SubmissionOperationKind::SubmitIntent])),
            ..Default::default()
        },
    );
    let small_payload_decl = build_submission_member_declaration(
        SubmissionMemberDeclarationConstructorParamsOverrides {
            max_call_payload_bytes: Some(512),
            ..Default::default()
        },
    );
    let deps_no_query =
        build_default_reconcile_deps(port.clone(), no_query_decl, store_deps.clone());
    let deps_small = build_default_reconcile_deps(port.clone(), small_payload_decl, store_deps);
    let params = build_submission_reconcile_params(Default::default());
    let payload = build_submission_reconcile_payload(Default::default());

    // Act
    let err_no_query = block_on_future(reconcile_submission_lapsed_lease(
        &deps_no_query,
        params.clone(),
        payload.clone(),
    ))
    .expect_err("missing QueryReceipt support refused");
    let err_small = block_on_future(reconcile_submission_lapsed_lease(
        &deps_small,
        params,
        payload,
    ))
    .expect_err("payload bound exceeded refused");

    // Assert
    assert_eq!(
        err_no_query,
        SubmissionReconcileError::Composition(
            SubmissionCompositionRefusal::OperationNotSupported {
                operation_kind: SubmissionOperationKind::QueryReceipt,
            }
        )
    );
    assert_eq!(
        err_small,
        SubmissionReconcileError::Composition(
            SubmissionCompositionRefusal::CallPayloadBoundExceedsDeclaration {
                plan_max_bytes: 4_096,
                declaration_max_bytes: 512,
            }
        )
    );
    assert!(port.recorded_calls().is_empty());
} // acceptance_checks_both_query_and_submission_plans_before_store
