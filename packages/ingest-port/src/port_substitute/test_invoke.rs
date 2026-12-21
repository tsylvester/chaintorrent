//! Unit tests for `<InMemoryIngestPortSubstitute as IIngestPort>::invoke` pre-decode refusals, outer-edge service states, and malformed product receipt decoding.

use std::collections::{BTreeMap, BTreeSet};

use boundary_wrappers::idempotency_primitives::{
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_stage_idempotency_key,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    AttestationVerificationQueryView, AttestationVerificationQueryViewOverrides,
    DecodeEscrowProvenanceParams, DecodeReleaseAttestationParams, DecodeUpstreamTarballParams,
    EscrowProvenanceFormDescriptor, IngestAttestationSchemePolicy,
    IngestCallBudgetConstructorParamsOverrides, IngestDeclarationError, IngestIdentifier,
    IngestMemberDeclarationConstructorParamsOverrides, IngestOperationKind,
    IngestStagePlanParamsOverrides, IngestTransientFailureKind, ReleaseAttestationFormDescriptor,
    ReleaseAttestationProduct, ReleaseAttestationProductConstructorParams, ReleaseAttestationView,
    TarballFetchRequestViewOverrides, UpstreamTarballFormDescriptor, UpstreamTarballProduct,
    UpstreamTarballProductConstructorParams, UpstreamTarballView,
    arb_malformed_escrow_provenance_product, arb_malformed_release_attestation_product,
    arb_malformed_upstream_tarball_product, build_attestation_verification_query_view,
    build_ingest_call_budget, build_ingest_member_declaration, build_ingest_stage_plan_params,
    build_tarball_fetch_request_view,
};
use crate::error::{
    IngestError, IngestFailedCapability, IngestRecoveryAction, PreEffectIngestDisposition,
    PreEffectMemberIngestErrorParams, RecoverableIngestRefusalDetail,
    RecoverableRefusalIngestErrorParams, SyntheticIngestMemberError,
};
use crate::port::{
    IIngestPort, IngestInput, IngestInvocationEnvelope, IngestPortParams, IngestPortPayload,
};

use super::interface::IngestSubstituteServiceState;
use super::mock::{
    InMemoryIngestPortSubstituteConstructorParamsOverrides, build_in_memory_ingest_port_substitute,
};
use super::test::poll_send_future;

pub(super) fn expected_recoverable_error(
    operation_kind: IngestOperationKind,
    key: boundary_wrappers::idempotency_primitives::StageIdempotencyKey,
    detail: RecoverableIngestRefusalDetail,
) -> IngestError {
    IngestError::from_recoverable_refusal(RecoverableRefusalIngestErrorParams {
        source_id: IngestIdentifier::Npm,
        operation_kind,
        stage_idempotency_key: Some(key),
        detail,
        unconsumed_single_use_inputs: BTreeMap::new(),
    })
}

pub(super) fn build_tarball_call(
    plan_overrides: IngestStagePlanParamsOverrides,
    req_overrides: TarballFetchRequestViewOverrides,
    scope_kind: IdempotencyScopeKind,
) -> (IngestPortParams, IngestPortPayload) {
    let plan = build_ingest_stage_plan_params(IngestStagePlanParamsOverrides {
        operation_kind: Some(IngestOperationKind::FetchUpstreamTarball),
        ..plan_overrides
    });
    let form = UpstreamTarballFormDescriptor::FetchRequest {
        source_id: plan.source_id,
        namespace: plan.namespace,
        tarball_ceiling: plan.tarball_ceiling,
        call_budget: plan.call_budget,
        mutability_posture: plan.mutability_posture,
        tls_profile_form: TlsProfileDescriptorFormDescriptor::WebPkiBrowserEndpoint,
    };
    let req = build_tarball_fetch_request_view(req_overrides);
    let product = UpstreamTarballProduct::try_new(UpstreamTarballProductConstructorParams {
        form_descriptor: form,
        view: UpstreamTarballView::FetchRequest(req),
    })
    .expect("valid tarball fetch request must encode");
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
        scope_kind: Some(scope_kind),
        ..StageIdempotencyKeyConstructorParamsOverrides::default()
    });
    (
        IngestPortParams { plan_params: plan },
        IngestPortPayload {
            stage_idempotency_key: key,
            envelope: IngestInvocationEnvelope::Fresh(IngestInput::TarballFetchRequest(product)),
        },
    )
}

pub(super) fn build_attestation_call(
    scheme_policy: IngestAttestationSchemePolicy,
    query: AttestationVerificationQueryView,
) -> (IngestPortParams, IngestPortPayload) {
    let plan = build_ingest_stage_plan_params(IngestStagePlanParamsOverrides {
        operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
        scheme_policy: Some(scheme_policy),
        ..IngestStagePlanParamsOverrides::default()
    });
    let form = ReleaseAttestationFormDescriptor::VerificationQuery {
        source_id: plan.source_id,
        namespace: plan.namespace,
        scheme_policy,
        commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
    };
    let product = ReleaseAttestationProduct::try_new(ReleaseAttestationProductConstructorParams {
        form_descriptor: form,
        view: ReleaseAttestationView::VerificationQuery(query),
    })
    .expect("valid attestation query must encode");
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    (
        IngestPortParams { plan_params: plan },
        IngestPortPayload {
            stage_idempotency_key: key,
            envelope: IngestInvocationEnvelope::Fresh(IngestInput::AttestationVerificationQuery(
                product,
            )),
        },
    )
}

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-INVOKE-PRE-DECODE-SCOPE-OR-COMPOSITION-REFUSAL
/// Contract: `invoke` refuses disallowed idempotency scopes (`PreEffectFailure`) and unsupported policy, out-of-bounds plans, non-WebPKI TLS, non-`CtMerkle512_4kV1` commitment, and mismatched slots (`ValueRefusal`) while incrementing `total_invocations` without incrementing `total_upstream_attempts`.
/// Arrange: an `EcdsaP256Only` substitute with narrow retry cap and invocations violating execution scope, scheme policy, TLS profile, commitment scheme, and retry bounds.
/// Act: invoke each invalid call through `IIngestPort::invoke`.
/// Assert: each returns the exact expected whole `IngestError`, `total_invocations == 7`, `total_upstream_attempts == 0`, and `last_admitted_execution_key` stays `None`.
#[test]
fn invoke_refuses_pre_decode_scope_and_composition_violations_without_upstream_attempts()
-> Result<(), String> {
    // Arrange
    let narrow_decl =
        build_ingest_member_declaration(IngestMemberDeclarationConstructorParamsOverrides {
            admitted_scheme_policies: Some(BTreeSet::from([
                IngestAttestationSchemePolicy::EcdsaP256Only,
            ])),
            max_retry_attempts: Some(2),
            ..IngestMemberDeclarationConstructorParamsOverrides::default()
        });
    let sub = build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            declaration: Some(narrow_decl),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    );
    let two_attempts = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
        max_attempts: Some(2),
        ..IngestCallBudgetConstructorParamsOverrides::default()
    });
    let mut cases: Vec<(&str, IngestPortParams, IngestPortPayload, IngestError)> = Vec::new();
    for bad_scope in [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ] {
        let (params, payload) = build_tarball_call(
            IngestStagePlanParamsOverrides {
                call_budget: Some(two_attempts),
                ..IngestStagePlanParamsOverrides::default()
            },
            TarballFetchRequestViewOverrides::default(),
            bad_scope,
        );
        let expected = expected_recoverable_error(
            IngestOperationKind::FetchUpstreamTarball,
            payload.stage_idempotency_key,
            RecoverableIngestRefusalDetail::DisallowedIdempotencyScope {
                scope_kind: bad_scope,
            },
        );
        cases.push(("disallowed_scope", params, payload, expected));
    }

    let (policy_params, policy_payload) = build_attestation_call(
        IngestAttestationSchemePolicy::EcdsaP256OrP384,
        build_attestation_verification_query_view(
            AttestationVerificationQueryViewOverrides::default(),
        ),
    );
    let policy_expected = expected_recoverable_error(
        IngestOperationKind::VerifyReleaseAttestation,
        policy_payload.stage_idempotency_key,
        RecoverableIngestRefusalDetail::DisallowedAttestationScheme {
            policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            scheme_id: SignatureSchemeId::EcdsaP384,
        },
    );
    cases.push((
        "unsupported_scheme_policy",
        policy_params,
        policy_payload,
        policy_expected,
    ));

    let (tls_params, tls_payload) = build_tarball_call(
        IngestStagePlanParamsOverrides {
            tls_profile_form: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
            call_budget: Some(two_attempts),
            ..IngestStagePlanParamsOverrides::default()
        },
        TarballFetchRequestViewOverrides::default(),
        IdempotencyScopeKind::StageExecution,
    );
    let tls_expected = expected_recoverable_error(
        IngestOperationKind::FetchUpstreamTarball,
        tls_payload.stage_idempotency_key,
        RecoverableIngestRefusalDetail::DisallowedTlsProfile {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        },
    );
    cases.push(("non_webpki_tls", tls_params, tls_payload, tls_expected));

    let (commit_params, commit_payload) = build_tarball_call(
        IngestStagePlanParamsOverrides {
            commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
            call_budget: Some(two_attempts),
            ..IngestStagePlanParamsOverrides::default()
        },
        TarballFetchRequestViewOverrides::default(),
        IdempotencyScopeKind::StageExecution,
    );
    let commit_expected = expected_recoverable_error(
        IngestOperationKind::FetchUpstreamTarball,
        commit_payload.stage_idempotency_key,
        RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::PublicPlaintextRequiresCtMerkle512 {
                actual_scheme: CommitmentSchemeId::Blake3Bao1k,
            },
        },
    );
    cases.push((
        "non_ct_merkle_512",
        commit_params,
        commit_payload,
        commit_expected,
    ));

    let (retry_params, retry_payload) = build_tarball_call(
        IngestStagePlanParamsOverrides {
            call_budget: Some(build_ingest_call_budget(
                IngestCallBudgetConstructorParamsOverrides {
                    max_attempts: Some(3),
                    ..IngestCallBudgetConstructorParamsOverrides::default()
                },
            )),
            ..IngestStagePlanParamsOverrides::default()
        },
        TarballFetchRequestViewOverrides::default(),
        IdempotencyScopeKind::StageExecution,
    );
    let retry_expected = expected_recoverable_error(
        IngestOperationKind::FetchUpstreamTarball,
        retry_payload.stage_idempotency_key,
        RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: IngestDeclarationError::RetryAttemptsOutOfBounds {
                attempted_count: 3,
                max_count: 2,
            },
        },
    );
    cases.push((
        "retry_attempts_exceeded",
        retry_params,
        retry_payload,
        retry_expected,
    ));

    // Act
    let mut outcomes = Vec::with_capacity(cases.len());
    for (name, params, payload, expected) in cases {
        let actual = poll_send_future(sub.invoke(params, payload))?.unwrap_err();
        outcomes.push((name, actual, expected));
    }
    let snap = sub.snapshot();

    // Assert
    for (name, actual, expected) in outcomes {
        assert_eq!(actual, expected, "pre-decode case '{name}'");
    }
    assert_eq!(snap.total_invocations, 7);
    assert_eq!(snap.total_upstream_attempts, 0);
    assert_eq!(snap.last_admitted_execution_key, None);
    Ok(())
} // invoke_refuses_pre_decode_scope_and_composition_violations_without_upstream_attempts

/// Covers: FF-01, BRANCH-INVOKE-OUTER-EDGE-SERVICE-REFUSAL
/// Contract: every non-operational `IngestSubstituteServiceState` refuses ahead of payload decoding, records `last_admitted_execution_key`, increments `total_upstream_attempts`, and preserves opaque `SyntheticIngestMemberError` downcasting on `OpaqueTransportFault`.
/// Arrange: five substitutes configured in `PersistentOutage`, `MirrorPackageAbsent`, `MutableMirrorHeaders`, `TlsProfileDowngrade`, and `OpaqueTransportFault`.
/// Act: invoke a valid `FetchUpstreamTarball` call against each substitute.
/// Assert: each returns the exact expected whole `IngestError` (and downcasted `SyntheticIngestMemberError` on `OpaqueTransportFault`), expected `total_upstream_attempts`, and `Some(execution_key)`.
#[test]
fn invoke_refuses_all_five_outer_edge_service_states() -> Result<(), String> {
    // Arrange
    let budget = build_ingest_call_budget(IngestCallBudgetConstructorParamsOverrides {
        max_attempts: Some(3),
        ..IngestCallBudgetConstructorParamsOverrides::default()
    });
    let plan_overrides = IngestStagePlanParamsOverrides {
        call_budget: Some(budget),
        ..IngestStagePlanParamsOverrides::default()
    };
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());
    let expected_opaque_source = SyntheticIngestMemberError {
        failed_operation: IngestOperationKind::FetchUpstreamTarball,
        detail_code: 4_555,
    };
    let state_cases = [
        (
            "persistent_outage",
            IngestSubstituteServiceState::PersistentOutage {
                failure_kind: IngestTransientFailureKind::ConnectTimeout,
            },
            3_u64,
            expected_recoverable_error(
                IngestOperationKind::FetchUpstreamTarball,
                key,
                RecoverableIngestRefusalDetail::TransientUpstreamExhausted {
                    last_failure: IngestTransientFailureKind::ConnectTimeout,
                    attempts_made: 3,
                    budget,
                },
            ),
            None,
        ),
        (
            "mirror_package_absent",
            IngestSubstituteServiceState::MirrorPackageAbsent,
            1_u64,
            expected_recoverable_error(
                IngestOperationKind::FetchUpstreamTarball,
                key,
                RecoverableIngestRefusalDetail::UpstreamPackageNotFound {
                    source_id: IngestIdentifier::Npm,
                },
            ),
            None,
        ),
        (
            "mutable_mirror_headers",
            IngestSubstituteServiceState::MutableMirrorHeaders,
            1_u64,
            expected_recoverable_error(
                IngestOperationKind::FetchUpstreamTarball,
                key,
                RecoverableIngestRefusalDetail::MutableUpstreamResponse {
                    source_id: IngestIdentifier::Npm,
                },
            ),
            None,
        ),
        (
            "tls_profile_downgrade",
            IngestSubstituteServiceState::TlsProfileDowngrade {
                presented_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
            },
            1_u64,
            expected_recoverable_error(
                IngestOperationKind::FetchUpstreamTarball,
                key,
                RecoverableIngestRefusalDetail::DisallowedTlsProfile {
                    actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                },
            ),
            None,
        ),
        (
            "opaque_transport_fault",
            IngestSubstituteServiceState::OpaqueTransportFault {
                detail_code: 4_555,
                disposition: PreEffectIngestDisposition::PreEffectFailure,
                failed_capability: IngestFailedCapability::UpstreamTransport,
                recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
            },
            1_u64,
            IngestError::from_pre_effect_member_source(PreEffectMemberIngestErrorParams {
                source_id: IngestIdentifier::Npm,
                operation_kind: IngestOperationKind::FetchUpstreamTarball,
                stage_idempotency_key: Some(key),
                disposition: PreEffectIngestDisposition::PreEffectFailure,
                failed_capability: IngestFailedCapability::UpstreamTransport,
                recovery_action: IngestRecoveryAction::FallbackToSwarmGrantOrCache,
                member_source: Box::new(expected_opaque_source.clone()),
                unconsumed_single_use_inputs: BTreeMap::new(),
            }),
            Some(expected_opaque_source),
        ),
    ];

    // Act
    let mut outcomes = Vec::with_capacity(state_cases.len());
    for (name, service_state, expected_attempts, expected_err, expected_source) in state_cases {
        let sub = build_in_memory_ingest_port_substitute(
            InMemoryIngestPortSubstituteConstructorParamsOverrides {
                initial_service_state: Some(service_state),
                ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
            },
        );
        let (p, pay) = build_tarball_call(
            plan_overrides,
            TarballFetchRequestViewOverrides::default(),
            IdempotencyScopeKind::StageExecution,
        );
        let err = poll_send_future(sub.invoke(p, pay))?.unwrap_err();
        outcomes.push((
            name,
            err,
            sub.snapshot(),
            expected_attempts,
            expected_err,
            expected_source,
        ));
    }

    // Assert
    for (name, err, snap, expected_attempts, expected_err, expected_source) in outcomes {
        assert_eq!(err, expected_err, "outer-edge state '{name}'");
        assert_eq!(
            err.downcast_member_source::<SyntheticIngestMemberError>(),
            expected_source.as_ref(),
            "outer-edge opaque source '{name}'"
        );
        assert_eq!(
            snap.total_upstream_attempts, expected_attempts,
            "outer-edge attempts '{name}'"
        );
        assert!(
            snap.last_admitted_execution_key.is_some(),
            "outer-edge execution key '{name}'"
        );
    }
    Ok(())
} // invoke_refuses_all_five_outer_edge_service_states

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-INVOKE-MALFORMED-PRODUCT-RECEIPT-DECODE-REFUSAL
/// Contract: malformed canonical product bytes across all three ingest operations fail `decode_receipt` under `Operational` with `ValueRefusal` `DeclarationOrProductValidation` while recording upstream attempts.
/// Arrange: an operational substitute with 1 queued transient failure and one malformed product sample per operation from `proptest` generators.
/// Act: invoke tarball, attestation, and escrow calls carrying malformed products under accepted descriptors.
/// Assert: all three return their exact expected whole `IngestError` (`DeclarationOrProductValidation`) and `total_upstream_attempts == 4`.
#[test]
fn invoke_refuses_malformed_product_receipts_across_all_three_operations() -> Result<(), String> {
    // Arrange
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[0x42_u8; 32]),
    );
    let sub = build_in_memory_ingest_port_substitute(
        InMemoryIngestPortSubstituteConstructorParamsOverrides {
            transient_failure_sequence: Some(vec![IngestTransientFailureKind::ConnectTimeout]),
            ..InMemoryIngestPortSubstituteConstructorParamsOverrides::default()
        },
    );
    let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides::default());

    let tarball_plan = build_ingest_stage_plan_params(IngestStagePlanParamsOverrides {
        operation_kind: Some(IngestOperationKind::FetchUpstreamTarball),
        ..IngestStagePlanParamsOverrides::default()
    });
    let tarball_form = UpstreamTarballFormDescriptor::FetchRequest {
        source_id: tarball_plan.source_id,
        namespace: tarball_plan.namespace,
        tarball_ceiling: tarball_plan.tarball_ceiling,
        call_budget: tarball_plan.call_budget,
        mutability_posture: tarball_plan.mutability_posture,
        tls_profile_form: tarball_plan.tls_profile_form,
    };
    let bad_tarball = arb_malformed_upstream_tarball_product(tarball_form)
        .new_tree(&mut runner)
        .expect("malformed tarball sample")
        .current();
    let expected_e1 = expected_recoverable_error(
        IngestOperationKind::FetchUpstreamTarball,
        key,
        RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: bad_tarball
                .decode_receipt(DecodeUpstreamTarballParams {
                    accepted_form: tarball_form,
                })
                .unwrap_err(),
        },
    );

    let att_plan = build_ingest_stage_plan_params(IngestStagePlanParamsOverrides {
        operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
        ..IngestStagePlanParamsOverrides::default()
    });
    let att_form = ReleaseAttestationFormDescriptor::VerificationQuery {
        source_id: att_plan.source_id,
        namespace: att_plan.namespace,
        scheme_policy: att_plan.scheme_policy,
        commitment_scheme: att_plan.commitment_scheme,
    };
    let bad_att = arb_malformed_release_attestation_product(att_form)
        .new_tree(&mut runner)
        .expect("malformed attestation sample")
        .current();
    let expected_e2 = expected_recoverable_error(
        IngestOperationKind::VerifyReleaseAttestation,
        key,
        RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: bad_att
                .decode_receipt(DecodeReleaseAttestationParams {
                    accepted_form: att_form,
                })
                .unwrap_err(),
        },
    );

    let escrow_plan = build_ingest_stage_plan_params(IngestStagePlanParamsOverrides {
        operation_kind: Some(IngestOperationKind::BindEscrowProvenance),
        ..IngestStagePlanParamsOverrides::default()
    });
    let escrow_form = EscrowProvenanceFormDescriptor::BindingInput {
        source_id: escrow_plan.source_id,
        namespace: escrow_plan.namespace,
        scheme_policy: escrow_plan.scheme_policy,
        commitment_scheme: escrow_plan.commitment_scheme,
        deployment_id_form: escrow_plan.deployment_id_form,
        parameter_set_form: escrow_plan.parameter_set_form,
        authority_posture: escrow_plan.authority_posture,
    };
    let bad_escrow = arb_malformed_escrow_provenance_product(escrow_form)
        .new_tree(&mut runner)
        .expect("malformed escrow sample")
        .current();
    let expected_e3 = expected_recoverable_error(
        IngestOperationKind::BindEscrowProvenance,
        key,
        RecoverableIngestRefusalDetail::DeclarationOrProductValidation {
            error: bad_escrow
                .decode_receipt(DecodeEscrowProvenanceParams {
                    accepted_form: escrow_form,
                })
                .unwrap_err(),
        },
    );

    // Act
    let e1 = poll_send_future(sub.invoke(
        IngestPortParams {
            plan_params: tarball_plan,
        },
        IngestPortPayload {
            stage_idempotency_key: key,
            envelope: IngestInvocationEnvelope::Fresh(IngestInput::TarballFetchRequest(
                bad_tarball,
            )),
        },
    ))?
    .unwrap_err();
    let e2 = poll_send_future(sub.invoke(
        IngestPortParams {
            plan_params: att_plan,
        },
        IngestPortPayload {
            stage_idempotency_key: key,
            envelope: IngestInvocationEnvelope::Fresh(IngestInput::AttestationVerificationQuery(
                bad_att,
            )),
        },
    ))?
    .unwrap_err();
    let e3 = poll_send_future(sub.invoke(
        IngestPortParams {
            plan_params: escrow_plan,
        },
        IngestPortPayload {
            stage_idempotency_key: key,
            envelope: IngestInvocationEnvelope::Fresh(IngestInput::EscrowProvenanceBindingInput(
                bad_escrow,
            )),
        },
    ))?
    .unwrap_err();

    // Assert
    assert_eq!(e1, expected_e1);
    assert_eq!(e2, expected_e2);
    assert_eq!(e3, expected_e3);
    assert_eq!(sub.snapshot().total_upstream_attempts, 4);
    Ok(())
} // invoke_refuses_malformed_product_receipts_across_all_three_operations
