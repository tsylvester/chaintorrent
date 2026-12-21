//! Unit tests for [`super::IngestPortPayload::admit_execution_scope`] and [`super::IngestPortPayload::validate_invocation`].

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    IdempotencyScopeKind, StageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key, build_stage_idempotency_key,
};
use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    EscrowProvenanceProductConstructorParamsOverrides, IngestInputFormBundleOverrides,
    IngestInputSlot, IngestMemberDeclarationConstructorParamsOverrides, IngestOperationKind,
    IngestOutputFormBundleOverrides, IngestStagePlanParamsOverrides,
    ReleaseAttestationProductConstructorParamsOverrides,
    UpstreamTarballProductConstructorParamsOverrides, build_escrow_provenance_product,
    build_ingest_input_form_bundle, build_ingest_member_declaration,
    build_ingest_output_form_bundle, build_ingest_stage_plan_params,
    build_release_attestation_product, build_upstream_tarball_product,
};
use crate::error::IngestBoundarySlot;

use super::interface::{
    IngestInput, IngestInputFormDescriptor, IngestInvocationEnvelope, IngestOutputFormDescriptor,
    IngestPortValidationError, ValidatedIngestInvocation,
};
use super::mock::{
    IngestPortParamsOverrides, IngestPortPayloadOverrides, ValidateIngestInvocationParamsOverrides,
    build_ingest_port_params, build_ingest_port_payload, build_validate_ingest_invocation_params,
};

/// Covers: FF-01, PC-02, BRANCH-ADMIT-EXECUTION-SCOPE-REFUSED
/// Contract: IngestPortPayload::admit_execution_scope refuses SagaRun, SagaCompensation, and SagaFinalizer keys with DisallowedIdempotencyScope.
/// Arrange: valid IngestMemberDeclaration and three IngestPortPayload instances carrying SagaRun, SagaCompensation, and SagaFinalizer keys.
/// Act: invoke admit_execution_scope on each payload.
/// Assert: each returns Err(IngestPortValidationError::DisallowedIdempotencyScope { scope_kind }).
#[test]
fn port_payload_admit_execution_scope_refuses_saga_scopes() {
    // Arrange
    let declaration = build_ingest_member_declaration(
        IngestMemberDeclarationConstructorParamsOverrides::default(),
    );
    let refused_scopes = [
        IdempotencyScopeKind::SagaRun,
        IdempotencyScopeKind::SagaCompensation,
        IdempotencyScopeKind::SagaFinalizer,
    ];

    // Act
    let results: Vec<_> = refused_scopes
        .into_iter()
        .map(|scope_kind| {
            let key = build_stage_idempotency_key(StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(scope_kind),
                ..Default::default()
            });
            let payload = build_ingest_port_payload(IngestPortPayloadOverrides {
                stage_idempotency_key: Some(key),
                ..Default::default()
            });
            (payload.admit_execution_scope(&declaration), scope_kind)
        })
        .collect();

    // Assert
    for (actual, scope_kind) in results {
        assert_eq!(
            actual,
            Err(IngestPortValidationError::DisallowedIdempotencyScope { scope_kind })
        );
    }
} // port_payload_admit_execution_scope_refuses_saga_scopes

/// Covers: FF-01, PC-02, BRANCH-ADMIT-EXECUTION-SCOPE-ADMITTED
/// Contract: IngestPortPayload::admit_execution_scope admits StageExecution and InnerFamilyCall keys returning the narrowed ExecutionStageIdempotencyKey.
/// Arrange: valid IngestMemberDeclaration and two IngestPortPayload instances widened from independent StageExecution and InnerFamilyCall ExecutionStageIdempotencyKey fixtures.
/// Act: invoke admit_execution_scope on each payload.
/// Assert: each returns Ok(expected_key) matching the arranged ExecutionStageIdempotencyKey.
#[test]
fn port_payload_admit_execution_scope_admits_stage_execution_and_inner_family_call() {
    // Arrange
    let declaration = build_ingest_member_declaration(
        IngestMemberDeclarationConstructorParamsOverrides::default(),
    );
    let admitted_scopes = [
        ExecutionIdempotencyScopeKind::StageExecution,
        ExecutionIdempotencyScopeKind::InnerFamilyCall,
    ];

    // Act
    let results: Vec<_> = admitted_scopes
        .into_iter()
        .map(|exec_scope| {
            let expected_key = build_execution_stage_idempotency_key(
                ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                    scope_kind: Some(exec_scope),
                    ..Default::default()
                },
            );
            let payload = build_ingest_port_payload(IngestPortPayloadOverrides {
                stage_idempotency_key: Some(expected_key.into_stage_idempotency_key()),
                ..Default::default()
            });
            (payload.admit_execution_scope(&declaration), expected_key)
        })
        .collect();

    // Assert
    for (actual, expected_key) in results {
        assert_eq!(actual, Ok(expected_key));
    }
} // port_payload_admit_execution_scope_admits_stage_execution_and_inner_family_call

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-VALIDATE-INVOCATION-PRE-DECODE-REFUSAL
/// Contract: IngestPortPayload::validate_invocation fails closed ahead of private byte decoding on disallowed idempotency scope, disallowed commitment scheme, disallowed TLS profile, or receipt form mismatch.
/// Arrange: valid IngestMemberDeclaration paired with payloads and ValidateIngestInvocationParams triggering each of the four pre-decode refusal arms.
/// Act: call validate_invocation for each failure scenario.
/// Assert: each returns the exact triggered IngestPortValidationError unchanged.
#[test]
fn port_payload_validate_invocation_fails_closed_on_each_pre_decode_refusal() {
    // Arrange
    let declaration = build_ingest_member_declaration(
        IngestMemberDeclarationConstructorParamsOverrides::default(),
    );
    let default_payload = build_ingest_port_payload(IngestPortPayloadOverrides::default());
    let saga_run_payload = build_ingest_port_payload(IngestPortPayloadOverrides {
        stage_idempotency_key: Some(build_stage_idempotency_key(
            StageIdempotencyKeyConstructorParamsOverrides {
                scope_kind: Some(IdempotencyScopeKind::SagaRun),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let default_params = build_validate_ingest_invocation_params(
        &declaration,
        ValidateIngestInvocationParamsOverrides::default(),
    );
    let bad_commitment_params = build_validate_ingest_invocation_params(
        &declaration,
        ValidateIngestInvocationParamsOverrides {
            port_params: Some(build_ingest_port_params(IngestPortParamsOverrides {
                plan_params: Some(build_ingest_stage_plan_params(
                    IngestStagePlanParamsOverrides {
                        commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                        ..Default::default()
                    },
                )),
            })),
        },
    );
    let bad_tls_params = build_validate_ingest_invocation_params(
        &declaration,
        ValidateIngestInvocationParamsOverrides {
            port_params: Some(build_ingest_port_params(IngestPortParamsOverrides {
                plan_params: Some(build_ingest_stage_plan_params(
                    IngestStagePlanParamsOverrides {
                        tls_profile_form: Some(
                            TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
                        ),
                        ..Default::default()
                    },
                )),
            })),
        },
    );
    let wrong_op_params = build_validate_ingest_invocation_params(
        &declaration,
        ValidateIngestInvocationParamsOverrides {
            port_params: Some(build_ingest_port_params(IngestPortParamsOverrides {
                plan_params: Some(build_ingest_stage_plan_params(
                    IngestStagePlanParamsOverrides {
                        operation_kind: Some(IngestOperationKind::BindEscrowProvenance),
                        ..Default::default()
                    },
                )),
            })),
        },
    );

    // Act
    let scope_err = saga_run_payload.validate_invocation(default_params);
    let commitment_err = default_payload.validate_invocation(bad_commitment_params);
    let tls_err = default_payload.validate_invocation(bad_tls_params);
    let mismatch_err = default_payload.validate_invocation(wrong_op_params);

    // Assert
    assert_eq!(
        scope_err,
        Err(IngestPortValidationError::DisallowedIdempotencyScope {
            scope_kind: IdempotencyScopeKind::SagaRun,
        })
    );
    assert_eq!(
        commitment_err,
        Err(IngestPortValidationError::NonCtMerkle512CommitmentScheme {
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        tls_err,
        Err(IngestPortValidationError::DisallowedTlsProfile {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );
    assert_eq!(
        mismatch_err,
        Err(IngestPortValidationError::ReceiptFormMismatch {
            slot: IngestBoundarySlot::Input(IngestInputSlot::TarballFetchRequest),
        })
    );
} // port_payload_validate_invocation_fails_closed_on_each_pre_decode_refusal

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-VALIDATE-INVOCATION-ADMITTED
/// Contract: IngestPortPayload::validate_invocation admits valid StageExecution and InnerFamilyCall payloads across all three operations and returns ValidatedIngestInvocation pairing execution_key, input_form, and expected_output_form.
/// Arrange: valid IngestMemberDeclaration, independent ExecutionStageIdempotencyKey and input/output form bundle descriptors, and matching (IngestPortPayload, ValidateIngestInvocationParams) pairs across FetchUpstreamTarball, VerifyReleaseAttestation, and BindEscrowProvenance.
/// Act: invoke validate_invocation on each pair.
/// Assert: each returns Ok(ValidatedIngestInvocation { execution_key, input_form, expected_output_form }) matching the arranged execution key and independent input/output bundle descriptors.
#[test]
fn port_payload_validate_invocation_admits_valid_invocations_across_operations() {
    // Arrange
    let declaration = build_ingest_member_declaration(
        IngestMemberDeclarationConstructorParamsOverrides::default(),
    );
    let input_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let cases = [
        (
            IngestOperationKind::FetchUpstreamTarball,
            ExecutionIdempotencyScopeKind::StageExecution,
            IngestInput::TarballFetchRequest(build_upstream_tarball_product(
                UpstreamTarballProductConstructorParamsOverrides {
                    form_descriptor: Some(input_bundle.tarball_fetch),
                    ..Default::default()
                },
            )),
            IngestInputFormDescriptor::TarballFetch(input_bundle.tarball_fetch),
            IngestOutputFormDescriptor::VerifiedTarball(output_bundle.verified_tarball),
        ),
        (
            IngestOperationKind::VerifyReleaseAttestation,
            ExecutionIdempotencyScopeKind::InnerFamilyCall,
            IngestInput::AttestationVerificationQuery(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides {
                    form_descriptor: Some(input_bundle.attestation_query),
                    ..Default::default()
                },
            )),
            IngestInputFormDescriptor::AttestationQuery(input_bundle.attestation_query),
            IngestOutputFormDescriptor::ValidatedAttestation(output_bundle.validated_attestation),
        ),
        (
            IngestOperationKind::BindEscrowProvenance,
            ExecutionIdempotencyScopeKind::StageExecution,
            IngestInput::EscrowProvenanceBindingInput(build_escrow_provenance_product(
                EscrowProvenanceProductConstructorParamsOverrides {
                    form_descriptor: Some(input_bundle.escrow_binding),
                    ..Default::default()
                },
            )),
            IngestInputFormDescriptor::EscrowBinding(input_bundle.escrow_binding),
            IngestOutputFormDescriptor::EscrowRecord(output_bundle.escrow_record),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(
            |(op, exec_scope, input, expected_in_form, expected_out_form)| {
                let expected_key = build_execution_stage_idempotency_key(
                    ExecutionStageIdempotencyKeyConstructorParamsOverrides {
                        scope_kind: Some(exec_scope),
                        ..Default::default()
                    },
                );
                let port_params = build_ingest_port_params(IngestPortParamsOverrides {
                    plan_params: Some(build_ingest_stage_plan_params(
                        IngestStagePlanParamsOverrides {
                            operation_kind: Some(op),
                            ..Default::default()
                        },
                    )),
                });
                let payload = build_ingest_port_payload(IngestPortPayloadOverrides {
                    stage_idempotency_key: Some(expected_key.into_stage_idempotency_key()),
                    envelope: Some(IngestInvocationEnvelope::Fresh(input)),
                });
                let validate_params = build_validate_ingest_invocation_params(
                    &declaration,
                    ValidateIngestInvocationParamsOverrides {
                        port_params: Some(port_params),
                    },
                );
                let expected = Ok(ValidatedIngestInvocation {
                    execution_key: expected_key,
                    input_form: expected_in_form,
                    expected_output_form: expected_out_form,
                });
                (payload.validate_invocation(validate_params), expected)
            },
        )
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, expected);
    }
} // port_payload_validate_invocation_admits_valid_invocations_across_operations
