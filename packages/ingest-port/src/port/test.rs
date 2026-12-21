//! Unit tests for closed-set ordering and slot-form descriptor projections in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::{
    ExecutionIdempotencyScopeKind, ExecutionStageIdempotencyKeyConstructorParamsOverrides,
    build_execution_stage_idempotency_key,
};

use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IngestAttestationSchemePolicy, IngestIdentifier, IngestInputFormBundleOverrides,
    IngestInputSlot, IngestOperationKind, IngestOutputFormBundleOverrides, IngestOutputSlot,
    IngestStagePlanParamsOverrides, ReleaseAttestationFormDescriptor,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_ingest_input_form_bundle,
    build_ingest_output_form_bundle, build_ingest_stage_plan_params,
    build_upstream_tarball_size_ceiling,
};

use super::interface::{
    IngestInputFormDescriptor, IngestOutputFormDescriptor, IngestPortParams,
    ValidatedIngestInvocation,
};
use super::mock::{
    IngestPortParamsOverrides, ValidatedIngestInvocationOverrides, build_ingest_port_params,
    build_validated_ingest_invocation,
};

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-CLOSED-SET-ORDER
/// Contract: IngestInputFormDescriptor, IngestOutputFormDescriptor, IngestPortParams, and ValidatedIngestInvocation order deterministically by declared variant and single-field parameter order and match BTreeSet iteration order.
/// Arrange: all variants plus same-variant single-field parameter pairs for IngestInputFormDescriptor and IngestOutputFormDescriptor, single-field-differing IngestPortParams pairs, and single-field-differing ValidatedIngestInvocation pairs.
/// Act: compare adjacent entries via Ord::cmp and collect each sequence into a BTreeSet.
/// Assert: every sequence is strictly ascending across declared variants and single-field differences and matches BTreeSet iteration order.
#[test]
fn closed_set_ordering_matches_variant_field_and_btreeset_iteration_order() {
    // Arrange
    let input_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let input_forms = [
        IngestInputFormDescriptor::TarballFetch(input_bundle.tarball_fetch),
        IngestInputFormDescriptor::AttestationQuery(
            ReleaseAttestationFormDescriptor::VerificationQuery {
                source_id: IngestIdentifier::Npm,
                namespace: IngestIdentifier::Npm.namespace(),
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        IngestInputFormDescriptor::AttestationQuery(
            ReleaseAttestationFormDescriptor::VerificationQuery {
                source_id: IngestIdentifier::Npm,
                namespace: IngestIdentifier::Npm.namespace(),
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        IngestInputFormDescriptor::EscrowBinding(input_bundle.escrow_binding),
    ];
    let output_forms = [
        IngestOutputFormDescriptor::VerifiedTarball(output_bundle.verified_tarball),
        IngestOutputFormDescriptor::ValidatedAttestation(
            ReleaseAttestationFormDescriptor::ValidatedAttestation {
                source_id: IngestIdentifier::Npm,
                namespace: IngestIdentifier::Npm.namespace(),
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256Only,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        IngestOutputFormDescriptor::ValidatedAttestation(
            ReleaseAttestationFormDescriptor::ValidatedAttestation {
                source_id: IngestIdentifier::Npm,
                namespace: IngestIdentifier::Npm.namespace(),
                scheme_policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
                commitment_scheme: CommitmentSchemeId::CtMerkle512_4kV1,
            },
        ),
        IngestOutputFormDescriptor::EscrowRecord(output_bundle.escrow_record),
    ];

    let small_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(2_048),
        });
    let larger_ceiling =
        build_upstream_tarball_size_ceiling(UpstreamTarballSizeCeilingConstructorParamsOverrides {
            max_bytes: Some(4_096),
        });
    let port_params_seq = [
        build_ingest_port_params(IngestPortParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(IngestOperationKind::FetchUpstreamTarball),
                    tarball_ceiling: Some(small_ceiling),
                    ..Default::default()
                },
            )),
        }),
        build_ingest_port_params(IngestPortParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(IngestOperationKind::FetchUpstreamTarball),
                    tarball_ceiling: Some(larger_ceiling),
                    ..Default::default()
                },
            )),
        }),
        build_ingest_port_params(IngestPortParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
                    tarball_ceiling: Some(small_ceiling),
                    ..Default::default()
                },
            )),
        }),
        build_ingest_port_params(IngestPortParamsOverrides {
            plan_params: Some(build_ingest_stage_plan_params(
                IngestStagePlanParamsOverrides {
                    operation_kind: Some(IngestOperationKind::BindEscrowProvenance),
                    tarball_ceiling: Some(small_ceiling),
                    ..Default::default()
                },
            )),
        }),
    ];

    let stage_exec_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::StageExecution),
            ..Default::default()
        },
    );
    let inner_call_key = build_execution_stage_idempotency_key(
        ExecutionStageIdempotencyKeyConstructorParamsOverrides {
            scope_kind: Some(ExecutionIdempotencyScopeKind::InnerFamilyCall),
            ..Default::default()
        },
    );
    let validated_seq = [
        build_validated_ingest_invocation(ValidatedIngestInvocationOverrides {
            execution_key: Some(stage_exec_key),
            input_form: Some(input_forms[0]),
            expected_output_form: Some(output_forms[0]),
        }),
        build_validated_ingest_invocation(ValidatedIngestInvocationOverrides {
            execution_key: Some(stage_exec_key),
            input_form: Some(input_forms[0]),
            expected_output_form: Some(output_forms[1]),
        }),
        build_validated_ingest_invocation(ValidatedIngestInvocationOverrides {
            execution_key: Some(stage_exec_key),
            input_form: Some(input_forms[1]),
            expected_output_form: Some(output_forms[0]),
        }),
        build_validated_ingest_invocation(ValidatedIngestInvocationOverrides {
            execution_key: Some(inner_call_key),
            input_form: Some(input_forms[0]),
            expected_output_form: Some(output_forms[0]),
        }),
    ];

    // Act
    let input_set: Vec<IngestInputFormDescriptor> = input_forms
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let output_set: Vec<IngestOutputFormDescriptor> = output_forms
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let params_set: Vec<IngestPortParams> = port_params_seq
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let validated_set: Vec<ValidatedIngestInvocation> = validated_seq
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // Assert
    assert!(input_forms.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(input_set.as_slice(), input_forms.as_slice());
    assert!(output_forms.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(output_set.as_slice(), output_forms.as_slice());
    assert!(port_params_seq.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(params_set.as_slice(), port_params_seq.as_slice());
    assert!(validated_seq.windows(2).all(|pair| pair[0] < pair[1]));
    assert_eq!(validated_set.as_slice(), validated_seq.as_slice());
} // closed_set_ordering_matches_variant_field_and_btreeset_iteration_order

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-INPUT-FORM-DESCRIPTOR-PROJECTIONS
/// Contract: IngestInputFormDescriptor maps each arm to its exact IngestInputSlot, IngestOperationKind, IngestIdentifier, None single-use descriptor, and evaluates is_request_form strictly to true on request arms and false on output arms.
/// Arrange: all three IngestInputFormDescriptor arms carrying request-arm descriptors and carrying output-arm descriptors.
/// Act: query input_slot, operation_kind, source_id, single_use_form_descriptor, and is_request_form across all six descriptors.
/// Assert: each descriptor returns its exact (slot, operation_kind, source_id, None) tuple and true solely for FetchRequest, VerificationQuery, and BindingInput.
#[test]
fn input_form_descriptor_projects_slots_operations_sources_and_request_direction() {
    // Arrange
    let input_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let cases = [
        (
            IngestInputFormDescriptor::TarballFetch(input_bundle.tarball_fetch),
            IngestInputSlot::TarballFetchRequest,
            IngestOperationKind::FetchUpstreamTarball,
            IngestIdentifier::Npm,
            true,
        ),
        (
            IngestInputFormDescriptor::TarballFetch(output_bundle.verified_tarball),
            IngestInputSlot::TarballFetchRequest,
            IngestOperationKind::FetchUpstreamTarball,
            IngestIdentifier::Npm,
            false,
        ),
        (
            IngestInputFormDescriptor::AttestationQuery(input_bundle.attestation_query),
            IngestInputSlot::AttestationVerificationQuery,
            IngestOperationKind::VerifyReleaseAttestation,
            IngestIdentifier::Npm,
            true,
        ),
        (
            IngestInputFormDescriptor::AttestationQuery(output_bundle.validated_attestation),
            IngestInputSlot::AttestationVerificationQuery,
            IngestOperationKind::VerifyReleaseAttestation,
            IngestIdentifier::Npm,
            false,
        ),
        (
            IngestInputFormDescriptor::EscrowBinding(input_bundle.escrow_binding),
            IngestInputSlot::EscrowProvenanceBindingInput,
            IngestOperationKind::BindEscrowProvenance,
            IngestIdentifier::Npm,
            true,
        ),
        (
            IngestInputFormDescriptor::EscrowBinding(output_bundle.escrow_record),
            IngestInputSlot::EscrowProvenanceBindingInput,
            IngestOperationKind::BindEscrowProvenance,
            IngestIdentifier::Npm,
            false,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(descriptor, _, _, _, _)| {
            (
                descriptor.input_slot(),
                descriptor.operation_kind(),
                descriptor.source_id(),
                descriptor.single_use_form_descriptor(),
                descriptor.is_request_form(),
            )
        })
        .collect();

    // Assert
    for (
        (slot, op, source, single_use, is_request),
        (_, expected_slot, expected_op, expected_source, expected_is_request),
    ) in actual.into_iter().zip(cases)
    {
        assert_eq!(slot, expected_slot);
        assert_eq!(op, expected_op);
        assert_eq!(source, expected_source);
        assert_eq!(single_use, None);
        assert_eq!(is_request, expected_is_request);
    }
} // input_form_descriptor_projects_slots_operations_sources_and_request_direction

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-OUTPUT-FORM-DESCRIPTOR-PROJECTIONS
/// Contract: IngestOutputFormDescriptor maps each arm to its exact IngestOutputSlot, IngestOperationKind, IngestIdentifier, None single-use descriptor, and evaluates is_output_form strictly to true on output arms and false on request arms.
/// Arrange: all three IngestOutputFormDescriptor arms carrying output-arm descriptors and carrying request-arm descriptors.
/// Act: query output_slot, operation_kind, source_id, single_use_form_descriptor, and is_output_form across all six descriptors.
/// Assert: each descriptor returns its exact (slot, operation_kind, source_id, None) tuple and true solely for VerifiedTarball, ValidatedAttestation, and EscrowRecord.
#[test]
fn output_form_descriptor_projects_slots_operations_sources_and_output_direction() {
    // Arrange
    let input_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let cases = [
        (
            IngestOutputFormDescriptor::VerifiedTarball(output_bundle.verified_tarball),
            IngestOutputSlot::VerifiedUpstreamTarball,
            IngestOperationKind::FetchUpstreamTarball,
            IngestIdentifier::Npm,
            true,
        ),
        (
            IngestOutputFormDescriptor::VerifiedTarball(input_bundle.tarball_fetch),
            IngestOutputSlot::VerifiedUpstreamTarball,
            IngestOperationKind::FetchUpstreamTarball,
            IngestIdentifier::Npm,
            false,
        ),
        (
            IngestOutputFormDescriptor::ValidatedAttestation(output_bundle.validated_attestation),
            IngestOutputSlot::ValidatedReleaseAttestation,
            IngestOperationKind::VerifyReleaseAttestation,
            IngestIdentifier::Npm,
            true,
        ),
        (
            IngestOutputFormDescriptor::ValidatedAttestation(input_bundle.attestation_query),
            IngestOutputSlot::ValidatedReleaseAttestation,
            IngestOperationKind::VerifyReleaseAttestation,
            IngestIdentifier::Npm,
            false,
        ),
        (
            IngestOutputFormDescriptor::EscrowRecord(output_bundle.escrow_record),
            IngestOutputSlot::EscrowProvenanceRecord,
            IngestOperationKind::BindEscrowProvenance,
            IngestIdentifier::Npm,
            true,
        ),
        (
            IngestOutputFormDescriptor::EscrowRecord(input_bundle.escrow_binding),
            IngestOutputSlot::EscrowProvenanceRecord,
            IngestOperationKind::BindEscrowProvenance,
            IngestIdentifier::Npm,
            false,
        ),
    ];

    // Act
    let actual: Vec<_> = cases
        .iter()
        .map(|(descriptor, _, _, _, _)| {
            (
                descriptor.output_slot(),
                descriptor.operation_kind(),
                descriptor.source_id(),
                descriptor.single_use_form_descriptor(),
                descriptor.is_output_form(),
            )
        })
        .collect();

    // Assert
    for (
        (slot, op, source, single_use, is_output),
        (_, expected_slot, expected_op, expected_source, expected_is_output),
    ) in actual.into_iter().zip(cases)
    {
        assert_eq!(slot, expected_slot);
        assert_eq!(op, expected_op);
        assert_eq!(source, expected_source);
        assert_eq!(single_use, None);
        assert_eq!(is_output, expected_is_output);
    }
} // output_form_descriptor_projects_slots_operations_sources_and_output_direction
