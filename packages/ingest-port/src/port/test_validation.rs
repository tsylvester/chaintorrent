//! Unit tests for [`super::IngestInput::verify_for_port_params`] and [`super::IngestOutput::verify_for_port_params`].

use protocol_products::key_commitment::TlsProfileDescriptorFormDescriptor;
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    EscrowProvenanceProductConstructorParamsOverrides, IngestAttestationSchemePolicy,
    IngestInputFormBundleOverrides, IngestInputSlot, IngestOperationKind,
    IngestOutputFormBundleOverrides, IngestOutputSlot, IngestStagePlanParamsOverrides,
    ReleaseAttestationProductConstructorParamsOverrides,
    UpstreamTarballProductConstructorParamsOverrides,
    UpstreamTarballSizeCeilingConstructorParamsOverrides, build_escrow_provenance_product,
    build_ingest_input_form_bundle, build_ingest_output_form_bundle,
    build_ingest_stage_plan_params, build_release_attestation_product,
    build_upstream_tarball_product, build_upstream_tarball_size_ceiling,
};
use crate::error::IngestBoundarySlot;

use super::interface::{
    IngestInput, IngestInputFormDescriptor, IngestOutput, IngestOutputFormDescriptor,
    IngestPortValidationError,
};
use super::mock::{IngestPortParamsOverrides, build_ingest_port_params};

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-VERIFY-INPUT-FORM-MISMATCH-OR-PROTOCOL-REFUSAL
/// Contract: IngestInput::verify_for_port_params propagates protocol-form refusals and refuses mismatched operation arms, output-arm products wrapped in IngestInput, and mismatched descriptor parameters with ReceiptFormMismatch on the input slot.
/// Arrange: IngestInput values across protocol-error port_params, wrong-operation port_params, VerifiedTarball wrapped inside TarballFetchRequest, and differing tarball ceiling.
/// Act: call verify_for_port_params on each mismatched pairing.
/// Assert: protocol refusals propagate unchanged and descriptor mismatches return ReceiptFormMismatch { slot: IngestBoundarySlot::Input(input.input_slot()) }.
#[test]
fn ingest_input_verify_for_port_params_refuses_protocol_errors_and_mismatched_forms() {
    // Arrange
    let input_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let tarball_input = IngestInput::TarballFetchRequest(build_upstream_tarball_product(
        UpstreamTarballProductConstructorParamsOverrides {
            form_descriptor: Some(input_bundle.tarball_fetch),
            ..Default::default()
        },
    ));
    let output_wrapped_as_input = IngestInput::TarballFetchRequest(build_upstream_tarball_product(
        UpstreamTarballProductConstructorParamsOverrides {
            form_descriptor: Some(output_bundle.verified_tarball),
            ..Default::default()
        },
    ));
    let attestation_input = IngestInput::AttestationVerificationQuery(
        build_release_attestation_product(ReleaseAttestationProductConstructorParamsOverrides {
            form_descriptor: Some(input_bundle.attestation_query),
            ..Default::default()
        }),
    );

    let default_fetch_params = build_ingest_port_params(IngestPortParamsOverrides::default());
    let bad_commitment_params = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                ..Default::default()
            },
        )),
    });
    let bad_tls_params = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                tls_profile_form: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                ..Default::default()
            },
        )),
    });
    let different_ceiling_params = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                tarball_ceiling: Some(build_upstream_tarball_size_ceiling(
                    UpstreamTarballSizeCeilingConstructorParamsOverrides {
                        max_bytes: Some(8_192),
                    },
                )),
                ..Default::default()
            },
        )),
    });

    // Act
    let bad_commitment = tarball_input.verify_for_port_params(bad_commitment_params);
    let bad_tls = tarball_input.verify_for_port_params(bad_tls_params);
    let wrong_arm = attestation_input.verify_for_port_params(default_fetch_params);
    let wrong_direction = output_wrapped_as_input.verify_for_port_params(default_fetch_params);
    let wrong_ceiling = tarball_input.verify_for_port_params(different_ceiling_params);

    // Assert
    assert_eq!(
        bad_commitment,
        Err(IngestPortValidationError::NonCtMerkle512CommitmentScheme {
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        bad_tls,
        Err(IngestPortValidationError::DisallowedTlsProfile {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );
    assert_eq!(
        wrong_arm,
        Err(IngestPortValidationError::ReceiptFormMismatch {
            slot: IngestBoundarySlot::Input(IngestInputSlot::AttestationVerificationQuery),
        })
    );
    assert_eq!(
        wrong_direction,
        Err(IngestPortValidationError::ReceiptFormMismatch {
            slot: IngestBoundarySlot::Input(IngestInputSlot::TarballFetchRequest),
        })
    );
    assert_eq!(
        wrong_ceiling,
        Err(IngestPortValidationError::ReceiptFormMismatch {
            slot: IngestBoundarySlot::Input(IngestInputSlot::TarballFetchRequest),
        })
    );
} // ingest_input_verify_for_port_params_refuses_protocol_errors_and_mismatched_forms

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-VERIFY-INPUT-FORM-VALID
/// Contract: IngestInput::verify_for_port_params admits matching pre-decode input form descriptors across FetchUpstreamTarball, VerifyReleaseAttestation, and BindEscrowProvenance.
/// Arrange: matching (IngestInput, IngestPortParams) pairs and independent expected IngestInputFormDescriptor values for all three operations.
/// Act: invoke verify_for_port_params on each pair.
/// Assert: every call returns Ok(expected_form) matching the independent input form bundle descriptor for that operation.
#[test]
fn ingest_input_verify_for_port_params_admits_matching_inputs_across_operations() {
    // Arrange
    let input_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let cases = [
        (
            IngestOperationKind::FetchUpstreamTarball,
            IngestInput::TarballFetchRequest(build_upstream_tarball_product(
                UpstreamTarballProductConstructorParamsOverrides {
                    form_descriptor: Some(input_bundle.tarball_fetch),
                    ..Default::default()
                },
            )),
            IngestInputFormDescriptor::TarballFetch(input_bundle.tarball_fetch),
        ),
        (
            IngestOperationKind::VerifyReleaseAttestation,
            IngestInput::AttestationVerificationQuery(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides {
                    form_descriptor: Some(input_bundle.attestation_query),
                    ..Default::default()
                },
            )),
            IngestInputFormDescriptor::AttestationQuery(input_bundle.attestation_query),
        ),
        (
            IngestOperationKind::BindEscrowProvenance,
            IngestInput::EscrowProvenanceBindingInput(build_escrow_provenance_product(
                EscrowProvenanceProductConstructorParamsOverrides {
                    form_descriptor: Some(input_bundle.escrow_binding),
                    ..Default::default()
                },
            )),
            IngestInputFormDescriptor::EscrowBinding(input_bundle.escrow_binding),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(op, input, expected_form)| {
            let port_params = build_ingest_port_params(IngestPortParamsOverrides {
                plan_params: Some(build_ingest_stage_plan_params(
                    IngestStagePlanParamsOverrides {
                        operation_kind: Some(op),
                        ..Default::default()
                    },
                )),
            });
            (input.verify_for_port_params(port_params), expected_form)
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Ok(expected));
    }
} // ingest_input_verify_for_port_params_admits_matching_inputs_across_operations

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-VERIFY-OUTPUT-FORM-MISMATCH-OR-PROTOCOL-REFUSAL
/// Contract: IngestOutput::verify_for_port_params propagates protocol-form refusals and refuses mismatched operation arms, request-arm products wrapped in IngestOutput, and mismatched descriptor parameters with ReceiptFormMismatch on the output slot.
/// Arrange: IngestOutput values across protocol-error port_params, wrong-operation port_params, FetchRequest wrapped inside VerifiedUpstreamTarball, and differing scheme policy.
/// Act: call verify_for_port_params on each mismatched pairing.
/// Assert: protocol refusals propagate unchanged and descriptor mismatches return ReceiptFormMismatch { slot: IngestBoundarySlot::Output(output.output_slot()) }.
#[test]
fn ingest_output_verify_for_port_params_refuses_protocol_errors_and_mismatched_forms() {
    // Arrange
    let input_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let tarball_output = IngestOutput::VerifiedUpstreamTarball(build_upstream_tarball_product(
        UpstreamTarballProductConstructorParamsOverrides {
            form_descriptor: Some(output_bundle.verified_tarball),
            ..Default::default()
        },
    ));
    let request_wrapped_as_output = IngestOutput::VerifiedUpstreamTarball(
        build_upstream_tarball_product(UpstreamTarballProductConstructorParamsOverrides {
            form_descriptor: Some(input_bundle.tarball_fetch),
            ..Default::default()
        }),
    );
    let attestation_output = IngestOutput::ValidatedReleaseAttestation(
        build_release_attestation_product(ReleaseAttestationProductConstructorParamsOverrides {
            form_descriptor: Some(output_bundle.validated_attestation),
            ..Default::default()
        }),
    );

    let default_fetch_params = build_ingest_port_params(IngestPortParamsOverrides::default());
    let bad_commitment_params = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                ..Default::default()
            },
        )),
    });
    let bad_tls_params = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                tls_profile_form: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                ..Default::default()
            },
        )),
    });
    let pq_attestation_params = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                operation_kind: Some(IngestOperationKind::VerifyReleaseAttestation),
                scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
                ..Default::default()
            },
        )),
    });

    // Act
    let bad_commitment = tarball_output.verify_for_port_params(bad_commitment_params);
    let bad_tls = tarball_output.verify_for_port_params(bad_tls_params);
    let wrong_arm = attestation_output.verify_for_port_params(default_fetch_params);
    let wrong_direction = request_wrapped_as_output.verify_for_port_params(default_fetch_params);
    let wrong_policy = attestation_output.verify_for_port_params(pq_attestation_params);

    // Assert
    assert_eq!(
        bad_commitment,
        Err(IngestPortValidationError::NonCtMerkle512CommitmentScheme {
            actual_scheme: CommitmentSchemeId::Blake3Bao1k,
        })
    );
    assert_eq!(
        bad_tls,
        Err(IngestPortValidationError::DisallowedTlsProfile {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );
    assert_eq!(
        wrong_arm,
        Err(IngestPortValidationError::ReceiptFormMismatch {
            slot: IngestBoundarySlot::Output(IngestOutputSlot::ValidatedReleaseAttestation),
        })
    );
    assert_eq!(
        wrong_direction,
        Err(IngestPortValidationError::ReceiptFormMismatch {
            slot: IngestBoundarySlot::Output(IngestOutputSlot::VerifiedUpstreamTarball),
        })
    );
    assert_eq!(
        wrong_policy,
        Err(IngestPortValidationError::ReceiptFormMismatch {
            slot: IngestBoundarySlot::Output(IngestOutputSlot::ValidatedReleaseAttestation),
        })
    );
} // ingest_output_verify_for_port_params_refuses_protocol_errors_and_mismatched_forms

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-VERIFY-OUTPUT-FORM-VALID
/// Contract: IngestOutput::verify_for_port_params admits matching pre-decode output form descriptors across FetchUpstreamTarball, VerifyReleaseAttestation, and BindEscrowProvenance.
/// Arrange: matching (IngestOutput, IngestPortParams) pairs and independent expected IngestOutputFormDescriptor values for all three operations.
/// Act: invoke verify_for_port_params on each pair.
/// Assert: every call returns Ok(expected_form) matching the independent output form bundle descriptor for that operation.
#[test]
fn ingest_output_verify_for_port_params_admits_matching_outputs_across_operations() {
    // Arrange
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let cases = [
        (
            IngestOperationKind::FetchUpstreamTarball,
            IngestOutput::VerifiedUpstreamTarball(build_upstream_tarball_product(
                UpstreamTarballProductConstructorParamsOverrides {
                    form_descriptor: Some(output_bundle.verified_tarball),
                    ..Default::default()
                },
            )),
            IngestOutputFormDescriptor::VerifiedTarball(output_bundle.verified_tarball),
        ),
        (
            IngestOperationKind::VerifyReleaseAttestation,
            IngestOutput::ValidatedReleaseAttestation(build_release_attestation_product(
                ReleaseAttestationProductConstructorParamsOverrides {
                    form_descriptor: Some(output_bundle.validated_attestation),
                    ..Default::default()
                },
            )),
            IngestOutputFormDescriptor::ValidatedAttestation(output_bundle.validated_attestation),
        ),
        (
            IngestOperationKind::BindEscrowProvenance,
            IngestOutput::EscrowProvenanceRecord(build_escrow_provenance_product(
                EscrowProvenanceProductConstructorParamsOverrides {
                    form_descriptor: Some(output_bundle.escrow_record),
                    ..Default::default()
                },
            )),
            IngestOutputFormDescriptor::EscrowRecord(output_bundle.escrow_record),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(op, output, expected_form)| {
            let port_params = build_ingest_port_params(IngestPortParamsOverrides {
                plan_params: Some(build_ingest_stage_plan_params(
                    IngestStagePlanParamsOverrides {
                        operation_kind: Some(op),
                        ..Default::default()
                    },
                )),
            });
            (output.verify_for_port_params(port_params), expected_form)
        })
        .collect();

    // Assert
    for (actual, expected) in results {
        assert_eq!(actual, Ok(expected));
    }
} // ingest_output_verify_for_port_params_admits_matching_outputs_across_operations
