//! Unit tests for [`super::IngestPortParams`] expected slot/form projections, protocol-form validation, and attestation signature-scheme policy checks.

use protocol_products::deployment_identity::{
    DeploymentIdFormDescriptor, ParameterSetDigestFormDescriptor,
};
use protocol_products::key_commitment::{SignatureSchemeId, TlsProfileDescriptorFormDescriptor};
use protocol_products::merkle_commitment::CommitmentSchemeId;

use crate::declaration::{
    IngestAttestationSchemePolicy, IngestIdentifier, IngestInputFormBundleOverrides,
    IngestInputSlot, IngestOperationKind, IngestOutputFormBundleOverrides, IngestOutputSlot,
    IngestStagePlanParamsOverrides, build_ingest_input_form_bundle,
    build_ingest_output_form_bundle, build_ingest_stage_plan_params,
};

use super::interface::{
    IngestInputFormDescriptor, IngestOutputFormDescriptor, IngestPortValidationError,
};
use super::mock::{IngestPortParamsOverrides, build_ingest_port_params};

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-PORT-PARAMS-EXPECTED-SLOTS-AND-FORMS
/// Contract: IngestPortParams projects operation_kind, source_id, identity forms, expected input/output slots, and expected input/output form descriptors deterministically from plan_params across all three operations.
/// Arrange: three IngestPortParams values for FetchUpstreamTarball, VerifyReleaseAttestation, and BindEscrowProvenance alongside matching default form bundles.
/// Act: query operation_kind, source_id, deployment_id_form, parameter_set_form, expected_input_slot, expected_output_slot, expected_input_form, and expected_output_form.
/// Assert: every projection matches the declared bundle descriptors and slots for each operation kind.
#[test]
fn port_params_projects_expected_slots_forms_and_identity_descriptors() {
    // Arrange
    let input_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let cases = [
        (
            IngestOperationKind::FetchUpstreamTarball,
            IngestInputSlot::TarballFetchRequest,
            IngestOutputSlot::VerifiedUpstreamTarball,
            IngestInputFormDescriptor::TarballFetch(input_bundle.tarball_fetch),
            IngestOutputFormDescriptor::VerifiedTarball(output_bundle.verified_tarball),
        ),
        (
            IngestOperationKind::VerifyReleaseAttestation,
            IngestInputSlot::AttestationVerificationQuery,
            IngestOutputSlot::ValidatedReleaseAttestation,
            IngestInputFormDescriptor::AttestationQuery(input_bundle.attestation_query),
            IngestOutputFormDescriptor::ValidatedAttestation(output_bundle.validated_attestation),
        ),
        (
            IngestOperationKind::BindEscrowProvenance,
            IngestInputSlot::EscrowProvenanceBindingInput,
            IngestOutputSlot::EscrowProvenanceRecord,
            IngestInputFormDescriptor::EscrowBinding(input_bundle.escrow_binding),
            IngestOutputFormDescriptor::EscrowRecord(output_bundle.escrow_record),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .iter()
        .map(|(op, _, _, _, _)| {
            let params = build_ingest_port_params(IngestPortParamsOverrides {
                plan_params: Some(build_ingest_stage_plan_params(
                    IngestStagePlanParamsOverrides {
                        operation_kind: Some(*op),
                        ..Default::default()
                    },
                )),
            });
            (
                params.operation_kind(),
                params.source_id(),
                params.deployment_id_form(),
                params.parameter_set_form(),
                params.expected_input_slot(),
                params.expected_output_slot(),
                params.expected_input_form(),
                params.expected_output_form(),
            )
        })
        .collect();

    // Assert
    for (
        (op, source, dep_form, param_form, in_slot, out_slot, in_form, out_form),
        (expected_op, expected_in_slot, expected_out_slot, expected_in_form, expected_out_form),
    ) in results.into_iter().zip(cases)
    {
        assert_eq!(op, expected_op);
        assert_eq!(source, IngestIdentifier::Npm);
        assert_eq!(dep_form, DeploymentIdFormDescriptor::CanonicalBytes64);
        assert_eq!(
            param_form,
            ParameterSetDigestFormDescriptor::CanonicalBytes64
        );
        assert_eq!(in_slot, expected_in_slot);
        assert_eq!(out_slot, expected_out_slot);
        assert_eq!(in_form, expected_in_form);
        assert_eq!(out_form, expected_out_form);
    }
} // port_params_projects_expected_slots_forms_and_identity_descriptors

/// Covers: FF-01, PC-02, BRANCH-PORT-PARAMS-NON-CT-MERKLE-COMMITMENT-REFUSAL
/// Contract: IngestPortParams::validate_protocol_forms refuses non-CtMerkle512_4kV1 commitment schemes ahead of payload decoding.
/// Arrange: IngestPortParams carrying CommitmentSchemeId::Blake3Bao1k (both with valid WebPkiBrowserEndpoint and with disallowed PinnedMlDsa87Channel).
/// Act: invoke validate_protocol_forms on both instances.
/// Assert: both return Err(IngestPortValidationError::NonCtMerkle512CommitmentScheme { actual_scheme: CommitmentSchemeId::Blake3Bao1k }).
#[test]
fn port_params_validate_protocol_forms_refuses_non_ct_merkle_512_commitment_scheme() {
    // Arrange
    let bad_scheme_only = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                ..Default::default()
            },
        )),
    });
    let bad_scheme_and_tls = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                commitment_scheme: Some(CommitmentSchemeId::Blake3Bao1k),
                tls_profile_form: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                ..Default::default()
            },
        )),
    });

    // Act
    let first = bad_scheme_only.validate_protocol_forms();
    let second = bad_scheme_and_tls.validate_protocol_forms();

    // Assert
    let expected = Err(IngestPortValidationError::NonCtMerkle512CommitmentScheme {
        actual_scheme: CommitmentSchemeId::Blake3Bao1k,
    });
    assert_eq!(first, expected);
    assert_eq!(second, expected);
} // port_params_validate_protocol_forms_refuses_non_ct_merkle_512_commitment_scheme

/// Covers: FF-01, BRANCH-PORT-PARAMS-DISALLOWED-TLS-PROFILE-REFUSAL
/// Contract: IngestPortParams::validate_protocol_forms refuses non-WebPkiBrowserEndpoint TLS profiles when commitment_scheme is CtMerkle512_4kV1.
/// Arrange: IngestPortParams carrying CtMerkle512_4kV1 and TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel.
/// Act: invoke validate_protocol_forms.
/// Assert: returns Err(IngestPortValidationError::DisallowedTlsProfile { actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel }).
#[test]
fn port_params_validate_protocol_forms_refuses_disallowed_tls_profile() {
    // Arrange
    let params = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                commitment_scheme: Some(CommitmentSchemeId::CtMerkle512_4kV1),
                tls_profile_form: Some(TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel),
                ..Default::default()
            },
        )),
    });

    // Act
    let result = params.validate_protocol_forms();

    // Assert
    assert_eq!(
        result,
        Err(IngestPortValidationError::DisallowedTlsProfile {
            actual_form: TlsProfileDescriptorFormDescriptor::PinnedMlDsa87Channel,
        })
    );
} // port_params_validate_protocol_forms_refuses_disallowed_tls_profile

/// Covers: FF-01, PC-02, LC08, S30, BRANCH-PORT-PARAMS-PROTOCOL-FORMS-VALID
/// Contract: IngestPortParams::validate_protocol_forms admits CtMerkle512_4kV1 paired with WebPkiBrowserEndpoint and returns the expected output form descriptor across every operation.
/// Arrange: valid IngestPortParams for FetchUpstreamTarball, VerifyReleaseAttestation, and BindEscrowProvenance paired with independent expected output form descriptors.
/// Act: invoke validate_protocol_forms on each instance.
/// Assert: each returns Ok(expected_output) matching the independent output form bundle descriptor for that operation.
#[test]
fn port_params_validate_protocol_forms_admits_valid_protocol_forms() {
    // Arrange
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let cases = [
        (
            IngestOperationKind::FetchUpstreamTarball,
            IngestOutputFormDescriptor::VerifiedTarball(output_bundle.verified_tarball),
        ),
        (
            IngestOperationKind::VerifyReleaseAttestation,
            IngestOutputFormDescriptor::ValidatedAttestation(output_bundle.validated_attestation),
        ),
        (
            IngestOperationKind::BindEscrowProvenance,
            IngestOutputFormDescriptor::EscrowRecord(output_bundle.escrow_record),
        ),
    ];

    // Act
    let results: Vec<_> = cases
        .into_iter()
        .map(|(op, expected_output)| {
            let params = build_ingest_port_params(IngestPortParamsOverrides {
                plan_params: Some(build_ingest_stage_plan_params(
                    IngestStagePlanParamsOverrides {
                        operation_kind: Some(op),
                        ..Default::default()
                    },
                )),
            });
            (params.validate_protocol_forms(), expected_output)
        })
        .collect();

    // Assert
    for (checked, expected_output) in results {
        assert_eq!(checked, Ok(expected_output));
    }
} // port_params_validate_protocol_forms_admits_valid_protocol_forms

/// Covers: LC08, S30, BRANCH-VERIFY-ATTESTATION-SCHEME-DISALLOWED
/// Contract: IngestPortParams::verify_attestation_scheme refuses EcdsaP384 under EcdsaP256Only and protocol-owned schemes under every policy.
/// Arrange: IngestPortParams under EcdsaP256Only and under EcdsaP256OrP384.
/// Act: verify EcdsaP384 and MlDsa87 under EcdsaP256Only, and MlDsa87 under EcdsaP256OrP384.
/// Assert: each returns Err(IngestPortValidationError::DisallowedAttestationScheme { policy, scheme_id }).
#[test]
fn port_params_verify_attestation_scheme_refuses_disallowed_schemes() {
    // Arrange
    let p256_only = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256Only),
                ..Default::default()
            },
        )),
    });
    let p256_or_p384 = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
                ..Default::default()
            },
        )),
    });

    // Act
    let p384_under_base = p256_only.verify_attestation_scheme(SignatureSchemeId::EcdsaP384);
    let mldsa_under_base = p256_only.verify_attestation_scheme(SignatureSchemeId::MlDsa87);
    let mldsa_under_pq = p256_or_p384.verify_attestation_scheme(SignatureSchemeId::MlDsa87);

    // Assert
    assert_eq!(
        p384_under_base,
        Err(IngestPortValidationError::DisallowedAttestationScheme {
            policy: IngestAttestationSchemePolicy::EcdsaP256Only,
            scheme_id: SignatureSchemeId::EcdsaP384,
        })
    );
    assert_eq!(
        mldsa_under_base,
        Err(IngestPortValidationError::DisallowedAttestationScheme {
            policy: IngestAttestationSchemePolicy::EcdsaP256Only,
            scheme_id: SignatureSchemeId::MlDsa87,
        })
    );
    assert_eq!(
        mldsa_under_pq,
        Err(IngestPortValidationError::DisallowedAttestationScheme {
            policy: IngestAttestationSchemePolicy::EcdsaP256OrP384,
            scheme_id: SignatureSchemeId::MlDsa87,
        })
    );
} // port_params_verify_attestation_scheme_refuses_disallowed_schemes

/// Covers: LC08, S30, BRANCH-VERIFY-ATTESTATION-SCHEME-ADMITTED
/// Contract: IngestPortParams::verify_attestation_scheme admits EcdsaP256 under EcdsaP256Only and both EcdsaP256 and EcdsaP384 under EcdsaP256OrP384.
/// Arrange: IngestPortParams under EcdsaP256Only and under EcdsaP256OrP384.
/// Act: verify EcdsaP256 under EcdsaP256Only, and EcdsaP256 and EcdsaP384 under EcdsaP256OrP384.
/// Assert: each admitted call returns Ok(scheme_id).
#[test]
fn port_params_verify_attestation_scheme_admits_configured_schemes() {
    // Arrange
    let p256_only = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256Only),
                ..Default::default()
            },
        )),
    });
    let p256_or_p384 = build_ingest_port_params(IngestPortParamsOverrides {
        plan_params: Some(build_ingest_stage_plan_params(
            IngestStagePlanParamsOverrides {
                scheme_policy: Some(IngestAttestationSchemePolicy::EcdsaP256OrP384),
                ..Default::default()
            },
        )),
    });

    // Act
    let base_p256 = p256_only.verify_attestation_scheme(SignatureSchemeId::EcdsaP256);
    let pq_p256 = p256_or_p384.verify_attestation_scheme(SignatureSchemeId::EcdsaP256);
    let pq_p384 = p256_or_p384.verify_attestation_scheme(SignatureSchemeId::EcdsaP384);

    // Assert
    assert_eq!(base_p256, Ok(SignatureSchemeId::EcdsaP256));
    assert_eq!(pq_p256, Ok(SignatureSchemeId::EcdsaP256));
    assert_eq!(pq_p384, Ok(SignatureSchemeId::EcdsaP384));
} // port_params_verify_attestation_scheme_admits_configured_schemes
