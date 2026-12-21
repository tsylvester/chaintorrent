//! Unit tests for boundary product and invocation envelope projections and secret-safe `KMAC256` fingerprinting in [`super`].

use std::collections::BTreeSet;

use boundary_wrappers::idempotency_primitives::IdempotencyPrimitiveError;
use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, SecretWrapperError, build_secret_wrapper,
};

use crate::declaration::{
    EscrowProvenanceProductConstructorParamsOverrides, IngestDeclarationError, IngestIdentifier,
    IngestInputFormBundleOverrides, IngestInputSlot, IngestOperationKind,
    IngestOutputFormBundleOverrides, IngestOutputSlot, IngestProductFingerprintParamsOverrides,
    MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES, ReleaseAttestationProductConstructorParamsOverrides,
    UpstreamTarballProductConstructorParamsOverrides, build_escrow_provenance_product,
    build_ingest_input_form_bundle, build_ingest_output_form_bundle,
    build_ingest_product_fingerprint_params, build_release_attestation_product,
    build_upstream_tarball_product,
};

use super::interface::{
    IngestInput, IngestInputFormDescriptor, IngestInvocationEnvelope, IngestOutput,
    IngestOutputFormDescriptor,
};
use super::mock::{IngestPortPayloadOverrides, build_ingest_port_payload};

/// Covers: FF-01, PC-02, BRANCH-BOUNDARY-PRODUCT-AND-ENVELOPE-PROJECTIONS
/// Contract: IngestInput, IngestOutput, and IngestInvocationEnvelope::Fresh project exact slots, operation kinds, pre-decode form descriptors, source identifiers, None single-use descriptors, and borrowed or moved inner inputs.
/// Arrange: all three IngestInput arms, all three IngestOutput arms, and IngestInvocationEnvelope::Fresh wrapping each input.
/// Act: invoke slot, operation_kind, form_descriptor, source_id, single_use_form_descriptor, and envelope input/into_input across all arms.
/// Assert: every projection matches the carried product wrapper without decoding private bytes and into_input yields the identical IngestInput.
#[test]
fn boundary_products_and_envelope_project_slots_operations_forms_and_inner_input() {
    // Arrange
    let input_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());

    let tarball_req =
        build_upstream_tarball_product(UpstreamTarballProductConstructorParamsOverrides {
            form_descriptor: Some(input_bundle.tarball_fetch),
            ..Default::default()
        });
    let attestation_query =
        build_release_attestation_product(ReleaseAttestationProductConstructorParamsOverrides {
            form_descriptor: Some(input_bundle.attestation_query),
            ..Default::default()
        });
    let escrow_binding =
        build_escrow_provenance_product(EscrowProvenanceProductConstructorParamsOverrides {
            form_descriptor: Some(input_bundle.escrow_binding),
            ..Default::default()
        });

    let verified_tarball =
        build_upstream_tarball_product(UpstreamTarballProductConstructorParamsOverrides {
            form_descriptor: Some(output_bundle.verified_tarball),
            ..Default::default()
        });
    let validated_attestation =
        build_release_attestation_product(ReleaseAttestationProductConstructorParamsOverrides {
            form_descriptor: Some(output_bundle.validated_attestation),
            ..Default::default()
        });
    let escrow_record =
        build_escrow_provenance_product(EscrowProvenanceProductConstructorParamsOverrides {
            form_descriptor: Some(output_bundle.escrow_record),
            ..Default::default()
        });

    let input_cases = [
        (
            IngestInput::TarballFetchRequest(tarball_req),
            IngestInputSlot::TarballFetchRequest,
            IngestOperationKind::FetchUpstreamTarball,
            IngestInputFormDescriptor::TarballFetch(input_bundle.tarball_fetch),
        ),
        (
            IngestInput::AttestationVerificationQuery(attestation_query),
            IngestInputSlot::AttestationVerificationQuery,
            IngestOperationKind::VerifyReleaseAttestation,
            IngestInputFormDescriptor::AttestationQuery(input_bundle.attestation_query),
        ),
        (
            IngestInput::EscrowProvenanceBindingInput(escrow_binding),
            IngestInputSlot::EscrowProvenanceBindingInput,
            IngestOperationKind::BindEscrowProvenance,
            IngestInputFormDescriptor::EscrowBinding(input_bundle.escrow_binding),
        ),
    ];

    let output_cases = [
        (
            IngestOutput::VerifiedUpstreamTarball(verified_tarball),
            IngestOutputSlot::VerifiedUpstreamTarball,
            IngestOperationKind::FetchUpstreamTarball,
            IngestOutputFormDescriptor::VerifiedTarball(output_bundle.verified_tarball),
        ),
        (
            IngestOutput::ValidatedReleaseAttestation(validated_attestation),
            IngestOutputSlot::ValidatedReleaseAttestation,
            IngestOperationKind::VerifyReleaseAttestation,
            IngestOutputFormDescriptor::ValidatedAttestation(output_bundle.validated_attestation),
        ),
        (
            IngestOutput::EscrowProvenanceRecord(escrow_record),
            IngestOutputSlot::EscrowProvenanceRecord,
            IngestOperationKind::BindEscrowProvenance,
            IngestOutputFormDescriptor::EscrowRecord(output_bundle.escrow_record),
        ),
    ];

    // Act
    let input_results: Vec<_> = input_cases
        .into_iter()
        .map(|(input, expected_slot, expected_op, expected_form)| {
            let direct = (
                input.input_slot(),
                input.operation_kind(),
                input.form_descriptor(),
                input.source_id(),
                input.single_use_form_descriptor(),
            );
            let envelope = IngestInvocationEnvelope::Fresh(input.clone());
            let env_proj = (
                envelope.input().clone(),
                envelope.input_slot(),
                envelope.operation_kind(),
                envelope.form_descriptor(),
                envelope.into_input(),
            );
            (
                input,
                direct,
                env_proj,
                expected_slot,
                expected_op,
                expected_form,
            )
        })
        .collect();
    let output_results: Vec<_> = output_cases
        .into_iter()
        .map(|(output, expected_slot, expected_op, expected_form)| {
            let direct = (
                output.output_slot(),
                output.operation_kind(),
                output.form_descriptor(),
                output.source_id(),
                output.single_use_form_descriptor(),
            );
            (direct, expected_slot, expected_op, expected_form)
        })
        .collect();

    // Assert
    for (
        input,
        (slot, op, form, source, single_use),
        (borrowed, env_slot, env_op, env_form, moved),
        expected_slot,
        expected_op,
        expected_form,
    ) in input_results
    {
        assert_eq!(slot, expected_slot);
        assert_eq!(op, expected_op);
        assert_eq!(form, expected_form);
        assert_eq!(source, IngestIdentifier::Npm);
        assert_eq!(single_use, None);
        assert_eq!(borrowed, input);
        assert_eq!(env_slot, expected_slot);
        assert_eq!(env_op, expected_op);
        assert_eq!(env_form, expected_form);
        assert_eq!(moved, input);
    }

    for ((slot, op, form, source, single_use), expected_slot, expected_op, expected_form) in
        output_results
    {
        assert_eq!(slot, expected_slot);
        assert_eq!(op, expected_op);
        assert_eq!(form, expected_form);
        assert_eq!(source, IngestIdentifier::Npm);
        assert_eq!(single_use, None);
    }
} // boundary_products_and_envelope_project_slots_operations_forms_and_inner_input

/// Covers: FF-01, PC-02, BRANCH-BOUNDARY-PRODUCT-FINGERPRINT-REFUSAL
/// Contract: fingerprint on IngestInput, IngestOutput, IngestInvocationEnvelope, and IngestPortPayload surfaces IngestDeclarationError unchanged on overlong context or empty digest_key.
/// Arrange: IngestInput, IngestOutput, IngestInvocationEnvelope, and IngestPortPayload paired with overlong context bytes, empty digest_key without secret, and empty digest_key with SecretWrapper.
/// Act: call fingerprint across all four surfaces with each invalid parameter configuration.
/// Assert: overlong context returns FingerprintContextExceedsMaximum, empty digest_key without secret returns IdempotencyPrimitive(EmptyFingerprintDigestKey), and empty digest_key with secret returns SecretWrapper(EmptyDigestKey).
#[test]
fn boundary_fingerprint_surfaces_declaration_errors_for_overlong_context_and_empty_key() {
    // Arrange
    let payload = build_ingest_port_payload(IngestPortPayloadOverrides::default());
    let envelope = payload.envelope.clone();
    let input = envelope.input().clone();
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let output = IngestOutput::VerifiedUpstreamTarball(build_upstream_tarball_product(
        UpstreamTarballProductConstructorParamsOverrides {
            form_descriptor: Some(output_bundle.verified_tarball),
            ..Default::default()
        },
    ));
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let overlong_context = vec![0x42_u8; MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES.saturating_add(1)];
    let overlong_params = build_ingest_product_fingerprint_params(
        None,
        IngestProductFingerprintParamsOverrides {
            context: Some(&overlong_context),
            ..Default::default()
        },
    );
    let empty_key_no_secret = build_ingest_product_fingerprint_params(
        None,
        IngestProductFingerprintParamsOverrides {
            digest_key: Some(&[]),
            ..Default::default()
        },
    );
    let empty_key_with_secret = build_ingest_product_fingerprint_params(
        Some(&secret),
        IngestProductFingerprintParamsOverrides {
            digest_key: Some(&[]),
            ..Default::default()
        },
    );

    // Act
    let overlong_input = input.fingerprint(overlong_params);
    let overlong_output = output.fingerprint(overlong_params);
    let overlong_envelope = envelope.fingerprint(overlong_params);
    let overlong_payload = payload.fingerprint(overlong_params);
    let empty_key_input = input.fingerprint(empty_key_no_secret);
    let empty_key_payload = payload.fingerprint(empty_key_with_secret);

    // Assert
    let expected_overlong = Err(IngestDeclarationError::FingerprintContextExceedsMaximum {
        actual_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES.saturating_add(1),
        max_bytes: MAX_PRODUCT_FINGERPRINT_CONTEXT_BYTES,
    });
    assert_eq!(overlong_input, expected_overlong);
    assert_eq!(overlong_output, expected_overlong);
    assert_eq!(overlong_envelope, expected_overlong);
    assert_eq!(overlong_payload, expected_overlong);
    assert_eq!(
        empty_key_input,
        Err(IngestDeclarationError::IdempotencyPrimitive(
            IdempotencyPrimitiveError::EmptyFingerprintDigestKey
        ))
    );
    assert_eq!(
        empty_key_payload,
        Err(IngestDeclarationError::SecretWrapper(
            SecretWrapperError::EmptyDigestKey
        ))
    );
} // boundary_fingerprint_surfaces_declaration_errors_for_overlong_context_and_empty_key

/// Covers: FF-01, PC-02, BRANCH-BOUNDARY-PRODUCT-FINGERPRINT-SUCCESS
/// Contract: fingerprint on IngestInput, IngestOutput, IngestInvocationEnvelope, and IngestPortPayload delegates to the carried product wrapper's KMAC256 fingerprinter and distinguishes product arms, contexts, and secrets deterministically.
/// Arrange: all three IngestInput arms, all three IngestOutput arms, matching envelope and payload, and both None and Some(&SecretWrapper) fingerprint parameters.
/// Act: compute fingerprints across every arm, envelope, payload, alternate context, and secret binding.
/// Assert: every call returns Ok(InputFingerprint), payload/envelope/input digests agree identically, and distinct arms, contexts, and secrets yield distinct fingerprints.
#[test]
fn boundary_fingerprint_delegates_deterministically_and_distinguishes_arms_contexts_and_secrets() {
    // Arrange
    let input_bundle = build_ingest_input_form_bundle(IngestInputFormBundleOverrides::default());
    let output_bundle = build_ingest_output_form_bundle(IngestOutputFormBundleOverrides::default());
    let tarball_input = IngestInput::TarballFetchRequest(build_upstream_tarball_product(
        UpstreamTarballProductConstructorParamsOverrides {
            form_descriptor: Some(input_bundle.tarball_fetch),
            ..Default::default()
        },
    ));
    let attestation_input = IngestInput::AttestationVerificationQuery(
        build_release_attestation_product(ReleaseAttestationProductConstructorParamsOverrides {
            form_descriptor: Some(input_bundle.attestation_query),
            ..Default::default()
        }),
    );
    let escrow_input = IngestInput::EscrowProvenanceBindingInput(build_escrow_provenance_product(
        EscrowProvenanceProductConstructorParamsOverrides {
            form_descriptor: Some(input_bundle.escrow_binding),
            ..Default::default()
        },
    ));
    let tarball_output = IngestOutput::VerifiedUpstreamTarball(build_upstream_tarball_product(
        UpstreamTarballProductConstructorParamsOverrides {
            form_descriptor: Some(output_bundle.verified_tarball),
            ..Default::default()
        },
    ));
    let attestation_output = IngestOutput::ValidatedReleaseAttestation(
        build_release_attestation_product(ReleaseAttestationProductConstructorParamsOverrides {
            form_descriptor: Some(output_bundle.validated_attestation),
            ..Default::default()
        }),
    );
    let escrow_output = IngestOutput::EscrowProvenanceRecord(build_escrow_provenance_product(
        EscrowProvenanceProductConstructorParamsOverrides {
            form_descriptor: Some(output_bundle.escrow_record),
            ..Default::default()
        },
    ));
    let envelope = IngestInvocationEnvelope::Fresh(tarball_input.clone());
    let payload = build_ingest_port_payload(IngestPortPayloadOverrides {
        envelope: Some(envelope.clone()),
        ..Default::default()
    });
    let secret = build_secret_wrapper(SecretWrapperConstructorParamsOverrides::default());
    let base_params = build_ingest_product_fingerprint_params(
        None,
        IngestProductFingerprintParamsOverrides::default(),
    );
    let alt_context_params = build_ingest_product_fingerprint_params(
        None,
        IngestProductFingerprintParamsOverrides {
            context: Some(b"alternate-ingest-port-context"),
            ..Default::default()
        },
    );
    let secret_params = build_ingest_product_fingerprint_params(
        Some(&secret),
        IngestProductFingerprintParamsOverrides::default(),
    );

    // Act
    let fp_tarball_in = tarball_input.fingerprint(base_params);
    let fp_envelope = envelope.fingerprint(base_params);
    let fp_payload = payload.fingerprint(base_params);
    let fp_attest_in = attestation_input.fingerprint(base_params);
    let fp_escrow_in = escrow_input.fingerprint(base_params);
    let fp_tarball_out = tarball_output.fingerprint(base_params);
    let fp_attest_out = attestation_output.fingerprint(base_params);
    let fp_escrow_out = escrow_output.fingerprint(base_params);
    let fp_alt_ctx = payload.fingerprint(alt_context_params);
    let fp_secret = payload.fingerprint(secret_params);
    let fp_secret_repeat = tarball_input.fingerprint(secret_params);

    // Assert
    assert!(fp_tarball_in.is_ok());
    assert_eq!(fp_payload, fp_tarball_in);
    assert_eq!(fp_envelope, fp_tarball_in);
    assert!(fp_attest_in.is_ok());
    assert!(fp_escrow_in.is_ok());
    assert!(fp_tarball_out.is_ok());
    assert!(fp_attest_out.is_ok());
    assert!(fp_escrow_out.is_ok());
    assert!(fp_alt_ctx.is_ok());
    assert!(fp_secret.is_ok());
    assert_eq!(fp_secret, fp_secret_repeat);

    let distinct: BTreeSet<_> = [
        fp_tarball_in,
        fp_attest_in,
        fp_escrow_in,
        fp_tarball_out,
        fp_attest_out,
        fp_escrow_out,
        fp_alt_ctx,
        fp_secret,
    ]
    .into_iter()
    .flatten()
    .collect();
    assert_eq!(distinct.len(), 8);
} // boundary_fingerprint_delegates_deterministically_and_distinguishes_arms_contexts_and_secrets
