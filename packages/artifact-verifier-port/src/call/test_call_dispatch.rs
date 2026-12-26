//! Unit tests covering port-dispatch error propagation and verified attestation emission of [`super::call_artifact_verifier`].

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    PqKeyCommitmentConstructorParamsOverrides, build_handshake_key_commitment,
    build_handshake_key_commitment_view, build_pq_key_commitment,
};

use crate::declaration::{
    ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides,
    ArtifactVerifierPlanParamsConstructorParamsOverrides, NativeArtifactRole,
    RotationAnchorRequirement, SignedArtifactBundleConstructorParamsOverrides,
    SignedArtifactBundleViewOverrides, SingleUseTicketRequirement,
    VerifiedArtifactAttestationFormDescriptor, build_artifact_verifier_input,
    build_artifact_verifier_plan_params, build_signed_artifact_bundle,
    build_signed_artifact_bundle_view,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, build_artifact_verifier_error,
};
use crate::port::IArtifactVerifierPort;

use super::test_harness::{
    ACTIVE_SIGNER_BYTE, ConfigurableTestPort, EXPECTED_SUITE_DIGEST_BYTE, TestPortError,
    TestPortFault, poll_send_future,
};
use super::{
    ArtifactVerifierCallDepsConstructorParamsOverrides, ArtifactVerifierCallParamsOverrides,
    ArtifactVerifierCallPayloadOverrides, RegisteredArtifactVerifierMemberOverrides,
    build_artifact_verifier_call_deps, build_artifact_verifier_call_params,
    build_artifact_verifier_call_payload, build_registered_artifact_verifier_member,
    call_artifact_verifier,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CALL-PORT-ERROR-PROPAGATED@v4
/// Contract: when acceptance passes and `IArtifactVerifierPort::verify_artifact` returns `Err(port_error)`, `call_artifact_verifier` propagates `port_error` completely unchanged.
/// Arrange: `Sigstore` deps whose port returns `TestPortError { code: 404 }` under `PreEffectFailure` preserving the supplied `VerificationSecret` ticket.
/// Act: invoke `call_artifact_verifier` and poll to completion.
/// Assert: port call count is `1`, returned error equals the exact `ArtifactVerifierError`, `downcast_member_source_ref::<TestPortError>` returns `Some(&TestPortError { code: 404 })`, and ticket bytes survive intact.
#[test]
fn call_propagates_port_error_and_member_source_unchanged() {
    // Arrange
    let port = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::ForcePreEffectFailure { code: 404 },
    ));
    let port_dyn: Arc<dyn IArtifactVerifierPort> = Arc::<ConfigurableTestPort>::clone(&port);
    let deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                build_registered_artifact_verifier_member(
                    port_dyn,
                    RegisteredArtifactVerifierMemberOverrides::default(),
                ),
            )])),
        });
    let secret_bytes = b"PORT_ERR_SEC_16!";
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: secret_bytes.len(),
    };
    let params = build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides {
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
        input: Some(build_artifact_verifier_input(
            ArtifactVerifierInputOverrides {
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(secret_bytes.to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let result = poll_send_future(call_artifact_verifier(&deps, params, payload));

    // Assert
    assert_eq!(port.call_count(), 1);
    let err = result.expect_err("port error must propagate");
    let expected_ticket = build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
        form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
            SecretWrapperConstructorParamsOverrides {
                form_descriptor: Some(secret_form),
                secret_bytes: Some(secret_bytes.to_vec()),
            },
        ))),
    });
    let expected = build_artifact_verifier_error(ArtifactVerifierErrorConstructorParamsOverrides {
        disposition: Some(ArtifactVerifierDisposition::PreEffectFailure),
        cause: Some(ArtifactVerifierErrorCause::MemberSource {
            verifier: ArtifactVerifierIdentifier::Sigstore,
            source: Box::new(TestPortError { code: 404 }),
        }),
        unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
            SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(SingleUseFormDescriptor::Unscoped { secret_form }),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(secret_bytes.to_vec()),
                    },
                ))),
            },
        ))),
    });
    assert_eq!(err, expected);
    assert_eq!(
        err.disposition(),
        ArtifactVerifierDisposition::PreEffectFailure
    );
    assert_eq!(
        err.downcast_member_source_ref::<TestPortError>(),
        Some(&TestPortError { code: 404 })
    );
    let recovered = err
        .split_unconsumed_single_use_ticket()
        .unconsumed_single_use_ticket
        .expect("ticket preserved on port failure");
    assert_eq!(recovered, expected_ticket);
    assert_eq!(recovered.expose_secret_bytes(), secret_bytes);
} // call_propagates_port_error_and_member_source_unchanged

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, S30@v3, BRANCH-CALL-VERIFIED-ATTESTATION-EMITTED@v3
/// Contract: when acceptance and port verification succeed across a `Send` async suspension point, `call_artifact_verifier` returns the verified `ArtifactVerifierOutput` directly with committed single-use receipt.
/// Arrange: `Sigstore` deps configured with `YieldOnceBeforeSuccess`, `AtomicUpdatePackage` plan requiring `MlDsa87` rotation anchor and `VerificationSecret` ticket.
/// Act: invoke `call_artifact_verifier` and poll its `Send` future across `Poll::Pending` to `Poll::Ready`.
/// Assert: port call count is `1`, output emits `AtomicUpgradeCutover`, and `single_use_commit_receipt` records `OutputEmission`.
#[test]
fn call_emits_verified_attestation_across_send_async_yield() {
    // Arrange
    let port = Arc::new(ConfigurableTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
        TestPortFault::YieldOnceBeforeSuccess,
    ));
    let port_dyn: Arc<dyn IArtifactVerifierPort> = Arc::<ConfigurableTestPort>::clone(&port);
    let deps =
        build_artifact_verifier_call_deps(ArtifactVerifierCallDepsConstructorParamsOverrides {
            members: Some(BTreeMap::from([(
                ArtifactVerifierIdentifier::Sigstore,
                build_registered_artifact_verifier_member(
                    port_dyn,
                    RegisteredArtifactVerifierMemberOverrides::default(),
                ),
            )])),
        });
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let expected_ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let params = build_artifact_verifier_call_params(ArtifactVerifierCallParamsOverrides {
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                expected_artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
                rotation_anchor_policy: Some(
                    RotationAnchorRequirement::RequireInitialOrRotatedMlDsa87,
                ),
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let payload = build_artifact_verifier_call_payload(ArtifactVerifierCallPayloadOverrides {
        input: Some(build_artifact_verifier_input(
            ArtifactVerifierInputOverrides {
                signed_bundle: Some(build_signed_artifact_bundle(
                    SignedArtifactBundleConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_signed_artifact_bundle_view(
                            SignedArtifactBundleViewOverrides {
                                artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
                                ..Default::default()
                            },
                        )),
                    },
                )),
                compatibility_suite: Some(build_compatibility_suite_id(
                    CompatibilitySuiteIdConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_compatibility_suite_id_view(
                            CompatibilitySuiteIdViewOverrides {
                                bytes: Some([EXPECTED_SUITE_DIGEST_BYTE; BYTES64_IDENTIFIER_BYTES]),
                            },
                        )),
                    },
                )),
                signer_key_commitment: Some(build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides {
                        form_descriptor: None,
                        view: Some(build_handshake_key_commitment_view(
                            HandshakeKeyCommitmentViewOverrides {
                                scheme_id: None,
                                commitment: Some([ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                            },
                        )),
                    },
                )),
                rotation_anchor: Some(Some(build_pq_key_commitment(
                    PqKeyCommitmentConstructorParamsOverrides::default(),
                ))),
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(expected_ticket_form),
                        material: None,
                    },
                ))),
                ..Default::default()
            },
        )),
        ..Default::default()
    });

    // Act
    let result = poll_send_future(call_artifact_verifier(&deps, params, payload));

    // Assert
    assert_eq!(port.call_count(), 1);
    let output = result.expect("verified attestation must succeed");
    assert_eq!(
        output.output_forms().attestation_form,
        VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover
    );
    let receipt = output
        .single_use_commit_receipt
        .expect("single-use ticket must be committed");
    assert_eq!(receipt.form_descriptor, expected_ticket_form);
    assert_eq!(receipt.commit_mode, SingleUseCommitMode::OutputEmission);
} // call_emits_verified_attestation_across_send_async_yield
