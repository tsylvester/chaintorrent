//! Unit tests for target OS/CPU matrix, monotonic release-version downgrade refusal (`IC-02`), and signing-key rotation validity windows versus unconditional revocation refusal (`XA-08`) across [`super::IArtifactVerifierPort`].

use std::collections::BTreeMap;
use std::sync::Arc;

use boundary_wrappers::secret_wrapper::{
    SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseCommitMode, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    CompatibilitySuiteIdConstructorParamsOverrides, CompatibilitySuiteIdViewOverrides,
    build_compatibility_suite_id, build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    build_handshake_key_commitment, build_handshake_key_commitment_view,
};

use crate::declaration::{
    ArtifactProvenanceBundleConstructorParamsOverrides, ArtifactProvenanceBundleViewOverrides,
    ArtifactReleaseVersionConstructorParamsOverrides, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides,
    ArtifactVerifierPlanParamsConstructorParamsOverrides, DowngradeComparisonPolicy,
    NativeArtifactRole, SignedArtifactBundleConstructorParamsOverrides,
    SignedArtifactBundleViewOverrides, SignerKeyTrustRuleConstructorParamsOverrides,
    SignerKeyTrustRuleSpec, SigningKeyLifecycleState, SingleUseTicketRequirement,
    TrustedSignerKeyIdConstructorParamsOverrides, VerifiedArtifactAttestationFormDescriptor,
    VerifiedArtifactAttestationReceiptParamsOverrides, build_artifact_provenance_bundle,
    build_artifact_provenance_bundle_view, build_artifact_release_version,
    build_artifact_verifier_input, build_artifact_verifier_plan_params,
    build_signed_artifact_bundle, build_signed_artifact_bundle_view, build_signer_key_trust_rule,
    build_trusted_signer_key_id, build_verified_artifact_attestation_receipt_params,
};
use crate::error::{
    ArtifactVerifierErrorCause, ArtifactVerifierErrorConstructorParamsOverrides,
    build_artifact_verifier_error,
};

use super::test_harness::{
    ACTIVE_SIGNER_COMMITMENT, BuiltMemberRefusalAssertion, EXPECTED_SUITE_DIGEST,
    PolicyEnforcingTestPort, RETIRED_SIGNER_COMMITMENT, REVOKED_SIGNER_COMMITMENT,
    TestAdapterMemberError, TestMemberFailureReason, UNKNOWN_SIGNER_COMMITMENT,
    VERIFICATION_SECRET_16_FORM, VERIFICATION_TICKET_16_FORM, assert_member_value_refusal,
    poll_ready_send_future,
};
use super::{
    ArtifactVerifierPortParamsOverrides, ArtifactVerifierPortPayloadOverrides,
    IArtifactVerifierPort, build_artifact_verifier_port_params,
    build_artifact_verifier_port_payload,
};

/// Covers: IC-02, S30@v2
/// Contract: target OS, CPU architecture, artifact role, update channel, and release-version downgrade mismatches are refused fail-closed with ValueRefusal, FetchAuthenticCompatibleArtifact recovery action, downcastable member source, and unconsumed SingleUseWrapper recovery.
/// Arrange: an Arc<dyn IArtifactVerifierPort> paired with a six-case table covering wrong target_os, wrong target_arch, wrong artifact_role, wrong update_channel, downgrade below floor under AllowSameVersionReinstall, and same-version under RequireStrictUpgrade.
/// Act: build the per-case refusal assertions and invoke verify_artifact for each case through assert_member_value_refusal.
/// Assert: every case equals its expected ArtifactVerifierError, reports FetchAuthenticCompatibleArtifact, downcasts to its expected TestAdapterMemberError, and splits out its exact unconsumed SingleUseWrapper ticket.
#[test]
fn target_matrix_and_downgrade_floor_refusals_fail_closed_and_recover_ticket() {
    // Arrange
    let port: Arc<dyn IArtifactVerifierPort> = Arc::new(PolicyEnforcingTestPort::new(
        ArtifactVerifierIdentifier::Sigstore,
    ));
    let installed_floor =
        build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
            major: Some(2),
            minor: Some(0),
            patch: Some(0),
            build_sequence: Some(50),
        });
    let lower_version =
        build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
            major: Some(1),
            minor: Some(9),
            patch: Some(9),
            build_sequence: Some(99),
        });
    let higher_version =
        build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
            major: Some(2),
            minor: Some(1),
            patch: Some(0),
            build_sequence: Some(1),
        });
    let reinstall_params =
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
            plan_params: Some(build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    installed_version_floor: Some(Some(installed_floor)),
                    downgrade_policy: Some(DowngradeComparisonPolicy::AllowSameVersionReinstall),
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    ..Default::default()
                },
            )),
        });
    let strict_upgrade_params =
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
            plan_params: Some(build_artifact_verifier_plan_params(
                ArtifactVerifierPlanParamsConstructorParamsOverrides {
                    installed_version_floor: Some(Some(installed_floor)),
                    downgrade_policy: Some(DowngradeComparisonPolicy::RequireStrictUpgrade),
                    single_use_ticket_policy: Some(
                        SingleUseTicketRequirement::RequireVerificationSecret,
                    ),
                    ..Default::default()
                },
            )),
        });
    let cases = [
        (
            "wrong_target_os",
            reinstall_params.clone(),
            SignedArtifactBundleViewOverrides {
                target_os: Some(ArtifactTargetOs::Macos),
                release_version: Some(higher_version),
                ..Default::default()
            },
            0xC1_u8,
            TestMemberFailureReason::TargetMatrixMismatch,
        ),
        (
            "wrong_target_arch",
            reinstall_params.clone(),
            SignedArtifactBundleViewOverrides {
                target_arch: Some(ArtifactTargetArchitecture::Aarch64),
                release_version: Some(higher_version),
                ..Default::default()
            },
            0xC2_u8,
            TestMemberFailureReason::TargetMatrixMismatch,
        ),
        (
            "wrong_artifact_role",
            reinstall_params.clone(),
            SignedArtifactBundleViewOverrides {
                artifact_role: Some(NativeArtifactRole::SystemInstaller),
                release_version: Some(higher_version),
                ..Default::default()
            },
            0xC3_u8,
            TestMemberFailureReason::TargetMatrixMismatch,
        ),
        (
            "wrong_update_channel",
            reinstall_params.clone(),
            SignedArtifactBundleViewOverrides {
                update_channel: Some(ArtifactUpdateChannel::Rehearsal),
                release_version: Some(higher_version),
                ..Default::default()
            },
            0xC4_u8,
            TestMemberFailureReason::TargetMatrixMismatch,
        ),
        (
            "downgrade_under_reinstall_policy",
            reinstall_params,
            SignedArtifactBundleViewOverrides {
                release_version: Some(lower_version),
                ..Default::default()
            },
            0xC5_u8,
            TestMemberFailureReason::ReleaseVersionDowngrade,
        ),
        (
            "same_version_under_strict_upgrade_policy",
            strict_upgrade_params,
            SignedArtifactBundleViewOverrides {
                release_version: Some(installed_floor),
                ..Default::default()
            },
            0xC6_u8,
            TestMemberFailureReason::ReleaseVersionDowngrade,
        ),
    ];

    // Act
    let assertions: Vec<_> = cases
        .into_iter()
        .map(
            |(case_name, params, bundle_ov, ticket_byte, expected_reason)| {
                let expected_member = TestAdapterMemberError {
                    verifier: ArtifactVerifierIdentifier::Sigstore,
                    reason: expected_reason,
                };
                BuiltMemberRefusalAssertion {
                    case_name,
                    params,
                    payload: build_artifact_verifier_port_payload(
                        ArtifactVerifierPortPayloadOverrides {
                            execution_context: None,
                            input: Some(build_artifact_verifier_input(
                                ArtifactVerifierInputOverrides {
                                    signed_bundle: Some(build_signed_artifact_bundle(
                                        SignedArtifactBundleConstructorParamsOverrides {
                                            form_descriptor: None,
                                            view: Some(build_signed_artifact_bundle_view(
                                                bundle_ov,
                                            )),
                                        },
                                    )),
                                    compatibility_suite: Some(build_compatibility_suite_id(
                                        CompatibilitySuiteIdConstructorParamsOverrides {
                                            form_descriptor: None,
                                            view: Some(build_compatibility_suite_id_view(
                                                CompatibilitySuiteIdViewOverrides {
                                                    bytes: Some(EXPECTED_SUITE_DIGEST),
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
                                                    commitment: Some(ACTIVE_SIGNER_COMMITMENT),
                                                },
                                            )),
                                        },
                                    )),
                                    single_use_ticket: Some(Some(build_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                                            material: Some(SingleUseMaterial::Secret(
                                                build_secret_wrapper(
                                                    SecretWrapperConstructorParamsOverrides {
                                                        form_descriptor: Some(
                                                            VERIFICATION_SECRET_16_FORM,
                                                        ),
                                                        secret_bytes: Some(vec![ticket_byte; 16]),
                                                    },
                                                ),
                                            )),
                                        },
                                    ))),
                                    ..Default::default()
                                },
                            )),
                        },
                    ),
                    expected_error: build_artifact_verifier_error(
                        ArtifactVerifierErrorConstructorParamsOverrides {
                            disposition: None,
                            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                                verifier: ArtifactVerifierIdentifier::Sigstore,
                                source: Box::new(expected_member),
                            }),
                            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                                secret_bytes: Some(vec![ticket_byte; 16]),
                                            },
                                        ),
                                    )),
                                },
                            ))),
                        },
                    ),
                    expected_member,
                    expected_recovered_ticket: build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                    secret_bytes: Some(vec![ticket_byte; 16]),
                                },
                            ))),
                        },
                    ),
                }
            },
        )
        .collect();

    // Assert
    for assertion in assertions {
        assert_member_value_refusal(port.as_ref(), assertion);
    }
} // target_matrix_and_downgrade_floor_refusals_fail_closed_and_recover_ticket

/// Covers: XA-08@v2, S30@v2
/// Contract: rotated historical keys remain verifiable strictly within their validity window emitting SigningKeyLifecycleState::RetiredHistorical, whereas revoked, pre-validity, post-retirement, and unrecognized signers are refused fail-closed with unconsumed SingleUseWrapper recovery.
/// Arrange: a trust store holding an Active key, a RetiredHistorical key valid over 1_700_000_000_000..=1_700_000_050_000, and a Revoked key, paired with an in-window historical payload and four refusal cases (SignerRevoked, ExceedsKeyRetirement, PrecedesKeyValidity, UnrecognizedSigner).
/// Act: invoke verify_artifact through &dyn IArtifactVerifierPort on the in-window historical payload and each refusal case.
/// Assert: the in-window historical call emits VerifiedArtifactAttestation carrying RetiredHistorical lifecycle and the retired signer key commitment and commits the ticket under OutputEmission, while all four refusal cases equal their expected ArtifactVerifierError, report FetchAuthenticCompatibleArtifact, downcast to their expected TestAdapterMemberError, and split out their exact unconsumed SingleUseWrapper tickets.
#[test]
fn historical_rotated_key_admitted_while_revoked_and_out_of_window_keys_refused() {
    // Arrange
    let concrete = PolicyEnforcingTestPort::new(ArtifactVerifierIdentifier::Sigstore);
    let port: &dyn IArtifactVerifierPort = &concrete;
    let trusted_signers = BTreeMap::from([
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                key_commitment: Some(ACTIVE_SIGNER_COMMITMENT),
                ..Default::default()
            }),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
                spec: Some(SignerKeyTrustRuleSpec::Active {
                    valid_from_unix_millis: 1_700_000_000_000,
                }),
            }),
        ),
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                key_commitment: Some(RETIRED_SIGNER_COMMITMENT),
                ..Default::default()
            }),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
                spec: Some(SignerKeyTrustRuleSpec::RetiredHistorical {
                    valid_from_unix_millis: 1_700_000_000_000,
                    retired_at_unix_millis: 1_700_000_050_000,
                }),
            }),
        ),
        (
            build_trusted_signer_key_id(TrustedSignerKeyIdConstructorParamsOverrides {
                key_commitment: Some(REVOKED_SIGNER_COMMITMENT),
                ..Default::default()
            }),
            build_signer_key_trust_rule(SignerKeyTrustRuleConstructorParamsOverrides {
                spec: Some(SignerKeyTrustRuleSpec::Revoked {
                    revoked_at_unix_millis: 1_700_000_010_000,
                }),
            }),
        ),
    ]);
    let params = build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
        plan_params: Some(build_artifact_verifier_plan_params(
            ArtifactVerifierPlanParamsConstructorParamsOverrides {
                trusted_signers: Some(trusted_signers),
                single_use_ticket_policy: Some(
                    SingleUseTicketRequirement::RequireVerificationSecret,
                ),
                ..Default::default()
            },
        )),
    });
    let refusal_cases = [
        (
            "revoked_key_refused_unconditionally",
            REVOKED_SIGNER_COMMITMENT,
            1_700_000_005_000_u64,
            0xD1_u8,
            TestMemberFailureReason::SignerRevoked,
        ),
        (
            "retired_key_post_retirement_refused",
            RETIRED_SIGNER_COMMITMENT,
            1_700_000_050_001_u64,
            0xD2_u8,
            TestMemberFailureReason::SigningTimeExceedsRetirement,
        ),
        (
            "retired_key_pre_validity_refused",
            RETIRED_SIGNER_COMMITMENT,
            1_699_999_999_999_u64,
            0xD3_u8,
            TestMemberFailureReason::SigningTimePrecedesValidity,
        ),
        (
            "unrecognized_signer_refused",
            UNKNOWN_SIGNER_COMMITMENT,
            1_700_000_025_000_u64,
            0xD4_u8,
            TestMemberFailureReason::UnrecognizedSigner,
        ),
    ];

    // Act
    let historical_outcome = poll_ready_send_future(port.verify_artifact(
        params.clone(),
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: None,
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    signed_bundle: Some(build_signed_artifact_bundle(
                        SignedArtifactBundleConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(build_signed_artifact_bundle_view(
                                SignedArtifactBundleViewOverrides {
                                    signer_key_commitment: Some(RETIRED_SIGNER_COMMITMENT),
                                    ..Default::default()
                                },
                            )),
                        },
                    )),
                    provenance_bundle: Some(build_artifact_provenance_bundle(
                        ArtifactProvenanceBundleConstructorParamsOverrides {
                            form_descriptor: None,
                            view: Some(build_artifact_provenance_bundle_view(
                                ArtifactProvenanceBundleViewOverrides {
                                    signed_at_unix_millis: Some(1_700_000_025_000),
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
                                    bytes: Some(EXPECTED_SUITE_DIGEST),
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
                                    commitment: Some(RETIRED_SIGNER_COMMITMENT),
                                },
                            )),
                        },
                    )),
                    single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                    secret_bytes: Some(vec![0xD0_u8; 16]),
                                },
                            ))),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        }),
    ));
    let refusal_assertions: Vec<_> = refusal_cases
        .into_iter()
        .map(
            |(case_name, signer_bytes, signed_at, ticket_byte, expected_reason)| {
                let expected_member = TestAdapterMemberError {
                    verifier: ArtifactVerifierIdentifier::Sigstore,
                    reason: expected_reason,
                };
                BuiltMemberRefusalAssertion {
                    case_name,
                    params: params.clone(),
                    payload: build_artifact_verifier_port_payload(
                        ArtifactVerifierPortPayloadOverrides {
                            execution_context: None,
                            input: Some(build_artifact_verifier_input(
                                ArtifactVerifierInputOverrides {
                                    signed_bundle: Some(build_signed_artifact_bundle(
                                        SignedArtifactBundleConstructorParamsOverrides {
                                            form_descriptor: None,
                                            view: Some(build_signed_artifact_bundle_view(
                                                SignedArtifactBundleViewOverrides {
                                                    signer_key_commitment: Some(signer_bytes),
                                                    ..Default::default()
                                                },
                                            )),
                                        },
                                    )),
                                    provenance_bundle: Some(build_artifact_provenance_bundle(
                                        ArtifactProvenanceBundleConstructorParamsOverrides {
                                            form_descriptor: None,
                                            view: Some(build_artifact_provenance_bundle_view(
                                                ArtifactProvenanceBundleViewOverrides {
                                                    signed_at_unix_millis: Some(signed_at),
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
                                                    bytes: Some(EXPECTED_SUITE_DIGEST),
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
                                                    commitment: Some(signer_bytes),
                                                },
                                            )),
                                        },
                                    )),
                                    single_use_ticket: Some(Some(build_single_use_wrapper(
                                        SingleUseWrapperConstructorParamsOverrides {
                                            form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                                            material: Some(SingleUseMaterial::Secret(
                                                build_secret_wrapper(
                                                    SecretWrapperConstructorParamsOverrides {
                                                        form_descriptor: Some(
                                                            VERIFICATION_SECRET_16_FORM,
                                                        ),
                                                        secret_bytes: Some(vec![ticket_byte; 16]),
                                                    },
                                                ),
                                            )),
                                        },
                                    ))),
                                    ..Default::default()
                                },
                            )),
                        },
                    ),
                    expected_error: build_artifact_verifier_error(
                        ArtifactVerifierErrorConstructorParamsOverrides {
                            disposition: None,
                            cause: Some(ArtifactVerifierErrorCause::MemberSource {
                                verifier: ArtifactVerifierIdentifier::Sigstore,
                                source: Box::new(expected_member),
                            }),
                            unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                                SingleUseWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                                    material: Some(SingleUseMaterial::Secret(
                                        build_secret_wrapper(
                                            SecretWrapperConstructorParamsOverrides {
                                                form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                                secret_bytes: Some(vec![ticket_byte; 16]),
                                            },
                                        ),
                                    )),
                                },
                            ))),
                        },
                    ),
                    expected_member,
                    expected_recovered_ticket: build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                    secret_bytes: Some(vec![ticket_byte; 16]),
                                },
                            ))),
                        },
                    ),
                }
            },
        )
        .collect();

    // Assert
    let historical_output = historical_outcome
        .expect_verified("historical signature within rotated key window must verify");
    let decoded_historical = historical_output
        .verified_attestation
        .decode_receipt(build_verified_artifact_attestation_receipt_params(
            VerifiedArtifactAttestationReceiptParamsOverrides {
                accepted_form: Some(
                    VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation,
                ),
            },
        ))
        .expect("historical attestation must decode");
    assert_eq!(
        decoded_historical.signer_lifecycle_state,
        SigningKeyLifecycleState::RetiredHistorical
    );
    assert_eq!(
        decoded_historical.verified_signer_key_commitment,
        RETIRED_SIGNER_COMMITMENT
    );
    assert_eq!(
        historical_output
            .single_use_commit_receipt
            .map(|r| r.commit_mode),
        Some(SingleUseCommitMode::OutputEmission)
    );
    for assertion in refusal_assertions {
        assert_member_value_refusal(port, assertion);
    }
} // historical_rotated_key_admitted_while_revoked_and_out_of_window_keys_refused
