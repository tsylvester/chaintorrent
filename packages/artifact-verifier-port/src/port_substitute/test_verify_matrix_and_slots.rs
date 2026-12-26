//! Unit tests for `IArtifactVerifierPort::verify_artifact` target-matrix, release-version floor, and cross-slot binding refusals.

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};
use protocol_products::deployment_identity::{
    BYTES64_IDENTIFIER_BYTES, CompatibilitySuiteIdConstructorParamsOverrides,
    CompatibilitySuiteIdViewOverrides, build_compatibility_suite_id,
    build_compatibility_suite_id_view,
};
use protocol_products::key_commitment::{
    HandshakeKeyCommitmentConstructorParamsOverrides, HandshakeKeyCommitmentViewOverrides,
    SignatureSchemeId, build_handshake_key_commitment, build_handshake_key_commitment_view,
};

use crate::declaration::{
    ArtifactReleaseVersionConstructorParamsOverrides, ArtifactTargetArchitecture, ArtifactTargetOs,
    ArtifactUpdateChannel, ArtifactVerifierIdentifier, ArtifactVerifierInputOverrides,
    ArtifactVerifierPlanParamsConstructorParamsOverrides, DowngradeComparisonPolicy,
    NativeArtifactRole, SingleUseTicketRequirement, build_artifact_release_version,
    build_artifact_verifier_input, build_artifact_verifier_plan_params,
};
use crate::error::{
    ArtifactVerifierDisposition, ArtifactVerifierErrorCause,
    ArtifactVerifierErrorConstructorParamsOverrides, ArtifactVerifierRecoveryAction,
    build_artifact_verifier_error,
};
use crate::port::{
    ArtifactVerifierPortParamsOverrides, ArtifactVerifierPortPayloadOverrides,
    build_artifact_verifier_port_params, build_artifact_verifier_port_payload,
};

use super::test::{
    ACTIVE_SIGNER_BYTE, DEFAULT_SUITE_BYTE, VerifyMemberRefusalCheck, assert_verify_member_refusal,
};
use super::{
    ArtifactVerifierSubstituteConstructorParamsOverrides,
    ArtifactVerifierSubstituteMemberErrorParamsOverrides, ArtifactVerifierSubstituteMemberReason,
    MintSignedArtifactParamsOverrides, build_artifact_verifier_substitute_member_error,
    build_in_memory_artifact_verifier_port_substitute, build_mint_signed_artifact_params,
};

/// Covers: SI-04@v3, IC-02@v3, XA-08@v3, BRANCH-VERIFY-PLATFORM-DOWNGRADE-OR-CROSS-SLOT-REFUSED@v4
/// Contract: verify_artifact refuses target OS/CPU/role/channel matrix mismatches, release-version floor violations, signer commitment mismatches, and compatibility-suite digest mismatches with ValueRefusal and unconsumed tickets.
/// Arrange: operational substitute with four cases violating target architecture, strict-upgrade release floor, signer commitment cross-slot binding, and compatibility-suite digest binding.
/// Act: invoke verify_artifact for all four cases.
/// Assert: returns exact whole ValueRefusal errors with downcastable TargetMatrixMismatch, ReleaseVersionFloorRefused, SignerCommitmentMismatch, and CompatibilitySuiteDigestMismatch reasons and intact tickets extracted by value.
#[test]
fn verify_artifact_refuses_target_matrix_downgrade_and_cross_slot_mismatches() {
    // Arrange
    let substitute = build_in_memory_artifact_verifier_port_substitute(
        ArtifactVerifierSubstituteConstructorParamsOverrides::default(),
    );
    let secret_form = SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
    let ticket_form = SingleUseFormDescriptor::Unscoped { secret_form };
    let base_plan =
        build_artifact_verifier_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            ..Default::default()
        });
    let floor_version =
        build_artifact_release_version(ArtifactReleaseVersionConstructorParamsOverrides {
            major: Some(2),
            minor: Some(0),
            patch: Some(0),
            build_sequence: Some(1),
        });
    let strict_plan =
        build_artifact_verifier_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            installed_version_floor: Some(Some(floor_version)),
            downgrade_policy: Some(DowngradeComparisonPolicy::RequireStrictUpgrade),
            single_use_ticket_policy: Some(SingleUseTicketRequirement::RequireVerificationSecret),
            ..Default::default()
        });
    let suite = build_compatibility_suite_id(CompatibilitySuiteIdConstructorParamsOverrides {
        view: Some(build_compatibility_suite_id_view(
            CompatibilitySuiteIdViewOverrides {
                bytes: Some([DEFAULT_SUITE_BYTE; BYTES64_IDENTIFIER_BYTES]),
            },
        )),
        ..Default::default()
    });
    let signer = build_handshake_key_commitment(HandshakeKeyCommitmentConstructorParamsOverrides {
        view: Some(build_handshake_key_commitment_view(
            HandshakeKeyCommitmentViewOverrides {
                commitment: Some([ACTIVE_SIGNER_BYTE; BYTES64_IDENTIFIER_BYTES]),
                ..Default::default()
            },
        )),
        ..Default::default()
    });
    let default_mint = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides::default(),
        ))
        .expect("default mint succeeds");
    let arch_mint = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                target_arch: Some(ArtifactTargetArchitecture::Aarch64),
                ..Default::default()
            },
        ))
        .expect("aarch64 mint succeeds");
    let downgrade_mint = substitute
        .mint_signed_artifact(build_mint_signed_artifact_params(
            MintSignedArtifactParamsOverrides {
                release_version: Some(floor_version),
                ..Default::default()
            },
        ))
        .expect("same-version mint succeeds");

    // Act & Assert
    for (case_name, plan_params, input, reason, ticket_bytes) in [
        (
            "target_matrix_mismatch",
            base_plan.clone(),
            build_artifact_verifier_input(ArtifactVerifierInputOverrides {
                signed_bundle: Some(arch_mint.signed_bundle),
                provenance_bundle: Some(arch_mint.provenance_bundle),
                compatibility_suite: Some(suite.clone()),
                signer_key_commitment: Some(signer.clone()),
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ticket_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(b"MATRIX_MISM_0001".to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            ArtifactVerifierSubstituteMemberReason::TargetMatrixMismatch {
                expected_os: ArtifactTargetOs::Linux,
                actual_os: ArtifactTargetOs::Linux,
                expected_arch: ArtifactTargetArchitecture::X86_64,
                actual_arch: ArtifactTargetArchitecture::Aarch64,
                expected_role: NativeArtifactRole::StandaloneExecutable,
                actual_role: NativeArtifactRole::StandaloneExecutable,
                expected_channel: ArtifactUpdateChannel::Stable,
                actual_channel: ArtifactUpdateChannel::Stable,
            },
            *b"MATRIX_MISM_0001",
        ),
        (
            "release_version_floor_refused",
            strict_plan,
            build_artifact_verifier_input(ArtifactVerifierInputOverrides {
                signed_bundle: Some(downgrade_mint.signed_bundle),
                provenance_bundle: Some(downgrade_mint.provenance_bundle),
                compatibility_suite: Some(suite.clone()),
                signer_key_commitment: Some(signer.clone()),
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ticket_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(b"DOWNGRADE_TK_002".to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            ArtifactVerifierSubstituteMemberReason::ReleaseVersionFloorRefused {
                installed_floor: floor_version,
                candidate_version: floor_version,
                policy: DowngradeComparisonPolicy::RequireStrictUpgrade,
            },
            *b"DOWNGRADE_TK_002",
        ),
        (
            "signer_commitment_mismatch",
            base_plan.clone(),
            build_artifact_verifier_input(ArtifactVerifierInputOverrides {
                signed_bundle: Some(default_mint.signed_bundle.clone()),
                provenance_bundle: Some(default_mint.provenance_bundle.clone()),
                compatibility_suite: Some(suite),
                signer_key_commitment: Some(build_handshake_key_commitment(
                    HandshakeKeyCommitmentConstructorParamsOverrides {
                        view: Some(build_handshake_key_commitment_view(
                            HandshakeKeyCommitmentViewOverrides {
                                scheme_id: Some(SignatureSchemeId::MlDsa87),
                                commitment: Some([0xEE_u8; BYTES64_IDENTIFIER_BYTES]),
                            },
                        )),
                        ..Default::default()
                    },
                )),
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ticket_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(b"SIGNER_MISM_0003".to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            ArtifactVerifierSubstituteMemberReason::SignerCommitmentMismatch {
                bundle_scheme: SignatureSchemeId::MlDsa87,
                commitment_scheme: SignatureSchemeId::MlDsa87,
            },
            *b"SIGNER_MISM_0003",
        ),
        (
            "compatibility_suite_digest_mismatch",
            base_plan,
            build_artifact_verifier_input(ArtifactVerifierInputOverrides {
                signed_bundle: Some(default_mint.signed_bundle),
                provenance_bundle: Some(default_mint.provenance_bundle),
                compatibility_suite: Some(build_compatibility_suite_id(
                    CompatibilitySuiteIdConstructorParamsOverrides {
                        view: Some(build_compatibility_suite_id_view(
                            CompatibilitySuiteIdViewOverrides {
                                bytes: Some([0xDD_u8; BYTES64_IDENTIFIER_BYTES]),
                            },
                        )),
                        ..Default::default()
                    },
                )),
                signer_key_commitment: Some(signer),
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(ticket_form),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(secret_form),
                                secret_bytes: Some(b"SUITE_MISM_00004".to_vec()),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            }),
            ArtifactVerifierSubstituteMemberReason::CompatibilitySuiteDigestMismatch,
            *b"SUITE_MISM_00004",
        ),
    ] {
        let expected_member_error = build_artifact_verifier_substitute_member_error(
            ArtifactVerifierSubstituteMemberErrorParamsOverrides {
                reason: Some(reason),
                ..Default::default()
            },
        );
        assert_verify_member_refusal(VerifyMemberRefusalCheck {
            case_name,
            port: &substitute,
            params: build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
                plan_params: Some(plan_params),
            }),
            payload: build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                input: Some(input),
                ..Default::default()
            }),
            expected_error: build_artifact_verifier_error(
                ArtifactVerifierErrorConstructorParamsOverrides {
                    disposition: Some(ArtifactVerifierDisposition::ValueRefusal),
                    cause: Some(ArtifactVerifierErrorCause::MemberSource {
                        verifier: ArtifactVerifierIdentifier::Sigstore,
                        source: Box::new(expected_member_error.clone()),
                    }),
                    unconsumed_single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(ticket_form),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(secret_form),
                                    secret_bytes: Some(ticket_bytes.to_vec()),
                                },
                            ))),
                        },
                    ))),
                },
            ),
            expected_recovery: ArtifactVerifierRecoveryAction::FetchAuthenticCompatibleArtifact,
            expected_member_error,
            expected_ticket: build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                form_descriptor: Some(ticket_form),
                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                    SecretWrapperConstructorParamsOverrides {
                        form_descriptor: Some(secret_form),
                        secret_bytes: Some(ticket_bytes.to_vec()),
                    },
                ))),
            }),
        });
    }
} // verify_artifact_refuses_target_matrix_downgrade_and_cross_slot_mismatches
