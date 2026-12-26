//! Unit tests for [`super::ArtifactVerifierPortParams`], move-only [`super::ArtifactVerifierPortPayload`], `test-support` builders, secret-free `Debug`, and trait object bounds (`SI-04`, `IC-02`, `XA-08`, `S30`).

use std::sync::Arc;

use boundary_wrappers::idempotency_primitives::{
    InputFingerprintConstructorParamsOverrides, StageIdempotencyKeyConstructorParamsOverrides,
    build_input_fingerprint, build_stage_idempotency_key,
};
use boundary_wrappers::secret_wrapper::{
    KEYED_DIGEST_BYTE_LENGTH, KeyedDigestOverrides, SecretFormDescriptor,
    SecretWrapperConstructorParamsOverrides, build_keyed_digest, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, SingleUseFormDescriptor, SingleUseMaterial,
    SingleUseWrapperConstructorParamsOverrides, build_public_single_use_wrapper,
    build_single_use_wrapper,
};

use crate::declaration::{
    ArtifactTargetArchitecture, ArtifactTargetOs, ArtifactUpdateChannel,
    ArtifactVerifierExecutionContextConstructorParamsOverrides, ArtifactVerifierInputOverrides,
    ArtifactVerifierPlanParamsConstructorParamsOverrides, DowngradeComparisonPolicy,
    NativeArtifactRole, SignedArtifactBundleConstructorParamsOverrides,
    SignedArtifactBundleViewOverrides, VerifiedArtifactAttestationFormDescriptor,
    build_artifact_verifier_execution_context, build_artifact_verifier_input,
    build_artifact_verifier_plan_params, build_signed_artifact_bundle,
    build_signed_artifact_bundle_view,
};

use super::{
    ArtifactVerifierCallFuture, ArtifactVerifierPortParamsOverrides,
    ArtifactVerifierPortPayloadOverrides, IArtifactVerifierPort,
    build_artifact_verifier_port_params, build_artifact_verifier_port_payload,
};

const VERIFICATION_SECRET_16_FORM: SecretFormDescriptor =
    SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 16,
    };
const VERIFICATION_TICKET_16_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::Unscoped {
    secret_form: VERIFICATION_SECRET_16_FORM,
};
const VERIFICATION_SECRET_32_FORM: SecretFormDescriptor =
    SecretFormDescriptor::VerificationSecret {
        declared_byte_length: 32,
    };
const VERIFICATION_TICKET_32_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::Unscoped {
    secret_form: VERIFICATION_SECRET_32_FORM,
};

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2
/// Contract: build_artifact_verifier_port_params defaults plan_params via build_artifact_verifier_plan_params, applies explicit plan_params overrides, and preserves Clone and Eq on ArtifactVerifierPortParams.
/// Arrange: a default ArtifactVerifierPortParams and an overridden Windows Aarch64 AtomicUpdatePackage Rehearsal RequireStrictUpgrade ArtifactVerifierPortParams with custom byte ceilings.
/// Act: clone both parameter structs and compare equality and projected policy accessors.
/// Assert: clones equal originals, distinct params are unequal, default targets Linux x86_64 StandaloneExecutable with FreshInstallActivation, and overridden targets Windows Aarch64 AtomicUpdatePackage on Rehearsal with AtomicUpgradeCutover and custom artifact, signature-bundle, and provenance byte ceilings.
#[test]
fn build_artifact_verifier_port_params_defaults_and_overrides() {
    // Arrange
    let default_params =
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides::default());
    let custom_plan =
        build_artifact_verifier_plan_params(ArtifactVerifierPlanParamsConstructorParamsOverrides {
            target_os: Some(ArtifactTargetOs::Windows),
            target_arch: Some(ArtifactTargetArchitecture::Aarch64),
            expected_artifact_role: Some(NativeArtifactRole::AtomicUpdatePackage),
            required_update_channel: Some(ArtifactUpdateChannel::Rehearsal),
            downgrade_policy: Some(DowngradeComparisonPolicy::RequireStrictUpgrade),
            max_artifact_bytes: Some(4_194_304),
            max_signature_bundle_bytes: Some(2_048),
            max_provenance_payload_bytes: Some(1_024),
            ..Default::default()
        });
    let overridden_params =
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides {
            plan_params: Some(custom_plan),
        });

    // Act
    let cloned_default = default_params.clone();
    let cloned_overridden = overridden_params.clone();

    // Assert
    assert_eq!(default_params, cloned_default);
    assert_eq!(overridden_params, cloned_overridden);
    assert_ne!(default_params, overridden_params);
    assert_eq!(
        default_params.plan_params.target_os(),
        ArtifactTargetOs::Linux
    );
    assert_eq!(
        default_params.plan_params.target_arch(),
        ArtifactTargetArchitecture::X86_64
    );
    assert_eq!(
        default_params.plan_params.expected_artifact_role(),
        NativeArtifactRole::StandaloneExecutable
    );
    assert_eq!(
        default_params
            .plan_params
            .expected_output_attestation_form(),
        VerifiedArtifactAttestationFormDescriptor::FreshInstallActivation
    );
    assert_eq!(
        overridden_params.plan_params.target_os(),
        ArtifactTargetOs::Windows
    );
    assert_eq!(
        overridden_params.plan_params.target_arch(),
        ArtifactTargetArchitecture::Aarch64
    );
    assert_eq!(
        overridden_params.plan_params.expected_artifact_role(),
        NativeArtifactRole::AtomicUpdatePackage
    );
    assert_eq!(
        overridden_params.plan_params.required_update_channel(),
        ArtifactUpdateChannel::Rehearsal
    );
    assert_eq!(
        overridden_params
            .plan_params
            .expected_output_attestation_form(),
        VerifiedArtifactAttestationFormDescriptor::AtomicUpgradeCutover
    );
    assert_eq!(
        overridden_params.plan_params.max_artifact_bytes(),
        4_194_304
    );
    assert_eq!(
        overridden_params.plan_params.max_signature_bundle_bytes(),
        2_048
    );
    assert_eq!(
        overridden_params.plan_params.max_provenance_payload_bytes(),
        1_024
    );
} // build_artifact_verifier_port_params_defaults_and_overrides

/// Covers: SI-04@v2, IC-02, XA-08@v2, S30@v2
/// Contract: build_artifact_verifier_port_payload defaults execution_context and move-only input, applies field overrides, and compares test-configuration PartialEq across execution_context, signed_bundle, and constant-time SingleUseWrapper bytes.
/// Arrange: a baseline ArtifactVerifierPortPayload carrying a 16-byte VerificationSecret ticket paired with a table of candidates: identical payload, differing secret bytes under the same form descriptor, differing execution_context fingerprint, and differing signed_bundle artifact length.
/// Act: evaluate == and != between baseline and each table candidate, and inspect default payload fields.
/// Assert: default payload has no optional rotation_anchor or single_use_ticket, identical candidate compares equal, and every counterfactual compares unequal.
#[test]
fn build_artifact_verifier_port_payload_defaults_overrides_and_test_equality() {
    // Arrange
    let default_payload =
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides::default());
    let baseline = build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
        execution_context: None,
        input: Some(build_artifact_verifier_input(
            ArtifactVerifierInputOverrides {
                single_use_ticket: Some(Some(build_single_use_wrapper(
                    SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                secret_bytes: Some(vec![0x1A_u8; 16]),
                            },
                        ))),
                    },
                ))),
                ..Default::default()
            },
        )),
    });
    let alternate_ctx = build_artifact_verifier_execution_context(
        ArtifactVerifierExecutionContextConstructorParamsOverrides {
            idempotency_key: Some(build_stage_idempotency_key(
                StageIdempotencyKeyConstructorParamsOverrides {
                    issued_at_unix_millis: Some(1_700_000_005_000),
                    ..Default::default()
                },
            )),
            input_fingerprint: Some(build_input_fingerprint(
                InputFingerprintConstructorParamsOverrides {
                    digest: Some(build_keyed_digest(KeyedDigestOverrides {
                        bytes: Some([0x99_u8; KEYED_DIGEST_BYTE_LENGTH]),
                    })),
                },
            )),
        },
    );
    let alternate_bundle =
        build_signed_artifact_bundle(SignedArtifactBundleConstructorParamsOverrides {
            form_descriptor: None,
            view: Some(build_signed_artifact_bundle_view(
                SignedArtifactBundleViewOverrides {
                    artifact_byte_length: Some(131_072),
                    ..Default::default()
                },
            )),
        });
    let cases = [
        (
            "identical_payload",
            build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                execution_context: None,
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                        secret_bytes: Some(vec![0x1A_u8; 16]),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
            true,
        ),
        (
            "different_ticket_bytes_same_form",
            build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                execution_context: None,
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                        secret_bytes: Some(vec![0x2B_u8; 16]),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
            false,
        ),
        (
            "different_execution_context",
            build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                execution_context: Some(alternate_ctx),
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                        secret_bytes: Some(vec![0x1A_u8; 16]),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
            false,
        ),
        (
            "different_signed_bundle",
            build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
                execution_context: None,
                input: Some(build_artifact_verifier_input(
                    ArtifactVerifierInputOverrides {
                        signed_bundle: Some(alternate_bundle),
                        single_use_ticket: Some(Some(build_single_use_wrapper(
                            SingleUseWrapperConstructorParamsOverrides {
                                form_descriptor: Some(VERIFICATION_TICKET_16_FORM),
                                material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                    SecretWrapperConstructorParamsOverrides {
                                        form_descriptor: Some(VERIFICATION_SECRET_16_FORM),
                                        secret_bytes: Some(vec![0x1A_u8; 16]),
                                    },
                                ))),
                            },
                        ))),
                        ..Default::default()
                    },
                )),
            }),
            false,
        ),
    ];

    // Act
    let results: Vec<(&str, bool, bool, bool)> = cases
        .into_iter()
        .map(|(case_name, candidate, expected_equal)| {
            (
                case_name,
                baseline == candidate,
                baseline != candidate,
                expected_equal,
            )
        })
        .collect();

    // Assert
    assert!(default_payload.input.rotation_anchor.is_none());
    assert!(default_payload.input.single_use_ticket.is_none());
    for (case_name, is_equal, is_not_equal, expected_equal) in results {
        assert_eq!(is_equal, expected_equal, "eq mismatch for case {case_name}");
        assert_eq!(
            is_not_equal, !expected_equal,
            "ne mismatch for case {case_name}"
        );
    }
} // build_artifact_verifier_port_payload_defaults_overrides_and_test_equality

/// Covers: SI-04@v2, S30@v2
/// Contract: ArtifactVerifierPortPayload Debug rendering surfaces form-descriptor metadata for both VerificationSecret and PresenceConfirmationNonce tickets without leaking raw secret or single-use payload bytes.
/// Arrange: one payload carrying a VerificationSecret ticket with ASCII bytes "TOP_SECRET_VERIFIER_TOKEN_32BYTE" and one payload carrying a PresenceConfirmationNonce ticket with 32 bytes of 219_u8.
/// Act: format both payloads via std::fmt::Debug.
/// Assert: both strings name ArtifactVerifierPortPayload and their respective form descriptors while omitting raw secret ASCII and "[84, 79" and "[219, 219" byte dumps.
#[test]
fn artifact_verifier_port_payload_debug_renders_metadata_without_raw_ticket_bytes() {
    // Arrange
    let secret_payload =
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: None,
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    single_use_ticket: Some(Some(build_single_use_wrapper(
                        SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(VERIFICATION_TICKET_32_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(VERIFICATION_SECRET_32_FORM),
                                    secret_bytes: Some(
                                        b"TOP_SECRET_VERIFIER_TOKEN_32BYTE".to_vec(),
                                    ),
                                },
                            ))),
                        },
                    ))),
                    ..Default::default()
                },
            )),
        });
    let public_ticket =
        build_public_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
            form_descriptor: Some(SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 32,
            }),
            material: Some(SingleUseMaterial::Public(vec![219_u8; 32])),
        });
    let public_payload =
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides {
            execution_context: None,
            input: Some(build_artifact_verifier_input(
                ArtifactVerifierInputOverrides {
                    single_use_ticket: Some(Some(public_ticket)),
                    ..Default::default()
                },
            )),
        });

    // Act
    let secret_debug = format!("{secret_payload:?}");
    let public_debug = format!("{public_payload:?}");

    // Assert
    assert!(secret_debug.contains("ArtifactVerifierPortPayload"));
    assert!(secret_debug.contains("VerificationSecret"));
    assert!(!secret_debug.contains("TOP_SECRET_VERIFIER_TOKEN_32BYTE"));
    assert!(!secret_debug.contains("[84, 79"));
    assert!(public_debug.contains("ArtifactVerifierPortPayload"));
    assert!(public_debug.contains("PresenceConfirmationNonce"));
    assert!(!public_debug.contains("[219, 219"));
} // artifact_verifier_port_payload_debug_renders_metadata_without_raw_ticket_bytes

/// Covers: S30@v2
/// Contract: IArtifactVerifierPort is dyn-compatible and Send + Sync across &dyn, Box<dyn>, and Arc<dyn>, ArtifactVerifierPortParams and ArtifactVerifierPortPayload are Send + Sync + 'static, and ArtifactVerifierCallFuture is Send.
/// Arrange: generic trait-bound verifier functions enforcing Send, Sync, 'static, and ?Sized bounds alongside built ArtifactVerifierPortParams and ArtifactVerifierPortPayload instances.
/// Act: evaluate the static trait-bound witnesses and fat-pointer vtable width for &dyn, Box<dyn>, and Arc<dyn> IArtifactVerifierPort, ArtifactVerifierPortParams, ArtifactVerifierPortPayload, and ArtifactVerifierCallFuture<'static>.
/// Assert: every static trait bound witness returns true and fat-pointer trait-object references carry two-word data-plus-vtable width.
#[test]
fn port_trait_and_payload_satisfy_dyn_compatibility_and_send_sync_bounds() {
    // Arrange
    fn witness_unsized_send_sync<T: ?Sized + Send + Sync>() -> bool {
        std::mem::size_of::<&T>() > 0
    }
    fn witness_send_sync_static<T: Send + Sync + 'static>() -> bool {
        std::mem::size_of::<T>() > 0
    }
    fn witness_value_send_sync_static<T: Send + Sync + 'static>(value: &T) -> bool {
        std::mem::size_of_val(value) > 0
    }
    fn witness_send<T: Send>() -> bool {
        std::mem::size_of::<T>() > 0
    }
    let params =
        build_artifact_verifier_port_params(ArtifactVerifierPortParamsOverrides::default());
    let payload =
        build_artifact_verifier_port_payload(ArtifactVerifierPortPayloadOverrides::default());

    // Act
    let dyn_bounds_hold = witness_unsized_send_sync::<dyn IArtifactVerifierPort>()
        && witness_unsized_send_sync::<&dyn IArtifactVerifierPort>()
        && witness_send_sync_static::<Box<dyn IArtifactVerifierPort>>()
        && witness_send_sync_static::<Arc<dyn IArtifactVerifierPort>>()
        && witness_value_send_sync_static(&params)
        && witness_value_send_sync_static(&payload)
        && witness_send::<ArtifactVerifierCallFuture<'static>>();
    let dyn_ref_size = std::mem::size_of::<&dyn IArtifactVerifierPort>();

    // Assert
    assert!(dyn_bounds_hold);
    assert_eq!(dyn_ref_size, 2 * std::mem::size_of::<usize>());
} // port_trait_and_payload_satisfy_dyn_compatibility_and_send_sync_bounds
