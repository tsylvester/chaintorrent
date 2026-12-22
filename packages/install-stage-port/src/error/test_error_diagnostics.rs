//! Unit tests proving secret-free `Debug` and `Display` diagnostics for [`super::InstallStageError`] and single-use-carrying constructor parameter structs.

use std::collections::BTreeMap;

use boundary_wrappers::secret_wrapper::{
    SecretFormDescriptor, SecretWrapperConstructorParamsOverrides, build_secret_wrapper,
};
use boundary_wrappers::single_use_wrapper::{
    SingleUseFormDescriptor, SingleUseMaterial, SingleUseWrapperConstructorParamsOverrides,
    build_single_use_wrapper,
};

use crate::declaration::{InstallCheckpointKind, InstallOperationKind, InstallStageInputSlot};

use super::interface::{InstallStageDisposition, InstallStageRefusalDetail};
use super::mock::{
    InstallStageErrorOverrides, InstallStageMemberRecoveryErrorParamsOverrides,
    InstallStagePreEffectRefusalParamsOverrides, InstallStageReceiptFormRefusalParamsOverrides,
    InstallStageUnselectedIdentifierParamsOverrides, UnconsumedInstallStageInputsOverrides,
    UnconsumedInstallStageInputsParamsOverrides, build_install_stage_error,
    build_install_stage_member_recovery_error_params,
    build_install_stage_pre_effect_refusal_params, build_install_stage_receipt_form_refusal_params,
    build_install_stage_unselected_identifier_params, build_unconsumed_install_stage_inputs,
    build_unconsumed_install_stage_inputs_params,
};

const SENTINEL_SECRET_BYTES: &[u8] = b"SECRET_DIAGNOSTIC_SENTINEL_NEVER_LEAK_99";
const SENTINEL_SECRET_FORM: SecretFormDescriptor = SecretFormDescriptor::IdentitySigningKey {
    declared_byte_length: SENTINEL_SECRET_BYTES.len(),
};
const SENTINEL_SINGLE_USE_FORM: SingleUseFormDescriptor = SingleUseFormDescriptor::Unscoped {
    secret_form: SENTINEL_SECRET_FORM,
};

/// Covers: SI-11, IC-04, IC-08, XA-04, BRANCH-ERROR-DIAGNOSTICS-SECRET-FREE
/// Contract: `InstallStageError` `Debug` and `Display` render capability (`install-stage-port`), optional `operation`/`checkpoint`, `disposition`, cause summary, form-descriptor-only unconsumed inputs, and `safe_recovery_action`, and all five `*Params` structs carrying single-use inputs render secret-free `Debug` output with zero insecure bypass text.
/// Arrange: a member-source `InstallStageError`, a refusal-detail `InstallStageError` (with `None` context), and all five `*Params` structs holding `SENTINEL_SECRET_BYTES`.
/// Act: format each value via `Debug` (and `InstallStageError` via `Display`).
/// Assert: every formatted output contains required non-secret fields and form descriptors while omitting `SENTINEL_SECRET_BYTES`, its hex encoding, and insecure bypass phrases.
#[test]
fn error_and_params_diagnostics_render_capability_and_recovery_without_secret_bytes() {
    // Arrange
    let member_error = build_install_stage_error(InstallStageErrorOverrides {
        disposition: Some(InstallStageDisposition::PreEffectFailure),
        operation: Some(Some(InstallOperationKind::CleanInstall)),
        checkpoint: Some(Some(InstallCheckpointKind::IdentityAndCustodyInitialized)),
        unconsumed_inputs: Some(build_unconsumed_install_stage_inputs(
            UnconsumedInstallStageInputsOverrides {
                entries: Some(BTreeMap::from([(
                    InstallStageInputSlot::OnboardingSecret,
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SENTINEL_SECRET_FORM),
                                secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                            },
                        ))),
                    }),
                )])),
            },
        )),
        ..Default::default()
    });
    let refusal_error = build_install_stage_error(InstallStageErrorOverrides {
        operation: Some(None),
        checkpoint: Some(None),
        refusal_detail: Some(InstallStageRefusalDetail::ReceiptFormRefusal {
            expected_slot: InstallStageInputSlot::OnboardingSecret,
        }),
        unconsumed_inputs: Some(build_unconsumed_install_stage_inputs(
            UnconsumedInstallStageInputsOverrides {
                entries: Some(BTreeMap::from([(
                    InstallStageInputSlot::OnboardingSecret,
                    build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                        form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                        material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                            SecretWrapperConstructorParamsOverrides {
                                form_descriptor: Some(SENTINEL_SECRET_FORM),
                                secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                            },
                        ))),
                    }),
                )])),
            },
        )),
        ..Default::default()
    });
    let inputs_params =
        build_unconsumed_install_stage_inputs_params(UnconsumedInstallStageInputsParamsOverrides {
            entries: Some(BTreeMap::from([(
                InstallStageInputSlot::OnboardingSecret,
                build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                    form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                    material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                        SecretWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SENTINEL_SECRET_FORM),
                            secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                        },
                    ))),
                }),
            )])),
        });
    let member_params = build_install_stage_member_recovery_error_params(
        InstallStageMemberRecoveryErrorParamsOverrides {
            unconsumed_inputs: Some(build_unconsumed_install_stage_inputs(
                UnconsumedInstallStageInputsOverrides {
                    entries: Some(BTreeMap::from([(
                        InstallStageInputSlot::OnboardingSecret,
                        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SENTINEL_SECRET_FORM),
                                    secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                                },
                            ))),
                        }),
                    )])),
                },
            )),
            ..Default::default()
        },
    );
    let receipt_params = build_install_stage_receipt_form_refusal_params(
        InstallStageReceiptFormRefusalParamsOverrides {
            unconsumed_inputs: Some(build_unconsumed_install_stage_inputs(
                UnconsumedInstallStageInputsOverrides {
                    entries: Some(BTreeMap::from([(
                        InstallStageInputSlot::OnboardingSecret,
                        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SENTINEL_SECRET_FORM),
                                    secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                                },
                            ))),
                        }),
                    )])),
                },
            )),
            ..Default::default()
        },
    );
    let unselected_params = build_install_stage_unselected_identifier_params(
        InstallStageUnselectedIdentifierParamsOverrides {
            unconsumed_inputs: Some(build_unconsumed_install_stage_inputs(
                UnconsumedInstallStageInputsOverrides {
                    entries: Some(BTreeMap::from([(
                        InstallStageInputSlot::OnboardingSecret,
                        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SENTINEL_SECRET_FORM),
                                    secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                                },
                            ))),
                        }),
                    )])),
                },
            )),
            ..Default::default()
        },
    );
    let pre_effect_params = build_install_stage_pre_effect_refusal_params(
        InstallStagePreEffectRefusalParamsOverrides {
            unconsumed_inputs: Some(build_unconsumed_install_stage_inputs(
                UnconsumedInstallStageInputsOverrides {
                    entries: Some(BTreeMap::from([(
                        InstallStageInputSlot::OnboardingSecret,
                        build_single_use_wrapper(SingleUseWrapperConstructorParamsOverrides {
                            form_descriptor: Some(SENTINEL_SINGLE_USE_FORM),
                            material: Some(SingleUseMaterial::Secret(build_secret_wrapper(
                                SecretWrapperConstructorParamsOverrides {
                                    form_descriptor: Some(SENTINEL_SECRET_FORM),
                                    secret_bytes: Some(SENTINEL_SECRET_BYTES.to_vec()),
                                },
                            ))),
                        }),
                    )])),
                },
            )),
            ..Default::default()
        },
    );

    // Act
    let member_debug = format!("{member_error:?}");
    let member_display = format!("{member_error}");
    let refusal_debug = format!("{refusal_error:?}");
    let refusal_display = format!("{refusal_error}");
    let params_debugs = [
        format!("{inputs_params:?}"),
        format!("{member_params:?}"),
        format!("{receipt_params:?}"),
        format!("{unselected_params:?}"),
        format!("{pre_effect_params:?}"),
    ];

    // Assert
    for rendered in [&member_debug, &member_display] {
        assert!(rendered.contains("install-stage-port"));
        assert!(rendered.contains("clean_install"));
        assert!(rendered.contains("identity_and_custody_initialized"));
        assert!(rendered.contains("pre_effect_failure"));
        assert!(rendered.contains("retry_with_recovered_inputs"));
        assert!(rendered.contains("onboarding_secret"));
        assert!(rendered.contains("IdentitySigningKey"));
    }
    for rendered in [&refusal_debug, &refusal_display] {
        assert!(rendered.contains("install-stage-port"));
        assert!(rendered.contains("value_refusal"));
        assert!(rendered.contains("receipt_form_refusal"));
        assert!(rendered.contains("correct_plan_or_inputs"));
        assert!(rendered.contains("onboarding_secret"));
        assert!(rendered.contains("IdentitySigningKey"));
    }
    for rendered in &params_debugs {
        assert!(rendered.contains("onboarding_secret"));
        assert!(rendered.contains("IdentitySigningKey"));
    }
    for rendered in [
        &member_debug,
        &member_display,
        &refusal_debug,
        &refusal_display,
    ]
    .into_iter()
    .chain(params_debugs.iter())
    {
        assert!(!rendered.contains("SECRET_DIAGNOSTIC_SENTINEL_NEVER_LEAK_99"));
        assert!(!rendered.contains("534543524554"));
        let lower = rendered.to_ascii_lowercase();
        assert!(!lower.contains("bypass"));
        assert!(!lower.contains("skip"));
        assert!(!lower.contains("disable"));
    }
} // error_and_params_diagnostics_render_capability_and_recovery_without_secret_bytes
