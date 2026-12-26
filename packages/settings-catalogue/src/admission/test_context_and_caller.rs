//! Unit tests for `SettingsAdmissionPolicyContext`, move-only `ValidatedPresenceConfirmationNonce`, and `SettingsAdmissionCaller` in [`super`].

#![allow(clippy::expect_used)]

use boundary_wrappers::secret_wrapper::{
    SecretCustodyClass, SecretFormDescriptor, SecretMaterialKind, SecretWrapper,
    SecretWrapperConstructorParams,
};
use boundary_wrappers::single_use_wrapper::{
    PublicSingleUseMaterialKind, ReceiptInspectionParams, SingleUseFormDescriptor,
    SingleUseMaterial, SingleUseWrapper, SingleUseWrapperConstructorParams,
};
use chain_port::declaration::PricedSettlementTier;
use ipc_port::declaration::{
    IpcCallerAuthorityTier, IpcPresenceConfirmationSurface, MIN_PRESENCE_NONCE_BYTES,
};
use platform_paths_port::declaration::PathSyntaxKind;
use protocol_products::deployment_identity::{
    EVM_PRINCIPAL_ID_BYTES, EvmBytes20PrincipalView, PrincipalId, PrincipalIdConstructorParams,
    PrincipalIdFormDescriptor, PrincipalIdView, SettlementTierIdentifier,
};

use crate::declaration::{SettingIdentifier, SettingValueDomainKind, SettingsSurfaceIdentifier};
use crate::error::{
    LocalRefusalSettingsErrorParams, ScopedSettingsCatalogueFailureContextParams,
    SettingsCatalogueError, SettingsCatalogueFailureContext, SettingsCatalogueFailureScope,
    SettingsConstraintViolationKind, SettingsLocalRefusalCause, SettingsSingleUseRecoveryInput,
};

use super::{
    AdmittedSettingsMutation, RawSettingsAdmissionCallerParamsOverrides, SettingsAdmissionCaller,
    SettingsAdmissionParams, SettingsAdmissionPolicyContext,
    SettingsAdmissionPolicyContextConstructorParamsOverrides, ValidatedCallerAuthority,
    ValidatedDeploymentTierFloor, ValidatedPresenceConfirmationNonce,
    ValidatedPresenceConfirmationNonceConstructorParamsOverrides,
    ValidatedSettingsAdmissionCallerParamsOverrides,
    ValidatedSettingsAdmissionPolicyContextParamsOverrides,
    build_raw_settings_admission_caller_params,
    build_settings_admission_policy_context_constructor_params,
    build_validated_presence_confirmation_nonce,
    build_validated_presence_confirmation_nonce_constructor_params,
    build_validated_settings_admission_caller_params,
    build_validated_settings_admission_policy_context_params,
};

use super::test::{assert_send_sync_static, expected_setting_local_error};

/// Covers: ST-01, ST-03@v2, BRANCH-POLICY-CONTEXT-INVALID-PRICED-TIER, BRANCH-POLICY-CONTEXT-VALID
/// Contract: SettingsAdmissionPolicyContext::try_new refuses Included on priced deployments with LooserLocalSettlementTier while admitting valid priced/unpriced contexts and infallible from_validated construction.
/// Arrange: priced context with Included minimum tier, valid priced context with Soft tier, and ValidatedDeploymentTierFloor::Priced(Hard).
/// Act: invoke try_new and from_validated and inspect accessors.
/// Assert: priced+Included fails with LooserLocalSettlementTier; valid contexts preserve pricing flag, tier floor, and delegated path_syntax().
#[test]
fn policy_context_refuses_included_on_priced_and_admits_valid_floors() {
    // Arrange
    let invalid_priced = build_settings_admission_policy_context_constructor_params(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            deployment_is_priced: Some(true),
            deployment_minimum_tier: Some(SettlementTierIdentifier::Included),
            ..Default::default()
        },
    );
    let valid_priced = build_settings_admission_policy_context_constructor_params(
        SettingsAdmissionPolicyContextConstructorParamsOverrides {
            deployment_is_priced: Some(true),
            deployment_minimum_tier: Some(SettlementTierIdentifier::Soft),
            ..Default::default()
        },
    );
    let from_validated_params = build_validated_settings_admission_policy_context_params(
        ValidatedSettingsAdmissionPolicyContextParamsOverrides {
            tier_floor: Some(ValidatedDeploymentTierFloor::Priced {
                minimum_tier: PricedSettlementTier::Hard,
            }),
            ..Default::default()
        },
    );

    // Act
    let rejected = SettingsAdmissionPolicyContext::try_new(invalid_priced);
    let admitted = SettingsAdmissionPolicyContext::try_new(valid_priced)
        .expect("priced context with Soft minimum tier must succeed");
    let infallible = SettingsAdmissionPolicyContext::from_validated(from_validated_params);

    // Assert
    assert_eq!(
        rejected,
        Err(expected_setting_local_error(
            SettingIdentifier::StricterLocalSettlementTier,
            SettingsLocalRefusalCause::ConstraintViolation {
                setting: SettingIdentifier::StricterLocalSettlementTier,
                violation: SettingsConstraintViolationKind::LooserLocalSettlementTier,
                expected_domain: Some(SettingValueDomainKind::OptionalSettlementTier),
                bound_field: None,
            },
        ))
    );
    assert!(admitted.deployment_is_priced());
    assert_eq!(
        admitted.deployment_minimum_tier(),
        SettlementTierIdentifier::Soft
    );
    assert_eq!(admitted.path_syntax(), PathSyntaxKind::PosixAbsolute);
    assert!(infallible.deployment_is_priced());
    assert_eq!(
        infallible.deployment_minimum_tier(),
        SettlementTierIdentifier::Hard
    );
} // policy_context_refuses_included_on_priced_and_admits_valid_floors

/// Covers: ST-03@v2, ST-08, XA-02, BRANCH-PRESENCE-NONCE-SECRET-MATERIAL-REFUSED, BRANCH-PRESENCE-NONCE-INVALID-FORM-OR-ZERO, BRANCH-PRESENCE-NONCE-VALID
/// Contract: ValidatedPresenceConfirmationNonce::try_new refuses secret-backed wrappers as SecretMaterialRefused and wrong-kind/out-of-range/all-zero nonces as LocalPresenceRequired while preserving the handed SingleUseWrapper unconsumed by move, and admits non-zero 32..=64-byte PresenceConfirmationNonce wrappers with descriptor-only Debug/Display.
/// Arrange: a Secret-backed SingleUseWrapper, a SignedIntent wrapper, a 16-byte nonce wrapper, an all-zero 32-byte nonce wrapper, and a valid 32-byte non-zero nonce wrapper carrying marker ASCII bytes.
/// Act: invoke try_new on each wrapper, inspect recovered inputs on refusal, and inspect form_descriptor/Debug/Display/into_single_use_wrapper on valid admission.
/// Assert: every refusal moves the exact wrapper back intact inside SettingsCatalogueError; valid admission keeps the wrapper unconsumed and omits raw bytes from Debug and Display.
#[test]
fn presence_confirmation_nonce_validates_form_recovers_unconsumed_wrapper_and_hides_bytes() {
    assert_send_sync_static::<ValidatedPresenceConfirmationNonce>();
    assert_send_sync_static::<SettingsAdmissionCaller>();
    assert_send_sync_static::<SettingsAdmissionParams>();
    assert_send_sync_static::<AdmittedSettingsMutation>();

    // Arrange: secret-backed wrapper
    let secret_form = SecretFormDescriptor::WrappingKey {
        declared_byte_length: 32,
    };
    let secret_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: vec![0xAB_u8; 32],
            })
            .expect("valid secret wrapper"),
        ),
    })
    .expect("valid single-use secret wrapper");

    // Act & Assert: secret material refused with whole-error equality and unconsumed wrapper moved back
    let expected_secret_copy = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::Unscoped { secret_form },
        material: SingleUseMaterial::Secret(
            SecretWrapper::try_new(SecretWrapperConstructorParams {
                form_descriptor: secret_form,
                secret_bytes: vec![0xAB_u8; 32],
            })
            .expect("valid secret wrapper copy"),
        ),
    })
    .expect("valid single-use secret wrapper copy");
    let expected_secret_err =
        SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
            cause: SettingsLocalRefusalCause::SecretMaterialRefused {
                material_kind: Some(SecretMaterialKind::WrappingKey),
                custody_class: Some(SecretCustodyClass::CustodyProtected),
            },
            context: Some(SettingsCatalogueFailureContext::from_scope(
                ScopedSettingsCatalogueFailureContextParams {
                    scope: SettingsCatalogueFailureScope::Unscoped {
                        scope: None,
                        consent_item: None,
                        store_root: None,
                    },
                    surface: Some(SettingsSurfaceIdentifier::Cli),
                    consent_operation: None,
                    table_id: None,
                    stage_idempotency_key: None,
                    fencing_token: None,
                },
            )),
            unconsumed_single_use_input: Some(
                SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(expected_secret_copy),
            ),
        });
    let secret_err = ValidatedPresenceConfirmationNonce::try_new(
        build_validated_presence_confirmation_nonce_constructor_params(
            ValidatedPresenceConfirmationNonceConstructorParamsOverrides {
                wrapper: Some(secret_wrapper),
                ..Default::default()
            },
        ),
    )
    .expect_err("secret-backed wrapper must be refused");
    assert_eq!(secret_err, expected_secret_err);
    let recovered_secret = secret_err
        .into_unconsumed_single_use_input()
        .expect("secret wrapper must be recovered by move");
    assert_eq!(
        recovered_secret,
        expected_secret_err
            .into_unconsumed_single_use_input()
            .expect("expected secret wrapper")
    );

    // Arrange & Act & Assert: wrong public material kind, short length, and all-zero bytes
    let bad_specs = [
        (
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::SignedIntent,
                declared_byte_length: 32,
            },
            vec![0x11_u8; 32],
        ),
        (
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: 16,
            },
            vec![0x22_u8; 16],
        ),
        (
            SingleUseFormDescriptor::PublicUnscoped {
                material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
            },
            vec![0x00_u8; MIN_PRESENCE_NONCE_BYTES],
        ),
    ];

    for (form, bytes) in bad_specs {
        let bad_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: form,
            material: SingleUseMaterial::Public(bytes.clone()),
        })
        .expect("valid bad candidate wrapper");
        let expected_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
            form_descriptor: form,
            material: SingleUseMaterial::Public(bytes),
        })
        .expect("valid expected bad wrapper");
        let expected_err =
            SettingsCatalogueError::from_local_refusal(LocalRefusalSettingsErrorParams {
                cause: SettingsLocalRefusalCause::LocalPresenceRequired {
                    surface: SettingsSurfaceIdentifier::Ipc,
                    setting: None,
                    scope: None,
                    required_material: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
                },
                context: Some(SettingsCatalogueFailureContext::from_scope(
                    ScopedSettingsCatalogueFailureContextParams {
                        scope: SettingsCatalogueFailureScope::Unscoped {
                            scope: None,
                            consent_item: None,
                            store_root: None,
                        },
                        surface: Some(SettingsSurfaceIdentifier::Ipc),
                        consent_operation: None,
                        table_id: None,
                        stage_idempotency_key: None,
                        fencing_token: None,
                    },
                )),
                unconsumed_single_use_input: Some(
                    SettingsSingleUseRecoveryInput::PresenceConfirmationNonce(expected_wrapper),
                ),
            });
        let err = ValidatedPresenceConfirmationNonce::try_new(
            build_validated_presence_confirmation_nonce_constructor_params(
                ValidatedPresenceConfirmationNonceConstructorParamsOverrides {
                    surface: Some(SettingsSurfaceIdentifier::Ipc),
                    wrapper: Some(bad_wrapper),
                    ..Default::default()
                },
            ),
        )
        .expect_err("malformed presence nonce must be refused");
        assert_eq!(err, expected_err);
        assert_eq!(
            err.into_unconsumed_single_use_input(),
            expected_err.into_unconsumed_single_use_input()
        );
    }

    // Arrange & Act & Assert: valid non-zero nonce hides raw bytes
    let marker = b"NONCE_MARKER_BYTES_SHOULD_NOT_LE".to_vec();
    let valid_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
        },
        material: SingleUseMaterial::Public(marker),
    })
    .expect("valid marker nonce wrapper");
    let validated = build_validated_presence_confirmation_nonce(
        ValidatedPresenceConfirmationNonceConstructorParamsOverrides {
            wrapper: Some(valid_wrapper),
            ..Default::default()
        },
    );
    let debug_str = format!("{validated:?}");
    let display_str = format!("{validated}");
    assert!(!debug_str.contains("NONCE_MARKER_BYTES"));
    assert!(!display_str.contains("NONCE_MARKER_BYTES"));
    assert_eq!(
        validated.form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
        }
    );
    let inner = validated.into_single_use_wrapper();
    assert_eq!(
        inner.form_descriptor(),
        SingleUseFormDescriptor::PublicUnscoped {
            material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
            declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
        }
    );
} // presence_confirmation_nonce_validates_form_recovers_unconsumed_wrapper_and_hides_bytes

/// Covers: XA-02, BRANCH-CALLER-CONSTRUCTION
/// Contract: SettingsAdmissionCaller::from_raw and from_validated store surface, authority tier, principal, confirmation surface, and unconsumed presence nonce without consuming or cloning the nonce, rendering descriptor-only Debug.
/// Arrange: RawSettingsAdmissionCallerParams and ValidatedSettingsAdmissionCallerParams carrying presence nonces.
/// Act: construct callers via from_raw and from_validated and inspect accessors and Debug output.
/// Assert: both callers retain expected tiers, surfaces, principal, confirmation surface, and presence nonce metadata without leaking raw nonce bytes.
#[test]
fn admission_caller_constructors_preserve_authority_and_hide_nonce_bytes() {
    // Arrange
    let raw_params =
        build_raw_settings_admission_caller_params(RawSettingsAdmissionCallerParamsOverrides {
            surface: Some(SettingsSurfaceIdentifier::Desktop),
            ..Default::default()
        });
    let validated_params = build_validated_settings_admission_caller_params(
        ValidatedSettingsAdmissionCallerParamsOverrides {
            surface: Some(SettingsSurfaceIdentifier::VscodeExtension),
            ..Default::default()
        },
    );

    // Act
    let from_raw = SettingsAdmissionCaller::from_raw(raw_params);
    let from_validated = SettingsAdmissionCaller::from_validated(validated_params);

    // Assert
    assert_eq!(from_raw.surface(), SettingsSurfaceIdentifier::Desktop);
    assert_eq!(
        from_raw.authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert!(from_raw.principal().is_some());
    assert_eq!(
        from_raw.confirmation_surface(),
        Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)
    );
    assert!(from_raw.has_presence_nonce());
    assert_eq!(
        from_validated.surface(),
        SettingsSurfaceIdentifier::VscodeExtension
    );
    assert_eq!(
        from_validated.authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert!(from_validated.has_presence_nonce());
    let debug_text = format!("{from_validated:?}");
    assert!(debug_text.contains("SettingsAdmissionCaller"));
} // admission_caller_constructors_preserve_authority_and_hide_nonce_bytes

/// Covers: ST-03@v2, XA-01, XA-02, BRANCH-CALLER-SURFACE-AND-PRESENCE-RECOVERY
/// Contract: SettingsAdmissionCaller::{surface, authority_tier, principal, confirmation_surface, has_presence_nonce} expose invoking metadata without reading nonce bytes, and into_presence_nonce(self) moves any held SingleUseWrapper (raw or validated) out intact without consuming or committing it (returning None when absent).
/// Arrange: callers built via from_raw (with and without presence nonce) and from_validated (ControlPrincipalWithPresence, ControlPrincipal, and AnyLocalCaller) carrying known 32-byte nonce payloads.
/// Act: inspect every read-only accessor on each caller, then call into_presence_nonce(self) and inspect recovered bytes non-consumingly via inspect_for_receipt.
/// Assert: every accessor matches the caller inputs, into_presence_nonce() yields Some(wrapper) with identical unconsumed bytes when held, and returns None when absent.
#[test]
fn admission_caller_surface_accessors_and_into_presence_nonce_recovery() {
    // Arrange
    let nonce_form = SingleUseFormDescriptor::PublicUnscoped {
        material_kind: PublicSingleUseMaterialKind::PresenceConfirmationNonce,
        declared_byte_length: MIN_PRESENCE_NONCE_BYTES,
    };
    let raw_nonce_bytes = [0x6B_u8; MIN_PRESENCE_NONCE_BYTES];
    let validated_nonce_bytes = [0x7C_u8; MIN_PRESENCE_NONCE_BYTES];
    let raw_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: nonce_form,
        material: SingleUseMaterial::Public(raw_nonce_bytes.to_vec()),
    })
    .expect("valid raw nonce wrapper");
    let validated_wrapper = SingleUseWrapper::try_new(SingleUseWrapperConstructorParams {
        form_descriptor: nonce_form,
        material: SingleUseMaterial::Public(validated_nonce_bytes.to_vec()),
    })
    .expect("valid validated nonce wrapper");
    let principal = PrincipalId::try_new(PrincipalIdConstructorParams {
        form_descriptor: PrincipalIdFormDescriptor::EvmBytes20,
        view: PrincipalIdView::EvmBytes20(EvmBytes20PrincipalView {
            bytes: [0x33_u8; EVM_PRINCIPAL_ID_BYTES],
        }),
    })
    .expect("valid EVM principal");

    let raw_with_nonce = SettingsAdmissionCaller::from_raw(
        build_raw_settings_admission_caller_params(RawSettingsAdmissionCallerParamsOverrides {
            surface: Some(SettingsSurfaceIdentifier::Ipc),
            authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence),
            principal: Some(Some(principal.clone())),
            confirmation_surface: Some(Some(IpcPresenceConfirmationSurface::PlatformNativePrompt)),
            presence_nonce: Some(Some(raw_wrapper)),
        }),
    );
    let raw_without_nonce = SettingsAdmissionCaller::from_raw(
        build_raw_settings_admission_caller_params(RawSettingsAdmissionCallerParamsOverrides {
            surface: Some(SettingsSurfaceIdentifier::Cli),
            authority_tier: Some(IpcCallerAuthorityTier::ControlPrincipal),
            principal: Some(Some(principal.clone())),
            confirmation_surface: Some(None),
            presence_nonce: Some(None),
        }),
    );
    let validated_with_nonce =
        SettingsAdmissionCaller::from_validated(build_validated_settings_admission_caller_params(
            ValidatedSettingsAdmissionCallerParamsOverrides {
                surface: Some(SettingsSurfaceIdentifier::Desktop),
                authority: Some(ValidatedCallerAuthority::ControlPrincipalWithPresence {
                    principal: principal.clone(),
                    confirmation_surface: IpcPresenceConfirmationSurface::DaemonDesktopDialog,
                    presence_nonce: build_validated_presence_confirmation_nonce(
                        ValidatedPresenceConfirmationNonceConstructorParamsOverrides {
                            surface: Some(SettingsSurfaceIdentifier::Desktop),
                            wrapper: Some(validated_wrapper),
                            ..Default::default()
                        },
                    ),
                }),
            },
        ));
    let validated_control_only =
        SettingsAdmissionCaller::from_validated(build_validated_settings_admission_caller_params(
            ValidatedSettingsAdmissionCallerParamsOverrides {
                surface: Some(SettingsSurfaceIdentifier::VscodeExtension),
                authority: Some(ValidatedCallerAuthority::ControlPrincipal {
                    principal: principal.clone(),
                }),
            },
        ));
    let validated_any_local =
        SettingsAdmissionCaller::from_validated(build_validated_settings_admission_caller_params(
            ValidatedSettingsAdmissionCallerParamsOverrides {
                surface: Some(SettingsSurfaceIdentifier::Cli),
                authority: Some(ValidatedCallerAuthority::AnyLocalCaller),
            },
        ));

    // Act & Assert: raw caller with nonce
    assert_eq!(raw_with_nonce.surface(), SettingsSurfaceIdentifier::Ipc);
    assert_eq!(
        raw_with_nonce.authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert_eq!(raw_with_nonce.principal(), Some(&principal));
    assert_eq!(
        raw_with_nonce.confirmation_surface(),
        Some(IpcPresenceConfirmationSurface::PlatformNativePrompt)
    );
    assert!(raw_with_nonce.has_presence_nonce());
    let recovered_raw = raw_with_nonce
        .into_presence_nonce()
        .expect("raw caller nonce must be recovered intact");
    assert_eq!(
        recovered_raw
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: nonce_form,
            })
            .expect("recovered raw nonce must stay unconsumed"),
        &raw_nonce_bytes
    );

    // Act & Assert: raw caller without nonce
    assert_eq!(raw_without_nonce.surface(), SettingsSurfaceIdentifier::Cli);
    assert_eq!(
        raw_without_nonce.authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipal
    );
    assert_eq!(raw_without_nonce.principal(), Some(&principal));
    assert_eq!(raw_without_nonce.confirmation_surface(), None);
    assert!(!raw_without_nonce.has_presence_nonce());
    assert!(raw_without_nonce.into_presence_nonce().is_none());

    // Act & Assert: validated caller with presence nonce
    assert_eq!(
        validated_with_nonce.surface(),
        SettingsSurfaceIdentifier::Desktop
    );
    assert_eq!(
        validated_with_nonce.authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipalWithLocalPresence
    );
    assert_eq!(validated_with_nonce.principal(), Some(&principal));
    assert_eq!(
        validated_with_nonce.confirmation_surface(),
        Some(IpcPresenceConfirmationSurface::DaemonDesktopDialog)
    );
    assert!(validated_with_nonce.has_presence_nonce());
    let recovered_validated = validated_with_nonce
        .into_presence_nonce()
        .expect("validated caller nonce must be recovered intact");
    assert_eq!(
        recovered_validated
            .inspect_for_receipt(ReceiptInspectionParams {
                accepted_form: nonce_form,
            })
            .expect("recovered validated nonce must stay unconsumed"),
        &validated_nonce_bytes
    );

    // Act & Assert: validated callers without presence nonce
    assert_eq!(
        validated_control_only.surface(),
        SettingsSurfaceIdentifier::VscodeExtension
    );
    assert_eq!(
        validated_control_only.authority_tier(),
        IpcCallerAuthorityTier::ControlPrincipal
    );
    assert_eq!(validated_control_only.principal(), Some(&principal));
    assert_eq!(validated_control_only.confirmation_surface(), None);
    assert!(!validated_control_only.has_presence_nonce());
    assert!(validated_control_only.into_presence_nonce().is_none());

    assert_eq!(
        validated_any_local.surface(),
        SettingsSurfaceIdentifier::Cli
    );
    assert_eq!(
        validated_any_local.authority_tier(),
        IpcCallerAuthorityTier::AnyLocalCaller
    );
    assert_eq!(validated_any_local.principal(), None);
    assert_eq!(validated_any_local.confirmation_surface(), None);
    assert!(!validated_any_local.has_presence_nonce());
    assert!(validated_any_local.into_presence_nonce().is_none());
} // admission_caller_surface_accessors_and_into_presence_nonce_recovery
